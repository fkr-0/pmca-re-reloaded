//! Read-only scanning and bounded traversal of captured/live HX50V menu memory.
//!
//! This module stays in pmca-core and contains no syscalls or unsafe code.
//! A caller supplies a MemoryReader; the target-side Linux helper implements
//! that interface with buffered reads from /proc/<pid>/mem after ptrace stop.

#![allow(missing_docs)] // Experimental scanner API; contracts are documented at module level.

use crate::hx50v_menu::{MenuError, MenuItemRecord, abi};
use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, Instant};

pub const MIN_POINTER: u32 = 0x1_0000;
pub const MAX_POINTER: u32 = 0xbfff_f000;
pub const MAX_CHILDREN: u8 = 80;
pub const MAX_ABS_ID: i32 = 0x0100_0000;
pub const DEFAULT_MATCH_LIMIT: usize = 64;
pub const DEFAULT_RANGE_LIMIT: u32 = 16 * 1024 * 1024;
pub const DEFAULT_CACHE_SIZE: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadFault {
    pub address: u32,
    pub length: usize,
    pub kind: ReadFaultKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadFaultKind {
    Unmapped,
    Permission,
    ShortRead,
    Io,
}

impl fmt::Display for ReadFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "memory read {:?} at 0x{:08x}+0x{:x}", self.kind, self.address, self.length)
    }
}

/// Reads an exact range from a 32-bit target address space.
pub trait MemoryReader {
    fn read_exact_at(&mut self, address: u32, out: &mut [u8]) -> Result<(), ReadFault>;
}

/// Immutable in-memory snapshot reader, useful for tests and offline dumps.
#[derive(Debug, Clone)]
pub struct SliceReader<'a> {
    base: u32,
    bytes: &'a [u8],
}

impl<'a> SliceReader<'a> {
    pub fn new(base: u32, bytes: &'a [u8]) -> Self {
        Self { base, bytes }
    }
}

impl MemoryReader for SliceReader<'_> {
    fn read_exact_at(&mut self, address: u32, out: &mut [u8]) -> Result<(), ReadFault> {
        let fault = ReadFault { address, length: out.len(), kind: ReadFaultKind::Unmapped };
        let offset = address.checked_sub(self.base).ok_or(fault)? as usize;
        let end = offset.checked_add(out.len()).ok_or(fault)?;
        let source = self.bytes.get(offset..end).ok_or(fault)?;
        out.copy_from_slice(source);
        Ok(())
    }
}

/// A one-window cache that converts sequential 4-byte probes into block reads.
/// If a whole cache window crosses an unmapped boundary, it falls back to the
/// exact requested read rather than hiding a readable subrange.
pub struct CachedReader<R> {
    inner: R,
    cache_base: Option<u32>,
    cache: Vec<u8>,
    valid: usize,
    cache_size: usize,
    pub underlying_reads: usize,
}

impl<R: MemoryReader> CachedReader<R> {
    pub fn new(inner: R, cache_size: usize) -> Result<Self, ScanError> {
        if cache_size == 0 || !cache_size.is_power_of_two() || cache_size > u32::MAX as usize {
            return Err(ScanError::InvalidLimits);
        }
        Ok(Self {
            inner,
            cache_base: None,
            cache: vec![0; cache_size],
            valid: 0,
            cache_size,
            underlying_reads: 0,
        })
    }

    pub fn into_inner(self) -> R {
        self.inner
    }

    fn fill(&mut self, address: u32) -> Result<(), ReadFault> {
        let mask = !(self.cache_size as u32 - 1);
        let base = address & mask;
        let remaining = u32::MAX - base;
        let wanted = self.cache_size.min(remaining as usize + 1);
        self.underlying_reads += 1;
        match self.inner.read_exact_at(base, &mut self.cache[..wanted]) {
            Ok(()) => {
                self.cache_base = Some(base);
                self.valid = wanted;
                Ok(())
            }
            Err(_) => {
                self.cache_base = None;
                self.valid = 0;
                Err(ReadFault { address, length: 1, kind: ReadFaultKind::Unmapped })
            }
        }
    }
}

impl<R: MemoryReader> MemoryReader for CachedReader<R> {
    fn read_exact_at(&mut self, address: u32, out: &mut [u8]) -> Result<(), ReadFault> {
        if out.is_empty() {
            return Ok(());
        }
        let end = address.checked_add(out.len() as u32).ok_or(ReadFault {
            address,
            length: out.len(),
            kind: ReadFaultKind::Unmapped,
        })?;
        if let Some(base) = self.cache_base {
            let start = address.wrapping_sub(base) as usize;
            let finish = start.saturating_add(out.len());
            if finish <= self.valid {
                out.copy_from_slice(&self.cache[start..finish]);
                return Ok(());
            }
        }
        if self.fill(address).is_ok() {
            let base = self.cache_base.expect("cache set after successful fill");
            let start = address.wrapping_sub(base) as usize;
            let finish = start.saturating_add(out.len());
            if finish <= self.valid {
                out.copy_from_slice(&self.cache[start..finish]);
                return Ok(());
            }
        }
        self.underlying_reads += 1;
        self.inner.read_exact_at(address, out).map_err(|mut fault| {
            fault.address = address;
            fault.length = out.len();
            fault
        })?;
        let _ = end;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressRange {
    start: u32,
    end_exclusive: u32,
}

impl AddressRange {
    pub fn new(start: u32, end_exclusive: u32) -> Result<Self, ScanError> {
        if start >= end_exclusive {
            return Err(ScanError::InvalidRange);
        }
        Ok(Self { start, end_exclusive })
    }
    pub fn start(self) -> u32 {
        self.start
    }
    pub fn end_exclusive(self) -> u32 {
        self.end_exclusive
    }
    pub fn len(self) -> u32 {
        self.end_exclusive - self.start
    }
    pub fn is_empty(self) -> bool {
        self.start >= self.end_exclusive
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapRegion {
    pub range: AddressRange,
    pub permissions: String,
    pub offset: u64,
    pub device: String,
    pub inode: u64,
    pub path: Option<String>,
}

impl MapRegion {
    pub fn is_readable(&self) -> bool {
        self.permissions.as_bytes().first() == Some(&b'r')
    }
    pub fn is_writable(&self) -> bool {
        self.permissions.as_bytes().get(1) == Some(&b'w')
    }
    pub fn label(&self) -> &str {
        self.path.as_deref().filter(|p| !p.is_empty()).unwrap_or("[anon]")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MapSet {
    regions: Vec<MapRegion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MapError {
    MalformedLine(usize),
    OverlappingRegions,
}

fn take_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    *rest = rest.trim_start_matches(char::is_whitespace);
    if rest.is_empty() {
        return None;
    }
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let token = &rest[..end];
    *rest =
        if end == rest.len() { "" } else { rest[end..].trim_start_matches(char::is_whitespace) };
    Some(token)
}

impl MapSet {
    pub fn parse(input: &str) -> Result<Self, MapError> {
        let mut regions = Vec::new();
        for (line_no, raw) in input.lines().enumerate() {
            let line = raw.trim_end_matches('\r');
            if line.is_empty() {
                continue;
            }
            let mut rest = line;
            let range_s = take_token(&mut rest).ok_or(MapError::MalformedLine(line_no + 1))?;
            let perms = take_token(&mut rest).ok_or(MapError::MalformedLine(line_no + 1))?;
            let offset_s = take_token(&mut rest).ok_or(MapError::MalformedLine(line_no + 1))?;
            let device = take_token(&mut rest).ok_or(MapError::MalformedLine(line_no + 1))?;
            let inode_s = take_token(&mut rest).ok_or(MapError::MalformedLine(line_no + 1))?;
            let (start_s, end_s) =
                range_s.split_once('-').ok_or(MapError::MalformedLine(line_no + 1))?;
            let start = u32::from_str_radix(start_s, 16)
                .map_err(|_| MapError::MalformedLine(line_no + 1))?;
            let end =
                u32::from_str_radix(end_s, 16).map_err(|_| MapError::MalformedLine(line_no + 1))?;
            if start >= end
                || perms.len() != 4
                || !perms.bytes().all(|b| matches!(b, b'r' | b'w' | b'x' | b'p' | b's' | b'-'))
            {
                return Err(MapError::MalformedLine(line_no + 1));
            }
            let offset = u64::from_str_radix(offset_s, 16)
                .map_err(|_| MapError::MalformedLine(line_no + 1))?;
            let inode = inode_s.parse().map_err(|_| MapError::MalformedLine(line_no + 1))?;
            let path = if rest.is_empty() { None } else { Some(rest.to_owned()) };
            regions.push(MapRegion {
                range: AddressRange { start, end_exclusive: end },
                permissions: perms.to_owned(),
                offset,
                device: device.to_owned(),
                inode,
                path,
            });
        }
        regions.sort_by_key(|r| r.range.start);
        if regions.windows(2).any(|pair| pair[0].range.end_exclusive > pair[1].range.start) {
            return Err(MapError::OverlappingRegions);
        }
        Ok(Self { regions })
    }

    pub fn regions(&self) -> &[MapRegion] {
        &self.regions
    }
    pub fn region_at(&self, address: u32) -> Option<&MapRegion> {
        let index = self.regions.partition_point(|r| r.range.start <= address);
        index
            .checked_sub(1)
            .and_then(|i| self.regions.get(i))
            .filter(|r| address < r.range.end_exclusive)
    }
    pub fn classify(&self, address: u32) -> &str {
        self.region_at(address).map(MapRegion::label).unwrap_or("[unmapped]")
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScanError {
    InvalidRange,
    RangeTooLarge { actual: u32, maximum: u32 },
    InvalidLimits,
    AddressOverflow,
    InvalidPointer(u32),
    InvalidChildCount(u8),
    InvalidItem(MenuError),
    NodeLimit(usize),
    DepthLimit(usize),
    CycleOrAlias(u32),
    ReadFault(ReadFault),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanLimits {
    pub max_matches: usize,
    pub max_range_bytes: u32,
    pub max_duration: Duration,
    pub deadline_check_interval: usize,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_matches: DEFAULT_MATCH_LIMIT,
            max_range_bytes: DEFAULT_RANGE_LIMIT,
            max_duration: Duration::from_secs(15),
            deadline_check_interval: 512,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    Complete,
    MatchLimit,
    Deadline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport<T> {
    pub requested: AddressRange,
    pub first_aligned: u32,
    pub next_address: u32,
    pub scanned_words: usize,
    pub unreadable_words: usize,
    pub matches: Vec<T>,
    pub stop_reason: StopReason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemCandidate {
    pub address: u32,
    pub child_items_ptr: u32,
    pub child_count: u8,
    pub id: i32,
    pub exec_type: Option<u8>,
    pub first_child_id: i32,
    pub first_child_count: u8,
    pub first_child_exec_type: Option<u8>,
    pub region: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordHit {
    pub address: u32,
    pub region: Option<String>,
}

fn check_limits(range: AddressRange, limits: ScanLimits) -> Result<(), ScanError> {
    if limits.max_matches == 0 || limits.max_range_bytes == 0 || limits.deadline_check_interval == 0
    {
        return Err(ScanError::InvalidLimits);
    }
    if range.len() > limits.max_range_bytes {
        return Err(ScanError::RangeTooLarge {
            actual: range.len(),
            maximum: limits.max_range_bytes,
        });
    }
    Ok(())
}

fn align_up(address: u32) -> Result<u32, ScanError> {
    address.checked_add(3).map(|v| v & !3).ok_or(ScanError::AddressOverflow)
}
fn read_u32<R: MemoryReader>(r: &mut R, at: u32) -> Result<u32, ReadFault> {
    let mut bytes = [0u8; 4];
    r.read_exact_at(at, &mut bytes)?;
    Ok(u32::from_le_bytes(bytes))
}
fn read_u8<R: MemoryReader>(r: &mut R, at: u32) -> Result<u8, ReadFault> {
    let mut byte = [0u8; 1];
    r.read_exact_at(at, &mut byte)?;
    Ok(byte[0])
}
pub fn plausible_pointer(value: u32) -> bool {
    value != 0 && value & 3 == 0 && (MIN_POINTER..=MAX_POINTER).contains(&value)
}
fn plausible_id(value: i32) -> bool {
    (-MAX_ABS_ID..=MAX_ABS_ID).contains(&value)
}

/// The legacy C scanner's parent/first-child heuristic, with bounded reads.
pub fn scan_items<R: MemoryReader>(
    reader: &mut R,
    range: AddressRange,
    maps: Option<&MapSet>,
    limits: ScanLimits,
) -> Result<ScanReport<ItemCandidate>, ScanError> {
    check_limits(range, limits)?;
    let first = align_up(range.start)?;
    let mut at = first;
    let started = Instant::now();
    let (mut scanned, mut unreadable) = (0usize, 0usize);
    let mut matches = Vec::new();
    let mut stop_reason = StopReason::Complete;
    while at.checked_add(abi::ITEM_STRIDE as u32).is_some_and(|e| e <= range.end_exclusive) {
        if scanned % limits.deadline_check_interval == 0 && started.elapsed() >= limits.max_duration
        {
            stop_reason = StopReason::Deadline;
            break;
        }
        scanned += 1;
        let child_ptr = match read_u32(reader, at) {
            Ok(v) => v,
            Err(_) => {
                unreadable += 1;
                at = at.checked_add(4).ok_or(ScanError::AddressOverflow)?;
                continue;
            }
        };
        if !plausible_pointer(child_ptr) {
            at += 4;
            continue;
        }
        let count = match read_u32(reader, at + 4) {
            Ok(v) => v as u8,
            Err(_) => {
                unreadable += 1;
                at += 4;
                continue;
            }
        };
        if !(1..=MAX_CHILDREN).contains(&count) {
            at += 4;
            continue;
        }
        let id = match read_u32(reader, at + 8).map(|v| v as i32) {
            Ok(v) if plausible_id(v) => v,
            Ok(_) => {
                at += 4;
                continue;
            }
            Err(_) => {
                unreadable += 1;
                at += 4;
                continue;
            }
        };
        let child_count =
            match child_ptr.checked_add(4).ok_or(ScanError::AddressOverflow).and_then(|p| {
                read_u32(reader, p)
                    .map(|v| v as u8)
                    .map_err(|_| ScanError::InvalidPointer(child_ptr))
            }) {
                Ok(v) if v <= MAX_CHILDREN => v,
                Ok(_) => {
                    at += 4;
                    continue;
                }
                Err(_) => {
                    at += 4;
                    continue;
                }
            };
        let child_id =
            match child_ptr.checked_add(8).ok_or(ScanError::AddressOverflow).and_then(|p| {
                read_u32(reader, p)
                    .map(|v| v as i32)
                    .map_err(|_| ScanError::InvalidPointer(child_ptr))
            }) {
                Ok(v) if plausible_id(v) => v,
                Ok(_) => {
                    at += 4;
                    continue;
                }
                Err(_) => {
                    at += 4;
                    continue;
                }
            };
        let exec_type = read_u8(reader, at + 0x1d).ok();
        let child_exec_type = read_u8(reader, child_ptr + 0x1d).ok();
        matches.push(ItemCandidate {
            address: at,
            child_items_ptr: child_ptr,
            child_count: count,
            id,
            exec_type,
            first_child_id: child_id,
            first_child_count: child_count,
            first_child_exec_type: child_exec_type,
            region: maps.map(|m| m.classify(at).to_owned()),
        });
        at = at.checked_add(4).ok_or(ScanError::AddressOverflow)?;
        if matches.len() >= limits.max_matches {
            stop_reason = StopReason::MatchLimit;
            break;
        }
    }
    Ok(ScanReport {
        requested: range,
        first_aligned: first,
        next_address: at,
        scanned_words: scanned,
        unreadable_words: unreadable,
        matches,
        stop_reason,
    })
}

/// Search aligned little-endian u32 words. A hit is byte equality, not proof
/// that the matching word is semantically a pointer.
pub fn scan_word<R: MemoryReader>(
    reader: &mut R,
    range: AddressRange,
    needle: u32,
    maps: Option<&MapSet>,
    limits: ScanLimits,
) -> Result<ScanReport<WordHit>, ScanError> {
    check_limits(range, limits)?;
    let first = align_up(range.start)?;
    let mut at = first;
    let started = Instant::now();
    let (mut scanned, mut unreadable) = (0usize, 0usize);
    let mut matches = Vec::new();
    let mut stop_reason = StopReason::Complete;
    while at.checked_add(4).is_some_and(|e| e <= range.end_exclusive) {
        if scanned % limits.deadline_check_interval == 0 && started.elapsed() >= limits.max_duration
        {
            stop_reason = StopReason::Deadline;
            break;
        }
        scanned += 1;
        let hit = match read_u32(reader, at) {
            Ok(v) => v == needle,
            Err(_) => {
                unreadable += 1;
                false
            }
        };
        if hit {
            matches.push(WordHit { address: at, region: maps.map(|m| m.classify(at).to_owned()) });
            at = at.checked_add(4).ok_or(ScanError::AddressOverflow)?;
            if matches.len() >= limits.max_matches {
                stop_reason = StopReason::MatchLimit;
                break;
            }
            continue;
        }
        at = at.checked_add(4).ok_or(ScanError::AddressOverflow)?;
    }
    Ok(ScanReport {
        requested: range,
        first_aligned: first,
        next_address: at,
        scanned_words: scanned,
        unreadable_words: unreadable,
        matches,
        stop_reason,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeNode {
    pub address: u32,
    pub parent: Option<u32>,
    pub depth: usize,
    pub item: MenuItemRecord,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeLimits {
    pub max_nodes: usize,
    pub max_depth: usize,
}
impl Default for TreeLimits {
    fn default() -> Self {
        Self { max_nodes: 4096, max_depth: 64 }
    }
}

/// Walk an independently identified menu root using the observed 0x28 stride.
/// The walker rejects cycles, aliases, invalid pointers/counts and huge trees.
pub fn walk_tree<R: MemoryReader>(
    reader: &mut R,
    root: u32,
    limits: TreeLimits,
) -> Result<Vec<TreeNode>, ScanError> {
    if !plausible_pointer(root) {
        return Err(ScanError::InvalidPointer(root));
    }
    if limits.max_nodes == 0 || limits.max_depth == 0 {
        return Err(ScanError::InvalidLimits);
    }
    let mut stack = vec![(root, None, 0usize)];
    let mut seen = HashSet::new();
    let mut nodes = Vec::new();
    while let Some((address, parent, depth)) = stack.pop() {
        if depth > limits.max_depth {
            return Err(ScanError::DepthLimit(limits.max_depth));
        }
        if !seen.insert(address) {
            return Err(ScanError::CycleOrAlias(address));
        }
        if nodes.len() >= limits.max_nodes {
            return Err(ScanError::NodeLimit(limits.max_nodes));
        }
        let mut bytes = [0u8; abi::ITEM_STRIDE];
        reader.read_exact_at(address, &mut bytes).map_err(ScanError::ReadFault)?;
        let item = MenuItemRecord::from_bytes(&bytes).map_err(ScanError::InvalidItem)?;
        if item.child_count > MAX_CHILDREN {
            return Err(ScanError::InvalidChildCount(item.child_count));
        }
        if item.child_count > 0 && !plausible_pointer(item.child_array_address) {
            return Err(ScanError::InvalidPointer(item.child_array_address));
        }
        nodes.push(TreeNode { address, parent, depth, item });
        for index in (0..u32::from(item.child_count)).rev() {
            let offset =
                index.checked_mul(abi::ITEM_STRIDE as u32).ok_or(ScanError::AddressOverflow)?;
            let child =
                item.child_array_address.checked_add(offset).ok_or(ScanError::AddressOverflow)?;
            if !plausible_pointer(child) {
                return Err(ScanError::InvalidPointer(child));
            }
            stack.push((child, Some(address), depth + 1));
        }
    }
    Ok(nodes)
}
