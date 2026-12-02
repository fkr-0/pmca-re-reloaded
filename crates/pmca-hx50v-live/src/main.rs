//! Target-side HX50V menu memory scanner.
//!
//! Build for 32-bit ARM Linux and run on the camera itself. The host PMCA
//! application can transfer this binary over its existing platform shell;
//! ptrace is necessarily local to the target kernel and cannot attach to a
//! process across USB. Scanning is read-only. Pointer replacement requires
//! an explicit --apply, an exact expected-value match, writable target slot,
//! a readable replacement item, and all process threads stopped.
use clap::{Parser, Subcommand};
use pmca_core::hx50v_menu::{MenuItemRecord, abi};
use pmca_core::hx50v_menu_scan::{
    AddressRange, CachedReader, DEFAULT_CACHE_SIZE, MapSet, MemoryReader, ReadFault, ReadFaultKind,
    ScanLimits, TreeLimits, plausible_pointer, scan_items, scan_word, walk_tree,
};
use std::fs;
use std::io;
use std::path::PathBuf;

const STABLE_ENUM_ROUNDS: usize = 4;
const WAIT_WALL: libc::c_int = 0x4000_0000;

#[derive(Debug, Parser)]
#[command(
    name = "hx50v-menu-live",
    version,
    about = "Read-only HX50V menu memory scanner; guarded pointer swap."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Roll back already changed slots in reverse order, but only while each slot
/// still contains the replacement value. Never clobber a third-party update.
fn rollback_references(
    tid: i32,
    reader: &mut impl MemoryReader,
    changed: &[u32],
    old_value: u32,
    new_value: u32,
) -> Vec<String> {
    let mut outcomes = Vec::with_capacity(changed.len());
    for slot in changed.iter().rev() {
        match read_target_u32(reader, *slot) {
            Ok(current) if current == new_value => match ptrace_poke_u32(tid, *slot, old_value) {
                Ok(()) => match read_target_u32(reader, *slot) {
                    Ok(value) if value == old_value => {
                        outcomes.push(format!("0x{slot:08x}: restored"))
                    }
                    Ok(value) => {
                        outcomes.push(format!("0x{slot:08x}: rollback read-back 0x{value:08x}"))
                    }
                    Err(error) => {
                        outcomes.push(format!("0x{slot:08x}: rollback read-back failed: {error}"))
                    }
                },
                Err(error) => {
                    outcomes.push(format!("0x{slot:08x}: rollback write failed: {error}"))
                }
            },
            Ok(current) => {
                outcomes.push(format!("0x{slot:08x}: not restored; current value 0x{current:08x}"))
            }
            Err(error) => {
                outcomes.push(format!("0x{slot:08x}: not restored; read failed: {error}"))
            }
        }
    }
    outcomes
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Search an address range for plausible Sony menu item records.
    ScanItems { pid: i32, start: String, end: String },
    /// Search aligned words for an exact target pointer/value.
    ScanWord { pid: i32, start: String, end: String, needle: String },
    /// Dump a menu subtree after supplying an independently verified root.
    WalkTree { pid: i32, root: String },
    /// Compare a pointer slot with an expected value and optionally exchange it.
    SwapPointer {
        pid: i32,
        slot: String,
        expected: String,
        replacement: String,
        /// Perform the pointer exchange. Without this flag the command is a dry run.
        #[arg(long)]
        apply: bool,
    },
    /// Find every writable aligned reference to one pointer and exchange them after review.
    ReplaceReferences {
        pid: i32,
        start: String,
        end: String,
        needle: String,
        replacement: String,
        /// Maximum number of references (hard maximum 64).
        #[arg(long, default_value_t = 64)]
        limit: usize,
        /// Apply all compare-before-write exchanges; without this flag only prints the plan.
        #[arg(long)]
        apply: bool,
    },
}

fn parse_u32(value: &str) -> Result<u32, String> {
    let value = value.trim();
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        value.parse().map_err(|e: std::num::ParseIntError| e.to_string())
    }
}

fn main() {
    if let Err(error) = run(Cli::parse()) {
        eprintln!("error: {error}");
        std::process::exit(2);
    }
}

fn run(cli: Cli) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Err("live ptrace adapter requires Linux and must run on the camera".into());
    }
    if !cfg!(target_pointer_width = "32") {
        return Err("target process uses 32-bit ARM pointers; build this helper for a 32-bit ARM Linux target".into());
    }
    match cli.command {
        Command::ScanItems { pid, start, end } => {
            let range = AddressRange::new(parse_u32(&start)?, parse_u32(&end)?)
                .map_err(|e| format!("invalid range: {e:?}"))?;
            let target = LiveTarget::attach_leader(pid)?;
            let maps = MapSet::parse(
                &fs::read_to_string(format!("/proc/{pid}/maps"))
                    .map_err(|e| format!("read maps: {e}"))?,
            )
            .map_err(|e| format!("parse maps: {e:?}"))?;
            let mut total = 0usize;
            'regions: for region in maps.regions().iter().filter(|r| r.is_readable()) {
                let start = range.start().max(region.range.start());
                let end = range.end_exclusive().min(region.range.end_exclusive());
                if start >= end {
                    continue;
                }
                for batch_start in (start..end).step_by(16 * 1024 * 1024) {
                    let batch_end = end.min(batch_start.saturating_add(16 * 1024 * 1024));
                    let batch =
                        AddressRange::new(batch_start, batch_end).map_err(|e| format!("{e:?}"))?;
                    let remaining = target.remaining();
                    if remaining.is_zero() {
                        println!("deadline_stop next=0x{batch_start:08x}");
                        break 'regions;
                    }
                    let limits = ScanLimits { max_duration: remaining, ..ScanLimits::default() };
                    let reader = ProcMemReader::open(pid)?;
                    let mut cached = CachedReader::new(reader, DEFAULT_CACHE_SIZE)
                        .map_err(|e| format!("{e:?}"))?;
                    let report = scan_items(&mut cached, batch, Some(&maps), limits)
                        .map_err(|e| format!("scan: {e:?}"))?;
                    for item in &report.matches {
                        println!(
                            "candidate=0x{:08x} child_array=0x{:08x} count={} id={} exec={:?} first_child_id={} first_child_count={} child_exec={:?} map={}",
                            item.address,
                            item.child_items_ptr,
                            item.child_count,
                            item.id,
                            item.exec_type,
                            item.first_child_id,
                            item.first_child_count,
                            item.first_child_exec_type,
                            item.region.as_deref().unwrap_or("?")
                        );
                    }
                    total += report.matches.len();
                    if report.stop_reason != pmca_core::hx50v_menu_scan::StopReason::Complete {
                        println!(
                            "batch_stop={:?} next=0x{:08x}",
                            report.stop_reason, report.next_address
                        );
                    }
                    println!(
                        "batch_scanned={} unreadable={} cache_reads={}",
                        report.scanned_words, report.unreadable_words, cached.underlying_reads
                    );
                    if report.stop_reason == pmca_core::hx50v_menu_scan::StopReason::Deadline {
                        println!("deadline_stop next=0x{:08x}", report.next_address);
                        break 'regions;
                    }
                }
            }
            println!("total_candidates={total}; process remains attached only during command");
            drop(target);
        }
        Command::ReplaceReferences { pid, start, end, needle, replacement, limit, apply } => {
            if !(1..=64).contains(&limit) {
                return Err("--limit must be between 1 and 64".into());
            }
            let range = AddressRange::new(parse_u32(&start)?, parse_u32(&end)?)
                .map_err(|e| format!("invalid range: {e:?}"))?;
            let needle = parse_u32(&needle)?;
            let replacement = parse_u32(&replacement)?;
            if needle == replacement {
                return Err("needle and replacement are identical".into());
            }
            if !plausible_pointer(replacement) {
                return Err("replacement must be an aligned plausible 32-bit target pointer".into());
            }
            let target = LiveTarget::attach(pid)?;
            let maps = MapSet::parse(
                &fs::read_to_string(format!("/proc/{pid}/maps"))
                    .map_err(|e| format!("read maps: {e}"))?,
            )
            .map_err(|e| format!("parse maps: {e:?}"))?;
            let replacement_map =
                maps.region_at(replacement).ok_or("replacement pointer is not mapped")?;
            if !replacement_map.is_readable() {
                return Err("replacement pointer does not refer to readable memory".into());
            }
            let replacement_last = replacement
                .checked_add(abi::ITEM_STRIDE as u32 - 1)
                .ok_or("replacement item address overflow")?;
            if !maps
                .region_at(replacement_last)
                .is_some_and(|region| std::ptr::eq(region, replacement_map))
            {
                return Err(
                    "the complete replacement item must fit inside one readable mapping".into()
                );
            }
            let mut reader = ProcMemReader::open(pid)?;
            let mut replacement_bytes = [0u8; abi::ITEM_STRIDE];
            reader
                .read_exact_at(replacement, &mut replacement_bytes)
                .map_err(|e| format!("replacement target is unreadable: {e}"))?;
            let replacement_item = MenuItemRecord::from_bytes(&replacement_bytes)
                .map_err(|e| format!("replacement is not a full menu item record: {e}"))?;
            if replacement_item.child_count > pmca_core::hx50v_menu_scan::MAX_CHILDREN
                || (replacement_item.child_count > 0
                    && !plausible_pointer(replacement_item.child_array_address))
            {
                return Err("replacement menu item has implausible child metadata".into());
            }

            let mut references = Vec::new();
            for region in maps.regions().iter().filter(|r| r.is_readable() && r.is_writable()) {
                let region_start = range.start().max(region.range.start());
                let region_end = range.end_exclusive().min(region.range.end_exclusive());
                if region_start >= region_end {
                    continue;
                }
                let mut cursor = region_start;
                while cursor < region_end {
                    let batch_end = region_end.min(cursor.saturating_add(16 * 1024 * 1024));
                    let batch =
                        AddressRange::new(cursor, batch_end).map_err(|e| format!("{e:?}"))?;
                    let batch_reader = ProcMemReader::open(pid)?;
                    let mut cached = CachedReader::new(batch_reader, DEFAULT_CACHE_SIZE)
                        .map_err(|e| format!("{e:?}"))?;
                    let report = scan_word(
                        &mut cached,
                        batch,
                        needle,
                        Some(&maps),
                        ScanLimits {
                            max_matches: limit.saturating_sub(references.len()).max(1),
                            ..Default::default()
                        },
                    )
                    .map_err(|e| format!("pointer scan: {e:?}"))?;
                    for hit in report.matches {
                        if hit
                            .address
                            .checked_add(4)
                            .is_none_or(|last| last > region.range.end_exclusive())
                        {
                            continue;
                        }
                        references.push(hit.address);
                    }
                    if references.len() >= limit {
                        return Err(format!(
                            "reference limit {limit} reached; narrow the range before exchanging"
                        ));
                    }
                    if report.next_address <= cursor {
                        break;
                    }
                    cursor = report.next_address;
                    if report.stop_reason == pmca_core::hx50v_menu_scan::StopReason::Deadline {
                        return Err(format!("pointer scan deadline; resume from 0x{cursor:08x}"));
                    }
                }
            }
            if references.is_empty() {
                println!("no writable references found for 0x{needle:08x}");
                return Ok(());
            }
            references.sort_unstable();
            references.dedup();
            for slot in &references {
                let actual = read_target_u32(&mut reader, *slot)?;
                if actual != needle {
                    return Err(format!(
                        "preflight compare failed at 0x{slot:08x}: got 0x{actual:08x}"
                    ));
                }
                let last = slot.checked_add(3).ok_or("slot address overflow")?;
                if !maps.region_at(last).is_some_and(|r| r.is_writable()) {
                    return Err(format!("slot 0x{slot:08x} crosses out of a writable mapping"));
                }
            }
            println!(
                "reference-exchange-plan count={} old=0x{needle:08x} new=0x{replacement:08x}",
                references.len()
            );
            for slot in &references {
                println!("  slot=0x{slot:08x} map={}", maps.classify(*slot));
            }
            if !apply {
                println!("dry-run only; pass --apply to exchange every listed reference");
                drop(target);
                return Ok(());
            }

            let tid = target.primary_tid().ok_or("no attached thread")?;
            let mut changed = Vec::new();
            for slot in &references {
                let actual = match read_target_u32(&mut reader, *slot) {
                    Ok(value) => value,
                    Err(error) => {
                        let rollback =
                            rollback_references(tid, &mut reader, &changed, needle, replacement);
                        return Err(format!(
                            "pre-write read failed at 0x{slot:08x}: {error}; rollback={rollback:?}"
                        ));
                    }
                };
                if actual != needle {
                    let rollback =
                        rollback_references(tid, &mut reader, &changed, needle, replacement);
                    return Err(format!(
                        "compare changed immediately before write at 0x{slot:08x}: 0x{actual:08x}; rollback={rollback:?}"
                    ));
                }
                if let Err(error) = ptrace_poke_u32(tid, *slot, replacement) {
                    let rollback =
                        rollback_references(tid, &mut reader, &changed, needle, replacement);
                    return Err(format!(
                        "write failed at 0x{slot:08x}: {error}; rollback={rollback:?}"
                    ));
                }
                match read_target_u32(&mut reader, *slot) {
                    Ok(value) if value == replacement => changed.push(*slot),
                    Ok(value) => {
                        let rollback =
                            rollback_references(tid, &mut reader, &changed, needle, replacement);
                        return Err(format!(
                            "read-back mismatch at 0x{slot:08x}: 0x{value:08x}; rollback={rollback:?}"
                        ));
                    }
                    Err(error) => {
                        // The current slot may already have changed despite a failed read.
                        changed.push(*slot);
                        let rollback =
                            rollback_references(tid, &mut reader, &changed, needle, replacement);
                        return Err(format!(
                            "read-back failed at 0x{slot:08x}: {error}; rollback={rollback:?}"
                        ));
                    }
                }
            }
            println!(
                "reference-exchange-verified count={} old=0x{needle:08x} new=0x{replacement:08x}",
                changed.len()
            );
            drop(target);
        }
        Command::ScanWord { pid, start, end, needle } => {
            let range = AddressRange::new(parse_u32(&start)?, parse_u32(&end)?)
                .map_err(|e| format!("invalid range: {e:?}"))?;
            let needle = parse_u32(&needle)?;
            let target = LiveTarget::attach_leader(pid)?;
            let maps = MapSet::parse(
                &fs::read_to_string(format!("/proc/{pid}/maps"))
                    .map_err(|e| format!("read maps: {e}"))?,
            )
            .map_err(|e| format!("parse maps: {e:?}"))?;
            let mut total = 0usize;
            'regions: for region in maps.regions().iter().filter(|r| r.is_readable()) {
                let start = range.start().max(region.range.start());
                let end = range.end_exclusive().min(region.range.end_exclusive());
                if start >= end {
                    continue;
                }
                let mut cursor = start;
                while cursor < end {
                    let batch_end = end.min(cursor.saturating_add(16 * 1024 * 1024));
                    let batch =
                        AddressRange::new(cursor, batch_end).map_err(|e| format!("{e:?}"))?;
                    let remaining = target.remaining();
                    if remaining.is_zero() {
                        println!("deadline_stop next=0x{cursor:08x}");
                        break 'regions;
                    }
                    let limits = ScanLimits { max_duration: remaining, ..ScanLimits::default() };
                    let reader = ProcMemReader::open(pid)?;
                    let mut cached = CachedReader::new(reader, DEFAULT_CACHE_SIZE)
                        .map_err(|e| format!("{e:?}"))?;
                    let report = scan_word(&mut cached, batch, needle, Some(&maps), limits)
                        .map_err(|e| format!("scan: {e:?}"))?;
                    for hit in &report.matches {
                        println!(
                            "hit=0x{:08x} map={}",
                            hit.address,
                            hit.region.as_deref().unwrap_or("?")
                        );
                    }
                    total += report.matches.len();
                    println!(
                        "batch_scanned={} unreadable={} cache_reads={}",
                        report.scanned_words, report.unreadable_words, cached.underlying_reads
                    );
                    if report.next_address <= cursor {
                        break;
                    }
                    cursor = report.next_address;
                    if report.stop_reason == pmca_core::hx50v_menu_scan::StopReason::Deadline {
                        println!("deadline_stop next=0x{cursor:08x}");
                        break 'regions;
                    }
                }
            }
            println!("total_word_hits={total}");
            drop(target);
        }
        Command::WalkTree { pid, root } => {
            let root = parse_u32(&root)?;
            let target = LiveTarget::attach_leader(pid)?;
            let reader = ProcMemReader::open(pid)?;
            let mut cached =
                CachedReader::new(reader, DEFAULT_CACHE_SIZE).map_err(|e| format!("{e:?}"))?;
            let nodes = walk_tree(&mut cached, root, TreeLimits::default())
                .map_err(|e| format!("tree walk: {e:?}"))?;
            for node in &nodes {
                println!(
                    "{}0x{:08x} id={} exec={} children={} child_array=0x{:08x}",
                    "  ".repeat(node.depth),
                    node.address,
                    node.item.id,
                    node.item.exec_type,
                    node.item.child_count,
                    node.item.child_array_address
                );
            }
            println!("nodes={} cache_reads={}", nodes.len(), cached.underlying_reads);
            drop(target);
        }
        Command::SwapPointer { pid, slot, expected, replacement, apply } => {
            let slot = parse_u32(&slot)?;
            let expected = parse_u32(&expected)?;
            let replacement = parse_u32(&replacement)?;
            let target = LiveTarget::attach(pid)?;
            let maps = MapSet::parse(
                &fs::read_to_string(format!("/proc/{pid}/maps"))
                    .map_err(|e| format!("read maps: {e}"))?,
            )
            .map_err(|e| format!("parse maps: {e:?}"))?;
            if slot & 3 != 0 {
                return Err("pointer slot must be 4-byte aligned".into());
            }
            let slot_map = maps.region_at(slot).ok_or("pointer slot is not mapped")?;
            if !slot_map.is_writable() {
                return Err("pointer slot mapping is not writable".into());
            }
            let slot_last = slot.checked_add(3).ok_or("pointer slot address overflow")?;
            if !maps.region_at(slot_last).is_some_and(|region| std::ptr::eq(region, slot_map)) {
                return Err(
                    "the complete 4-byte pointer slot must fit inside one writable mapping".into(),
                );
            }
            if !plausible_pointer(replacement) {
                return Err("replacement must be an aligned plausible 32-bit target pointer".into());
            }
            let replacement_map =
                maps.region_at(replacement).ok_or("replacement pointer is not mapped")?;
            if !replacement_map.is_readable() {
                return Err("replacement pointer does not refer to readable memory".into());
            }
            let replacement_last = replacement
                .checked_add(abi::ITEM_STRIDE as u32 - 1)
                .ok_or("replacement item address overflow")?;
            if !maps
                .region_at(replacement_last)
                .is_some_and(|region| std::ptr::eq(region, replacement_map))
            {
                return Err(
                    "the complete replacement item must fit inside one readable mapping".into()
                );
            }
            let mut reader = ProcMemReader::open(pid)?;
            let mut replacement_bytes = [0u8; abi::ITEM_STRIDE];
            reader
                .read_exact_at(replacement, &mut replacement_bytes)
                .map_err(|e| format!("replacement target is unreadable: {e}"))?;
            let replacement_item = MenuItemRecord::from_bytes(&replacement_bytes)
                .map_err(|e| format!("replacement is not a full menu item record: {e}"))?;
            if replacement_item.child_count > pmca_core::hx50v_menu_scan::MAX_CHILDREN {
                return Err("replacement item has an implausible child count".into());
            }
            if replacement_item.child_count > 0
                && !plausible_pointer(replacement_item.child_array_address)
            {
                return Err("replacement item has an implausible child-array pointer".into());
            }
            let actual = read_target_u32(&mut reader, slot)?;
            if actual != expected {
                return Err(format!(
                    "compare failed: slot contains 0x{actual:08x}, expected 0x{expected:08x}"
                ));
            }
            println!(
                "pointer-swap-plan pid={pid} slot=0x{slot:08x} expected=0x{expected:08x} replacement=0x{replacement:08x} slot_map={} replacement_map={}",
                slot_map.label(),
                replacement_map.label()
            );
            if !apply {
                println!("dry-run only; pass --apply to perform the compare-before-write exchange");
            } else {
                let tid = target.primary_tid().ok_or("no attached thread")?;
                ptrace_poke_u32(tid, slot, replacement)?;
                match read_target_u32(&mut reader, slot) {
                    Ok(value) if value == replacement => {
                        println!(
                            "pointer-swap-verified old=0x{expected:08x} new=0x{replacement:08x}"
                        );
                    }
                    Ok(value) if value == expected => {
                        return Err(
                            "write did not take effect; original pointer remains intact".into()
                        );
                    }
                    Ok(value) => {
                        return Err(format!(
                            "read-back found unexpected value 0x{value:08x}; refusing to overwrite it during rollback"
                        ));
                    }
                    Err(read_error) => {
                        let rollback = ptrace_poke_u32(tid, slot, expected);
                        let rollback_readback = read_target_u32(&mut reader, slot);
                        return Err(format!(
                            "read-back failed ({read_error}); rollback={rollback:?}; rollback_readback={rollback_readback:?}"
                        ));
                    }
                }
            }
            drop(target);
        }
    }
    Ok(())
}

/// Reads target memory with aligned `PTRACE_PEEKDATA` words through the
/// thread-group leader. This is the access path verified on the camera's
/// Linux 2.6.29 kernel (`tools/hx50v_mem_peek.c`); `/proc/PID/mem` returned
/// ESRCH there even as root and is deliberately not used.
struct ProcMemReader {
    tid: i32,
}

impl ProcMemReader {
    /// `pid` is the thread-group leader, which `LiveTarget::attach` has
    /// already attached (its tid equals the pid).
    fn open(pid: i32) -> Result<Self, String> {
        if pid <= 1 {
            return Err("invalid pid for PEEKDATA reader".into());
        }
        Ok(Self { tid: pid })
    }
}

impl MemoryReader for ProcMemReader {
    fn read_exact_at(&mut self, address: u32, out: &mut [u8]) -> Result<(), ReadFault> {
        let tid = self.tid;
        peek_span(|word| ptrace_peek_u32(tid, word), address, out)
    }
}

/// Fill `out` from `address` using aligned word reads. Pure over the supplied
/// word reader so the alignment/boundary logic is testable on the host.
fn peek_span(
    mut word: impl FnMut(u32) -> Result<u32, ReadFaultKind>,
    address: u32,
    out: &mut [u8],
) -> Result<(), ReadFault> {
    let length = out.len();
    let mut done = 0usize;
    while done < length {
        let fault = |kind| ReadFault { address, length, kind };
        let current = u32::try_from(done)
            .ok()
            .and_then(|d| address.checked_add(d))
            .ok_or_else(|| fault(ReadFaultKind::Unmapped))?;
        let base = current & !3;
        let bytes = word(base).map_err(fault)?.to_le_bytes();
        let skip = (current - base) as usize;
        let n = (4 - skip).min(length - done);
        out[done..done + n].copy_from_slice(&bytes[skip..skip + n]);
        done += n;
    }
    Ok(())
}

fn ptrace_peek_u32(tid: i32, address: u32) -> Result<u32, ReadFaultKind> {
    // PEEKDATA returns the word itself, so -1 is only an error if errno is set.
    unsafe { *libc::__errno_location() = 0 };
    let value = unsafe {
        libc::ptrace(
            libc::PTRACE_PEEKDATA,
            tid,
            address as usize as *mut libc::c_void,
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if value == -1
        && let Some(code) = io::Error::last_os_error().raw_os_error()
        && code != 0
    {
        return Err(match code {
            libc::EPERM | libc::EACCES => ReadFaultKind::Permission,
            libc::EIO | libc::EFAULT => ReadFaultKind::Unmapped,
            _ => ReadFaultKind::Io,
        });
    }
    Ok(value as u32)
}

/// Total time one command may keep the target ptrace-stopped, attach included.
/// Matches `MAX_SCAN_SECONDS` in `tools/hx50v_scan_items.c`: the on-device
/// tool, not the host's USB timeout, guarantees a timely detach.
const MAX_ATTACH: std::time::Duration = std::time::Duration::from_secs(15);

struct LiveTarget {
    pid: i32,
    tids: Vec<i32>,
    deadline: std::time::Instant,
}

impl LiveTarget {
    /// Read-only attach, identical in shape to the proven C tools
    /// (`hx50v_mem_peek.c`, `hx50v_scan_items.c`): PTRACE_ATTACH to the
    /// thread-group leader only. The other threads are not individually
    /// traced; any group stop this causes is cleared by the SIGCONT in `Drop`.
    fn attach_leader(pid: i32) -> Result<Self, String> {
        if pid <= 1 {
            return Err("refusing to attach to pid 1 or invalid pid".into());
        }
        let state = task_state(pid, pid)?;
        if matches!(state, 'T' | 't' | 'Z' | 'X') {
            return Err(format!("refusing to alter pre-stopped/dead task {pid} (state {state})"));
        }
        let mut target =
            Self { pid, tids: Vec::new(), deadline: std::time::Instant::now() + MAX_ATTACH };
        ptrace_attach(pid)?;
        target.tids.push(pid);
        Ok(target)
    }

    /// Attach every thread; required before any write so no thread can run
    /// while a pointer is exchanged.
    fn attach(pid: i32) -> Result<Self, String> {
        if pid <= 1 {
            return Err("refusing to attach to pid 1 or invalid pid".into());
        }
        let mut target =
            Self { pid, tids: Vec::new(), deadline: std::time::Instant::now() + MAX_ATTACH };
        let first = task_ids(pid)?;
        if first.is_empty() {
            return Err("process has no attachable threads".into());
        }
        // Check the target's original state before any PTRACE_ATTACH can
        // generate a group-stop visible in sibling task status files.
        for tid in &first {
            let state = task_state(pid, *tid)?;
            if state == 'T' || state == 't' || state == 'Z' || state == 'X' {
                return Err(format!(
                    "refusing to alter pre-stopped/dead task {tid} (state {state})"
                ));
            }
        }
        for tid in first {
            ptrace_attach(tid)?;
            target.tids.push(tid);
        }
        for _ in 0..STABLE_ENUM_ROUNDS {
            let current = task_ids(pid)?;
            let mut changed = false;
            for tid in current {
                if target.tids.contains(&tid) {
                    continue;
                }
                // New tasks can already show T because the first attached
                // thread's attach-stop has propagated through the group.
                ptrace_attach(tid)?;
                target.tids.push(tid);
                changed = true;
            }
            if !changed {
                let verify = task_ids(pid)?;
                if verify.iter().all(|tid| target.tids.contains(tid)) {
                    return Ok(target);
                }
            }
        }
        Err("thread list did not stabilize while stopping target".into())
    }

    fn primary_tid(&self) -> Option<i32> {
        self.tids.first().copied()
    }

    /// Time left in the attach budget (zero once exhausted).
    fn remaining(&self) -> std::time::Duration {
        self.deadline.saturating_duration_since(std::time::Instant::now())
    }
}

impl Drop for LiveTarget {
    fn drop(&mut self) {
        for tid in self.tids.iter().rev() {
            unsafe {
                libc::ptrace(
                    libc::PTRACE_DETACH,
                    *tid,
                    std::ptr::null_mut::<libc::c_void>(),
                    std::ptr::null_mut::<libc::c_void>(),
                );
            }
        }
        // Unconditional SIGCONT, as in tools/hx50v_mem_peek.c: this kernel was
        // observed to leave a ptrace/group stop in place past a plain
        // PTRACE_DETACH. attach() refuses targets that were already stopped,
        // so this can only resume what this helper stopped; SIGCONT to a
        // running process is a no-op.
        unsafe { libc::kill(self.pid, libc::SIGCONT) };
    }
}

fn task_ids(pid: i32) -> Result<Vec<i32>, String> {
    let path = PathBuf::from(format!("/proc/{pid}/task"));
    let mut tids = Vec::new();
    for entry in fs::read_dir(path).map_err(|e| format!("list target threads: {e}"))? {
        let entry = entry.map_err(|e| format!("read thread entry: {e}"))?;
        if let Some(name) = entry.file_name().to_str()
            && let Ok(tid) = name.parse::<i32>()
        {
            tids.push(tid);
        }
    }
    tids.sort_unstable();
    Ok(tids)
}

fn task_state(pid: i32, tid: i32) -> Result<char, String> {
    let status = fs::read_to_string(format!("/proc/{pid}/task/{tid}/status"))
        .map_err(|e| format!("read task state {tid}: {e}"))?;
    let state = status
        .lines()
        .find_map(|line| line.strip_prefix("State:\t"))
        .and_then(|s| s.chars().next())
        .ok_or("missing task State in proc status")?;
    Ok(state)
}

fn ptrace_attach(tid: i32) -> Result<(), String> {
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_ATTACH,
            tid,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if rc == -1 {
        return Err(format!("PTRACE_ATTACH {tid}: {}", io::Error::last_os_error()));
    }
    let mut status = 0;
    loop {
        let waited = unsafe { libc::waitpid(tid, &mut status, WAIT_WALL) };
        if waited == tid {
            break;
        }
        if waited == -1 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        let error = io::Error::last_os_error();
        unsafe {
            libc::ptrace(
                libc::PTRACE_DETACH,
                tid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
        }
        return Err(format!("wait for ptrace stop of {tid}: {error}"));
    }
    if !libc::WIFSTOPPED(status) {
        unsafe {
            libc::ptrace(
                libc::PTRACE_DETACH,
                tid,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            );
        }
        return Err(format!("thread {tid} did not enter ptrace stop"));
    }
    Ok(())
}

fn read_target_u32(reader: &mut impl MemoryReader, address: u32) -> Result<u32, String> {
    let mut bytes = [0u8; 4];
    reader.read_exact_at(address, &mut bytes).map_err(|e| e.to_string())?;
    Ok(u32::from_le_bytes(bytes))
}

#[cfg(target_pointer_width = "32")]
fn ptrace_poke_u32(tid: i32, address: u32, value: u32) -> Result<(), String> {
    if address & 3 != 0 {
        return Err("ptrace word address is unaligned".into());
    }
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_POKEDATA,
            tid,
            address as usize as *mut libc::c_void,
            value as usize as *mut libc::c_void,
        )
    };
    if rc == -1 {
        return Err(format!("PTRACE_POKEDATA at 0x{address:08x}: {}", io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(not(target_pointer_width = "32"))]
fn ptrace_poke_u32(_tid: i32, _address: u32, _value: u32) -> Result<(), String> {
    Err("pointer writes are only compiled for 32-bit targets".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory(base: u32, bytes: &[u8]) -> impl FnMut(u32) -> Result<u32, ReadFaultKind> + '_ {
        move |word| {
            let off = word.checked_sub(base).ok_or(ReadFaultKind::Unmapped)? as usize;
            let w = bytes.get(off..off + 4).ok_or(ReadFaultKind::Unmapped)?;
            Ok(u32::from_le_bytes(w.try_into().unwrap()))
        }
    }

    #[test]
    fn peek_span_handles_unaligned_start_and_tail() {
        let mem: Vec<u8> = (0u8..32).collect();
        for (addr, len) in
            [(0x1000u32, 32usize), (0x1001, 7), (0x1003, 1), (0x1002, 13), (0x1005, 20)]
        {
            let mut out = vec![0u8; len];
            peek_span(memory(0x1000, &mem), addr, &mut out).unwrap();
            let off = (addr - 0x1000) as usize;
            assert_eq!(out, &mem[off..off + len], "addr={addr:#x} len={len}");
        }
    }

    #[test]
    fn peek_span_reports_fault_without_partial_success() {
        let mem = [0u8; 8];
        let mut out = [0u8; 12];
        let err = peek_span(memory(0x1000, &mem), 0x1000, &mut out).unwrap_err();
        assert_eq!(err.kind, ReadFaultKind::Unmapped);
        assert_eq!((err.address, err.length), (0x1000, 12));
    }

    #[test]
    fn peek_span_rejects_address_wraparound() {
        let mut out = [0u8; 8];
        let err = peek_span(|_| Ok(0), 0xffff_fffc, &mut out).unwrap_err();
        assert_eq!(err.kind, ReadFaultKind::Unmapped);
    }

    #[test]
    fn peek_span_empty_read_touches_nothing() {
        let mut out = [];
        peek_span(|_| panic!("must not read"), 0x1000, &mut out).unwrap();
    }
}
