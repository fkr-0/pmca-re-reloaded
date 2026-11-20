//! Offline Sony OneNAND metadata parsing and fail-closed structural validation.
//!
//! The HX50V field layout is model-specific, from an original Loader2/kernel
//! static audit. No device I/O, Sony firmware, keys or write operations exist
//! here. Two equal caller-supplied records cannot prove a genuine atomic
//! hardware snapshot, ECC recovery, or permission to write physical NAND.

use std::collections::{HashMap, HashSet};

use crate::{Error, Result};

/// Physical block sentinel for an unassigned LPT slot.
pub const UNMAPPED: u16 = u16::MAX;
/// Original HX50V updater searches 14 physical bootstrap blocks for EXBL.
pub const HX50V_BOOTSTRAP_BLOCKS: u16 = 14;

/// Model-specific parsed EXBL evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hx50vExbl {
    /// Physical bootstrap block where the two signatures were observed.
    pub physical_id: u16,
    /// Physical scan floor read from main-page offset 0x14.
    pub scan_floor: u16,
}

/// Parse HX50V EXBL main page and bootstrap spare, using bounded offsets.
pub fn parse_hx50v_exbl(main: &[u8], spare: &[u8], physical_id: u16) -> Result<Hx50vExbl> {
    if physical_id >= HX50V_BOOTSTRAP_BLOCKS {
        return Err(Error::Invalid("EXBL is outside the bootstrap search window"));
    }
    if main.len() < 24 || spare.len() < 16 {
        return Err(Error::OutOfBounds { context: "EXBL main/spare signature" });
    }
    if &main[..4] != b"EXBL" {
        return Err(Error::BadMagic { expected: "EXBL" });
    }
    if u16::from_le_bytes([spare[14], spare[15]]) != 0x5555 {
        return Err(Error::Invalid("EXBL OOB signature is not 0x5555"));
    }
    let raw = u32::from_le_bytes([main[20], main[21], main[22], main[23]]);
    let scan_floor = u16::try_from(raw).map_err(|_| Error::Invalid("EXBL floor exceeds u16"))?;
    if scan_floor == 0 {
        return Err(Error::Invalid("EXBL scan floor must be positive"));
    }
    Ok(Hx50vExbl { physical_id, scan_floor })
}

/// Four 16-byte HX50V Loader2 spare units, with raw phase/index halfwords.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hx50vOob {
    /// Raw bad-marker byte at spare offset 8.
    pub bad_marker: u8,
    /// Halfwords at spare offsets 6, 22, 38 and 54.
    pub words: [u16; 4],
}

/// Parse exactly four spare units; words[2] is an untrusted logical index.
pub fn parse_hx50v_oob(raw: &[u8]) -> Result<Hx50vOob> {
    if raw.len() != 64 {
        return Err(Error::Invalid("HX50V OOB requires four 16-byte spare units"));
    }
    let mut words = [0; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let at = 6 + index * 16;
        *word = u16::from_le_bytes([raw[at], raw[at + 1]]);
    }
    Ok(Hx50vOob { bad_marker: raw[8], words })
}

/// Claimed OOB state; interpretation of Sony remapping phases is not proved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobState {
    /// Erased free candidate.
    Erased,
    /// Reported settled mapped block.
    Mapped,
    /// Bad-marked block.
    Bad,
}

/// Evidence from one raw physical spare read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OobRead {
    /// Raw physical block number.
    pub physical_id: u16,
    /// Actual reader status; only zero passes, including rejecting -4.
    pub return_code: i32,
    /// Collected ECC/controller status; only zero passes.
    pub ecc_status: i32,
    /// Parsed raw spare words.
    pub raw: Hx50vOob,
    /// Externally reported state, not cryptographically authenticated.
    pub state: OobState,
}

/// Reported NAND geometry; internal arithmetic alone cannot authenticate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    /// Physical block count.
    pub physical_count: u16,
    /// Effective EXBL/TBL1 scan floor.
    pub userarea: u16,
    /// Main-page size in bytes.
    pub page_bytes: u32,
    /// Pages per physical erase block.
    pub pages_per_block: u32,
    /// Reported per-page spare size.
    pub spare_bytes: u32,
    /// Reported physical erase size.
    pub erase_bytes: u32,
    /// Nonempty caller-provided chip identity.
    pub chip_id: String,
}

/// Complete caller-supplied RAM mapping and physical OOB observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// Capture round (1 or 2).
    pub round: u8,
    /// Claimed common boot epoch.
    pub boot_epoch: String,
    /// Claimed common table epoch.
    pub table_epoch: String,
    /// Claimed capture method.
    pub capture_method: String,
    /// Self-declaration that capture was read-only.
    pub read_only: bool,
    /// Reported device geometry.
    pub geometry: Geometry,
    /// Parsed EXBL evidence.
    pub exbl: Hx50vExbl,
    /// EXBL main read status.
    pub exbl_main_status: i32,
    /// EXBL spare read status.
    pub exbl_oob_status: i32,
    /// EXBL ECC/controller status.
    pub exbl_ecc_status: i32,
    /// True only for direct TBL1 v1; recovery-generated versions are unproved.
    pub tbl1_v1: bool,
    /// Logical-to-physical mapping; 0xffff means unmapped.
    pub lpt: Vec<u16>,
    /// Physical free block IDs.
    pub free: Vec<u16>,
    /// Physical bad block IDs, including possible EXBL bootstrap seeds.
    pub bad: Vec<u16>,
    /// Additional known reserved physical IDs.
    pub reserved: Vec<u16>,
    /// Reported count of free entries.
    pub free_count: usize,
    /// Reported count of bad entries.
    pub bad_count: usize,
    /// Physical spare evidence for every FREE, BAD and mapped physical ID.
    pub oob_reads: Vec<OobRead>,
    /// Reported remap/recovery transition in progress.
    pub transition_active: bool,
    /// Reported media or ECC error.
    pub media_error_observed: bool,
    /// Reported writes during capture interval.
    pub writes_since_capture: bool,
}

/// Structural verdict; physical NAND writing is never approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotReport {
    /// Physical count from reported geometry.
    pub physical_count: u16,
    /// Number of active physical LPT IDs.
    pub mapped_count: usize,
    /// Number of free physical blocks.
    pub free_count: usize,
    /// Number of bad physical blocks.
    pub bad_count: usize,
    /// Always false: this API cannot grant physical write authority.
    pub nflash5_device_write_eligible: bool,
    /// Always false: two self-reported captures do not prove atomicity.
    pub atomic_hardware_snapshot_proven: bool,
}

fn unique_ids(ids: &[u16], count: u16) -> Result<HashSet<u16>> {
    let mut result = HashSet::new();
    for &id in ids {
        if id >= count || !result.insert(id) {
            return Err(Error::Invalid("duplicate or out-of-range physical block"));
        }
    }
    Ok(result)
}

/// Model-independent physical ownership inputs, without an OOB encoding.
#[derive(Debug, Clone, Copy)]
pub struct MappingOwnership<'a> {
    /// Number of physical blocks.
    pub physical_count: u16,
    /// First block allocatable by the model profile.
    pub scan_floor: u16,
    /// Logical to physical u16 array.
    pub lpt: &'a [u16],
    /// Physical free IDs.
    pub free: &'a [u16],
    /// Physical bad IDs.
    pub bad: &'a [u16],
    /// Additional protected physical IDs.
    pub reserved: &'a [u16],
}

/// Counts after physical ownership verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingCounts {
    /// Unique mapped physical blocks.
    pub mapped: usize,
    /// Unique free physical blocks.
    pub free: usize,
    /// Unique bad physical blocks.
    pub bad: usize,
}

struct VerifiedOwnership {
    free: HashSet<u16>,
    bad: HashSet<u16>,
    reserved: HashSet<u16>,
    active: HashMap<u16, usize>,
}

fn inspect_ownership(m: MappingOwnership<'_>) -> Result<VerifiedOwnership> {
    let count = m.physical_count;
    let floor = m.scan_floor;
    // 0xffff is reserved for UNMAPPED and cannot name a physical block.
    if count == 0 || count == UNMAPPED || floor >= count || m.lpt.len() != usize::from(count) {
        return Err(Error::Invalid("physical count/scan floor/LPT length mismatch"));
    }
    let free = unique_ids(m.free, count)?;
    let bad = unique_ids(m.bad, count)?;
    let reserved = unique_ids(m.reserved, count)?;
    let mut active = HashMap::<u16, usize>::new();
    for (logical, &phys) in m.lpt.iter().enumerate() {
        if phys != UNMAPPED
            && (phys < floor || phys >= count || active.insert(phys, logical).is_some())
        {
            return Err(Error::Invalid("out-of-bounds or duplicate LPT physical ID"));
        }
    }
    if free.iter().any(|&id| id < floor)
        || free
            .iter()
            .any(|id| bad.contains(id) || reserved.contains(id) || active.contains_key(id))
        || bad.iter().any(|id| reserved.contains(id) || active.contains_key(id))
        || reserved.iter().any(|id| active.contains_key(id))
    {
        return Err(Error::Invalid("FREE/BAD/LPT/reserved ownership overlap"));
    }
    for physical in floor..count {
        if !free.contains(&physical)
            && !bad.contains(&physical)
            && !reserved.contains(&physical)
            && !active.contains_key(&physical)
        {
            return Err(Error::Invalid("unaccounted physical block in scan interval"));
        }
    }
    Ok(VerifiedOwnership { free, bad, reserved, active })
}

/// Validate disjoint physical mapping ownership without a Sony model profile.
///
/// The caller must separately authenticate the scan floor and reservations.
pub fn validate_mapping_ownership(mapping: MappingOwnership<'_>) -> Result<MappingCounts> {
    let checked = inspect_ownership(mapping)?;
    Ok(MappingCounts {
        mapped: checked.active.len(),
        free: checked.free.len(),
        bad: checked.bad.len(),
    })
}

/// Check an HX50V snapshot structurally, without trusting its acquisition.
///
/// Loader2 may continue parsing a physical OOB read returned as -4; the host
/// validator instead rejects EVERY nonzero read or ECC status.
pub fn validate_snapshot(s: &Snapshot) -> Result<SnapshotReport> {
    let g = &s.geometry;
    let count = g.physical_count;
    let floor = g.userarea;
    if count <= HX50V_BOOTSTRAP_BLOCKS
        || count == UNMAPPED
        || floor == 0
        || floor >= count
        || s.exbl.physical_id >= HX50V_BOOTSTRAP_BLOCKS
        || s.exbl.scan_floor != floor
    {
        return Err(Error::Invalid("EXBL/userarea/physical block boundary conflict"));
    }
    if g.chip_id.trim().is_empty()
        || g.page_bytes < 512
        || !g.page_bytes.is_power_of_two()
        || g.pages_per_block == 0
        || !g.pages_per_block.is_power_of_two()
        || g.spare_bytes < 16
        || g.page_bytes.checked_mul(g.pages_per_block) != Some(g.erase_bytes)
    {
        return Err(Error::Invalid("reported NAND geometry is inconsistent"));
    }
    if s.exbl_main_status != 0
        || s.exbl_oob_status != 0
        || s.exbl_ecc_status != 0
        || !s.read_only
        || s.transition_active
        || s.media_error_observed
        || s.writes_since_capture
        || s.boot_epoch.trim().is_empty()
        || s.table_epoch.trim().is_empty()
        || s.capture_method.trim().is_empty()
        || !matches!(s.round, 1 | 2)
    {
        return Err(Error::Invalid("read/ECC error or non-quiescent capture"));
    }
    if !s.tbl1_v1
        || s.lpt.len() != usize::from(count)
        || s.free.len() != s.free_count
        || s.bad.len() != s.bad_count
    {
        return Err(Error::Invalid("TBL1 origin, array extent or entry counts disagree"));
    }
    let checked = inspect_ownership(MappingOwnership {
        physical_count: count,
        scan_floor: floor,
        lpt: &s.lpt,
        free: &s.free,
        bad: &s.bad,
        reserved: &s.reserved,
    })?;
    let VerifiedOwnership { free, bad, reserved, active } = checked;
    // The entire bootstrap search window must have explicit ownership,
    // including blocks BELOW scan_floor. The floor itself is not evidence
    // that the bootstrap region is reserved. A BAD marker is an acceptable
    // classification except for the block containing the verified EXBL.
    for physical in 0..HX50V_BOOTSTRAP_BLOCKS {
        if !bad.contains(&physical) && !reserved.contains(&physical) {
            return Err(Error::Invalid("unprotected bootstrap block"));
        }
    }
    if !reserved.contains(&s.exbl.physical_id) {
        return Err(Error::Invalid("EXBL physical block not explicitly reserved"));
    }
    if free.contains(&s.exbl.physical_id)
        || bad.contains(&s.exbl.physical_id)
        || active.contains_key(&s.exbl.physical_id)
    {
        return Err(Error::Invalid("EXBL bootstrap physical ID overlaps another owner"));
    }
    if s.oob_reads.len() != free.len() + bad.len() + active.len() {
        return Err(Error::Invalid("incomplete OOB physical coverage"));
    }
    let mut observed = HashSet::new();
    for record in &s.oob_reads {
        let id = record.physical_id;
        if id >= count || !observed.insert(id) {
            return Err(Error::Invalid("duplicate or out-of-range OOB observation"));
        }
        if record.return_code != 0 || record.ecc_status != 0 {
            return Err(Error::Invalid("nonzero OOB/ECC status, including -4"));
        }
        if free.contains(&id) {
            if record.state != OobState::Erased
                || record.raw.bad_marker != 0xff
                || record.raw.words != [UNMAPPED; 4]
            {
                return Err(Error::Invalid("FREE candidate has non-erased OOB"));
            }
        } else if let Some(&logical) = active.get(&id) {
            if record.state != OobState::Mapped
                || record.raw.bad_marker != 0xff
                || usize::from(record.raw.words[2]) != logical
                || record.raw.words[0] != UNMAPPED
                || record.raw.words[1] != UNMAPPED
                || record.raw.words[3] != UNMAPPED
            {
                return Err(Error::Invalid("OOB +0x26 logical index or mapped state disagrees"));
            }
        } else if bad.contains(&id) {
            if record.state != OobState::Bad || record.raw.bad_marker == 0xff {
                return Err(Error::Invalid("BAD OOB marker disagrees"));
            }
        } else {
            return Err(Error::Invalid("OOB block not owned by a mapping table"));
        }
    }
    Ok(SnapshotReport {
        physical_count: count,
        mapped_count: active.len(),
        free_count: free.len(),
        bad_count: bad.len(),
        nflash5_device_write_eligible: false,
        atomic_hardware_snapshot_proven: false,
    })
}

/// Require two complete matching read-only-declared snapshots, rounds 1 and 2.
///
/// The sole allowed field difference is the round number. Passing is not a
/// device-source authenticity or write-safety proof.
pub fn validate_snapshot_pair(before: &Snapshot, after: &Snapshot) -> Result<SnapshotReport> {
    let first = validate_snapshot(before)?;
    let second = validate_snapshot(after)?;
    if before.round != 1 || after.round != 2 {
        return Err(Error::Invalid("expected ordered snapshot rounds 1 and 2"));
    }
    let mut a = before.clone();
    let mut b = after.clone();
    a.round = 0;
    b.round = 0;
    if a != b || first != second {
        return Err(Error::Invalid("metadata/geometry/OOB/epoch mismatch between captures"));
    }
    Ok(first)
}
