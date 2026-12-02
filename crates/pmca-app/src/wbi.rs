//! Sony `WBI1` warm-boot images on disk: inspect, unpack, compare.
//!
//! A WBI1 image is a snapshot of the camera's memory, so it can hold Wi-Fi
//! keys, passwords and whatever else a running process had in RAM. Reports
//! therefore describe sections by address, size and digest, never by content;
//! only `unpack` writes the content, into a folder the user names. Nothing
//! here touches a camera.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use pmca_core::wbi::{self, ChangeKind, Section};
use pmca_i18n::Localizer;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// The largest image read; a WBI1 file holds at most a camera's RAM.
const MAX_IMAGE_MIB: u64 = 512;

/// What a WBI1 image holds, section by section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiReport {
    /// The file that was read.
    pub source: String,
    /// SHA-256 of the whole file.
    pub sha256: String,
    /// Size of the file.
    pub image_bytes: usize,
    /// The fixed header.
    pub header: WbiHeader,
    /// The memory sections, in table order.
    pub sections: Vec<WbiSection>,
}

fn load_regular(l: &Localizer, path: &Path) -> Result<Vec<u8>> {
    if !fs::metadata(path)?.file_type().is_file() {
        return Err(Error::Operation("WBI input must be a regular host file".into()));
    }
    load(l, path)
}

/// The header fields of a WBI1 image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiHeader {
    /// Number of sections in the table.
    pub section_count: u32,
    /// Image flags; bit 0 means LZ77-compressed.
    pub flags: u32,
    /// ARM resume address; not a time stamp.
    pub resume_vector: String,
    /// Format version.
    pub version: String,
    /// Sector size of the data region.
    pub sector_bytes: u32,
    /// Length of the compressed data region.
    pub compressed_bytes: u32,
    /// Total size of all sections once unpacked.
    pub expanded_bytes: u32,
    /// Kernel start address.
    pub kernel_start: String,
    /// Kernel length.
    pub kernel_size: u32,
    /// The header's kernel checksum.
    pub kernel_checksum: String,
    /// Whether `kernel_checksum` matches the parser's check, when that
    /// check applies. `None` when Sony's writer would have recalculated
    /// it, which this parser does not attempt to verify.
    pub kernel_checksum_verified: Option<bool>,
}

/// One memory section of a WBI1 image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiSection {
    /// Position in the table, from zero.
    pub index: usize,
    /// Physical address the section is restored to.
    pub physical_address: String,
    /// Virtual address the captured kernel used.
    pub virtual_address: String,
    /// Offset of the compressed stream in the file.
    pub compressed_offset: usize,
    /// Length of the compressed stream.
    pub compressed_size: usize,
    /// Length once unpacked.
    pub expanded_size: usize,
    /// Section flags.
    pub flags: u32,
    /// The table's section checksum; not checked, its algorithm is not known.
    pub checksum_unverified: String,
    /// The table's metadata checksum.
    pub metadata_checksum: String,
    /// Whether `metadata_checksum` matches the XOR of this section's other
    /// descriptor words. Unlike `checksum_unverified`, this one's algorithm
    /// is known and is checked by the parser itself, not computed here.
    pub metadata_checksum_verified: bool,
    /// SHA-256 of the unpacked section.
    pub sha256: String,
}

/// The sections two WBI1 images do not share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiDiff {
    /// The earlier file.
    pub before: String,
    /// The later file.
    pub after: String,
    /// SHA-256 of the earlier file.
    pub sha256_before: String,
    /// SHA-256 of the later file.
    pub sha256_after: String,
    /// Whether the headers differ.
    pub header_changed: bool,
    /// The sections that were added, removed or changed, by physical address.
    pub changes: Vec<WbiChange>,
}

/// One physical address whose section differs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiChange {
    /// Physical start address.
    pub physical_address: String,
    /// `added`, `removed` or `modified`.
    pub kind: String,
    /// Unpacked size before, if the section existed.
    pub old_size: Option<usize>,
    /// Unpacked size after, if the section exists.
    pub new_size: Option<usize>,
}

/// Host-only correspondence for the header's physical resume vector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiResumeMap {
    /// Input host file path.
    pub source: String,
    /// SHA-256 of the source image.
    pub sha256: String,
    /// Saved physical resume address.
    pub physical_resume_vector: String,
    /// Zero-based saved section index.
    pub section_index: usize,
    /// Offset into expanded section data.
    pub decoded_offset: usize,
    /// Inferred virtual correspondence.
    pub virtual_resume_address: String,
    /// Image metadata is not proof of immutable bootloader execution.
    pub loader2_execution_proven: bool,
}

/// Host-only receipt for a detached WBI byte-patch candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiPatchReport {
    /// Original host input path.
    pub source: String,
    /// Newly created host output path.
    pub output: String,
    /// Verified SHA-256 of the original.
    pub input_sha256: String,
    /// SHA-256 of the detached output.
    pub candidate_sha256: String,
    /// Candidate file length.
    pub candidate_bytes: usize,
    /// Zero-based section index.
    pub section_index: usize,
    /// Offset in decoded section data.
    pub decoded_offset: usize,
    /// Nonzero byte XOR mask.
    pub xor_mask: u8,
    /// Original decoded byte.
    pub original_byte: u8,
    /// Candidate decoded byte.
    pub candidate_byte: u8,
    /// Preserved saved resume vector.
    pub physical_resume_vector: String,
    /// No camera access is used.
    pub host_only: bool,
    /// A host-compatible candidate is not cleared for installation.
    pub wbi_write_eligible: bool,
}

/// The one expected change, in decoded (not packed) WBI bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WbiByteDelta {
    /// Zero-based section table entry.
    pub section_index: usize,
    /// Position in this section's decoded bytes.
    pub decoded_offset: usize,
    /// Nonzero XOR mutation.
    pub xor_mask: u8,
}

/// A read-only, pinned, byte-exact comparison of an offline candidate.
///
/// This is a host decoder verdict, never a Sony boot-consumer acceptance test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WbiCandidateVerification {
    /// SHA-256 of the verified original storage readback.
    pub baseline_sha256: String,
    /// SHA-256 of the verified detached host candidate.
    pub candidate_sha256: String,
    /// Number of saved sections in both images.
    pub section_count: usize,
    /// Number of unchanged decoded sections.
    pub unchanged_sections: usize,
    /// Number of unchanged packed source byte streams.
    pub unchanged_packed_streams: usize,
    /// Zero-based index of the single modified section.
    pub changed_section_index: usize,
    /// Physical address of the single modified section.
    pub changed_physical_address: String,
    /// Byte offset relative to the decoded section.
    pub decoded_offset: usize,
    /// Baseline decoded byte at that offset.
    pub original_byte: u8,
    /// Candidate decoded byte at that offset.
    pub candidate_byte: u8,
    /// Unchanged header physical resume vector.
    pub physical_resume_vector: String,
    /// This verifier uses only local host files.
    pub host_only: bool,
    /// Host decoding does not prove Sony's immutable boot acceptance.
    pub boot_consumer_acceptance_proven: bool,
    /// This report never authorizes installing the candidate.
    pub wbi_write_eligible: bool,
}

/// Map the saved physical resume vector to exactly one decoded section.
pub fn resume_map(l: &Localizer, path: &Path) -> Result<WbiResumeMap> {
    let data = load_regular(l, path)?;
    let image = wbi::parse(&data).map_err(|e| invalid(l, &e))?;
    let mapping = wbi::locate_resume_section(&image).map_err(|e| invalid(l, &e))?;
    Ok(WbiResumeMap {
        source: path.display().to_string(),
        sha256: hex(&Sha256::digest(&data)),
        physical_resume_vector: format!("{:#010x}", image.header.resume_vector),
        section_index: mapping.section_index,
        decoded_offset: mapping.expanded_offset,
        virtual_resume_address: format!("{:#010x}", mapping.virtual_address),
        loader2_execution_proven: false,
    })
}

/// Create a new, detached WBI1 candidate with one decoded-byte XOR.
///
/// The complete original SHA-256 is mandatory; every validation runs before
/// opening the exclusive host output. No USB, NAND or firmware API is used.
pub fn patch_byte(
    l: &Localizer,
    source: &Path,
    output: &Path,
    expect_sha256: &str,
    section_index: usize,
    decoded_offset: usize,
    xor_mask: u8,
) -> Result<WbiPatchReport> {
    if xor_mask == 0 {
        return Err(Error::Operation("WBI XOR mask must be nonzero".into()));
    }
    if expect_sha256.len() != 64 || !expect_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Operation("expected WBI SHA-256 must be 64 hexadecimal digits".into()));
    }
    let original = load_regular(l, source)?;
    let input_sha256 = hex(&Sha256::digest(&original));
    if !input_sha256.eq_ignore_ascii_case(expect_sha256) {
        return Err(Error::Operation("WBI source SHA-256 does not match the required pin".into()));
    }
    let before = wbi::parse(&original).map_err(|e| invalid(l, &e))?;
    if before.sections.iter().any(|s| !s.metadata_checksum_verified)
        || before.header.kernel_checksum_verified == Some(false)
    {
        return Err(Error::Operation("WBI input metadata checksum mismatch".into()));
    }
    let resume = wbi::locate_resume_section(&before).map_err(|e| invalid(l, &e))?;
    let section = before
        .sections
        .get(section_index)
        .ok_or_else(|| Error::Operation("WBI section index out of range".into()))?;
    let decoded = wbi::decode_section(&original, section).map_err(|e| invalid(l, &e))?;
    let original_byte = *decoded
        .get(decoded_offset)
        .ok_or_else(|| Error::Operation("WBI decoded byte offset out of range".into()))?;
    let candidate = wbi::flip_section_byte(&original, section_index, decoded_offset, xor_mask)
        .map_err(|e| invalid(l, &e))?;
    if candidate.len() as u64 > MAX_IMAGE_MIB * 1024 * 1024 {
        return Err(Error::Operation("WBI candidate exceeds host file-size cap".into()));
    }
    let after = wbi::parse(&candidate).map_err(|e| invalid(l, &e))?;
    if after.header.resume_vector != before.header.resume_vector
        || after.header.flags != before.header.flags
        || after.header.sections != before.header.sections
        || after.header.expanded_size != before.header.expanded_size
        || after.header.kernel_start != before.header.kernel_start
        || after.header.kernel_size != before.header.kernel_size
        || after.header.kernel_checksum != before.header.kernel_checksum
        || after.sections.len() != before.sections.len()
        || after.sections.iter().any(|s| !s.metadata_checksum_verified)
        || wbi::locate_resume_section(&after).map_err(|e| invalid(l, &e))? != resume
    {
        return Err(Error::Operation("WBI candidate changed protected metadata".into()));
    }
    for (index, (old, new)) in before.sections.iter().zip(&after.sections).enumerate() {
        if old.physical_address != new.physical_address
            || old.virtual_address != new.virtual_address
            || old.expanded_size != new.expanded_size
            || (index != section_index
                && (old.compressed_size != new.compressed_size
                    || old.checksum != new.checksum
                    || old.metadata_checksum != new.metadata_checksum))
        {
            return Err(Error::Operation("WBI candidate altered an unrelated descriptor".into()));
        }
    }
    let changes = wbi::diff(&original, &candidate).map_err(|e| invalid(l, &e))?;
    if changes.len() != 1
        || changes[0].kind != ChangeKind::Modified
        || changes[0].physical_address != section.physical_address
    {
        return Err(Error::Operation(
            "WBI candidate did not produce exactly one section change".into(),
        ));
    }
    let target_after = wbi::decode_section(&candidate, &after.sections[section_index])
        .map_err(|e| invalid(l, &e))?;
    if target_after.get(decoded_offset) != Some(&(original_byte ^ xor_mask)) {
        return Err(Error::Operation("WBI candidate byte failed decoded readback".into()));
    }

    // O_EXCL refuses an existing file or final-component symlink. The
    // candidate contains saved RAM and must not be committed or shared.
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(output)?;
    file.write_all(&candidate)?;
    file.sync_all()?;
    if fs::read(output)? != candidate {
        return Err(Error::Operation("WBI host output failed readback".into()));
    }
    Ok(WbiPatchReport {
        source: source.display().to_string(),
        output: output.display().to_string(),
        input_sha256,
        candidate_sha256: hex(&Sha256::digest(&candidate)),
        candidate_bytes: candidate.len(),
        section_index,
        decoded_offset,
        xor_mask,
        original_byte,
        candidate_byte: original_byte ^ xor_mask,
        physical_resume_vector: format!("{:#010x}", before.header.resume_vector),
        host_only: true,
        wbi_write_eligible: false,
    })
}

/// Verify the exact decoded byte delta and unchanged original sections.
///
/// The candidate is read only. Both complete-file SHA-256 pins are required.
/// Independent of the patch construction API, this checks decoded bytes,
/// unchanged compressed streams, section metadata and the resume mapping.
pub fn verify_byte_candidate(
    l: &Localizer,
    baseline_path: &Path,
    candidate_path: &Path,
    expect_baseline_sha256: &str,
    expect_candidate_sha256: &str,
    expected: WbiByteDelta,
) -> Result<WbiCandidateVerification> {
    let WbiByteDelta { section_index, decoded_offset, xor_mask } = expected;
    if xor_mask == 0 {
        return Err(Error::Operation("WBI expected XOR mask must be nonzero".into()));
    }
    for pin in [expect_baseline_sha256, expect_candidate_sha256] {
        if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::Operation("WBI SHA-256 pins must be 64 hexadecimal digits".into()));
        }
    }
    let original = load_regular(l, baseline_path)?;
    let candidate = load_regular(l, candidate_path)?;
    let baseline_sha256 = hex(&Sha256::digest(&original));
    let candidate_sha256 = hex(&Sha256::digest(&candidate));
    if !baseline_sha256.eq_ignore_ascii_case(expect_baseline_sha256)
        || !candidate_sha256.eq_ignore_ascii_case(expect_candidate_sha256)
    {
        return Err(Error::Operation("WBI verification SHA-256 pin mismatch".into()));
    }

    let before = wbi::parse(&original).map_err(|e| invalid(l, &e))?;
    let after = wbi::parse(&candidate).map_err(|e| invalid(l, &e))?;
    if before.sections.len() != after.sections.len()
        || before.data_offset != after.data_offset
        || before.sections.iter().chain(&after.sections).any(|s| !s.metadata_checksum_verified)
        || before.header.kernel_checksum_verified == Some(false)
        || after.header.kernel_checksum_verified == Some(false)
    {
        return Err(Error::Operation("WBI candidate section layout or checksums differ".into()));
    }
    // The stored compressed extent is allowed to grow or shrink. Every
    // other header field, including the resume vector, must remain identical.
    let mut normalized_header = after.header;
    normalized_header.compressed_size = before.header.compressed_size;
    if normalized_header != before.header
        || wbi::locate_resume_section(&before).map_err(|e| invalid(l, &e))?
            != wbi::locate_resume_section(&after).map_err(|e| invalid(l, &e))?
    {
        return Err(Error::Operation(
            "WBI candidate changed protected header or resume map".into(),
        ));
    }
    // The writer may update precisely the compressed-size word in the
    // original WBI header/prefix, not any other prefix or erased sector.
    let mut expected_prefix = original[..before.data_offset].to_vec();
    expected_prefix[24..28].copy_from_slice(&after.header.compressed_size.to_le_bytes());
    if &candidate[..after.data_offset] != expected_prefix.as_slice() {
        return Err(Error::Operation("WBI candidate changed protected header-prefix bytes".into()));
    }
    // A detached candidate must contain exactly one sector-rounded WBI
    // extent, with zero-only trailing alignment. Do not accept extra data
    // that the software section decoder would silently ignore.
    let table_end = after
        .data_offset
        .checked_add(after.header.compressed_size as usize)
        .and_then(|end| end.checked_add(after.sections.len() * 32))
        .ok_or_else(|| Error::Operation("WBI candidate table extent overflow".into()))?;
    let sector = after.header.sector_size as usize;
    let aligned_end = table_end
        .checked_add(sector - 1)
        .map(|end| end / sector * sector)
        .ok_or_else(|| Error::Operation("WBI candidate alignment overflow".into()))?;
    if candidate.len() != aligned_end || candidate[table_end..].iter().any(|&byte| byte != 0) {
        return Err(Error::Operation("WBI candidate has unexpected trailing data".into()));
    }
    let old_target = before
        .sections
        .get(section_index)
        .ok_or_else(|| Error::Operation("WBI target section index out of range".into()))?;
    let new_target = &after.sections[section_index];
    // Sony's source checksum is conditional on WBI_CKSUM (bit 2).
    if before.header.flags & 0x04 == 0 && old_target.checksum != new_target.checksum {
        return Err(Error::Operation("WBI candidate changed a disabled source checksum".into()));
    }
    for (old, new) in before.sections.iter().zip(&after.sections) {
        if old.physical_address != new.physical_address
            || old.virtual_address != new.virtual_address
            || old.expanded_size != new.expanded_size
            || old.flags != new.flags
            || old.padding != new.padding
        {
            return Err(Error::Operation("WBI candidate changed saved section mapping".into()));
        }
        if old.index != section_index
            && (old.compressed_size != new.compressed_size
                || old.checksum != new.checksum
                || old.metadata_checksum != new.metadata_checksum
                || original[old.compressed_offset..old.compressed_offset + old.compressed_size]
                    != candidate
                        [new.compressed_offset..new.compressed_offset + new.compressed_size])
        {
            return Err(Error::Operation(
                "WBI candidate altered an untouched packed section".into(),
            ));
        }
    }
    let old_decoded = wbi::decode_section(&original, old_target).map_err(|e| invalid(l, &e))?;
    let new_decoded = wbi::decode_section(&candidate, new_target).map_err(|e| invalid(l, &e))?;
    let original_byte = *old_decoded
        .get(decoded_offset)
        .ok_or_else(|| Error::Operation("WBI decoded offset out of range".into()))?;
    if old_decoded.len() != new_decoded.len()
        || old_decoded.iter().zip(&new_decoded).enumerate().any(|(i, (old, new))| {
            if i == decoded_offset { *new != (*old ^ xor_mask) } else { old != new }
        })
    {
        return Err(Error::Operation(
            "WBI candidate differs by more than the declared byte".into(),
        ));
    }
    let changed = wbi::diff(&original, &candidate).map_err(|e| invalid(l, &e))?;
    if changed.len() != 1
        || changed[0].kind != ChangeKind::Modified
        || changed[0].physical_address != old_target.physical_address
    {
        return Err(Error::Operation(
            "WBI section diff does not match the declared byte edit".into(),
        ));
    }
    Ok(WbiCandidateVerification {
        baseline_sha256,
        candidate_sha256,
        section_count: before.sections.len(),
        unchanged_sections: before.sections.len() - 1,
        unchanged_packed_streams: before.sections.len() - 1,
        changed_section_index: section_index,
        changed_physical_address: format!("{:#010x}", old_target.physical_address),
        decoded_offset,
        original_byte,
        candidate_byte: original_byte ^ xor_mask,
        physical_resume_vector: format!("{:#010x}", before.header.resume_vector),
        host_only: true,
        boot_consumer_acceptance_proven: false,
        wbi_write_eligible: false,
    })
}

/// Read and describe a WBI1 image.
pub fn inspect(l: &Localizer, path: &Path) -> Result<WbiReport> {
    let data = load(l, path)?;
    let image = wbi::parse(&data).map_err(|e| invalid(l, &e))?;
    let sections =
        image.sections.iter().map(|s| section_view(l, &data, s)).collect::<Result<Vec<_>>>()?;
    let h = image.header;
    Ok(WbiReport {
        source: path.display().to_string(),
        sha256: hex(&Sha256::digest(&data)),
        image_bytes: data.len(),
        header: WbiHeader {
            section_count: h.sections,
            flags: h.flags,
            resume_vector: format!("{:#010x}", h.resume_vector),
            version: format!("{:#010x}", h.version),
            sector_bytes: h.sector_size,
            compressed_bytes: h.compressed_size,
            expanded_bytes: h.expanded_size,
            kernel_start: format!("{:#010x}", h.kernel_start),
            kernel_size: h.kernel_size,
            kernel_checksum: format!("{:#010x}", h.kernel_checksum),
            kernel_checksum_verified: h.kernel_checksum_verified,
        },
        sections,
    })
}

/// Write every section of a WBI1 image into `dir`, which must not exist yet;
/// the number of sections written.
///
/// Every section is unpacked once before the folder is created, so a damaged
/// image leaves nothing behind.
pub fn unpack(l: &Localizer, path: &Path, dir: &Path) -> Result<usize> {
    let data = load(l, path)?;
    let image = wbi::parse(&data).map_err(|e| invalid(l, &e))?;
    for section in &image.sections {
        wbi::decode_section(&data, section).map_err(|e| invalid(l, &e))?;
    }
    fs::create_dir(dir)?;
    for section in &image.sections {
        let name = format!(
            "section-{:03}-phys-{:08x}-virt-{:08x}.bin",
            section.index + 1,
            section.physical_address,
            section.virtual_address
        );
        let mut file = File::options().write(true).create_new(true).open(dir.join(name))?;
        file.write_all(&wbi::decode_section(&data, section).map_err(|e| invalid(l, &e))?)?;
        file.sync_all()?;
    }
    Ok(image.sections.len())
}

/// Compare two WBI1 images section by section.
pub fn diff(l: &Localizer, before: &Path, after: &Path) -> Result<WbiDiff> {
    let old = load(l, before)?;
    let new = load(l, after)?;
    let changes = wbi::diff(&old, &new).map_err(|e| invalid(l, &e))?;
    let old_header = wbi::parse(&old).map_err(|e| invalid(l, &e))?.header;
    let new_header = wbi::parse(&new).map_err(|e| invalid(l, &e))?.header;
    Ok(WbiDiff {
        before: before.display().to_string(),
        after: after.display().to_string(),
        sha256_before: hex(&Sha256::digest(&old)),
        sha256_after: hex(&Sha256::digest(&new)),
        header_changed: old_header != new_header,
        changes: changes
            .iter()
            .map(|c| WbiChange {
                physical_address: format!("{:#010x}", c.physical_address),
                kind: kind_name(c.kind).to_string(),
                old_size: c.before.map(|s| s.expanded_size),
                new_size: c.after.map(|s| s.expanded_size),
            })
            .collect(),
    })
}

/// The report as text, one line per section.
#[must_use]
pub fn render_report(l: &Localizer, report: &WbiReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{}",
        l.tr_args(
            "wbi-summary",
            &[
                ("sections", &report.header.section_count.to_string()),
                ("bytes", &report.header.expanded_bytes.to_string()),
            ],
        )
    );
    let _ = writeln!(out, "{}", l.tr_arg("wbi-source-sha", "sha", &report.sha256));
    let _ = writeln!(out, "{}", l.tr("wbi-no-time"));
    for s in &report.sections {
        let _ = writeln!(
            out,
            "  {:>3}  phys {}  virt {}  {:>10}  {}",
            s.index + 1,
            s.physical_address,
            s.virtual_address,
            s.expanded_size,
            s.sha256
        );
    }
    out
}

/// The comparison as text, one line per differing section.
#[must_use]
pub fn render_diff(l: &Localizer, diff: &WbiDiff) -> String {
    let mut out = String::new();
    let _ =
        writeln!(out, "{}", l.tr_arg("wbi-diff-summary", "count", &diff.changes.len().to_string()));
    if diff.header_changed {
        let _ = writeln!(out, "{}", l.tr("wbi-header-changed"));
    }
    for c in &diff.changes {
        let _ =
            writeln!(out, "  {}  {}", c.physical_address, l.tr(&format!("wbi-change-{}", c.kind)));
    }
    out
}

fn section_view(l: &Localizer, data: &[u8], s: &Section) -> Result<WbiSection> {
    let digest = wbi::digest_section(data, s).map_err(|e| invalid(l, &e))?;
    Ok(WbiSection {
        index: s.index,
        physical_address: format!("{:#010x}", s.physical_address),
        virtual_address: format!("{:#010x}", s.virtual_address),
        compressed_offset: s.compressed_offset,
        compressed_size: s.compressed_size,
        expanded_size: s.expanded_size,
        flags: s.flags,
        checksum_unverified: format!("{:#010x}", s.checksum),
        metadata_checksum: format!("{:#010x}", s.metadata_checksum),
        metadata_checksum_verified: s.metadata_checksum_verified,
        sha256: hex(&digest),
    })
}

fn kind_name(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Added => "added",
        ChangeKind::Removed => "removed",
        ChangeKind::Modified => "modified",
    }
}

fn load(l: &Localizer, path: &Path) -> Result<Vec<u8>> {
    if fs::metadata(path)?.len() > MAX_IMAGE_MIB * 1024 * 1024 {
        return Err(Error::Operation(l.tr_arg("wbi-too-large", "max", &MAX_IMAGE_MIB.to_string())));
    }
    Ok(fs::read(path)?)
}

fn invalid(l: &Localizer, e: &pmca_core::Error) -> Error {
    Error::Operation(format!("{}: {e}", l.tr("wbi-invalid")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod host_patch_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            let serial = SERIAL.fetch_add(1, Ordering::Relaxed);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pmca-wbi-host-{}-{now}-{serial}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fixture(raw: &[u8]) -> Vec<u8> {
        let encoded = wbi::encode_literal_section(raw).unwrap();
        assert!(encoded.len() <= 512);
        let mut bytes = vec![0; 512];
        bytes[..4].copy_from_slice(b"WBI1");
        for (offset, value) in [
            (4, 1u32),
            (8, 9),
            (12, 0x8100_0001),
            (16, 0x2006_0224),
            (20, 512),
            (24, 512),
            (36, 0x0f0f_0f0f),
            (40, raw.len() as u32),
        ] {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes.extend_from_slice(&encoded);
        bytes.resize(1024, 0);
        let descriptor = [0x8100_0000u32, 512, 0, 0, raw.len() as u32, 0xc100_0000, 0];
        let checksum = descriptor.iter().fold(0x0f0f_0f0f, |sum, word| sum ^ word);
        for word in descriptor.into_iter().chain([checksum]) {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.resize(1536, 0);
        bytes
    }

    #[test]
    fn maps_resume_and_writes_only_a_new_host_candidate() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let output = root.path("candidate.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        let sha = hex(&Sha256::digest(&original));
        let l = Localizer::new("en-US");
        let map = resume_map(&l, &input).unwrap();
        assert_eq!(map.physical_resume_vector, "0x81000001");
        assert_eq!(map.virtual_resume_address, "0xc1000001");
        assert_eq!(map.section_index, 0);
        assert_eq!(map.decoded_offset, 1);
        assert!(!map.loader2_execution_proven);

        let receipt = patch_byte(&l, &input, &output, &sha, 0, 1, 0x20).unwrap();
        assert_eq!((receipt.original_byte, receipt.candidate_byte), (b'e', b'E'));
        assert!(receipt.host_only);
        assert!(!receipt.wbi_write_eligible);
        assert_eq!(receipt.input_sha256, sha);
        assert_eq!(fs::read(&input).unwrap(), original);
        let candidate = fs::read(&output).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&output).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(receipt.candidate_sha256, hex(&Sha256::digest(&candidate)));
        let image = wbi::parse(&candidate).unwrap();
        assert_eq!(image.header.resume_vector, 0x8100_0001);
        assert_eq!(wbi::decode_section(&candidate, &image.sections[0]).unwrap(), b"hEllo");

        // create_new never silently overwrites an existing candidate.
        assert!(patch_byte(&l, &input, &output, &sha, 0, 1, 0x20).is_err());
        assert_eq!(fs::read(&output).unwrap(), candidate);
    }

    #[test]
    fn rejects_bad_pins_masks_offsets_and_descriptors_before_creating_output() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let output = root.path("candidate.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        let sha = hex(&Sha256::digest(&original));
        let l = Localizer::new("en-US");
        for (pin, index, offset, mask) in [
            ("short", 0, 1, 1),
            ("0000000000000000000000000000000000000000000000000000000000000000", 0, 1, 1),
            (&sha, 0, 1, 0),
            (&sha, 1, 1, 1),
            (&sha, 0, 5, 1),
        ] {
            assert!(patch_byte(&l, &input, &output, pin, index, offset, mask).is_err());
            assert!(!output.exists(), "invalid request created a candidate");
        }
        let mut corrupted = original.clone();
        corrupted[1024 + 28] ^= 1; // metadata checksum, not byte contents
        fs::write(&input, &corrupted).unwrap();
        let corrupt_sha = hex(&Sha256::digest(&corrupted));
        assert!(patch_byte(&l, &input, &output, &corrupt_sha, 0, 1, 1).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read(&input).unwrap(), corrupted);
    }

    #[test]
    fn output_refusal_preserves_an_existing_file() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let output = root.path("candidate.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        fs::write(&output, b"owner data").unwrap();
        let sha = hex(&Sha256::digest(&original));
        let l = Localizer::new("en-US");
        assert!(patch_byte(&l, &input, &output, &sha, 0, 1, 1).is_err());
        assert_eq!(fs::read(&output).unwrap(), b"owner data");
    }

    #[test]
    fn verifies_exact_decoded_delta_and_rejects_unplanned_second_change() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let output = root.path("candidate.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        let baseline_sha = hex(&Sha256::digest(&original));
        let l = Localizer::new("en-US");
        let receipt = patch_byte(&l, &input, &output, &baseline_sha, 0, 1, 0x20).unwrap();
        let verified = verify_byte_candidate(
            &l,
            &input,
            &output,
            &baseline_sha,
            &receipt.candidate_sha256,
            WbiByteDelta { section_index: 0, decoded_offset: 1, xor_mask: 0x20 },
        )
        .unwrap();
        assert_eq!(verified.section_count, 1);
        assert_eq!(verified.unchanged_sections, 0);
        assert_eq!(verified.changed_physical_address, "0x81000000");
        assert_eq!((verified.original_byte, verified.candidate_byte), (b'e', b'E'));
        assert!(verified.host_only);
        assert!(!verified.boot_consumer_acceptance_proven);
        assert!(!verified.wbi_write_eligible);

        for (pin, offset, mask) in [
            (baseline_sha.as_str(), 1, 0x20),
            (receipt.candidate_sha256.as_str(), 2, 0x20),
            (receipt.candidate_sha256.as_str(), 1, 0),
            (receipt.candidate_sha256.as_str(), 1, 1),
        ] {
            assert!(
                verify_byte_candidate(
                    &l,
                    &input,
                    &output,
                    &baseline_sha,
                    pin,
                    WbiByteDelta { section_index: 0, decoded_offset: offset, xor_mask: mask },
                )
                .is_err()
            );
        }
        let mut two_changes = b"hello".to_vec();
        two_changes[1] ^= 0x20;
        two_changes[2] ^= 0x20;
        let malicious = wbi::replace_section_contents(&original, 0, &two_changes).unwrap();
        let bad_path = root.path("two-changes.wbi1");
        fs::write(&bad_path, &malicious).unwrap();
        let bad_sha = hex(&Sha256::digest(&malicious));
        assert!(
            verify_byte_candidate(
                &l,
                &input,
                &bad_path,
                &baseline_sha,
                &bad_sha,
                WbiByteDelta { section_index: 0, decoded_offset: 1, xor_mask: 0x20 },
            )
            .is_err()
        );
        assert_eq!(fs::read(&input).unwrap(), original);
    }

    #[test]
    fn candidate_verification_rejects_header_mutation_even_with_valid_pins() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let candidate_path = root.path("mutated.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        let mut candidate = wbi::flip_section_byte(&original, 0, 1, 0x20).unwrap();
        candidate[12..16].copy_from_slice(&0x8100_0002u32.to_le_bytes());
        fs::write(&candidate_path, &candidate).unwrap();
        let l = Localizer::new("en-US");
        assert!(
            verify_byte_candidate(
                &l,
                &input,
                &candidate_path,
                &hex(&Sha256::digest(&original)),
                &hex(&Sha256::digest(&candidate)),
                WbiByteDelta { section_index: 0, decoded_offset: 1, xor_mask: 0x20 },
            )
            .is_err()
        );
    }

    #[test]
    fn candidate_verification_rejects_hidden_trailing_bytes() {
        let root = Scratch::new();
        let input = root.path("original.wbi1");
        let candidate_path = root.path("hidden-trailer.wbi1");
        let original = fixture(b"hello");
        fs::write(&input, &original).unwrap();
        let mut candidate = wbi::flip_section_byte(&original, 0, 1, 0x20).unwrap();
        *candidate.last_mut().unwrap() = 0x5a;
        fs::write(&candidate_path, &candidate).unwrap();
        let l = Localizer::new("en-US");
        assert!(
            verify_byte_candidate(
                &l,
                &input,
                &candidate_path,
                &hex(&Sha256::digest(&original)),
                &hex(&Sha256::digest(&candidate)),
                WbiByteDelta { section_index: 0, decoded_offset: 1, xor_mask: 0x20 },
            )
            .is_err()
        );
    }
}
