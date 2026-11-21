//! Offline, SHA-pinned Sony HX50V M2 original-ABI evidence.
//!
//! This module ports the byte/relocation checks of the existing Python
//! UTIMER original-source oracles to safe Rust. It verifies static evidence,
//! not a Sony adapter, USB transport, task state or on-camera execution.
//! No inputs can promote a real M2 or WBI hardware gate.

use std::collections::BTreeMap;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{Error, Result};

/// Exact original MAIN kernel module SHA-256, never the updater module.
pub const MAIN_UNIDRV_SHA256: &str =
    "8a25c5045e6b08e4abf8739324612d72f7d9a0944317f40138d9642fb7bede69";
/// The original MAIN module's exact file length.
pub const MAIN_UNIDRV_BYTES: usize = 153_444;

const ELF_HEADER_BYTES: usize = 52;
const SECTION_HEADER_BYTES: usize = 40;
const SYMBOL_BYTES: usize = 16;
const REL_BYTES: usize = 8;
const R_ARM_ABS32: u8 = 2;
const R_ARM_CALL: u8 = 28;
const DIRECT_OSAL_SEND_SITES: [u32; 5] = [0x1090c, 0x125d8, 0x12714, 0x12e54, 0x12fc4];

// .text-relative instruction/literal offsets; these are not file offsets or VAs.
const WORDS: &[(u32, u32)] = &[
    (0x11d78, 0xe92d4070), // osal_create_waitable_thread entry
    (0x11ddc, 0xebfffffe), // kernel_thread relocation
    (0x11de8, 0xe28d0004), // completion address on creator stack
    (0x11df0, 0xe59d0030), // return bootstrap value from creator stack +0x30
    (0x11e44, 0xe5903104), // load current-task field +0x104
    (0x11e50, 0xe5853030), // return field stored into bootstrap context +0x30
    (0x12e1c, 0xe3a02004), // allocate exactly four reply payload bytes
    (0x12e4c, 0xe583c000), // four-byte zero payload
    (0x12e54, 0xebfffffe), // shared ACK queue send
    (0x12ea0, 0xe3e02000), // wait with timeout -1
    (0x12ea8, 0xebfffffe),
    (0x12860, 0xe2844001), // count ACKs, not workers
    (0x131c8, 0x009101ba), // logical ACK queue ID, not an address
    (0x131e4, 0x009101b6), // logical resume queue ID
    (0x13db4, 0xebfffffe), // local OSAL thread provider
    (0x13d9c, 0xe5854004), // worker record +4 has thread name
    (0x13dac, 0xe585900c), // record +12 receives utimer_thread_entry
    (0x13db0, 0xe5857024), // record +36 receives caller entry
    (0x13db8, 0xe250c000), // provider return checked for failure
    (0x13de0, 0xe3560003), // three creation attempts
    (0x13de4, 0xe5858028), // record +40 marked after successful provider
    (0x13de8, 0xe285502c), // 44-byte record stride
    (0x13c4c, 0xe0233092), // 44 * worker index + base record
    (0x13c58, 0xe593f024), // record +36 dispatched indirectly
    (0x13c34, 0xe5802000), // save current task pointer
    (0x13c38, 0xe5823000), // store scheduler state 2 (not a fence)
    (0x13cac, 0xe5930104), // utimer_task_id reads same current-task field
    (0x13d20, 0xe5140028), // delete path reads record -40
    (0xed0c, 0xebfffffe),  // OSAL unlock
    (0xed1c, 0xe595f014),  // indirect callback dispatch
    (0xed24, 0xebfffffe),  // OSAL relock
];

const REQUIRED_ABS32: &[(u32, &str)] = &[
    (0x11e04, "__dfl_entry"),
    (0x13e08, "utimer_thread_entry"),
    (0x13c64, ".bss"),
    (0x13e04, ".bss"),
];

const REQUIRED_CALLS: &[(u32, &str)] = &[
    (0x11ddc, "kernel_thread"),
    (0x11dec, "wait_for_completion"),
    (0x12008, "complete"),
    (0x13d24, "osal_wait_thread_exit"),
    (0x12da0, "osal_rcv_msg_tmo"),
    (0x12e20, "osal_valloc_msg_wait"),
    (0x13db4, "osal_create_waitable_thread"),
    (0x12830, "osal_rcv_msg_tmo"),
    (0x12ea8, "osal_rcv_msg_tmo"),
    (0x13070, "osal_rcv_msg_tmo"),
    (0x12e54, "osal_snd_msg"),
    (0x125d8, "osal_snd_msg"),
    (0x12714, "osal_snd_msg"),
    (0x12fc4, "osal_snd_msg"),
    (0xed0c, "osal_unlock"),
    (0xed24, "osal_lock"),
    (0x10f6c, "osal_lock"),
    (0x11014, "osal_unlock"),
];

#[derive(Debug, Clone, Copy)]
struct Section {
    name: u32,
    kind: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    entry_size: u32,
}

fn take(data: &[u8], start: usize, len: usize) -> Result<&[u8]> {
    let end = start
        .checked_add(len)
        .ok_or(Error::OutOfBounds { context: "M2 original offset overflow" })?;
    data.get(start..end).ok_or(Error::OutOfBounds { context: "M2 original extent" })
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16> {
    let b: [u8; 2] =
        take(data, offset, 2)?.try_into().map_err(|_| Error::Invalid("M2 u16 width"))?;
    Ok(u16::from_le_bytes(b))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32> {
    let b: [u8; 4] =
        take(data, offset, 4)?.try_into().map_err(|_| Error::Invalid("M2 u32 width"))?;
    Ok(u32::from_le_bytes(b))
}

fn section_bytes<'a>(data: &'a [u8], s: &Section) -> Result<&'a [u8]> {
    take(data, s.offset as usize, s.size as usize)
}

fn name_at(data: &[u8], offset: u32) -> Result<&str> {
    let rest = data.get(offset as usize..).ok_or(Error::Invalid("M2 name offset"))?;
    let end =
        rest.iter().position(|&byte| byte == 0).ok_or(Error::Invalid("M2 unterminated name"))?;
    std::str::from_utf8(&rest[..end]).map_err(|_| Error::Invalid("M2 non-UTF8 name"))
}

fn sections(data: &[u8]) -> Result<(Vec<Section>, usize)> {
    take(data, 0, ELF_HEADER_BYTES)?;
    if &data[..4] != b"\x7fELF"
        || data[4] != 1
        || data[5] != 1
        || u16_at(data, 16)? != 1
        || u16_at(data, 18)? != 40
        || u32_at(data, 20)? != 1
    {
        return Err(Error::Invalid("M2 expects little-endian ARM ELF32 ET_REL"));
    }
    let offset = u32_at(data, 32)? as usize;
    if u16_at(data, 46)? as usize != SECTION_HEADER_BYTES {
        return Err(Error::Invalid("M2 section header size"));
    }
    let count = u16_at(data, 48)? as usize;
    let shstrndx = u16_at(data, 50)? as usize;
    if count == 0 || count > 128 || shstrndx >= count {
        return Err(Error::Invalid("M2 section count or string table"));
    }
    let headers = take(
        data,
        offset,
        count.checked_mul(SECTION_HEADER_BYTES).ok_or(Error::Invalid("M2 section overflow"))?,
    )?;
    let mut result = Vec::with_capacity(count);
    for i in 0..count {
        let h = take(headers, i * SECTION_HEADER_BYTES, SECTION_HEADER_BYTES)?;
        let section = Section {
            name: u32_at(h, 0)?,
            kind: u32_at(h, 4)?,
            offset: u32_at(h, 16)?,
            size: u32_at(h, 20)?,
            link: u32_at(h, 24)?,
            info: u32_at(h, 28)?,
            entry_size: u32_at(h, 36)?,
        };
        // SHT_NOBITS does not occupy file bytes.
        if section.kind != 8 {
            section_bytes(data, &section)?;
        }
        result.push(section);
    }
    Ok((result, shstrndx))
}

fn named_section<'a>(
    data: &[u8],
    all: &'a [Section],
    shstrndx: usize,
    target: &str,
) -> Result<(usize, &'a Section)> {
    let names = section_bytes(data, &all[shstrndx])?;
    all.iter()
        .enumerate()
        .find(|(_, s)| name_at(names, s.name).ok() == Some(target))
        .ok_or(Error::Invalid("M2 required section absent"))
}

fn calls(
    data: &[u8],
    all: &[Section],
    shstrndx: usize,
    text_index: usize,
    rel: &Section,
) -> Result<BTreeMap<u32, (u8, String)>> {
    if rel.kind != 9 || rel.info as usize != text_index || rel.entry_size as usize != REL_BYTES {
        return Err(Error::Invalid("M2 .rel.text header/target"));
    }
    let symtab = all.get(rel.link as usize).ok_or(Error::Invalid("M2 symbol table index"))?;
    if symtab.kind != 2 || symtab.entry_size as usize != SYMBOL_BYTES {
        return Err(Error::Invalid("M2 symbol table layout"));
    }
    let strtab = all.get(symtab.link as usize).ok_or(Error::Invalid("M2 string table index"))?;
    if strtab.kind != 3 {
        return Err(Error::Invalid("M2 symbol string table type"));
    }
    let symbols = section_bytes(data, symtab)?;
    let strings = section_bytes(data, strtab)?;
    let section_names =
        section_bytes(data, all.get(shstrndx).ok_or(Error::Invalid("M2 section names index"))?)?;
    let relocs = section_bytes(data, rel)?;
    if symbols.len() % SYMBOL_BYTES != 0 || relocs.len() % REL_BYTES != 0 {
        return Err(Error::Invalid("M2 partial symbol/relocation entry"));
    }
    let mut found = BTreeMap::new();
    for entry in relocs.chunks_exact(REL_BYTES) {
        let site = u32_at(entry, 0)?;
        let info = u32_at(entry, 4)?;
        let symbol_index = (info >> 8) as usize;
        let symbol = take(
            symbols,
            symbol_index.checked_mul(SYMBOL_BYTES).ok_or(Error::Invalid("M2 symbol overflow"))?,
            SYMBOL_BYTES,
        )?;
        // ELF STT_SECTION often has st_name=0. readelf prints the section
        // name, but an ordinary string-table lookup would yield an empty
        // name and lose the .bss relocation join.
        let symbol_name_offset = u32_at(symbol, 0)?;
        let name = if symbol_name_offset == 0 && (symbol[12] & 0xf) == 3 {
            let section_index = u16_at(symbol, 14)? as usize;
            let section =
                all.get(section_index).ok_or(Error::Invalid("M2 section symbol index"))?;
            name_at(section_names, section.name)?.to_owned()
        } else {
            name_at(strings, symbol_name_offset)?.to_owned()
        };
        if found.insert(site, ((info & 0xff) as u8, name)).is_some() {
            return Err(Error::Invalid("M2 duplicate relocation site"));
        }
    }
    Ok(found)
}

/// One original-source evidence obligation and its still-missing live join.
#[derive(Debug, Clone, Serialize)]
pub struct RequiredTarget {
    /// The stable qualification target.
    pub name: &'static str,
    /// What the pinned original proves statically.
    pub static_proof: &'static str,
    /// What the static source does not prove.
    pub missing_live_proof: &'static str,
    /// Actual Sony binding qualification; never inferred from a static oracle.
    qualified: bool,
}

/// Pinned local provider handoff; a task_struct pointer is not inferred.
#[derive(Debug, Clone, Serialize)]
pub struct ProviderHandoff {
    /// The original child bootstrap calls complete and the creator waits.
    pub completion_waited: bool,
    /// The child loads a value from its current task at this byte offset.
    pub child_current_task_field_offset: u16,
    /// The child saves that value in the bootstrap context at this offset.
    pub bootstrap_result_offset: u8,
    /// The creator returns the bootstrap value as r0 after completion.
    pub provider_returns_bootstrap_value: bool,
    /// The original utimer_task_id also reads current-task +0x104.
    pub task_id_accessor_uses_same_field: bool,
    /// The field's exact kernel type and live incarnation are not established.
    live_handle_qualified: bool,
}

/// Static task-record/entry wiring, not three live queue ownership joins.
#[derive(Debug, Clone, Serialize)]
pub struct WorkerRecordLayout {
    /// Number of loop creation attempts; this is not three live tasks.
    pub creation_attempts: u8,
    /// Stride of the shared static worker-record array.
    pub stride_bytes: u8,
    /// Relocation-resolved common trampoline.
    pub trampoline_symbol: &'static str,
    /// Original record offset used for indirect callback dispatch.
    pub dispatched_callback_field_offset: u8,
    /// No task PID, stack PC/SP, queue address or lifetime is bound here.
    three_live_task_queue_bindings_qualified: bool,
}

/// A read-only report; static evidence is not real Sony adapter qualification.
#[derive(Debug, Clone, Serialize)]
pub struct M2Report {
    /// Exact SHA-256 of the checked original MAIN ET_REL module.
    pub source_sha256: &'static str,
    /// Number of record creation attempts found in the original control loop.
    pub attempted_worker_records: u8,
    /// Original local child/creator return path and unresolved live identity.
    pub provider_handoff: ProviderHandoff,
    /// Original 44-byte worker-record dispatch and unresolved queue binding.
    pub worker_record_layout: WorkerRecordLayout,
    /// Relocation-resolved direct osal_snd_msg calls only, not indirect callers.
    pub direct_osal_send_sites_text_offsets: Vec<String>,
    /// Original ACK message size.
    pub original_ack_payload_bytes: u8,
    /// Whether the inspected original zero ACK contains worker/command identity.
    pub original_zero_ack_identifies_worker_or_nonce: bool,
    /// Required original-ABI goals, all still requiring independent live proof.
    pub required_targets: Vec<RequiredTarget>,
    /// Never implied by portable C/Rust contracts or static original bytes.
    sony_adapter_qualified: bool,
    /// Never implied by portable C/Rust contracts or static original bytes.
    real_bounded_drain: bool,
    /// Never implied by Sony worker evidence alone.
    wbi_write_eligible: bool,
}

impl M2Report {
    /// Static original bytes alone never qualify an executable Sony adapter.
    pub fn sony_adapter_qualified(&self) -> bool {
        self.sony_adapter_qualified
    }

    /// Static original bytes alone never qualify actual bounded worker drain.
    pub fn real_bounded_drain(&self) -> bool {
        self.real_bounded_drain
    }

    /// A Sony worker receipt audit cannot authorize WBI flash writes.
    pub fn wbi_write_eligible(&self) -> bool {
        self.wbi_write_eligible
    }

    /// Distinguish count-only Sony ACK satisfaction from worker-specific parking.
    pub fn model_zero_ack_count(&self, expected_workers: u8, ack_words: &[u32]) -> CountOnlyAck {
        let count_met = expected_workers <= 3
            && ack_words.len() >= usize::from(expected_workers)
            && ack_words.iter().all(|&word| word == 0);
        CountOnlyAck {
            ack_count_met: count_met,
            individual_worker_park_proven: false,
            command_nonce_proven: false,
        }
    }
}

/// Original count-only acknowledgement model, not a runtime receipt.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct CountOnlyAck {
    /// N zero ACKs satisfy the source count loop, irrespective of worker.
    pub ack_count_met: bool,
    /// Count-only bytes never prove N physically parked distinct workers.
    pub individual_worker_park_proven: bool,
    /// No command nonce is echoed in the inspected four-byte payload.
    pub command_nonce_proven: bool,
}

/// Verify original MAIN Sony module bytes, ELF relocation joins and M2 gaps.
///
/// The only input is an in-memory byte slice. This routine never runs firmware,
/// accesses USB, or treats a Python/C adapter assertion as hardware evidence.
pub fn inspect_original(data: &[u8]) -> Result<M2Report> {
    if data.len() != MAIN_UNIDRV_BYTES {
        return Err(Error::Invalid("M2 original MAIN size mismatch"));
    }
    let mut actual_sha = String::with_capacity(64);
    for byte in Sha256::digest(data) {
        actual_sha.push_str(&format!("{byte:02x}"));
    }
    if actual_sha != MAIN_UNIDRV_SHA256 {
        return Err(Error::Checksum);
    }
    inspect_static_elf(data)
}

// Private to this module: unit tests can independently exercise the ELF,
// instruction and relocation parser after mutation. Production entry always
// checks the complete SHA-256 before reaching this function.
fn inspect_static_elf(data: &[u8]) -> Result<M2Report> {
    let (all, shstrndx) = sections(data)?;
    let (text_index, text_header) = named_section(data, &all, shstrndx, ".text")?;
    if text_header.offset != 0x58 || text_header.size != 0x141c0 {
        return Err(Error::Invalid("M2 original .text section mismatch"));
    }
    let text = section_bytes(data, text_header)?;
    for &(offset, expected) in WORDS {
        if u32_at(text, offset as usize)? != expected {
            return Err(Error::Invalid("M2 original instruction/literal mismatch"));
        }
    }
    let (_, rel) = named_section(data, &all, shstrndx, ".rel.text")?;
    let found = calls(data, &all, shstrndx, text_index, rel)?;
    for &(offset, name) in REQUIRED_CALLS {
        if found.get(&offset).map(|(kind, symbol)| (*kind, symbol.as_str()))
            != Some((R_ARM_CALL, name))
        {
            return Err(Error::Invalid("M2 original relocation join mismatch"));
        }
    }
    for &(offset, name) in REQUIRED_ABS32 {
        if found.get(&offset).map(|(kind, symbol)| (*kind, symbol.as_str()))
            != Some((R_ARM_ABS32, name))
        {
            return Err(Error::Invalid("M2 original bootstrap/entry ABS32 join mismatch"));
        }
    }
    let direct_sends: Vec<u32> = found
        .iter()
        .filter_map(|(&site, (kind, name))| {
            (*kind == R_ARM_CALL && name == "osal_snd_msg").then_some(site)
        })
        .collect();
    if direct_sends != DIRECT_OSAL_SEND_SITES {
        return Err(Error::Invalid("M2 direct send site census changed"));
    }
    Ok(M2Report {
        source_sha256: MAIN_UNIDRV_SHA256,
        attempted_worker_records: 3,
        provider_handoff: ProviderHandoff {
            completion_waited: true,
            child_current_task_field_offset: 0x104,
            bootstrap_result_offset: 0x30,
            provider_returns_bootstrap_value: true,
            task_id_accessor_uses_same_field: true,
            live_handle_qualified: false,
        },
        worker_record_layout: WorkerRecordLayout {
            creation_attempts: 3,
            stride_bytes: 44,
            trampoline_symbol: "utimer_thread_entry",
            dispatched_callback_field_offset: 36,
            three_live_task_queue_bindings_qualified: false,
        },
        direct_osal_send_sites_text_offsets: direct_sends
            .iter()
            .map(|v| format!("0x{v:05x}"))
            .collect(),
        original_ack_payload_bytes: 4,
        original_zero_ack_identifies_worker_or_nonce: false,
        required_targets: vec![
            RequiredTarget {
                name: "osal_create_waitable_thread_provider",
                static_proof: ".text+0x13db4 -> OSAL provider +0x11d78 -> kernel_thread; child +0x11e44/+0x11e50 saves current-task field +0x104 at bootstrap +0x30; creator +0x11dec waits and +0x11df0 returns it; utimer_task_id +0x13cac reads same field",
                missing_live_proof: "Exact kernel task-field type, stable real task handle/identity, PID reuse and lifecycle",
                qualified: false,
            },
            RequiredTarget {
                name: "three_task_queue_entry_bindings",
                static_proof: "Three 44-byte records, +0x13e08 entry relocation, record +12 trampoline and +36 callback, +0x13c58 indirect dispatch; original receive +0x12da0/+0x13070",
                missing_live_proof: "Three distinct live task_struct/OSAL handles, queue ownership, entry and incarnation epochs",
                qualified: false,
            },
            RequiredTarget {
                name: "all_indirect_ack_producers",
                static_proof: "All five direct osal_snd_msg relocations in this module enumerated; +0x12e54 sends zero ACK",
                missing_live_proof: "Indirect calls, dynamic senders, all other modules and all ACK queue producers",
                qualified: false,
            },
            RequiredTarget {
                name: "per_command_park_resume",
                static_proof: "Four-byte zero ACK +0x12e4c and count-only consume +0x12860 lack nonce/worker identity; +0x13c38 writes task state 2 before sleep, but gives no resume fence",
                missing_live_proof: "Actual worker-consumed unique command nonce or proved cancel/dequeue/release-acquire fence for R1/R2",
                qualified: false,
            },
            RequiredTarget {
                name: "irq_rt_lock_semantics",
                static_proof: ".text+0xed0c unlock -> +0xed1c indirect callback -> +0xed24 relock; +0x10f6c/+0x11014 OSAL lock edges",
                missing_live_proof: "Common Sony lock, IRQ/preemption nesting, RT ordering, cache visibility and unload lifetime",
                qualified: false,
            },
        ],
        sony_adapter_qualified: false,
        real_bounded_drain: false,
        wbi_write_eligible: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_original_and_truncated_inputs() {
        assert!(inspect_original(&[]).is_err());
        assert!(inspect_original(&vec![0; MAIN_UNIDRV_BYTES]).is_err());
        let mut forged = vec![0; MAIN_UNIDRV_BYTES];
        forged[..4].copy_from_slice(b"\x7fELF");
        assert!(inspect_original(&forged).is_err());
    }

    #[test]
    fn rejects_elf_ranges_without_panicking() {
        let malformed = vec![0xff; 52];
        assert!(sections(&malformed).is_err());
        assert!(u32_at(&malformed, usize::MAX).is_err());
        assert!(take(&malformed, usize::MAX, 4).is_err());
    }

    #[test]
    fn original_fixture_when_present_is_exact_and_never_qualified() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../artifacts/wbi-traces-round2-20261121/evidence/main-unidrv1.ko");
        if !path.is_file() {
            // The pmca-core source also builds outside the OpenShutter checkout.
            return;
        }
        let data = std::fs::read(&path).expect("saved local original");
        let report = inspect_original(&data).expect("SHA-pinned ELF/REL original");
        assert_eq!(report.direct_osal_send_sites_text_offsets.len(), 5);
        assert!(report.provider_handoff.completion_waited);
        assert_eq!(report.provider_handoff.child_current_task_field_offset, 0x104);
        assert_eq!(report.provider_handoff.bootstrap_result_offset, 0x30);
        assert!(report.provider_handoff.provider_returns_bootstrap_value);
        assert!(report.provider_handoff.task_id_accessor_uses_same_field);
        assert!(!report.provider_handoff.live_handle_qualified);
        assert_eq!(report.worker_record_layout.creation_attempts, 3);
        assert_eq!(report.worker_record_layout.stride_bytes, 44);
        assert_eq!(report.worker_record_layout.dispatched_callback_field_offset, 36);
        assert!(!report.worker_record_layout.three_live_task_queue_bindings_qualified);
        assert!(report.required_targets.iter().all(|target| !target.qualified));
        assert!(!report.sony_adapter_qualified);
        assert!(!report.real_bounded_drain);
        assert!(!report.wbi_write_eligible);
        let receipt = report.model_zero_ack_count(3, &[0, 0, 0]);
        assert!(receipt.ack_count_met);
        assert!(!receipt.individual_worker_park_proven);
        assert!(!receipt.command_nonce_proven);
        let mut corrupted = data;
        corrupted[0x58 + 0x12e4c] ^= 1;
        assert!(inspect_original(&corrupted).is_err());
        assert!(inspect_static_elf(&corrupted).is_err());
    }

    #[test]
    fn original_mutated_relocation_rejected_independently_of_sha() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../artifacts/wbi-traces-round2-20261121/evidence/main-unidrv1.ko");
        if !path.is_file() {
            return;
        }
        let mut data = std::fs::read(&path).expect("saved local original");
        let (all, shstrndx) = sections(&data).expect("original ELF");
        let (_, reloc) = named_section(&data, &all, shstrndx, ".rel.text").expect("original REL");
        let start = reloc.offset as usize;
        let end = start + reloc.size as usize;
        let site = (start..end)
            .step_by(REL_BYTES)
            .find(|&index| u32_at(&data, index).ok() == Some(0x13db4))
            .expect("original OSAL creator relocation");
        data[site] ^= 1; // move the creator's R_ARM_CALL to a wrong .text site
        assert!(inspect_static_elf(&data).is_err());
    }

    #[test]
    fn mutated_provider_handoff_and_entry_join_fail_independently_of_sha() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../artifacts/wbi-traces-round2-20261121/evidence/main-unidrv1.ko");
        if !path.is_file() {
            return;
        }
        let original = std::fs::read(&path).expect("saved local original");
        let mut wrong_return = original.clone();
        wrong_return[0x58 + 0x11df0] ^= 1;
        assert!(inspect_static_elf(&wrong_return).is_err());

        let mut wrong_entry = original;
        let (all, shstrndx) = sections(&wrong_entry).expect("original ELF");
        let (_, reloc) =
            named_section(&wrong_entry, &all, shstrndx, ".rel.text").expect("original REL");
        let start = reloc.offset as usize;
        let end = start + reloc.size as usize;
        let site = (start..end)
            .step_by(REL_BYTES)
            .find(|&index| u32_at(&wrong_entry, index).ok() == Some(0x13e08))
            .expect("original entry-function ABS32 relocation");
        wrong_entry[site] ^= 1;
        assert!(inspect_static_elf(&wrong_entry).is_err());
    }
}
