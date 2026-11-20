//! Host-only interpretation of two HX50V raw-capture JSON files.
//! Unknown chip ID, ECC, table epoch and physical erase geometry are never
//! synthesized to satisfy the full OneNAND Snapshot gate.
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    path::Path,
    process::ExitCode,
};

use pmca_core::onenand::{
    MappingOwnership, UNMAPPED, parse_hx50v_exbl, parse_hx50v_oob, validate_mapping_ownership,
};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Geometry {
    physical_blocks: u16,
    userarea: u16,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Tables {
    lpt: Vec<u16>,
    free: Vec<u16>,
    bad: Vec<u16>,
    free_count: usize,
    bad_count: usize,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Status {
    syscall: i32,
    driver: i32,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct QueryStatuses {
    geometry_and_clock_statuses: Vec<i32>,
    table_copy_statuses: Vec<i32>,
    table_length_query_statuses: Vec<i32>,
    table_length_samples: Vec<u32>,
    copy_canary_status: u32,
    all_statuses_clean: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Record {
    physical_id: u16,
    main_hex: Option<String>,
    oob_hex: String,
    main_status: Option<Status>,
    oob_statuses: Vec<Status>,
    raw_buffers_valid: bool,
    ecc_status: Option<i32>,
}

#[derive(Debug, Deserialize)]
struct Capture {
    schema: String,
    boot_id: String,
    geometry: Geometry,
    tables_before: Tables,
    tables_after: Tables,
    query_statuses_before: QueryStatuses,
    query_statuses_after: QueryStatuses,
    records: Vec<Record>,
    complete: bool,
    reader_status: u32,
    chip_id: Option<String>,
    table_epoch: Option<String>,
    table_origin: Option<String>,
    writer_quiescence_proven: bool,
    atomic_snapshot_proven: bool,
    device_write_eligible: bool,
}

fn read_capture(path: &Path) -> Result<Capture, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("file metadata: {e}"))?;
    if !meta.file_type().is_file() || meta.len() == 0 || meta.len() > 8 * 1024 * 1024 {
        return Err("expected bounded regular JSON file (not a symlink)".into());
    }
    let data = fs::read(path).map_err(|e| format!("file read: {e}"))?;
    if data.len() as u64 != meta.len() {
        return Err("file size changed".into());
    }
    serde_json::from_slice(&data).map_err(|e| format!("raw-capture JSON: {e}"))
}

fn hex_64(s: &str) -> Option<[u8; 64]> {
    if s.len() != 128 || !s.is_ascii() {
        return None;
    }
    let mut raw = [0; 64];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(raw)
}

fn check_table(label: &str, t: &Tables, count: u16, floor: u16, issues: &mut Vec<String>) -> bool {
    if t.lpt.len() != usize::from(count)
        || t.free.len() != t.free_count
        || t.bad.len() != t.bad_count
    {
        issues.push(format!("{label}: table extent/count mismatch"));
        return false;
    }
    let mut mapped = HashMap::new();
    for (logical, &physical) in t.lpt.iter().enumerate() {
        if physical == UNMAPPED {
            continue;
        }
        if physical < floor || physical >= count {
            issues.push(format!("{label}: LPT[{logical}] physical {physical} out of range"));
        }
        if mapped.insert(physical, logical).is_some() {
            issues.push(format!("{label}: LPT physical {physical} alias"));
        }
        if physical < 14 {
            issues.push(format!("{label}: LPT targets bootstrap block {physical}"));
        }
    }
    let mut free = HashSet::new();
    let mut bad = HashSet::new();
    for &id in &t.free {
        if id < floor || id >= count || id < 14 {
            issues.push(format!("{label}: FREE physical {id} outside safe candidate range"));
        }
        if !free.insert(id) {
            issues.push(format!("{label}: duplicate FREE {id}"));
        }
    }
    for &id in &t.bad {
        if id >= count {
            issues.push(format!("{label}: BAD physical {id} out of range"));
        }
        if !bad.insert(id) {
            issues.push(format!("{label}: duplicate BAD {id}"));
        }
    }
    for id in free.intersection(&bad) {
        issues.push(format!("{label}: FREE/BAD overlap {id}"));
    }
    for id in mapped.keys() {
        if free.contains(id) || bad.contains(id) {
            issues.push(format!("{label}: LPT/FREE/BAD overlap {id}"));
        }
    }
    // This calls the existing Rust checker with *no invented reservation IDs*.
    // A failure may mean unknown factory reservations, not actual corruption.
    validate_mapping_ownership(MappingOwnership {
        physical_count: count,
        scan_floor: floor,
        lpt: &t.lpt,
        free: &t.free,
        bad: &t.bad,
        reserved: &[],
    })
    .is_ok()
}

fn check_capture(c: &Capture) -> (Vec<String>, bool, Vec<(u16, u16)>) {
    let mut issues = Vec::new();
    let count = c.geometry.physical_blocks;
    let floor = c.geometry.userarea;
    if c.schema != "hx50v.raw-metadata-capture.v1"
        || !(14..=4096).contains(&count)
        || floor == 0
        || floor >= count
    {
        issues.push("unsupported schema or reported physical count/floor".into());
    }
    if c.chip_id.is_some()
        || c.table_epoch.is_some()
        || c.table_origin.is_some()
        || c.writer_quiescence_proven
        || c.atomic_snapshot_proven
        || c.device_write_eligible
    {
        issues.push("unknown hardware fields were promoted to known/approved".into());
    }
    for (label, status) in
        [("before", &c.query_statuses_before), ("after", &c.query_statuses_after)]
    {
        if status.geometry_and_clock_statuses.len() != 7
            || status.table_copy_statuses.len() != 3
            || status.table_length_query_statuses.len() != 6
            || status.table_length_samples.len() != 6
            || status
                .geometry_and_clock_statuses
                .iter()
                .chain(&status.table_copy_statuses)
                .chain(&status.table_length_query_statuses)
                .any(|&v| v != 0)
            || status.table_length_samples.iter().any(|&v| v != u32::from(count))
            || status.copy_canary_status != 0
            || !status.all_statuses_clean
        {
            issues.push(format!("{label}: query/copy/length status not clean"));
        }
    }
    let b = check_table("before", &c.tables_before, count, floor, &mut issues);
    let a = check_table("after", &c.tables_after, count, floor, &mut issues);
    if c.tables_before != c.tables_after {
        issues.push("tables changed within sweep".into());
    }
    if c.records.len() != usize::from(count) || !c.complete || c.reader_status != 0 {
        issues.push("incomplete or failed sweep".into());
    }
    let mut exbl = Vec::new();
    for (index, row) in c.records.iter().enumerate() {
        if usize::from(row.physical_id) != index {
            issues.push(format!("physical record index mismatch at {index}"));
        }
        if row.oob_statuses.len() != 4
            || row.oob_statuses.iter().any(|s| s.syscall != 0 || s.driver != 0)
            || !row.raw_buffers_valid
            || row.main_status.as_ref().is_some_and(|s| s.syscall != 0 || s.driver != 0)
        {
            issues.push(format!("physical {} read status nonzero/unknown", row.physical_id));
        }
        if row.ecc_status.is_some() {
            issues.push(format!("physical {} ECC was assigned without evidence", row.physical_id));
        }
        let Some(raw) = hex_64(&row.oob_hex) else {
            issues.push(format!("physical {} OOB shape invalid", row.physical_id));
            continue;
        };
        match parse_hx50v_oob(&raw) {
            Ok(oob) => {
                if oob.words[2] != UNMAPPED && oob.words[2] >= count {
                    issues.push(format!(
                        "physical {} OOB +0x26 logical index {} out of range",
                        row.physical_id, oob.words[2]
                    ));
                }
            }
            Err(_) => issues.push(format!("physical {} OOB parser refused", row.physical_id)),
        }
        if row.physical_id < 14
            && let Some(ref main) = row.main_hex
            && main.starts_with("4558424c")
            && main.len() >= 48
            && main.is_ascii()
            && let Ok(prefix) = (0..24)
                .map(|i| u8::from_str_radix(&main[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<_>, _>>()
        {
            match parse_hx50v_exbl(&prefix, &raw[..16], row.physical_id) {
                Ok(header) => exbl.push((header.physical_id, header.scan_floor)),
                Err(_) => issues.push(format!(
                    "EXBL physical {} signature/floor inconsistent",
                    row.physical_id
                )),
            }
        }
    }
    (issues, b && a, exbl)
}

fn run(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        return Err("usage: hx50v_metadata_inspect ROUND1.json ROUND2.json".into());
    }
    let first = read_capture(Path::new(&args[1]))?;
    let second = read_capture(Path::new(&args[2]))?;
    let (mut issues, first_ownership, first_exbl) = check_capture(&first);
    let (second_issues, second_ownership, second_exbl) = check_capture(&second);
    issues.extend(second_issues.into_iter().map(|s| format!("round2: {s}")));
    let same = first.boot_id == second.boot_id
        && first.geometry == second.geometry
        && first.tables_before == second.tables_before
        && first.tables_after == second.tables_after
        && first.query_statuses_before == second.query_statuses_before
        && first.query_statuses_after == second.query_statuses_after
        && first.records == second.records;
    if !same {
        issues.push("observations differ between rounds".into());
    }
    println!(
        "{}",
        json!({
            "schema": "hx50v.rust-raw-metadata-review.v1",
            "observations_match": same,
            "issues": issues,
            "exbl_candidates_round1": first_exbl,
            "exbl_candidates_round2": second_exbl,
            "mapping_ownership_without_unknown_reservations": first_ownership && second_ownership,
            "chip_id": null, "ecc_status": null, "table_epoch": null,
            "strict_hx50v_snapshot_gate_evaluated": false,
            "atomic_hardware_snapshot_proven": false,
            "nflash5_device_write_eligible": false
        })
    );
    Ok(())
}

fn main() -> ExitCode {
    match run(&env::args().collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("refused: {err}");
            ExitCode::from(2)
        }
    }
}
