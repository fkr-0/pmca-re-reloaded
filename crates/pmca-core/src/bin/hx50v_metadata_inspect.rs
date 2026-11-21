//! Host-only interpretation of two HX50V raw-capture JSON files.
//! Unknown chip ID, ECC, table epoch and physical erase geometry are never
//! synthesized to satisfy the full OneNAND Snapshot gate.
use std::{
    collections::{HashMap, HashSet},
    env, fs,
    path::Path,
    process::ExitCode,
};

use pmca_core::onenand::{MappingOwnership, UNMAPPED, validate_mapping_ownership};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Geometry {
    physical_blocks: u16,
    #[serde(default)]
    logical_blocks: Option<u16>,
    userarea: u16,
    driver_sector_bytes: u32,
    driver_block_bytes: u32,
    physical_page_bytes: Option<u32>,
    physical_spare_bytes: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn fixture() -> Value {
        let table = json!({"lpt": vec![UNMAPPED; 16], "free": [], "bad": [],
            "free_count": 0, "bad_count": 0});
        let statuses = json!({"geometry_and_clock_statuses": [0,0,0,0,0,0,0],
            "table_copy_statuses": [0,0,0],
            "table_length_query_statuses": [0,0,0,0,0,0],
            "table_length_samples": [16,16,16,16,16,16],
            "copy_canary_status": 0, "all_statuses_clean": true});
        let records: Vec<Value> = (0..16)
            .map(|id| {
                json!({
                    "physical_id": id, "monotonic_start_ns": id * 10,
                    "monotonic_end_ns": id * 10 + 5,
                    "main_hex": null, "main_status": null,
                    "oob_hex": "00".repeat(64), "oob_statuses": [
                        {"syscall":0,"driver":0},{"syscall":0,"driver":0},
                        {"syscall":0,"driver":0},{"syscall":0,"driver":0}],
                    "raw_buffers_valid": true, "ecc_status": null
                })
            })
            .collect();
        json!({"schema":"hx50v.raw-metadata-capture.v1", "boot_id":"boot",
            "geometry":{"physical_blocks":16,"userarea":14,
                "driver_sector_bytes":512,"driver_block_bytes":131072,
                "physical_page_bytes":null,"physical_spare_bytes":null},
            "geometry_unchanged_within_capture":true,
            "tables_unchanged_within_capture":true,
            "tables_before":table, "tables_after":table,
            "query_statuses_before":statuses, "query_statuses_after":statuses,
            "records":records, "complete":true, "reads_clean":true,
            "monotonic_start_ns":0,"monotonic_end_ns":160,
            "raw_sha256":"a".repeat(64),"reader_status":0,
            "chip_id":null, "table_epoch":null, "table_origin":null,
            "oob_layout_equivalence_proven":false,
            "writer_quiescence_proven":false, "atomic_snapshot_proven":false,
            "metadata_gate_ready":false,"device_write_eligible":false})
    }

    fn issues(value: Value) -> Vec<String> {
        let capture: Capture = serde_json::from_value(value).unwrap();
        check_capture(&capture).0
    }

    #[test]
    fn unknowns_stay_null_and_baseline_is_not_hardware_proof() {
        let value = fixture();
        assert!(issues(value.clone()).is_empty());
        let capture: Capture = serde_json::from_value(value).unwrap();
        assert!(!capture.device_write_eligible);
        assert!(!capture.oob_layout_equivalence_proven);
    }

    #[test]
    fn logical_extent_v2_is_observed_without_padding_or_write_promotion() {
        let mut value = fixture();
        value["schema"] = json!("hx50v.raw-metadata-capture.v2");
        value["geometry"]["logical_blocks"] = json!(12);
        for bracket in ["tables_before", "tables_after"] {
            value[bracket]["lpt"] = json!(vec![UNMAPPED; 12]);
        }
        for bracket in ["query_statuses_before", "query_statuses_after"] {
            value[bracket]["logical_block_query_status"] = json!(0);
            value[bracket]["table_length_samples"] = json!([12, 12, 0, 0, 0, 0]);
        }
        let capture: Capture = serde_json::from_value(value.clone()).unwrap();
        let (messages, ownership) = check_capture(&capture);
        assert!(!ownership);
        assert!(!capture.device_write_eligible);
        assert!(messages.iter().all(|m| !m.contains("table extent")
            && !m.contains("query/copy/length")
            && !m.contains("unsupported schema")));
        value["geometry"]["logical_blocks"] = json!(0);
        assert!(issues(value).join(" ").contains("physical count/floor"));
    }

    #[test]
    fn malformed_geometry_and_duplicates_are_rejected() {
        let mut value = fixture();
        value["geometry"]["userarea"] = json!(1);
        value["records"][1]["physical_id"] = json!(0);
        let messages = issues(value).join(" ");
        assert!(messages.contains("physical count/floor"));
        assert!(messages.contains("duplicate physical record"));
        assert!(messages.contains("index mismatch"));
    }

    #[test]
    fn out_of_order_and_incomplete_status_frames_are_rejected() {
        let mut value = fixture();
        value["records"][0]["oob_statuses"] = json!([{"syscall":0,"driver":0}]);
        value["records"][1]["main_status"] = json!({"syscall":0,"driver":0});
        value["query_statuses_after"]["table_length_samples"][0] = json!(0);
        let messages = issues(value).join(" ");
        assert!(messages.contains("read status"));
        assert!(messages.contains("framing mismatch"));
        assert!(messages.contains("query/copy/length"));
    }

    #[test]
    fn forged_layout_and_unexpected_schema_fields_are_rejected() {
        let mut value = fixture();
        value["oob_layout_equivalence_proven"] = json!(true);
        assert!(issues(value).join(" ").contains("promoted"));
        let mut value = fixture();
        value["geometry"]["injected"] = json!(true);
        assert!(serde_json::from_value::<Capture>(value).is_err());
    }

    #[test]
    fn null_unknown_fields_are_required() {
        let mut value = fixture();
        value["chip_id"] = json!("forged");
        assert!(issues(value).join(" ").contains("promoted"));
        let mut value = fixture();
        value["table_epoch"] = json!(1);
        assert!(serde_json::from_value::<Capture>(value).is_err());
    }
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Tables {
    lpt: Vec<u16>,
    free: Vec<u16>,
    bad: Vec<u16>,
    free_count: usize,
    bad_count: usize,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Status {
    syscall: i32,
    driver: i32,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct QueryStatuses {
    #[serde(default)]
    logical_block_query_status: Option<i32>,
    geometry_and_clock_statuses: Vec<i32>,
    table_copy_statuses: Vec<i32>,
    table_length_query_statuses: Vec<i32>,
    table_length_samples: Vec<u32>,
    copy_canary_status: u32,
    all_statuses_clean: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Record {
    physical_id: u16,
    monotonic_start_ns: u64,
    monotonic_end_ns: u64,
    main_hex: Option<String>,
    oob_hex: String,
    main_status: Option<Status>,
    oob_statuses: Vec<Status>,
    raw_buffers_valid: bool,
    ecc_status: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    boot_id: String,
    geometry: Geometry,
    geometry_unchanged_within_capture: bool,
    tables_unchanged_within_capture: bool,
    tables_before: Tables,
    tables_after: Tables,
    query_statuses_before: QueryStatuses,
    query_statuses_after: QueryStatuses,
    records: Vec<Record>,
    complete: bool,
    reads_clean: bool,
    monotonic_start_ns: u64,
    monotonic_end_ns: u64,
    raw_sha256: String,
    reader_status: u32,
    chip_id: Option<String>,
    table_epoch: Option<String>,
    table_origin: Option<String>,
    oob_layout_equivalence_proven: bool,
    writer_quiescence_proven: bool,
    atomic_snapshot_proven: bool,
    metadata_gate_ready: bool,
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

fn check_table(
    label: &str,
    t: &Tables,
    count: u16,
    logical: u16,
    floor: u16,
    issues: &mut Vec<String>,
) -> bool {
    if t.lpt.len() != usize::from(logical)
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
    // The strict Snapshot gate requires a separately qualified physical-sized
    // map. Never pad an observed shorter logical map to manufacture that input.
    logical == count
        && validate_mapping_ownership(MappingOwnership {
            physical_count: count,
            scan_floor: floor,
            lpt: &t.lpt,
            free: &t.free,
            bad: &t.bad,
            reserved: &[],
        })
        .is_ok()
}

fn check_capture(c: &Capture) -> (Vec<String>, bool) {
    let mut issues = Vec::new();
    let count = c.geometry.physical_blocks;
    let floor = c.geometry.userarea;
    let v2 = c.schema == "hx50v.raw-metadata-capture.v2";
    let logical = c.geometry.logical_blocks.unwrap_or(count);
    let schema_valid = match c.schema.as_str() {
        "hx50v.raw-metadata-capture.v1" => c.geometry.logical_blocks.is_none(),
        "hx50v.raw-metadata-capture.v2" => c.geometry.logical_blocks.is_some(),
        _ => false,
    };
    if !schema_valid
        || logical == 0
        || logical > count
        || !(14..=4096).contains(&count)
        || floor < 14
        || floor >= count
        || c.geometry.driver_sector_bytes != 512
        || !(2048..=1048576).contains(&c.geometry.driver_block_bytes)
        || !c.geometry.driver_block_bytes.is_power_of_two()
        || c.geometry.physical_page_bytes.is_some()
        || c.geometry.physical_spare_bytes.is_some()
    {
        issues.push("unsupported schema or reported physical count/floor".into());
    }
    if c.chip_id.is_some()
        || c.table_epoch.is_some()
        || c.table_origin.is_some()
        || c.oob_layout_equivalence_proven
        || c.writer_quiescence_proven
        || c.atomic_snapshot_proven
        || c.metadata_gate_ready
        || c.device_write_eligible
    {
        issues.push("unknown hardware fields were promoted to known/approved".into());
    }
    for (label, status) in
        [("before", &c.query_statuses_before), ("after", &c.query_statuses_after)]
    {
        let tables = if label == "before" { &c.tables_before } else { &c.tables_after };
        let expected = if v2 {
            vec![
                u32::from(logical),
                u32::from(logical),
                tables.free_count as u32,
                tables.free_count as u32,
                tables.bad_count as u32,
                tables.bad_count as u32,
            ]
        } else {
            vec![u32::from(count); 6]
        };
        if status.geometry_and_clock_statuses.len() != 7
            || (v2 && status.logical_block_query_status != Some(0))
            || (!v2 && status.logical_block_query_status.is_some())
            || status.table_copy_statuses.len() != 3
            || status.table_length_query_statuses.len() != 6
            || status.table_length_samples.len() != 6
            || status
                .geometry_and_clock_statuses
                .iter()
                .chain(&status.table_copy_statuses)
                .chain(&status.table_length_query_statuses)
                .any(|&v| v != 0)
            || status.table_length_samples != expected
            || status.copy_canary_status != 0
            || !status.all_statuses_clean
        {
            issues.push(format!("{label}: query/copy/length status not clean"));
        }
    }
    let b = check_table("before", &c.tables_before, count, logical, floor, &mut issues);
    let a = check_table("after", &c.tables_after, count, logical, floor, &mut issues);
    if c.tables_before != c.tables_after {
        issues.push("tables changed within sweep".into());
    }
    if c.records.len() != usize::from(count)
        || !c.complete
        || !c.reads_clean
        || c.reader_status != 0
        || !c.geometry_unchanged_within_capture
        || !c.tables_unchanged_within_capture
        || c.tables_unchanged_within_capture != (c.tables_before == c.tables_after)
        || c.monotonic_end_ns < c.monotonic_start_ns
        || c.raw_sha256.len() != 64
        || !c.raw_sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        issues.push("incomplete or failed sweep".into());
    }
    let mut seen = HashSet::new();
    let mut previous_end = c.monotonic_start_ns;
    for (index, row) in c.records.iter().enumerate() {
        if row.monotonic_start_ns < previous_end
            || row.monotonic_end_ns < row.monotonic_start_ns
            || row.monotonic_end_ns > c.monotonic_end_ns
        {
            issues.push(format!("physical {} timing invalid", row.physical_id));
        }
        previous_end = row.monotonic_end_ns;
        if !seen.insert(row.physical_id) {
            issues.push(format!("duplicate physical record {}", row.physical_id));
        }
        if usize::from(row.physical_id) != index {
            issues.push(format!("physical record index mismatch at {index}"));
        }
        if row.physical_id >= count {
            issues.push(format!("physical record {} outside geometry", row.physical_id));
        }
        if row.main_hex.is_some() != row.main_status.is_some() {
            issues.push(format!("physical {} main data/status framing mismatch", row.physical_id));
        }
        if row.main_hex.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 16384
                || s.len() % 2 != 0
                || !s.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            issues.push(format!("physical {} main buffer shape invalid", row.physical_id));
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
        if hex_64(&row.oob_hex).is_none() {
            issues.push(format!("physical {} OOB shape invalid", row.physical_id));
        }
    }
    // An MMS PREAD stream is not yet proven byte-identical to Loader2's
    // four-spare-unit view. Do not interpret +0x26 or EXBL +0x0e here.
    (issues, b && a)
}

fn run(args: &[String]) -> Result<(), String> {
    if args.len() != 3 {
        return Err("usage: hx50v_metadata_inspect ROUND1.json ROUND2.json".into());
    }
    let first = read_capture(Path::new(&args[1]))?;
    let second = read_capture(Path::new(&args[2]))?;
    let (mut issues, first_ownership) = check_capture(&first);
    let (second_issues, second_ownership) = check_capture(&second);
    issues.extend(second_issues.into_iter().map(|s| format!("round2: {s}")));
    if second.monotonic_start_ns <= first.monotonic_end_ns {
        issues.push("captures are not time-separated".into());
    }
    let same = first.boot_id == second.boot_id
        && first.geometry == second.geometry
        && first.tables_before == second.tables_before
        && first.tables_after == second.tables_after
        && first.query_statuses_before == second.query_statuses_before
        && first.query_statuses_after == second.query_statuses_after
        && first.records.iter().zip(&second.records).all(|(a, b)| {
            a.physical_id == b.physical_id
                && a.main_hex == b.main_hex
                && a.oob_hex == b.oob_hex
                && a.main_status == b.main_status
                && a.oob_statuses == b.oob_statuses
                && a.raw_buffers_valid == b.raw_buffers_valid
                && a.ecc_status == b.ecc_status
        })
        && first.records.len() == second.records.len();
    if !same {
        issues.push("observations differ between rounds".into());
    }
    let clean = issues.is_empty();
    println!(
        "{}",
        json!({
            "schema": "hx50v.rust-raw-metadata-review.v1",
            "observations_match": same,
            "issues": issues,
            "exbl_candidates_round1": null,
            "exbl_candidates_round2": null,
            "mms_loader2_oob_layout_proven": false,
            "loader2_oob_interpretation_performed": false,
            "mapping_ownership_without_unknown_reservations": first_ownership && second_ownership && clean,
            "chip_id": null, "ecc_status": null, "table_epoch": null,
            "strict_hx50v_snapshot_gate_evaluated": false,
            "atomic_hardware_snapshot_proven": false,
            "nflash5_device_write_eligible": false,
            "sony_hook_qualified": false,
            "real_bounded_drain": false,
            "atomic_mapping_epoch": false,
            "durable_restore": false,
            "independent_cold_rescue": false,
            "wbi_write_eligible": false
        })
    );
    if clean { Ok(()) } else { Err("raw capture validation failed (see JSON issues)".into()) }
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
