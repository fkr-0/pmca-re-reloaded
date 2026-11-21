//! Host-only black-box falsification of HX50V raw JSON reviewer; synthetic data is not device evidence.
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
static SEQ: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "hx50v-cli-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn file(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
}
#[test]
fn overlapping_capture_intervals_are_rejected_even_when_observations_match() {
    let t = Temp::new();
    let a = t.file("a.json");
    let b = t.file("b.json");
    write(&a, &fixture());
    write(&b, &fixture());
    let out = invoke(&a, &b);
    assert_eq!(out.status.code(), Some(2));
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["observations_match"], true);
    assert!(issue(&report).contains("captures are not time-separated"));
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn fixture() -> Value {
    let status = json!({"syscall":0,"driver":0});
    let query = json!({"geometry_and_clock_statuses":[0,0,0,0,0,0,0],
        "table_copy_statuses":[0,0,0],"table_length_query_statuses":[0,0,0,0,0,0],
        "table_length_samples":[16,16,16,16,16,16],"copy_canary_status":0,"all_statuses_clean":true});
    let tables =
        json!({"lpt":vec![65535_u16;16],"free":[14,15],"bad":[],"free_count":2,"bad_count":0});
    let records: Vec<_> = (0..16)
        .map(|id| {
            json!({"physical_id":id,"monotonic_start_ns":id*10,
        "monotonic_end_ns":id*10+5,"main_hex":null,
        "oob_hex":"00".repeat(64),"main_status":null,"oob_statuses":[status,status,status,status],
        "raw_buffers_valid":true,"ecc_status":null})
        })
        .collect();
    json!({"schema":"hx50v.raw-metadata-capture.v1","boot_id":"synthetic",
        "geometry":{"physical_blocks":16,"userarea":14,"driver_sector_bytes":512,
            "driver_block_bytes":131072,"physical_page_bytes":null,"physical_spare_bytes":null},
        "geometry_unchanged_within_capture":true,"tables_unchanged_within_capture":true,
        "tables_before":tables,"tables_after":tables,
        "query_statuses_before":query,"query_statuses_after":query,"records":records,
        "complete":true,"reads_clean":true,"monotonic_start_ns":0,"monotonic_end_ns":160,
        "raw_sha256":"a".repeat(64),"reader_status":0,
        "chip_id":null,"table_epoch":null,"table_origin":null,
        "oob_layout_equivalence_proven":false,"writer_quiescence_proven":false,
        "atomic_snapshot_proven":false,"metadata_gate_ready":false,"device_write_eligible":false})
}
fn invoke(a: &Path, b: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hx50v_metadata_inspect")).arg(a).arg(b).output().unwrap()
}
fn write(p: &Path, v: &Value) {
    fs::write(p, serde_json::to_vec(v).unwrap()).unwrap();
}
fn pair(a: &Value, b: &Value) -> Value {
    let t = Temp::new();
    let p = t.file("one.json");
    let q = t.file("two.json");
    let mut b = b.clone();
    if let Some(start) = b["monotonic_start_ns"].as_u64() {
        b["monotonic_start_ns"] = json!(start + 200);
    }
    if let Some(end) = b["monotonic_end_ns"].as_u64() {
        b["monotonic_end_ns"] = json!(end + 200);
    }
    if let Some(records) = b["records"].as_array_mut() {
        for row in records {
            for key in ["monotonic_start_ns", "monotonic_end_ns"] {
                if let Some(value) = row[key].as_u64() {
                    row[key] = json!(value + 200);
                }
            }
        }
    }
    write(&p, a);
    write(&q, &b);
    let o = invoke(&p, &q);
    assert!(o.status.success() || o.status.code() == Some(2), "expected structured report: {o:?}");
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    for key in [
        "mms_loader2_oob_layout_proven",
        "loader2_oob_interpretation_performed",
        "strict_hx50v_snapshot_gate_evaluated",
        "atomic_hardware_snapshot_proven",
        "nflash5_device_write_eligible",
        "sony_hook_qualified",
        "real_bounded_drain",
        "atomic_mapping_epoch",
        "durable_restore",
        "independent_cold_rescue",
        "wbi_write_eligible",
    ] {
        assert_eq!(v[key], false, "{key}");
    }
    for key in
        ["chip_id", "ecc_status", "table_epoch", "exbl_candidates_round1", "exbl_candidates_round2"]
    {
        assert!(v[key].is_null(), "{key}");
    }
    assert_eq!(v["schema"], "hx50v.rust-raw-metadata-review.v1");
    v
}
fn issue(v: &Value) -> String {
    v["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}
fn mutate(pointer: &str, value: Value) -> Value {
    let mut v = fixture();
    *v.pointer_mut(pointer).expect(pointer) = value;
    v
}
#[test]
fn synthetic_baseline_never_approves_hardware() {
    let a = fixture();
    let mut b = fixture();
    b["monotonic_start_ns"] = json!(200);
    b["monotonic_end_ns"] = json!(360);
    for (i, record) in b["records"].as_array_mut().unwrap().iter_mut().enumerate() {
        record["monotonic_start_ns"] = json!(200 + i * 10);
        record["monotonic_end_ns"] = json!(205 + i * 10);
    }
    b["raw_sha256"] = json!("b".repeat(64));
    let report = pair(&a, &b);
    assert_eq!(report["observations_match"], true);
    assert!(!issue(&report).contains("captures are not time-separated"));
}
#[test]
fn malformed_producer_geometry_status_timing_and_terminal_failure_refused() {
    for (p, v) in [
        ("/geometry/driver_sector_bytes", json!(1024)),
        ("/geometry/driver_block_bytes", json!(3000)),
        ("/geometry/physical_page_bytes", json!(2048)),
        ("/geometry_unchanged_within_capture", json!(false)),
        ("/tables_unchanged_within_capture", json!(false)),
        ("/reads_clean", json!(false)),
        ("/complete", json!(false)),
        ("/records/0/monotonic_end_ns", json!(999)),
        ("/records/1/monotonic_start_ns", json!(0)),
        ("/raw_sha256", json!("broken")),
        ("/metadata_gate_ready", json!(true)),
    ] {
        let bad = mutate(p, v);
        assert!(!issue(&pair(&bad, &bad)).is_empty(), "{p}");
    }
    let mut failure = fixture();
    failure["terminal_failure"] = json!({"reason":"read failed"});
    let t = Temp::new();
    let input = t.file("terminal.json");
    let other = t.file("baseline.json");
    write(&input, &failure);
    write(&other, &fixture());
    let output = invoke(&input, &other);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "unknown terminal failure must fail parsing");
}
#[test]
fn invalid_counts_lengths_and_geometry_report_issues() {
    for (p, v) in [
        ("/geometry/userarea", json!(0)),
        ("/geometry/physical_blocks", json!(13)),
        ("/geometry/physical_blocks", json!(4097)),
        ("/geometry/userarea", json!(16)),
        ("/tables_before/free_count", json!(3)),
        ("/tables_before/bad_count", json!(1)),
        ("/tables_before/lpt", json!([65535])),
        ("/query_statuses_before/table_length_samples", json!([16])),
        ("/query_statuses_after/geometry_and_clock_statuses", json!([0])),
    ] {
        let bad = mutate(p, v);
        assert!(!issue(&pair(&bad, &bad)).is_empty(), "{p}");
    }
}
#[test]
fn aliases_overlaps_out_of_floor_and_bootstrap_are_visible() {
    for (p, v) in [
        ("/tables_before/free", json!([14, 14])),
        ("/tables_before/bad", json!([14])),
        ("/tables_before/lpt/0", json!(14)),
        ("/tables_before/lpt/0", json!(0)),
        ("/tables_before/free/0", json!(13)),
        (
            "/tables_before/lpt",
            json!([
                14, 14, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535, 65535,
                65535, 65535, 65535, 65535
            ]),
        ),
        ("/tables_before/bad", json!([17])),
        ("/tables_before/bad", json!([15, 15])),
    ] {
        let mut bad = mutate(p, v);
        if p == "/tables_before/bad" {
            bad["tables_before"]["bad_count"] =
                json!(bad["tables_before"]["bad"].as_array().unwrap().len());
        }
        assert!(!issue(&pair(&bad, &bad)).is_empty(), "{p}");
    }
}
#[test]
fn boot_records_and_table_drift_differ_between_rounds() {
    for (p, v) in [
        ("/boot_id", json!("different")),
        ("/records/0/oob_hex", json!("ff".repeat(64))),
        ("/tables_after/free/0", json!(15)),
    ] {
        let a = fixture();
        let b = mutate(p, v);
        let result = pair(&a, &b);
        assert_eq!(result["observations_match"], false, "{p}");
        assert!(issue(&result).contains("observations differ between rounds"));
    }
}
#[test]
fn syscall_driver_query_and_reader_errors_report_issues() {
    for (p, v) in [
        ("/records/0/oob_statuses/2/syscall", json!(-5)),
        ("/records/1/oob_statuses/0/driver", json!(7)),
        ("/records/2/main_status", json!({"syscall":-1,"driver":0})),
        ("/query_statuses_before/table_copy_statuses/0", json!(-1)),
        ("/query_statuses_after/copy_canary_status", json!(1)),
        ("/reader_status", json!(42)),
        ("/records/3/raw_buffers_valid", json!(false)),
    ] {
        let bad = mutate(p, v);
        assert!(!issue(&pair(&bad, &bad)).is_empty(), "{p}");
    }
}
#[test]
fn forged_ecc_chip_epoch_and_provenance_cannot_open_gates() {
    for (p, v) in [
        ("/chip_id", json!("forged")),
        ("/table_epoch", json!("forged")),
        ("/table_origin", json!("forged")),
        ("/records/0/ecc_status", json!(0)),
        ("/oob_layout_equivalence_proven", json!(true)),
        ("/writer_quiescence_proven", json!(true)),
        ("/atomic_snapshot_proven", json!(true)),
        ("/device_write_eligible", json!(true)),
    ] {
        let bad = mutate(p, v);
        assert!(!issue(&pair(&bad, &bad)).is_empty(), "{p}");
    }
}
#[test]
fn malformed_oob_hex_never_interpreted() {
    for value in ["".to_string(), "ab".into(), "zz".repeat(64), "ü".repeat(64), "0".repeat(127)] {
        let bad = mutate("/records/0/oob_hex", json!(value));
        assert!(issue(&pair(&bad, &bad)).contains("OOB shape invalid"));
    }
}
#[test]
fn malformed_json_is_refused_without_stdout() {
    let t = Temp::new();
    let valid = t.file("valid");
    write(&valid, &fixture());
    for (i, data) in [b"{bad".as_slice(), b"null", b"{}", b"[]"].iter().enumerate() {
        let p = t.file(&format!("bad{i}"));
        fs::write(&p, data).unwrap();
        let o = invoke(&p, &valid);
        assert_eq!(o.status.code(), Some(2));
        assert!(o.stdout.is_empty());
    }
}
#[test]
fn oversize_and_empty_input_refused() {
    let t = Temp::new();
    let valid = t.file("valid");
    write(&valid, &fixture());
    for (name, size) in [("empty", 0), ("oversize", 8 * 1024 * 1024 + 1)] {
        let p = t.file(name);
        fs::write(&p, vec![b' '; size]).unwrap();
        let o = invoke(&p, &valid);
        assert_eq!(o.status.code(), Some(2), "{name}");
        assert!(o.stdout.is_empty());
    }
}
#[cfg(unix)]
#[test]
fn symlink_input_refused() {
    use std::os::unix::fs::symlink;
    let t = Temp::new();
    let valid = t.file("valid");
    let link = t.file("link");
    write(&valid, &fixture());
    symlink(&valid, &link).unwrap();
    let o = invoke(&link, &valid);
    assert_eq!(o.status.code(), Some(2));
    assert!(o.stdout.is_empty());
}
