//! Synthetic OpenShutter OSHMSN3 transport regression. No camera or firmware I/O.
use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct TempFile(PathBuf);
impl TempFile {
    fn new(bytes: &[u8]) -> Self {
        let file = std::env::temp_dir().join(format!(
            "pmca-hx50v-v3-{}-{}.bin",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&file, bytes).unwrap();
        Self(file)
    }

    fn inspect(&self) -> Output {
        Command::new(env!("CARGO_BIN_EXE_hx50v_capture_v2_inspect")).arg(&self.0).output().unwrap()
    }
}
impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn header(dst: &mut Vec<u8>, words: &[u32; 16], magic: &[u8; 8]) {
    let start = dst.len();
    for word in words {
        dst.extend_from_slice(&word.to_le_bytes());
    }
    dst[start..start + 8].copy_from_slice(magic);
}

fn statuses(dst: &mut Vec<u8>) {
    for index in 0..32 {
        let count = if index == 16 || index == 17 { 12_u32 } else { 0 };
        dst.extend_from_slice(&count.to_le_bytes());
    }
}

fn tables(dst: &mut Vec<u8>) {
    // Physical storage has 14 words per table; only 12 LPT words are live.
    // All unused LPT, FREE and BAD slots carry the producer's 0xa5a5 canary.
    for index in 0..42 {
        let value = if index < 12 { 0_u16 } else { 0xa5a5 };
        dst.extend_from_slice(&value.to_le_bytes());
    }
}

struct Fixture {
    bytes: Vec<u8>,
    status_offset: usize,
    table_offset: usize,
    trailer_offset: usize,
}
fn fixture() -> Fixture {
    let mut bytes = Vec::new();
    let mut h = [0_u32; 16];
    h[2] = 3; // OSHMSN3 binary protocol, not Sony original
    h[3] = 14; // physical blocks
    h[4] = 512; // driver sector bytes
    h[5] = 2048; // synthetic driver block bytes
    h[6] = 1; // user-area start
    h[9] = 10; // monotonic seconds
    h[12] = 36; // UUID bytes
    h[13] = 12; // logical LPT entries
    header(&mut bytes, &h, b"OSHMSN3\0");
    let mut boot = [0_u8; 64];
    boot[..36].copy_from_slice(b"00000000-0000-0000-0000-000000000000");
    bytes.extend_from_slice(&boot);
    let status_offset = bytes.len();
    statuses(&mut bytes);
    let table_offset = bytes.len();
    tables(&mut bytes);

    for id in 0..14_u32 {
        let mut row = [0_u32; 16];
        row[0] = id;
        row[1] = 1; // first 14 block main pages sampled
        row[2] = 10 + id;
        row[14] = 10 + id;
        for word in row {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes.extend_from_slice(&[0xa5; 64]); // opaque MMS spare
        bytes.extend_from_slice(&[0x5a; 512]); // synthetic main page
    }
    let trailer_offset = bytes.len();
    h[9] = 24;
    h[11] = 14; // records
    h[12] = 0; // terminal status
    header(&mut bytes, &h, b"OSHEND3\0");
    statuses(&mut bytes);
    tables(&mut bytes);
    Fixture { bytes, status_offset, table_offset, trailer_offset }
}

fn inspect(bytes: &[u8]) -> Output {
    TempFile::new(bytes).inspect()
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[test]
fn valid_synthetic_v3_is_not_wbi_write_ready() {
    let result = inspect(&fixture().bytes);
    assert!(result.status.success(), "{:?}", result.stderr);
    let output = stdout(&result);
    assert!(output.contains("host_capture_v2_records=14 blocks=14 reads_clean=true complete=true"));
    for gate in [
        "loader2_oob_equivalence=false",
        "chip_ecc_epoch_snapshot_proven=false",
        "device_write_eligible=false",
        "sony_hook_qualified=false",
        "real_bounded_drain=false",
        "atomic_mapping_epoch=false",
        "durable_restore=false",
        "independent_cold_rescue=false",
        "wbi_write_eligible=false",
    ] {
        assert!(output.contains(gate), "missing fail-closed gate {gate}");
    }
}

#[test]
fn corrupted_v3_logical_tail_canary_is_rejected() {
    let mut x = fixture();
    // First unused LPT word: index 12, byte 24 of the 84-byte table frame.
    x.bytes[x.table_offset + 24] = 0;
    let result = inspect(&x.bytes);
    assert!(!result.status.success());
}

#[test]
fn failed_v3_logical_query_is_nonzero_exit_not_just_a_printed_warning() {
    let mut x = fixture();
    x.bytes[x.status_offset + 23 * 4] = 1; // logical-block IOCTL status
    let result = inspect(&x.bytes);
    assert!(!result.status.success());
    assert!(stdout(&result).contains("reads_clean=false complete=false"));
    assert!(stdout(&result).contains("wbi_write_eligible=false"));
}

#[test]
fn invalid_v3_extent_and_trailer_version_are_rejected() {
    let mut bad_extent = fixture();
    // Physical block count is 14; header logical count 15 is impossible.
    bad_extent.bytes[13 * 4] = 15;
    assert!(!inspect(&bad_extent.bytes).status.success());

    let mut bad_trailer = fixture();
    // The trailer cannot pretend to be the preceding OSHMSN2 protocol.
    bad_trailer.bytes[bad_trailer.trailer_offset + 2 * 4] = 2;
    assert!(!inspect(&bad_trailer.bytes).status.success());
}
