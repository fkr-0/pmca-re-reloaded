//! Host-only reader for the *OpenShutter helper* OSHMSN2 binary envelope.
//! This is not an original Sony wire format, Loader2 parser, or write gate.
use pmca_core::hx50v_metadata::{Cursor, Evidence, RawOob, Status};
use std::{env, error::Error, fs};

const MAX_CAPTURE: usize = 2 * 1024 * 1024;
const MAX_BLOCKS: usize = 4096;
const PREFIX_MAIN: usize = 14;
const MAGIC_START: &[u8; 8] = b"OSHMSN2\0";
const MAGIC_END: &[u8; 8] = b"OSHEND2\0";

fn words<const N: usize>(c: &mut Cursor<'_>) -> Result<[u32; N], Box<dyn Error>> {
    let mut w = [0; N];
    for item in &mut w {
        *item = c.u32_le()?;
    }
    Ok(w)
}

fn signed(word: u32) -> i32 {
    i32::from_le_bytes(word.to_le_bytes())
}
fn clock(sec: u32, ns: u32) -> Result<u64, Box<dyn Error>> {
    if sec >= 0x8000_0000 || ns >= 1_000_000_000 {
        return Err("invalid monotonic clock".into());
    }
    Ok(u64::from(sec) * 1_000_000_000 + u64::from(ns))
}
fn statuses(c: &mut Cursor<'_>, h: &[u32; 16]) -> Result<bool, Box<dyn Error>> {
    let s = words::<32>(c)?;
    let v3 = h[2] == 3;
    if s[if v3 { 24 } else { 23 }..].iter().any(|&x| x != 0) {
        return Err("reserved status words nonzero".into());
    }
    let codes_ok = s[..16].iter().all(|&x| signed(x) == 0);
    let expected = if v3 { [h[13], h[13], h[7], h[7], h[8], h[8]] } else { [h[3]; 6] };
    let samples_ok = s[16..22] == expected;
    Ok(codes_ok && samples_ok && s[22] == 0 && (!v3 || s[23] == 0))
}
fn tables(c: &mut Cursor<'_>, h: &[u32; 16]) -> Result<Vec<u8>, Box<dyn Error>> {
    let count = h[3] as usize;
    let raw = c.take(count.checked_mul(6).ok_or("table size overflow")?)?.to_vec();
    if h[2] == 3 {
        for (index, length) in [h[13], h[7], h[8]].iter().enumerate() {
            let start = 2 * (index * count + *length as usize);
            let end = 2 * (index + 1) * count;
            if raw[start..end].iter().any(|&value| value != 0xa5) {
                return Err("noncanary bytes beyond observed table extent".into());
            }
        }
    }
    Ok(raw)
}
fn geometry(h: &[u32; 16]) -> Result<usize, Box<dyn Error>> {
    let count = h[3] as usize;
    if ![2, 3].contains(&h[2])
        || !(PREFIX_MAIN..=MAX_BLOCKS).contains(&count)
        || h[4] != 512
        || !(2048..=1_048_576).contains(&h[5])
        || !h[5].is_power_of_two()
        || (h[5] & 511) != 0
        || h[6] == 0
        || h[6] >= h[3]
        || h[7] > h[3]
        || h[8] > h[3]
        || h[9] >= 0x8000_0000
        || h[10] >= 1_000_000_000
        || h[11] > h[3]
        || (h[2] == 2 && h[13..].iter().any(|&x| x != 0))
        || (h[2] == 3 && (h[13] == 0 || h[13] > h[3] || h[14..].iter().any(|&x| x != 0)))
    {
        return Err("invalid capture geometry/header".into());
    }
    Ok(count)
}

#[derive(Debug, PartialEq, Eq)]
struct Summary {
    records: usize,
    blocks: usize,
    clean: bool,
    complete: bool,
}

fn parse(blob: &[u8]) -> Result<Summary, Box<dyn Error>> {
    if blob.len() > MAX_CAPTURE {
        return Err("capture exceeds producer bound".into());
    }
    let mut c = Cursor::new(blob)?;
    let head = words::<16>(&mut c)?;
    let start_magic: &[u8; 8] = if head[2] == 3 { b"OSHMSN3\0" } else { MAGIC_START };
    let end_magic: &[u8; 8] = if head[2] == 3 { b"OSHEND3\0" } else { MAGIC_END };
    if &blob[..8] != start_magic || head[11] != 0 || !(1..=63).contains(&head[12]) {
        return Err("invalid initial envelope".into());
    }
    let count = geometry(&head)?;
    let boot = c.take(64)?;
    if boot[head[12] as usize..].iter().any(|&b| b != 0) {
        return Err("boot ID padding".into());
    }
    let boot_id = std::str::from_utf8(&boot[..head[12] as usize])?.trim();
    if boot_id.len() != 36
        || !boot_id.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() }
        })
    {
        return Err("invalid boot ID".into());
    }
    let pre_ok = statuses(&mut c, &head)?;
    let before = tables(&mut c, &head)?;
    let mut last = clock(head[9], head[10])?;
    let mut records = 0;
    let mut reads_ok = true;
    loop {
        if c.remaining() < 8 {
            return Err("missing trailer".into());
        }
        if blob[c.position()..].starts_with(end_magic) {
            break;
        }
        if records >= count {
            return Err("excess records".into());
        }
        let row = words::<16>(&mut c)?;
        if row[0] as usize != records || row[1] != u32::from(records < PREFIX_MAIN) {
            return Err("out-of-order record".into());
        }
        let start = clock(row[2], row[3])?;
        let end = clock(row[14], row[15])?;
        if start < last || end < start {
            return Err("nonmonotonic timestamps".into());
        }
        last = end;
        let main_status = Status { syscall: Some(signed(row[4])), driver: Some(signed(row[5])) };
        if records < PREFIX_MAIN {
            reads_ok &= main_status.clean();
        } else if row[4] != 0x8000_0000 || row[5] != 0x8000_0000 {
            return Err("unexpected main-sector status".into());
        }
        for i in 0..4 {
            reads_ok &= Status {
                syscall: Some(signed(row[6 + 2 * i])),
                driver: Some(signed(row[7 + 2 * i])),
            }
            .clean();
        }
        let raw = RawOob::parse(c.take(64)?)?;
        let _opaque_bytes = raw.bytes();
        if records < PREFIX_MAIN {
            c.take(512)?;
        }
        records += 1;
    }
    let tail = words::<16>(&mut c)?;
    if &blob[c.position() - 64..c.position() - 56] != end_magic
        || tail[2] != head[2]
        || tail[11] as usize != records
        || tail[12] > 11
        || geometry(&tail)? != count
    {
        return Err("invalid trailer".into());
    }
    let post_ok = statuses(&mut c, &tail)?;
    let after = tables(&mut c, &tail)?;
    c.finish()?;
    let stable = head[3..9] == tail[3..9] && head[13] == tail[13] && before == after;
    if clock(tail[9], tail[10])? < last {
        return Err("trailer precedes records".into());
    }
    let _chip: Evidence<u32> = Evidence::Unknown;
    let _epoch: Evidence<u64> = Evidence::Unknown;
    let _ecc: Evidence<u32> = Evidence::Unknown;
    Ok(Summary {
        records,
        blocks: count,
        clean: pre_ok && post_ok && reads_ok,
        complete: records == count && tail[12] == 0 && pre_ok && post_ok && reads_ok && stable,
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args_os().collect();
    if args.len() != 2 {
        return Err("usage: hx50v_capture_v2_inspect FILE.bin".into());
    }
    let bytes = fs::read(&args[1])?;
    let result = parse(&bytes)?;
    println!(
        "host_capture_v2_records={} blocks={} reads_clean={} complete={}",
        result.records, result.blocks, result.clean, result.complete
    );
    println!(
        "loader2_oob_equivalence=false chip_ecc_epoch_snapshot_proven=false device_write_eligible=false"
    );
    println!(
        "sony_hook_qualified=false real_bounded_drain=false atomic_mapping_epoch=false durable_restore=false independent_cold_rescue=false wbi_write_eligible=false"
    );
    if !result.clean || !result.complete {
        return Err("raw capture is incomplete or reports failed reads".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut out = Vec::new();
        let mut h = [0u32; 16];
        h[2] = 2;
        h[3] = 14;
        h[4] = 512;
        h[5] = 2048;
        h[6] = 1;
        h[9] = 10;
        h[12] = 36;
        fn header(out: &mut Vec<u8>, h: &[u32; 16], magic: &[u8; 8]) {
            let start = out.len();
            for word in h {
                out.extend_from_slice(&word.to_le_bytes());
            }
            out[start..start + 8].copy_from_slice(magic);
        }
        fn status(out: &mut Vec<u8>) {
            for n in 0..32 {
                let value = if (16..22).contains(&n) { 14u32 } else { 0 };
                out.extend_from_slice(&value.to_le_bytes());
            }
        }
        header(&mut out, &h, MAGIC_START);
        let mut id = [0; 64];
        id[..36].copy_from_slice(b"00000000-0000-0000-0000-000000000000");
        out.extend_from_slice(&id);
        status(&mut out);
        out.extend_from_slice(&[0; 84]);
        for n in 0..14u32 {
            let mut row = [0u32; 16];
            row[0] = n;
            row[1] = 1;
            row[2] = 10 + n;
            row[14] = 10 + n;
            for word in row {
                out.extend_from_slice(&word.to_le_bytes());
            }
            out.extend_from_slice(&[0xa5; 64]);
            out.extend_from_slice(&[0x5a; 512]);
        }
        h[9] = 24;
        h[11] = 14;
        h[12] = 0;
        header(&mut out, &h, MAGIC_END);
        status(&mut out);
        out.extend_from_slice(&[0; 84]);
        out
    }
    #[test]
    fn synthetic_producer_shape_and_negative_controls() {
        let good = fixture();
        assert_eq!(
            parse(&good).unwrap(),
            Summary { records: 14, blocks: 14, clean: true, complete: true }
        );
        let mut bad = good.clone();
        bad.push(0);
        assert!(parse(&bad).is_err());
        let mut bad = good.clone();
        bad[64 + 64 + 16 * 4] = 13; // first sampled table count
        assert!(!parse(&bad).unwrap().complete);
        let mut bad = good;
        bad[64 + 64 + 128 + 84 + 4] = 0; // first record main-presence flag
        assert!(parse(&bad).is_err());
    }
    #[test]
    fn empty_and_corrupt_frames_rejected() {
        assert!(parse(&[]).is_err());
        assert!(parse(&vec![0; MAX_CAPTURE + 1]).is_err());
        assert!(parse(b"OSHMSN2\0").is_err());
    }
    #[test]
    fn status_fail_closed() {
        let mut c = Cursor::new(&[0; 128]).unwrap();
        let mut header = [0; 16];
        header[2] = 2;
        header[3] = 14;
        assert!(!statuses(&mut c, &header).unwrap());
        assert!(c.finish().is_ok());
    }
}
