use pmca_core::hx50v_menu::abi;
use pmca_core::hx50v_menu_scan::{
    AddressRange, CachedReader, MapSet, MemoryReader, ReadFault, ReadFaultKind, ScanError,
    ScanLimits, SliceReader, StopReason, TreeLimits, scan_items, scan_word, walk_tree,
};

fn put_u32(buf: &mut [u8], at: usize, value: u32) {
    buf[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_item(buf: &mut [u8], at: usize, child_ptr: u32, count: u8, id: i32, exec: u8) {
    put_u32(buf, at, child_ptr);
    buf[at + 4] = count;
    put_u32(buf, at + 8, id as u32);
    buf[at + 0x1d] = exec;
}

#[test]
fn item_heuristic_matches_legacy_parent_child_shape() {
    let base = 0x20_000;
    let child = base + 0x100;
    let mut bytes = vec![0; 0x200];
    put_item(&mut bytes, 0, child, 3, 58, 0);
    put_item(&mut bytes, 0x100, 0, 0, 5, 2);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    let range = AddressRange::new(base, base + abi::ITEM_STRIDE as u32).unwrap();
    let report = scan_items(&mut reader, range, None, ScanLimits::default()).unwrap();
    assert_eq!(report.matches.len(), 1);
    let found = &report.matches[0];
    assert_eq!(
        (found.address, found.child_items_ptr, found.child_count, found.id),
        (base, child, 3, 58)
    );
    assert_eq!(found.exec_type, Some(0));
    assert_eq!(
        (found.first_child_id, found.first_child_count, found.first_child_exec_type),
        (5, 0, Some(2))
    );
}

#[test]
fn exact_word_scan_ignores_unaligned_occurrences() {
    let base = 0x30_000;
    let needle = 0x40e9_0eccu32;
    let mut bytes = vec![0; 4096];
    put_u32(&mut bytes, 4, needle);
    bytes[13..17].copy_from_slice(&needle.to_le_bytes());
    put_u32(&mut bytes, 24, needle);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    let report = scan_word(
        &mut reader,
        AddressRange::new(base, base + bytes.len() as u32).unwrap(),
        needle,
        None,
        ScanLimits::default(),
    )
    .unwrap();
    assert_eq!(
        report.matches.iter().map(|m| m.address).collect::<Vec<_>>(),
        vec![base + 4, base + 24]
    );
}

#[test]
fn cache_coalesces_sequential_small_reads() {
    let base = 0x40_000;
    let bytes = vec![0x5a; 4096];
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    for offset in (0..128).step_by(4) {
        let mut word = [0; 4];
        reader.read_exact_at(base + offset, &mut word).unwrap();
        assert_eq!(word, [0x5a; 4]);
    }
    assert_eq!(reader.underlying_reads, 1);
}

#[test]
fn maps_parser_preserves_spaces_and_permission_bits() {
    let maps = MapSet::parse(
        "40000000-40001000 r-xp 00000000 08:01 12 /usr/lib/lib Obj.so\n\
         41000000-41002000 rw-p 00001000 00:00 0\n",
    )
    .unwrap();
    let code = maps.region_at(0x40000010).unwrap();
    assert!(code.is_readable());
    assert!(!code.is_writable());
    assert_eq!(code.label(), "/usr/lib/lib Obj.so");
    let heap = maps.region_at(0x41001000).unwrap();
    assert!(heap.is_writable());
    assert_eq!(heap.label(), "[anon]");
    assert_eq!(maps.classify(0x42000000), "[unmapped]");
}

#[test]
fn maps_parser_rejects_overlaps_and_malformed_ranges() {
    assert!(
        MapSet::parse("40000000-40002000 rw-p 0 00:00 0\n40001000-40003000 rw-p 0 00:00 0\n")
            .is_err()
    );
    assert!(MapSet::parse("bad map").is_err());
    assert_eq!(AddressRange::new(8, 8), Err(ScanError::InvalidRange));
}

#[test]
fn tree_walker_resolves_child_array_and_preserves_opaque_fields() {
    let base = 0x50_000;
    let child_array = base + 0x40;
    let grandchild = base + 0x90;
    let mut bytes = vec![0; 4096];
    put_item(&mut bytes, 0, child_array, 2, 58, 0);
    put_item(&mut bytes, 0x40, grandchild, 1, 0, 2);
    put_item(&mut bytes, 0x68, 0, 0, 1, 2);
    put_item(&mut bytes, 0x90, 0, 0, 5, 2);
    bytes[0x50..0x5d].fill(0xa5);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    let nodes = walk_tree(&mut reader, base, TreeLimits::default()).unwrap();
    assert_eq!(
        nodes.iter().map(|n| (n.address, n.depth)).collect::<Vec<_>>(),
        vec![(base, 0), (child_array, 1), (grandchild, 2), (child_array + 0x28, 1)]
    );
    assert!(nodes[1].item.to_bytes()[0x10..0x1d].iter().all(|b| *b == 0xa5));
}

#[test]
fn tree_walker_rejects_aliases_and_bad_child_counts() {
    let base = 0x60_000;
    let mut bytes = vec![0; 4096];
    put_item(&mut bytes, 0, base + 0x28, 2, 1, 0);
    put_item(&mut bytes, 0x28, base + 0x28, 1, 2, 0);
    put_item(&mut bytes, 0x50, 0, 0, 3, 0);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    assert!(matches!(
        walk_tree(&mut reader, base, TreeLimits::default()),
        Err(ScanError::CycleOrAlias(_))
    ));
    put_item(&mut bytes, 0, base + 0x28, 81, 1, 0);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    assert_eq!(
        walk_tree(&mut reader, base, TreeLimits::default()),
        Err(ScanError::InvalidChildCount(81))
    );
}

#[test]
fn match_limit_returns_first_unscanned_address() {
    let base = 0x70_000;
    let needle = 0x40e9_0eccu32;
    let mut bytes = vec![0; 4096];
    put_u32(&mut bytes, 4, needle);
    put_u32(&mut bytes, 12, needle);
    let mut reader = CachedReader::new(SliceReader::new(base, &bytes), 4096).unwrap();
    let report = scan_word(
        &mut reader,
        AddressRange::new(base, base + 4096).unwrap(),
        needle,
        None,
        ScanLimits { max_matches: 1, ..Default::default() },
    )
    .unwrap();
    assert_eq!(report.stop_reason, StopReason::MatchLimit);
    assert_eq!(report.next_address, base + 8);
    assert_eq!(report.matches.len(), 1);
}

#[test]
fn short_reads_are_not_filled_with_zeroes() {
    let bytes = [1, 2, 3, 4];
    let mut reader = CachedReader::new(SliceReader::new(0x80_000, &bytes), 4096).unwrap();
    let mut out = [0; 8];
    assert_eq!(
        reader.read_exact_at(0x80_000, &mut out),
        Err(ReadFault { address: 0x80_000, length: 8, kind: ReadFaultKind::Unmapped })
    );
}
