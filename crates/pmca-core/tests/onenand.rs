//! Synthetic-only, host-only negative tests for HX50V OneNAND invariants.
use pmca_core::onenand::{
    Geometry, HX50V_BOOTSTRAP_BLOCKS, Hx50vExbl, Hx50vOob, MappingOwnership, OobRead, OobState,
    Snapshot, UNMAPPED, parse_hx50v_exbl, parse_hx50v_oob, validate_mapping_ownership,
    validate_snapshot, validate_snapshot_pair,
};

fn oob(physical: u16, state: OobState, logical: u16) -> OobRead {
    let (marker, words) = match state {
        OobState::Erased => (0xff, [UNMAPPED; 4]),
        OobState::Mapped => (0xff, [UNMAPPED, UNMAPPED, logical, UNMAPPED]),
        OobState::Bad => (0, [UNMAPPED; 4]),
    };
    OobRead {
        physical_id: physical,
        return_code: 0,
        ecc_status: 0,
        raw: Hx50vOob { bad_marker: marker, words },
        state,
    }
}

#[test]
fn mapped_oob_phase_aliases_cannot_be_promoted_to_settled() {
    for word in [0, 1, 3] {
        let mut s = example();
        s.oob_reads[0].raw.words[word] = 0;
        assert!(validate_snapshot(&s).is_err(), "mapped phase word {word}");
    }
    let mut s = example();
    s.oob_reads[0].raw.words[2] = UNMAPPED;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn missing_bootstrap_reservations_fail_even_above_scan_floor() {
    let mut s = example();
    s.reserved.retain(|&id| id != 0);
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.reserved.retain(|&id| id != s.exbl.physical_id);
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn blank_provenance_and_invalid_single_round_fail_closed() {
    let mut s = example();
    s.boot_epoch = "  ".into();
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.geometry.chip_id = "\t".into();
    assert!(validate_snapshot(&s).is_err());
    for round in [0, 3, u8::MAX] {
        let mut s = example();
        s.round = round;
        assert!(validate_snapshot(&s).is_err());
    }
}

#[test]
fn generic_ownership_rejects_aliases_sentinels_and_missing_physical_owners() {
    let lpt = [1, UNMAPPED, UNMAPPED, UNMAPPED];
    let base = MappingOwnership {
        physical_count: 4,
        scan_floor: 1,
        lpt: &lpt,
        free: &[2],
        bad: &[3],
        reserved: &[],
    };
    for free in [&[2, 2][..], &[1][..], &[3][..], &[UNMAPPED][..], &[][..]] {
        assert!(validate_mapping_ownership(MappingOwnership { free, ..base }).is_err());
    }
    assert!(validate_mapping_ownership(MappingOwnership { bad: &[3, 3], ..base }).is_err());
    assert!(validate_mapping_ownership(MappingOwnership { reserved: &[3], ..base }).is_err());
    assert!(validate_mapping_ownership(MappingOwnership { reserved: &[0, 0], ..base }).is_err());
    assert!(validate_mapping_ownership(MappingOwnership { scan_floor: 4, ..base }).is_err());
    let duplicate_lpt = [1, 1, UNMAPPED, UNMAPPED];
    assert!(validate_mapping_ownership(MappingOwnership { lpt: &duplicate_lpt, ..base }).is_err());
    let below_floor_lpt = [0, UNMAPPED, UNMAPPED, UNMAPPED];
    assert!(
        validate_mapping_ownership(MappingOwnership { lpt: &below_floor_lpt, ..base }).is_err()
    );
    let out_of_range_lpt = [4, UNMAPPED, UNMAPPED, UNMAPPED];
    assert!(
        validate_mapping_ownership(MappingOwnership { lpt: &out_of_range_lpt, ..base }).is_err()
    );
}

#[test]
fn floor_one_requires_explicit_protection_of_zero_and_exbl() {
    for physical in [0, 2, 13] {
        let mut snapshot = floor_one_example();
        snapshot.reserved.retain(|&id| id != physical);
        assert!(validate_snapshot(&snapshot).is_err(), "unprotected block {physical}");
    }
}

#[test]
fn floor_one_is_format_valid_with_complete_bootstrap_reservations() {
    let before = floor_one_example();
    let mut after = before.clone();
    after.round = 2;
    let report = validate_snapshot_pair(&before, &after).unwrap();
    assert_eq!(before.exbl.scan_floor, 1);
    assert!(!report.nflash5_device_write_eligible);
    assert!(!report.atomic_hardware_snapshot_proven);
}

#[test]
fn floor_one_without_protected_bootstrap_coverage_is_refused() {
    let mut snapshot = floor_one_example();
    snapshot.reserved.retain(|&physical| physical != 4);
    assert!(validate_snapshot(&snapshot).is_err());
}

#[test]
fn floor_one_free_or_mapped_bootstrap_block_is_refused() {
    let mut free = floor_one_example();
    free.reserved.retain(|&physical| physical != 4);
    free.reserved.push(18);
    free.free[0] = 4;
    free.oob_reads[2].physical_id = 4;
    assert!(validate_snapshot(&free).is_err());

    let mut mapped = floor_one_example();
    mapped.reserved.retain(|&physical| physical != 5);
    mapped.reserved.push(16);
    mapped.lpt[0] = 5;
    mapped.oob_reads[0].physical_id = 5;
    assert!(validate_snapshot(&mapped).is_err());
}

fn floor_one_example() -> Snapshot {
    let mut snapshot = example();
    snapshot.geometry.userarea = 1;
    snapshot.exbl.scan_floor = 1;
    // A synthetic complete conservative reservation. EXBL is in block 2,
    // while block 3 is independently classified BAD.
    snapshot.reserved = (0..16).filter(|&physical| physical != 3).collect();
    snapshot
}

#[test]
fn generic_physical_ownership_does_not_require_an_hx50v_profile() {
    let lpt = [1, UNMAPPED, UNMAPPED, UNMAPPED];
    let mapping = MappingOwnership {
        physical_count: 4,
        scan_floor: 1,
        lpt: &lpt,
        free: &[2],
        bad: &[3],
        reserved: &[],
    };
    let result = validate_mapping_ownership(mapping).unwrap();
    assert_eq!((result.mapped, result.free, result.bad), (1, 1, 1));
    assert!(validate_mapping_ownership(MappingOwnership { free: &[1], ..mapping }).is_err());
}

fn example() -> Snapshot {
    let mut lpt = vec![UNMAPPED; 20];
    lpt[0] = 16;
    lpt[1] = 17;
    Snapshot {
        round: 1,
        boot_epoch: "invented-boot".into(),
        table_epoch: "invented-tbl1".into(),
        capture_method: "synthetic-only".into(),
        read_only: true,
        geometry: Geometry {
            physical_count: 20,
            userarea: 16,
            page_bytes: 2048,
            pages_per_block: 64,
            spare_bytes: 64,
            erase_bytes: 131072,
            chip_id: "invented-chip".into(),
        },
        exbl: Hx50vExbl { physical_id: 2, scan_floor: 16 },
        exbl_main_status: 0,
        exbl_oob_status: 0,
        exbl_ecc_status: 0,
        tbl1_v1: true,
        lpt,
        free: vec![18],
        bad: vec![3, 19],
        reserved: (0..HX50V_BOOTSTRAP_BLOCKS).filter(|&id| id != 3).collect(),
        free_count: 1,
        bad_count: 2,
        oob_reads: vec![
            oob(16, OobState::Mapped, 0),
            oob(17, OobState::Mapped, 1),
            oob(18, OobState::Erased, UNMAPPED),
            oob(3, OobState::Bad, UNMAPPED),
            oob(19, OobState::Bad, UNMAPPED),
        ],
        transition_active: false,
        media_error_observed: false,
        writes_since_capture: false,
    }
}

#[test]
fn parses_original_field_offsets_with_only_invented_bytes() {
    let mut main = vec![0xff; 64];
    main[..4].copy_from_slice(b"EXBL");
    main[20..24].copy_from_slice(&16u32.to_le_bytes());
    let mut bootstrap_spare = vec![0xff; 16];
    bootstrap_spare[14..16].copy_from_slice(&0x5555u16.to_le_bytes());
    assert_eq!(
        parse_hx50v_exbl(&main, &bootstrap_spare, 2).unwrap(),
        Hx50vExbl { physical_id: 2, scan_floor: 16 }
    );
    let mut four_spares = vec![0xff; 64];
    four_spares[38..40].copy_from_slice(&7u16.to_le_bytes());
    let parsed = parse_hx50v_oob(&four_spares).unwrap();
    assert_eq!(parsed.words, [UNMAPPED, UNMAPPED, 7, UNMAPPED]);
    assert_eq!(parsed.bad_marker, 0xff);
}

#[test]
fn rejects_truncated_wrong_magic_or_unsafe_exbl() {
    let mut main = vec![0xff; 24];
    let mut spare = vec![0xff; 16];
    assert!(parse_hx50v_exbl(&main, &spare, 2).is_err());
    main[..4].copy_from_slice(b"EXBL");
    spare[14..16].copy_from_slice(&0x5555u16.to_le_bytes());
    for floor in [0u32, u16::MAX as u32 + 1] {
        main[20..24].copy_from_slice(&floor.to_le_bytes());
        assert!(parse_hx50v_exbl(&main, &spare, 2).is_err());
    }
    for floor in [1u32, 13u32] {
        main[20..24].copy_from_slice(&floor.to_le_bytes());
        assert_eq!(parse_hx50v_exbl(&main, &spare, 2).unwrap().scan_floor, floor as u16);
    }
    main[20..24].copy_from_slice(&16u32.to_le_bytes());
    assert!(parse_hx50v_exbl(&main, &spare, HX50V_BOOTSTRAP_BLOCKS).is_err());
    assert!(parse_hx50v_exbl(&main, &spare[..15], 2).is_err());
    assert!(parse_hx50v_oob(&[0xff; 63]).is_err());
}

#[test]
fn two_identical_synthetic_rounds_are_consistent_but_not_write_authorization() {
    let before = example();
    let mut after = before.clone();
    after.round = 2;
    let result = validate_snapshot_pair(&before, &after).unwrap();
    assert_eq!(result.mapped_count, 2);
    assert_eq!(result.free_count, 1);
    assert_eq!(result.bad_count, 2);
    assert!(!result.nflash5_device_write_eligible);
    assert!(!result.atomic_hardware_snapshot_proven);
}

#[test]
fn original_minus_four_and_all_nonzero_oob_statuses_fail() {
    for code in [-4, -3, -1, 1] {
        let mut s = example();
        s.oob_reads[0].return_code = code;
        assert!(validate_snapshot(&s).is_err(), "status {code} passed");
    }
    let mut s = example();
    s.oob_reads[1].ecc_status = 1;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.exbl_oob_status = -4;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_physical_boot_range_off_chip_and_overlap() {
    let mut s = example();
    s.free[0] = 2;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.free[0] = 20;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.free[0] = 16;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.reserved.push(18);
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.bad.push(19);
    s.bad_count = 3;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_unbounded_logical_index_at_exact_count_and_sentinel() {
    for logical in [20, UNMAPPED] {
        let mut s = example();
        s.oob_reads[0].raw.words[2] = logical;
        assert!(validate_snapshot(&s).is_err());
    }
    let mut s = example();
    s.lpt[1] = 16;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.lpt[1] = 2;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_partial_free_remap_bad_and_missing_oob_evidence() {
    let mut s = example();
    s.oob_reads[2].raw.words[0] = 1;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.oob_reads[0].state = OobState::Erased;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.oob_reads[4].raw.bad_marker = 0xff;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.oob_reads.pop();
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.oob_reads[4].physical_id = 3;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_unaccounted_physical_scan_block_and_invalid_counts() {
    let mut s = example();
    s.bad.retain(|&id| id != 19);
    s.bad_count = 1;
    s.oob_reads.pop();
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.free_count += 1;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.tbl1_v1 = false;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_geometry_and_unquiesced_capture() {
    let mut s = example();
    s.geometry.erase_bytes /= 2;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.geometry.userarea = 0;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.read_only = false;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.transition_active = true;
    assert!(validate_snapshot(&s).is_err());
    let mut s = example();
    s.writes_since_capture = true;
    assert!(validate_snapshot(&s).is_err());
}

#[test]
fn rejects_pair_epoch_raw_oob_or_round_disagreement() {
    let before = example();
    let mut after = before.clone();
    after.round = 2;
    after.table_epoch = "another-synthetic-table".into();
    assert!(validate_snapshot_pair(&before, &after).is_err());
    after = before.clone();
    after.round = 2;
    after.oob_reads[0].raw.words[0] = 42;
    assert!(validate_snapshot_pair(&before, &after).is_err());
    after = before.clone();
    assert!(validate_snapshot_pair(&before, &after).is_err());
}
