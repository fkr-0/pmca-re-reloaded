# HX50V native menu ABI — PMCA-RE host API

## Scope and original provenance

This document describes an offline, host-side API for Sony DSC-HX50V FW1.00 native menu records. No Sony executable, camera, USB connection, or live process was accessed.

Original libObj.so SHA-256: 45f17546eaef1121bc5a854ff6580938f5445504c3e7622498fac7755217b999.

The original firmware symbol/disassembly anchors are recorded in pmca_core::hx50v_menu::abi::thumb. Other relevant original files previously pinned in the OpenShutter investigation are viewUnified4.so SHA-256 3742a660ea759fe643488b31e2a141bd8d8668e4f394fdbb1c62f2fdbd722a15 and global.xdb SHA-256 e7da9e1450d1a92a2655756751e0071eed7c46b3801034efb45ea4cf1e1da41d.

## Verified 0x28-byte record prefix

| Offset | Width | Field | Evidence |
|---:|---:|---|---|
| 0x00 | 4 | target child-array address | getSubItem loads [item], then adds index * 0x28 |
| 0x04 | 1 | child count | getCountAll loads byte [item + 4] |
| 0x05..0x08 | 3 | padding / opaque | preserved verbatim |
| 0x08 | 4 | signed item ID | getId loads [item + 8], null returns -1 |
| 0x0c | 4 | InconstPart pointer | initMenuData stores supplied pointer here |
| 0x10..0x1d | 13 | opaque | preserved verbatim |
| 0x1d | 1 | execution-type selector | getExecType loads this byte |
| 0x1e..0x28 | 10 | opaque | preserved verbatim |

The field interpretation does not establish UXC widget semantics, callback IDs, tree ownership, or a live menu insertion mechanism.

## Source comparison and consolidation

The standalone OpenShutter crate host-menu-rs independently implemented the exact 40-byte record, retained opaque bytes, and generated a pure extend_children host buffer. PMCA-RE's earlier hx50v_menu implementation exposed bounded read-only fields and a MenuDataBackend trait for existing Sony operations.

The PMCA-RE module now combines those approaches:

- MenuItemRecord is a full lossless 40-byte record.
- MenuItemView and MenuItemArrayView provide narrow bounded views and index checks.
- parse_children_exact and serialize_children implement exact-stride host parsing/serialization.
- extend_children returns a detached ChildArrayPlan, never a target-memory mutation.
- MenuDataBackend describes the statically identified existing-item operations but has no camera runtime implementation.
- MenuCapabilities::evidenced() reports no proven dynamic insert capability.

The standalone host-menu-rs crate remains in OpenShutter as the original independent evidence oracle for now; it is not yet a thin wrapper over PMCA-RE. This avoids introducing a cross-repository path dependency before an upstream branch is selected.

## Existing item mutators are not insertion APIs

Original Sony methods statically identified:

| Method | Thumb address | Bounded interpretation |
|---|---:|---|
| setGreyOut | 0x4b2c45 | alters existing item state |
| setItemInh | 0x4b5e6d | alters inherited state for an existing indexed item |
| showItem | 0x4b7de9 | resolves an existing ID and changes its state |
| initMenuData | 0x4b6a63, 0x5563ff, 0x6ade25 | binds/initializes menu data and interface pointers |

No proven method in the reviewed call paths allocates a new record, grows the array, updates the owning count/pointer safely, registers an arbitrary callback, or connects a new item to a view factory. ChildArrayPlan is therefore only a host calculation for further experiments, not a qualified Sony operation.

## Verification

Run from the pmca-re-reloaded root:

    cargo fmt --all -- --check
    cargo clippy -p pmca-core --all-targets -- -D warnings
    cargo test -p pmca-core

The module was tested as part of the full pmca-core suite. Tests validate only captured byte parsing, exact stride, lossless opaque-byte roundtrip, and host-only child-array planning.
