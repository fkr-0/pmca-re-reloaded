# HX50V OneNAND metadata: offline structural gate

This contribution adds read-only buffer parsing and mapping validation to
pmca-core::onenand. There is **no USB or camera acquisition**, no firmware
payload, no Sony key, no flash ioctl, no kernel patch and no write API.
Tests use invented byte arrays and block tables only.

## Split between generic and model-specific logic

| API | Contract |
| --- | --- |
| validate_mapping_ownership | Generic physical block-domain, LPT, FREE, BAD, reserved and scan-coverage checks. The caller must establish the physical scan floor. |
| parse_hx50v_exbl | HX50V bootstrap main-page EXBL magic, spare 0x5555 at +0x0e, scan floor from main +0x14. |
| parse_hx50v_oob | Four 16-byte spare units, bad byte at +0x08, u16 fields at +0x06, +0x16, +0x26, +0x36. |
| validate_snapshot | HX50V table and status gate. Accepts only TBL1 v1, clean reads/ECC, a safe floor, fully accounted blocks and matching OOB fields. |
| validate_snapshot_pair | Requires round 1 and 2 data to match exactly except for the round number. |

The HX50V constants were traced in the original Sony Loader2 and updater
kernel during OpenShutter reverse engineering. The original archived Loader2
was 72,192 bytes with SHA-256
49ab30f19b7b879996f3751753c73279e24c3be734927301a44ab63f4fe11b93.
These facts are **model-specific**, not claims about all Sony OneNAND devices.

## Why this gate exists

In the original Loader2:

- a01fb34c: physical OOB read wrapper retries up to three times.
- a01fb1f0: a nonzero controller/ECC-status check can still copy OOB
  bytes, then return -4.
- a01f924c..9254: the mapping constructor accepts -4 as a special
  branch into OOB parsing, rather than unconditionally rejecting it.
- a01f9268..9274: the special -4 branch has a partial physical-count
  comparison, but equality at the bound is not excluded.
- a01f92d8..92e2, a01f935c..9360: OOB word +0x26 is used to index
  LPT without a universal array-length comparison at those accesses.

The new host gate requires status **exactly zero**, an OOB index strictly
within the allocated table and valid bidirectional mapping. Unlike the Sony
constructor, it must reject -4 even if spare bytes were copied.

The reader's exact corrected-versus-uncorrectable ECC semantics are **not
proved**. Therefore, any reported nonzero ECC/controller status fails.
The collector-provided OOB state (Erased, Mapped, Bad) also requires a
separate authentic source and phase decoder; the validator does not claim
to have decoded every Sony phase 1/2/3 transition.

## Safety boundaries

1. The first fourteen blocks are an observed EXBL *search window*, not a
   complete proof of all protected boot/factory reservations.
2. Physical geometry and chip identity are caller-supplied; page/erase
   arithmetic is checked, but the NAND controller's true geometry is not.
3. A full scan interval must have a named owner (FREE, BAD, LPT or reserved)
   with unique IDs. FREE cannot overlap any other owner or enter the prefix.
4. Every FREE/BAD/LPT physical ID needs one clean OOB observation. FREE
   requires an all-0xffff four-word erased record; active LPT entries must
   agree with the raw OOB logical-index halfword.
5. Both captures must have the same boot/table epoch, raw OOB records and
   metadata. Self-reported epochs and a read-only declaration are not
   independently authenticated.
6. A structurally accepted result always returns
   nflash5_device_write_eligible = false and
   atomic_hardware_snapshot_proven = false.

The present API is intentionally an offline library seam. It does not add a
device collector, updater shell command or UI button. **Do not use a passing
synthetic or user-supplied snapshot to authorize physical NAND writes.**

## Tests

    cargo test -p pmca-core --test onenand
    cargo clippy -p pmca-core --all-targets -- -D warnings
    cargo fmt --all --check

Tests cover synthetically valid pairs; missing or duplicated blocks; a FREE
block inside the protected prefix; OOB logical index equal to block count
or 0xffff; -4, other nonzero and ECC statuses; unaccounted blocks;
non-erased FREE OOB; mismatched epochs; reported geometry errors and
in-progress transitions. No files from Sony firmware are required.

## Open questions before any physical acquisition or writer

- Obtain an independently authenticated, quiescent *read-only* physical
  snapshot including controller status for each OOB unit and a stable epoch.
- Prove the complete factory/boot reservation map and the persistent EXBL
  initial writer.
- Decode and test Sony remap phase 1/2/3 recovery and ECC/bad-block behavior
  after interrupted operations.
- Prove the physical page/spare/erase geometry and on-NAND ordering.
- Treat any eventual write path as a separate, explicitly reviewed project.
