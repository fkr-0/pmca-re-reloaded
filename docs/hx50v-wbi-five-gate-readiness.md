# HX50V WBI: five independent fail-closed gates in PMCA

This is an **offline evidence-integration contract**, not a camera or NAND
writer. PMCA parses model-specific OpenShutter read-only captures but is not
allowed to turn self-reported metadata into physical write authority.

## Evidence integrated on 2026-11-21

The Sony HX50V FW1.00 original binary reports in the sibling OpenShutter
repository `../docs/` establish the following boundaries:

| Gate reported by host inspectors | Current value | Evidence and unresolved obligation |
| --- | --- | --- |
| `sony_hook_qualified` | false | `HX50V-WBI-SONY-HOOKS-20261121.md` and `HX50V-FU-ORIGINAL-SONY-UTIMER-ADAPT-BCC84FED.md`: archived UTIMER producer/consumer and conditional callback-slot clear are pinned; genuine safe hook, all writers, ABI/locks and live worker identity are not proved. |
| `real_bounded_drain` | false | `HX50V-WBI-DRAIN-REVIEW-20261121.md`: portable handoff mask cannot authenticate the original zero ACK or resolve stale same-generation resume. Original Sony receive may wait indefinitely. |
| `atomic_mapping_epoch` | false | `HX50V-WBI-MAPPING-EPOCH-20261121.md` and `HX50V-FU-ORIGINAL-GETTER-WRITER-COMMON-B0A1D7D5.md`: getter and block writer outer locks differ, a common inner exclusion is not yet proved. Earlier LPT[33] and [49] remapped; equal tables do not exclude ABA or OOB/ECC changes. |
| `durable_restore` | false | `HX50V-WBI-RECOVERY-DURABILITY-20261121.md`, `HX50V-FU-ORIGINAL-ONENAND-DURABILITY-7B456BCE.md`, `HX50V-FU-MENO-COMPLETION-BB173A00.md`: OneNAND IRQ and queue completion reach transaction status; zero is not nonvolatile persistence or ECC verification. Original updater fsync and release do not establish media barrier/error propagation; OOB remap phases may tear. |
| `independent_cold_rescue` | false | `HX50V-FU-ORIGINAL-COLD-RESCUE-INDEP-235ED39F.md` and `HX50V-FU-IMMUTABLE-RESET-8D325A09.md`: logical SDM1/3/5 file identities are known; immutable first-stage reset selector and bypass of damaged SDM5 are not authenticated. |

`wbi_write_eligible` is **always false**, independently of any one
apparently clean read. Every existing raw capture output also retains
`nflash5_device_write_eligible=false` and
`atomic_hardware_snapshot_proven=false`.

### Source identity and address-domain caution

Original main `unidrv1.ko` SHA-256:
`8a25c5045e6b08e4abf8739324612d72f7d9a0944317f40138d9642fb7bede69`.
Original updater `unidrv1.ko` SHA-256:
`39df5124f007c0f2e5d2573d4f540d2232dc0f089e5d09a2bc982d4039e1040e`.
These ELF files have different layouts; `.text+offset` is not a runtime VA.
Sony firmware `c3c6e914` flag and `c3c6e918` callback slot are archived
firmware address-domain references, not automatically verified current mappings.

The physical MENO ISR completion linkage is supported in the main module:
`meno_submit .text+0x165c`, IRQ callback `__meno_intr .text+0x0c8c`,
completion body `.text+0x0974`, and wait `meno_wait_trans .text+0x0e6c`.
Neither `meno_wait_trans == 0` nor return `fsync == 0` identifies a durable
program/erase, ECC correction, or atomic mapping update. The controller's
chip/page/spare translation and valid remap epoch remain UNKNOWN.

### Accepted host data and refused promotions

- OpenShutter raw `OSHMSN2`/ `OSHMSN3` frames: v3 carries a *separate*
  32-bit logical LPT count, preserves physical-sized table buffers and demands
  canary padding. `hx50v_capture_v2_inspect` returns nonzero on a bad or
  incomplete capture. A clean frame is only an observation.
- Normalized JSON `hx50v.raw-metadata-capture.v1`/ `.v2`: v2 exposes
  `geometry.logical_blocks` without padding it to physical count. Unknown
  chip, epoch, ECC, factory-reserved IDs and MENO/Loader2 OOB equivalence
  remain null/false. `hx50v_metadata_inspect` is read-only.
- Host tests use *synthetic* buffers and adversarial mutations. They never
  read a camera, execute Sony firmware or authorize a WBI write.
- Existing HX50V EXBL `main+0x14` scan floor 1 is accepted as format syntax,
  but physical IDs below 14 remain conservatively excluded from unverified
  FREE/LPT ownership. This is policy, not proven ROM geometry.

## Verification

    cargo test --offline -p pmca-core --bin hx50v_capture_v2_inspect --bin hx50v_metadata_inspect
    cargo test --offline -p pmca-core --test hx50v_capture_v3_regression
    cargo test --offline -p pmca-core --test hx50v_raw_cli_regression
    cargo test --offline -p pmca-core --test onenand
    cargo fmt --all --check
    cargo clippy --offline -p pmca-core --all-targets -- -D warnings

No raw capture fixture or test can set any of the six WBI gates true.
The next safety qualification needs original-version hook/drain witness,
a common physical mapping epoch, a proven hardware durability fence and
independent reset rescue, each with separate authorization for live tests.
Do not add a device-writer API or firmware deployment as a side effect
of this host-side integration.
