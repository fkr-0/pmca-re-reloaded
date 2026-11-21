# HX50V WBI: five independent fail-closed gates in PMCA

This is an **offline evidence-integration contract**, not a camera or NAND
writer. PMCA parses model-specific OpenShutter read-only captures but is not
allowed to turn self-reported metadata into physical write authority.

## Evidence integrated on 2026-11-21

The seven-lane consolidated OpenShutter checkpoint is
`docs/HX50V-WBI-SEVEN-LANE-INTEGRATION-20261121.md` in the parent
OpenShutter repository.
It indexes the original Sony ticket, updater-only boundary, NAND cutpoint
recovery, atomic mapping epoch, protected ID8, independent cold rescue and
physical flush return reports. Two synthetic host oracles (NAND recovery and
atomic epoch) have independently reproduced counterexamples and must not be
treated as verified until their separate correction is accepted. The
conservative physical floor 14 is **host policy**, not a Sony EXBL floor.
`stop_resume_fence_proven=false` and
`physical_bootstrap_exclusion_verified=false` are additional explicit gates;
they do not replace the existing `real_bounded_drain=false` invariant.

The Sony HX50V FW1.00 original binary reports in the sibling OpenShutter
repository `../docs/` establish the following boundaries:

| Gate reported by host inspectors | Current value | Evidence and unresolved obligation |
| --- | --- | --- |
| `sony_hook_qualified` | false | `HX50V-WBI-SONY-HOOKS-20261121.md` and `HX50V-FU-ORIGINAL-SONY-UTIMER-ADAPT-BCC84FED.md`: archived UTIMER producer/consumer and conditional callback-slot clear are pinned; genuine safe hook, all writers, ABI/locks and live worker identity are not proved. |
| `real_bounded_drain` | false | Historical portable stale same-generation resume was repaired in host-only OpenShutter commit `4ed897333282179f301ad66e03887d766d3ebe42` (`HX50V-WBI-TICKETED-CORE-REVIEW-20261121.md`), but Sony's zero ACK cannot authenticate a ticket, physical park or bounded receive. The original adapter remains unqualified. |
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

### Round-2 evidence ledger (host-only, 2026-11-21)

These source reports are in the **parent OpenShutter `../docs/`**; PMCA is a
separate Git repository. Original-byte evidence must not be treated as live
Sony adapter or physical NAND qualification.

| Gate | Source and evidence grade | Reproduced limit / missing proof |
| --- | --- | --- |
| Stop/resume | `HX50V-WBI-GATE-02-DRAIN-RESUME-20261121.md` — **historical compiled portable-C counterexample**; `HX50V-WBI-TICKETED-CORE-REVIEW-20261121.md` — **host-core repair** | Old stale resume reopened `UT_RUNNING`; the new C coordinator now rejects the old ticket after late park. Seven host tests, including a compiled negative witness, passed independently. None verifies native Sony ACK provenance or real drain. |
| Sony native receipt | `HX50V-TRACE2-QUEUE-CANCEL-20261121.md`, `HX50V-WBI-M2-ADAPTER-CONTRACT-20261121.md` — **MAIN original bytes/relocations** | Four-byte zero ACK on queue `0x009101ba` carries no worker/generation/command identity; count-only stop, resume queue `0x009101b6`, unbounded `osal_rcv_msg_tmo(-1)`. Three actual worker-to-queue bindings, drain, cancellation and safe receipt fencing UNKNOWN. |
| Callback slot | `HX50V-TRACE2-CALLBACK-ALIASES-20261121.md` — **bounded original alias witness** | Setter `c3526a28` aliases `c3c6e918`; LIRO memcpy overlaps it, archived source `c3a60cc0` contains zero. Complete writers, common lock/barrier, callback/sync/free retirement and restore UNKNOWN. Historic zero callback argument is not setter-write proof. |
| Atomic mapping | `HX50V-TRACE2-MMS-INNER-LOCK-20261121.md` — **original MAIN/updater ELF** | Different request/ioctl outer locks; no direct getter-local lock; FREE/BAD append separately stores element and count. Indirect exclusion not disproved, but no single LPT/FREE/BAD epoch proved. Duplicate snapshots do not eliminate ABA/OOB/ECC risk. |
| Controller/ECC | `HX50V-TRACE2-CONTROLLER-STATUS-20261121.md` — **original-byte mask oracle** | Status `+0x88` `0x8888→0x0404`, `0x2222→0x0804`; `+0x20` `0x5555→0x0008` are *software folds*, NOT verified corrected/uncorrectable ECC or program/erase meanings. IRQ completion is not persistence. |
| EXBL/physical | `HX50V-TRACE2-EXBL-INTEGRITY-20261121.md`, `HX50V-FU-BOOTSTRAP-PHYSICAL-CE698A5F-20261121.md` — **Loader2/updater bytes** | EXBL `+0x14` floor lacks proven positive bound; remap can append old FREE ID without renewed floor; OOB `+0x26` LPT index lacks local limit. Updater fallback scans 0..13, not full physical ownership. ID 8, ROM EXBL writer, chip/page/spare, OOB phase and same-boot epoch UNKNOWN. Floor 14 is only a conservative policy. |
| Durable restore | `HX50V-WBI-GATE-04-DURABILITY-20261121.md` — **updater/kernel chain and synthetic nine-case design matrix** | `write/fsync` can acknowledge buffered writeback; `mms_sync` forces zero, close discards `sync_blockdev` error and BLKFLSBUF masks errors. No return-checked physical fence for data/LPT/FREE/BAD/OOB/EXBL, nor independent cold rescue. Nine tests do NOT qualify physical NAND. |

MAIN `unidrv1.ko` SHA256
`8a25c5045e6b08e4abf8739324612d72f7d9a0944317f40138d9642fb7bede69`
and updater `unidrv1.ko` SHA256
`39df5124f007c0f2e5d2573d4f540d2232dc0f089e5d09a2bc982d4039e1040e`
are distinct ARM ET_REL `.text+offset` address domains, not loaded VAs;
Loader2 Thumb base `0xa01f0000`, av-cam image base `0xc3441000`, LIRO
relocations and MENO register addresses also require separation.

**Fail-closed invariant:** `sony_hook_qualified=false`,
`real_bounded_drain=false`, `atomic_mapping_epoch=false`,
`durable_restore=false`, `independent_cold_rescue=false`,
`wbi_write_eligible=false`. No clean Rust decode or duplicate snapshot
promotes write readiness. The ticketed portable-C core at OpenShutter
`4ed897333282179f301ad66e03887d766d3ebe42` was inspected and its seven
host regressions rerun independently; it fixes the host stale-receipt bug but
**does not** promote Sony `real_bounded_drain` or write eligibility.

### Follow-up source integration (2026-11-21)

- `HX50V-WBI-SONY-WORKER-RECEIPTS-20261121.md` (OpenShutter commit
  `639f448f1e1204ad01eccc68249e24521d0214d0`) verifies ten original MAIN
  ARM instruction words and seventeen relocations, including local
  `osal_create_waitable_thread` at `.text+0x11d78`. Three distinct live
  worker/event-queue bindings remain UNKNOWN; original four-byte zero ACKs
  still have no command nonce or finite cancellation fence. Five host
  mutation tests passed. Original `__default_cb` releases the OSAL lock
  around the user callback, so wrapper-lock presence is not a callback
  lifetime barrier.
- `HX50V-WBI-NAND-COMMIT-ORDER-20261121.md` (same OpenShutter commit)
  distinguishes original updater OOB remap phases 1/2/3 and return paths
  from a hypothetical durability model. A non-`0xffff` torn phase marker,
  failure to check a media fence, and incomplete LPT/FREE/BAD/EXBL ownership
  remain write-blocking. The four new NAND host tests passed; the model's
  synthetic positive fixture **never** qualifies original Sony persistence.
- Host-only verification after integration: 7 ticketed-core, 5 Sony receipt
  and 4 NAND model unit tests passed; `cargo test --offline -p pmca-core`,
  `cargo fmt --all --check` and `cargo clippy --offline -p pmca-core
  --all-targets -- -D warnings` succeeded. These are not camera tests.

### Reproduction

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
