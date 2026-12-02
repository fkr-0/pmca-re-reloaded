# PMCA-RE repository reconciliation (2026-11-25)

## Canonical development tree

- **Canonical HX50V/WBI development:** `/home/user/code/openshutter/pmca-re-reloaded`.
- **Separate older checkout:** `/home/user/code/pmca-re-reloaded`.
- These are separate Git repositories with a shared ancestor (`abe9b85`), not two paths to one working tree. The standalone checkout is shallow and has unrelated uncommitted owner edits. Neither repository was deleted, reset, rebased or pushed during this reconciliation.

## Committed feature equivalence

| Capability | Standalone history | Already in canonical OpenShutter fork |
| --- | --- | --- |
| Offline WBI inspect/diff/unpack | `69fa563`, `d2290a3` on `feat/wbi1-inspector` | `d27f0df` and later page-boundary, checksum/flag and host-only literal patch corrections through `901bbe1` |
| Double-read verified partition export | `d027a99`, `33d0e20` on `feat/verified-partition-export` | `d5b30fa`, `a09dc8e` plus `b7b5fb5` for portability and diagnostics |

The canonical fork already contains the committed feature implementations. A blind Git merge or file overwrite would duplicate features and could regress the newer code. No merge commit was needed or made.

## Outstanding *uncommitted* divergence

The separate standalone checkout has owner changes in `crates/pmca-app/src/service.rs`, `crates/pmca-app/src/service_verified.rs` and `docs/verified-partition-export.md`. These make the expected size optional for `pull-verified`. Two identical short reads then suffice without an independent partition-size bound. The code retains its 128-MiB maximum and optional reference SHA-256, but for WBI/SDM partition acquisition a known exact size is an important admission check. **Do not silently port this optional-size change** into the canonical strict partition-read path; evaluate a separately named general-file mode if desired. Preserve these user edits in their existing checkout until the owner chooses.

The canonical branch itself also contains unrelated dirty menu/live-scanner work. These files were preserved untouched.

## Host-only resume mapping follow-up

`pmca_core::wbi::locate_resume_section` maps a WBI header's physical resume vector to one decoded section and virtual-address correspondence. It rejects a missing mapping, an overlapping mapping, a physical range that wraps ARM32 and a virtual translation that wraps ARM32. The optional archived HX50V 40-MiB readback confirms `resume_vector=0x800496e0`, section index `0`, decoded offset `0x416e0`, virtual correspondence `0xc00496e0`. The parser never contacts the camera.

**This address correspondence is not a verified execution edge.** Loader2's WBI1/invl comparisons and saved-header copy are source-backed, but the immutable reset predecessor, terminal control transfer, CPU/MMU/cache state, storage durability and independent cold recovery remain unqualified. `wbi_write_eligible=false`; do not flash, restore, run a patched WBI or claim a cold-boot hook has executed on this evidence.

## Reproduce without hardware writes

Run in the canonical repo:

    cargo fmt --all -- --check
    cargo test --offline -p pmca-core wbi
    cargo clippy --offline -p pmca-core --all-targets -- -D warnings

Optional private fixture, only if already held locally:

    HX50V_WBI_HOST_FIXTURE=/path/to/archived-readback.wbi1 cargo test --offline -p pmca-core --test wbi_external_fixture -- --ignored

The fixture contains saved device RAM: do not commit it or decoded sections.
