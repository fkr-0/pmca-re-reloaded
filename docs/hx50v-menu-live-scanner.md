# HX50V menu memory scanner and guarded pointer exchange

This toolset is kept inside the PMCA-RE RELOADED workspace:

- pmca_core::hx50v_menu owns the verified 0x28-byte Sony item ABI and lossless record parser.
- pmca_core::hx50v_menu_scan owns bounded scans, maps parsing, item heuristics, pointer-word search, caching, and tree traversal. It has no syscalls and forbids unsafe code.
- pmca-hx50v-live is a separate target-side Linux helper. It attaches to the camera process with ptrace, reads through /proc/<pid>/mem in cached page blocks, and has one explicit compare-before-write pointer exchange command.

The host PMCA application cannot ptrace a process on the camera across USB. The target-side helper must execute on the camera itself. PMCA's existing PlatformShell can transfer files and expose an updater-payload shell in the modes that support it; it is not a remote ptrace transport and this change does not automatically install or launch the helper.

## ABI and scanning rules

The scanner uses the original CmnViewMenuItemStruct layout:

| Offset | Width | Field |
|---:|---:|---|
| +0x00 | 4 | child-array pointer |
| +0x04 | 1 | child count |
| +0x08 | 4 | item ID |
| +0x1d | 1 | Exec-Type |
| stride | 0x28 | complete record |

Two searches are provided:

- heuristic scan_items: aligned candidates need a plausible child pointer, count 1–80, plausible signed item ID, and a readable first child with plausible ID/count. This is still a heuristic candidate, not a proven reachable menu root.
- exact scan_word: searches aligned little-endian 32-bit values. A hit proves byte equality only; callers must validate the address and semantics independently.

walk_tree is stricter: use it only with an independently grounded root. It preserves every opaque byte in each record and rejects invalid pointers/counts, overflow, excessive depth/node count, repeated addresses, cycles and aliases.

The live helper scans readable mappings in 16 MiB bounded batches. A 4 KiB cache turns sequential four-byte probes into block reads from /proc/<pid>/mem rather than one ptrace syscall per word. Each individual scan keeps a 15-second deadline and 64-hit default ceiling; the reports include progress, unreadable reads and the next unscanned address. The helper attaches all observed target threads, checks the initial task state before attaching, re-enumerates until the thread list is stable, and detaches only tasks it attached. It does not send a process-wide SIGCONT.

## Build

The original scratchpad scanner ELF is ARM EABI soft-float. Build the helper as a 32-bit soft-float target, not as a host x86 executable. The selected target is ARMv5TE soft-float musl, which matches the ARM11 MPCore family used by the HX50V's CXD4132 SoC, and is independent of the camera's shared libc. The ARM11/ISA family identification is consistent with the OpenMemories hardware reference: https://openmemories.readthedocs.io/hardware.html.

    tools/build-hx50v-menu-live.sh

The build script installs the Rust target if needed and selects `ld.lld` directly. Do not let Cargo select the host `cc`: that tries to link ARM CRT objects as x86 and fails.

The produced binary is expected at:

    target/armv5te-unknown-linux-musleabi/release/hx50v-menu-live

The release binary was built successfully and checked with `file` and `readelf`: ELF32, ARM, EABI5, soft-float ABI, ARMv5TE attributes, statically linked with no dynamic section. SHA-256: `52777929d974ce44a8a0b375767b8ac3b3abac1caebc313d06865681dab4a478`. It has not been run on the camera. Confirm the target firmware's executable loader, ptrace policy and `/proc/<pid>/mem` access before deployment.

## Live commands

All commands run on the camera in the same process namespace as the target. Use the actual PID and a range obtained from that process's maps. For example:

    hx50v-menu-live scan-items 614 0x42fd2780 0x43032780
    hx50v-menu-live scan-word 614 0x42fd2780 0x43032780 0x40e90ecc
    hx50v-menu-live walk-tree 614 0x40e90ecc

walk-tree takes an independently verified root address, not an arbitrary pointer-search hit.

## Launch through PMCA on the host

The `pmca-console hx50v-menu-live` command transfers and starts the target helper through the existing PMCA updater flow and `PlatformShell`; there is no second USB transport implementation. It first checks that the selected binary is a regular file and an ELF32 little-endian ARM EABI5 soft-float executable. It then uses PMCA's existing updater prepare/guard checks, uploads the binary to `/tmp/pmca-hx50v-menu-live`, sets mode 0700 and starts the requested helper command over the existing root-shell tunnel. The remote helper's stdout/stderr is streamed back to the host terminal.

Build both parts:

    tools/build-hx50v-menu-live.sh
    cargo build --release -p pmca-cli

On a camera in its normal running mode, the command must be given `--flash` to permit PMCA's existing transition to updater mode and temporary updater-shell payload write. This does not flash an official Sony firmware image, but it does reboot the camera and inject the PMCA maintenance payload; it is still a deliberate camera modification and is never done by default:

    cargo run --release -p pmca-cli -- hx50v-menu-live --flash -- scan-items 614 0x42fd2780 0x43032780
    cargo run --release -p pmca-cli -- hx50v-menu-live --flash -- scan-word 614 0x42fd2780 0x43032780 0x40e90ecc

The PMCA model table identifies the HX50V alias as `DSC-HX50` on `CXD4132`, matching `updatershell/bodyfs/CXD4132.fdat`. When PMCA can detect the model in normal mode it selects this automatically. The FDAT key for CXD4132 must already be imported. If the camera is already in updater mode, normal-mode model detection is unavailable, so pass `--model DSC-HX50` (and ensure the same FDAT key is present) or supply a previously prepared `--fdat-file`.

When already in updater mode, `--flash` is not needed: `enter_updater_mode` reuses the current updater connection. Without `--flash`, a camera still in normal mode is refused before reboot/write. The PMCA CLI orchestrator runs on the host; only PTRACE and `/proc/<pid>/mem` access are performed by the uploaded ARM helper running locally on the camera. The helper remains at `/tmp/pmca-hx50v-menu-live` until reboot or removal.

The arguments after `--` are passed as individual shell-quoted words to the helper. Supported operations are `scan-items`, `scan-word`, `walk-tree`, `swap-pointer` and `replace-references`. Pointer modifications still require their own helper `--apply` flag; merely using PMCA's `--flash` only permits the updater transition and does not imply a pointer write.

## Guarded pointer exchange

The helper supports both a single aligned 32-bit pointer-slot exchange and a bounded batch replacement of exact pointer references:

    hx50v-menu-live swap-pointer 614 0xSLOT 0xEXPECTED_OLD 0xREPLACEMENT_ITEM
    hx50v-menu-live swap-pointer 614 0xSLOT 0xEXPECTED_OLD 0xREPLACEMENT_ITEM --apply

    hx50v-menu-live replace-references 614 0xSTART 0xEND 0xOLD_POINTER 0xNEW_ITEM
    hx50v-menu-live replace-references 614 0xSTART 0xEND 0xOLD_POINTER 0xNEW_ITEM --limit 16 --apply

The batch form searches writable mappings only, caps the number of matches at 64, checks all references before writing, and is a dry run unless `--apply` is supplied. Before each write it rechecks the old word. On a partial failure it attempts compare-guarded rollback in reverse order only while a slot still contains the replacement value, and reports each rollback outcome.

The first invocation is a dry run. The second is the only command that writes, and requires --apply. The helper:

1. attaches and stops all enumerated process threads;
2. requires the slot to be 4-byte aligned and in a writable mapping;
3. requires the replacement address to be aligned, plausible and readable for a full 0x28-byte record;
4. checks the replacement record's child count and, when nonzero, its child-array pointer;
5. reads the current slot and requires an exact match to EXPECTED_OLD;
6. issues one 32-bit PTRACE_POKEDATA at the aligned pointer slot;
7. reads the slot back and reports success only on exact equality.

If read-back itself fails, it attempts to restore the expected old word while all threads remain stopped, then reports both rollback and rollback-readback outcomes. If read-back finds a different value, it does not blindly overwrite that value. The process is resumed by detaching only the threads this helper stopped.

This is a guarded pointer exchange primitive, not an item-insertion implementation. It does not allocate replacement records, update a parent's child count, move arrays, register callbacks, or prove that the replacement record's ownership/lifetime is valid. Do not use it to swap a pointer until the slot's ownership, expected value, replacement record, and caller-visible rollback plan are independently understood. The operation is not part of automatic scanning and is never applied without the explicit flag.

## Current non-claims

- No live camera process has been attached or changed by this development run.
- Static 0x5bdc8 event callback output and 0x579cc action dispatch remain distinct from Item-ID and Exec-Type until the exact event-to-selection dataflow is proven.
- A heuristic record hit is not proof that it is the settings menu, is reachable, or is safe to replace.
- The ARMv5TE soft-float static build is qualified at the ELF level, but no on-camera ptrace run, process attach, scan, pointer exchange, or deployment has been performed.
- The helper does not open telnet/SSH, launch services, alter menu bytes or persist changes.

## Verification

From the workspace root:

    cargo fmt --all -- --check
    cargo test -p pmca-cli hx50v_menu_live
    cargo check -p pmca-cli
    cargo test -p pmca-core --test hx50v_menu_scan
    cargo check -p pmca-hx50v-live
    cargo clippy -p pmca-core --lib -- -D warnings
    cargo clippy -p pmca-hx50v-live --all-targets -- -D warnings

The tests use synthetic captured-memory fixtures only. They cover candidate detection, exact aligned word search, 4 KiB cache coalescing, maps parsing, pathnames with spaces, lossless record traversal, alias/cycle rejection, count bounds and exact-read failure behavior.
