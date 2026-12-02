# HX50V WBI host-only byte-patching research

## Verdict

A first host-only, same-size section replacement and byte-flip API now exists in pmca_core::wbi. It rebuilds a WBI1 candidate using the WBI LZ77 token grammar already recognized by PMCA-RE and the historical fwtool decoder.

This is a parser-compatible host candidate, not Sony CMPR hardware byte parity and not bootloader/EXBL acceptance. It does not write or activate an image.

## Original Sony writer and compressor findings

The recovered Sony source set was independently re-hashed during this investigation:

| Source | SHA-256 |
|---|---|
| arch/arm/common/warm.c | f96478c5769d0617756c3eae4966b474965898b5b1cd92745cf894b78921bccf |
| arch/arm/common/wbi_cmpr.c | 5503044a9e178ebd0bd86da5e201c826cdea4f4daa672eac82bdc3e4e1da55d1 |
| arch/arm/include/asm/mach/warmboot.h | 101c45961f30b70e265704d5a3787052a97448a8d73acf5f92f3af7e73b52a8f |
| arch/arm/mach-cxd4132/cmpr.c | d60955c7a15edfa768068aa9df5ce1df4bd81c2877ed4686a39bf1d57b266ad0 |

The writer:

1. Creates an invalid invl header.
2. Emits each section's stored byte stream, sector-aligning at section boundaries.
3. Emits the section table after all data streams.
4. Flushes, then rewrites the header magic as WBI1.

For each descriptor it sets flag=0, stores physical address, compressed length (rlen), original length (olen), virtual address, source checksum and metadata XOR. The metadata XOR is seeded with 0x0f0f0f0f and covers the first seven 32-bit descriptor words.

### Key clarification: CMPR is a separate hardware provider

wbi_send_sections() invokes wbi_default_compressor->deflate() through a registered provider. The CXD4132 implementation arch/arm/mach-cxd4132/cmpr.c loads separate firmware binaries from runtime cmpr.path / cmpr.path2 parameters, and uses dedicated CMPR hardware. Its output staging format is LZPT (TPZL in little-endian bytes); wbi_cmpr.c walks the resulting TOC and copies the referenced compressed chunks into the final WBI stream. The LZPT envelope is not itself copied into the final WBI.

No same-epoch HX50V bootargs, successful provider-registration receipt, loaded CMPR firmware binary or path-to-bytes provenance has been independently authenticated. Therefore the active HX50V compressor firmware identity and exact hardware output remain UNKNOWN. The standalone host WBI generator's uncompressed flags=4 prototype is not an equivalent of the saved original compressed flags=9 image.

## Host token writer

encode_literal_section() uses the well-established WBI token 0x0f:

- one-byte type 0x0f
- one reserved zero byte
- little-endian 16-bit literal size
- literal payload
- repeated records for data larger than 65,535 bytes

The current PMCA-RE decoder and historical fwtool parser both recognize this token form. Each encoded section is sector-padded; the updated rlen includes that padding.

replace_section_contents():

- accepts only a WBI image with both WBI_COMPRESS and WBI_LZ77_COMPRESS set;
- requires the replacement decoded section to have exactly the original expanded length;
- preserves every unchanged compressed section stream and its full 32-byte descriptor verbatim;
- replaces one section with literal tokens and sector padding;
- recalculates that section's rlen and metadata XOR;
- recalculates source-data XOR only when WBI_CKSUM is enabled (otherwise preserves the original checksum field, matching Sony's conditional source-checksum path);
- updates the header stored-data byte count and aligns the table/end;
- reparses the candidate and verifies the replaced section decodes byte-for-byte to the requested data.

flip_section_byte() is a convenience wrapper for a one-byte XOR mutation. This creates a reproducible host candidate for subsequent diffs and falsification. It is deliberately same-length: section address, virtual mapping, resume vector, kernel identity and total expanded size are unchanged.

## Important limitations

### Standalone PMCA-RE CLI integration (host only)

The canonical OpenShutter checkout exposes the core operations through the
normal pmca-console front-end. Both entry points are available without USB
or a camera connection:

    pmca-console wbi resume-map original.wbi1
    pmca-console wbi patch-byte original.wbi1 \
      --expect-sha256 ORIGINAL_COMPLETE_SHA256 \
      --section-index 4 --decoded-offset 0 --xor-mask 1 \
      --out detached-candidate.wbi1
    pmca-console wbi verify-byte original.wbi1 detached-candidate.wbi1 \
      --expect-baseline-sha256 ORIGINAL_COMPLETE_SHA256 \
      --expect-candidate-sha256 CANDIDATE_COMPLETE_SHA256 \
      --section-index 4 --decoded-offset 0 --xor-mask 1

The resume-map command prints a JSON receipt containing the WBI header's
physical resume vector, the unique saved section index, its expanded-data
offset and corresponding virtual address. It rejects absent, overlapping
or wrapping mappings. loader2ExecutionProven is always false.

Patch-byte requires the exact full-file SHA-256 of the chosen baseline.
The section index is zero-based; the byte offset refers to the decoded
section, never the compressed byte stream. The XOR mask is decimal and must
be nonzero. The command refuses an existing output path and writes a new
host file only after the candidate reparses successfully, all source and
candidate descriptor checks pass, the saved resume mapping is unchanged,
and an independent section digest diff finds exactly one changed section.
It then fsyncs and reads back the output. On Unix the new host candidate is
created with owner-only mode 0600 to protect saved RAM contents.
Its JSON receipt records input
and output SHA-256, old/new bytes, preserved resume vector,
hostOnly=true and wbiWriteEligible=false.

Verify-byte is separate from the candidate construction API and only reads
both host files. It demands complete baseline and candidate SHA-256 pins;
checks the immutable header fields and original prefix, metadata checksums,
and unique resume address correspondence; confirms every other packed
section stream and descriptor is unchanged; and checks **every decoded byte**
of the target section so that exactly the declared XOR delta survives.
It also refuses nonzero padding or extra bytes after the sector-rounded
section table, then compares decoded section digests across both images.
Its JSON receipt always marks bootConsumerAcceptanceProven=false and
wbiWriteEligible=false. This is a host parser consistency check, **not**
verification by Sony's immutable Loader2, a Sony CMPR recompression test,
or an authorization to install the image.

The detached candidate contains the camera's saved process memory and may
contain private material. Keep it out of Git, remote services and logs.
This command cannot create an executable cold-boot hook on the camera:
Sony CMPR output parity, immutable Loader2 acceptance, persistent writer
durability and independent cold recovery are separate unresolved gates.

### Archived HX50V readback smoke (2026-11-25)

An independently SHA-256-verified original 40-MiB stored part5 readback was
used strictly as a local host file. Its full SHA-256 remained
93a2c4b92452d91aa6944cdc72bb54b899a3b299052db48270551a84e13f4a49.
The new resume-map CLI found exactly one correspondence:

- Physical resume vector: 0x800496e0
- Section index: 0; expanded-data offset: 0x416e0
- Virtual correspondence: 0xc00496e0
- Immutable Loader2 execution proven: false

The offline patch-byte CLI then flipped decoded byte zero of section index 4
with XOR mask 1 in a new private host file. The candidate was 25,492,992
bytes with SHA-256
a868b3694480452ba36e61c3e63d7b049c1c5c3ef60924544ab8657eef9414fc.
An independent CLI diff found exactly one modified section, physical address
0x803f3000, with the same expanded size (8,192 bytes). The header changes
only because the compressed stored extent was rebuilt. The candidate was
retained outside Git under the owner's local OpenShutter state directory,
with Unix mode 0600; it was **not** installed, flashed or executed.

Reproduce the stricter read-only byte check with the actual saved SHA-256 pins:

    pmca-console wbi verify-byte \
      /home/user/.local/state/openshutter/wbi-saved-readbacks-20261117/stored-original-read1-20261113.wbi1 \
      /home/user/.local/state/openshutter/hx50v-wbi-host-patch-20261125.wbi1 \
      --expect-baseline-sha256 93a2c4b92452d91aa6944cdc72bb54b899a3b299052db48270551a84e13f4a49 \
      --expect-candidate-sha256 a868b3694480452ba36e61c3e63d7b049c1c5c3ef60924544ab8657eef9414fc \
      --section-index 4 --decoded-offset 0 --xor-mask 1

The stricter verifier passed on the actual archived baseline and detached
candidate on 2026-11-25: all 165 sections retained their physical/virtual
mappings, 164 unrelated sections retained identical decoded hashes **and**
byte-identical packed streams, and the 8,192-byte section at 0x803f3000
changed only at decoded offset 0 (0x00 -> 0x01). The saved resume vector
stayed 0x800496e0. Its receipt explicitly keeps both bootConsumerAcceptanceProven
and wbiWriteEligible false.

- Literal tokens are a legal decoder path in the known software format, but the immutable HX50V boot/EXBL consumer has not been independently disassembled to prove it accepts these records.
- It is not the hardware CMPR provider's compressed stream; resulting rlen may be larger, and real partition capacity remains a separate gate.
- The WBI parser checks structural bounds and output lengths; it does not validate cold restore, CPU/MMU/cache state, physical PFN provenance, RAM quiescence, or loader acceptance.
- The 40-MiB saved readback (93a2c4b92452d91aa6944cdc72bb54b899a3b299052db48270551a84e13f4a49) is a storage-partition readback containing a WBI structure, not a coherent fresh RAM snapshot or authenticated bootable replacement.
- No hardware, camera, USB, NAND, flash, restore or firmware execution was involved.

## Verification

Run from the pmca-re-reloaded root:

    cargo fmt --all -- --check
    cargo clippy -p pmca-core --all-targets -- -D warnings
    cargo test -p pmca-core
    cargo test --offline -p pmca-app host_patch_tests
    cargo test --offline -p pmca-cli offline_wbi_patch_requires_hash_and_new_output_path
    cargo test --offline -p pmca-cli offline_wbi_verify_requires_both_hash_pins

The tests cover multi-record literal encoding, same-length section replacement, byte-flip output, header/descriptor consistency, optional data checksum behavior, and rejection of bad lengths, masks and indices. All tests are host-only synthetic fixtures; they do not qualify the camera's immutable consumer.
