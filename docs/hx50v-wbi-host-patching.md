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

The tests cover multi-record literal encoding, same-length section replacement, byte-flip output, header/descriptor consistency, optional data checksum behavior, and rejection of bad lengths, masks and indices. All tests are host-only synthetic fixtures; they do not qualify the camera's immutable consumer.
