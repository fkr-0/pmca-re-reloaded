#!/bin/sh
set -eu

TARGET="armv5te-unknown-linux-musleabi"
BIN="target/$TARGET/release/hx50v-menu-live"

if ! rustup target list --installed | grep -qx "$TARGET"; then
    rustup target add "$TARGET"
fi

# Use LLVM's linker directly; a host cc will try to link the ARM CRT as x86.
CARGO_TARGET_ARMV5TE_UNKNOWN_LINUX_MUSLEABI_LINKER="${CARGO_TARGET_ARMV5TE_UNKNOWN_LINUX_MUSLEABI_LINKER:-ld.lld}" \
    cargo build --release --target "$TARGET" -p pmca-hx50v-live

test -x "$BIN"
file "$BIN"
readelf -h "$BIN" | grep -E 'Class:|Machine:|Flags:'
readelf -d "$BIN" 2>&1 | grep -q 'There is no dynamic section' || {
    echo "expected a statically linked helper without a dynamic section" >&2
    exit 1
}
sha256sum "$BIN"
