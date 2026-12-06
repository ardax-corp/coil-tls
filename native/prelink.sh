#!/bin/sh
# Turn cargo's staticlib (target/release/libtls.a) into native/libtls.a, a
# static library a coil AOT executable can link with `--link-static tls=...`.
#
# cargo's staticlib carries its own copy of Rust std. coil's runtime
# (libcoil_rt.a) carries another, so linking both as they are fails on
# duplicate symbols (rust_eh_personality, __rust_alloc, ...). Here the whole
# archive is pre-linked into one relocatable object and every global symbol
# but the `coil_tls_*` C API is made local: std inside it no longer clashes
# with anything, and its undefined references (libc, libgcc) stay for the
# final link to resolve.
#
# Usage: sh prelink.sh [IN.a] [OUT.a]   (run from native/)
set -eu

in="${1:-target/release/libtls.a}"
out="${2:-libtls.a}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

[ -f "$in" ] || { echo "prelink: $in not found (cargo build --release first)" >&2; exit 1; }

# The C API: every defined `coil_tls_*` symbol of the archive (Mach-O
# prefixes C symbols with `_`).
nm -g "$in" 2>/dev/null \
  | awk '$2 == "T" && $3 ~ /^_?coil_tls_/ { print $3 }' | sort -u > "$tmp/syms"
[ -s "$tmp/syms" ] || { echo "prelink: no coil_tls_* symbols in $in" >&2; exit 1; }

case "$(uname -s)" in
  Darwin)
    # Through the compiler driver: a bare `ld -r` needs -platform_version.
    cc -r -nostdlib -Wl,-exported_symbols_list,"$tmp/syms" \
      -Wl,-all_load "$in" -o "$tmp/tls.o"
    ;;
  *)
    ld -r --whole-archive "$in" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/tls.o"
    ;;
esac

rm -f "$out"
ar rcs "$out" "$tmp/tls.o"
echo "prelink: $out ($(wc -l < "$tmp/syms" | tr -d ' ') coil_tls_* symbols)"
