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

case "${PRELINK_OS:-$(uname -s)}" in
  Darwin)
    # Through the compiler driver: a bare `ld -r` needs -platform_version.
    cc -r -nostdlib -Wl,-exported_symbols_list,"$tmp/syms" \
      -Wl,-all_load "$in" -o "$tmp/tls.o"
    ;;
  MINGW*|MSYS*|CYGWIN*)
    # Rust std imports some functions by raw-dylib stub (ProcessPrng from
    # bcryptprimitives.dll): archive members of .idata sections, a head, one
    # per function and a tail, that the final link must lay out in that
    # order. Folded into one object they lose it, and the function drops
    # out of its DLL's import table (its slot is never patched; the first
    # call crashes). So those members stay as they are, beside the
    # pre-linked rest, which keeps its references to them.
    mkdir "$tmp/imports"
    "${OBJDUMP:-objdump}" -h "$in" | awk '
      / file format / { m = $1; sub(/:$/, "", m) }
      $2 ~ /^\.idata\$/ && !seen[m]++ { print m }' > "$tmp/stubs"
    echo "prelink: $(wc -l < "$tmp/stubs" | tr -d ' ') raw-dylib import members kept apart"
    cp "$in" "$tmp/rest.a"
    while IFS= read -r m; do
      (cd "$tmp/imports" && "${AR:-ar}" x "$tmp/rest.a" "$m")
      "${AR:-ar}" d "$tmp/rest.a" "$m"
    done < "$tmp/stubs"
    "${LD:-ld}" -r --whole-archive "$tmp/rest.a" -o "$tmp/all.o"
    "${OBJCOPY:-objcopy}" --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/tls.o"
    ;;
  *)
    ld -r --whole-archive "$in" -o "$tmp/all.o"
    objcopy --keep-global-symbols="$tmp/syms" "$tmp/all.o" "$tmp/tls.o"
    ;;
esac

rm -f "$out"
"${AR:-ar}" rcs "$out" "$tmp/tls.o"
if [ -s "$tmp/stubs" ]; then
  while IFS= read -r m; do "${AR:-ar}" q "$out" "$tmp/imports/$m"; done < "$tmp/stubs"
  "${AR:-ar}" s "$out"
fi
echo "prelink: $out ($(wc -l < "$tmp/syms" | tr -d ' ') coil_tls_* symbols)"
