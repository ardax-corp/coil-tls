#!/bin/sh
# windows-gnu: link a program against libtls.a and check that every function
# the library imports from a DLL by raw-dylib stub (Rust std's ProcessPrng
# from bcryptprimitives.dll) is in the executable's import table. A missing
# one leaves its IAT slot unpatched: the first call jumps to the slot's
# hint/name RVA and crashes.
#
# Usage: sh check_imports.sh [libtls.a]   (run from native/; uses cc, objdump)
set -eu

lib="${1:-libtls.a}"
cc="${CC:-cc}"
objdump="${OBJDUMP:-objdump}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

printf 'extern int coil_tls_client_enable(void);\nint main(void) { return (int)(long long)&coil_tls_client_enable; }\n' > "$tmp/m.c"
"$cc" "$tmp/m.c" "$lib" -o "$tmp/m.exe" \
  -lbcrypt -lws2_32 -lntdll -luserenv -lkernel32 -lsynchronization -ladvapi32
"$objdump" -p "$tmp/m.exe" > "$tmp/p"

# Each DLL's block of the import table: "DLL Name: X" and its member lines.
awk '/DLL Name:/ { dll = $3 } dll != "" && /^\t[0-9a-f]+[ \t]/ { print dll, $NF }' "$tmp/p" > "$tmp/imports"
if ! grep -q '^bcryptprimitives.dll ProcessPrng$' "$tmp/imports"; then
  echo "check_imports: ProcessPrng is not imported from bcryptprimitives.dll:" >&2
  grep -A3 'DLL Name: bcryptprimitives' "$tmp/p" >&2 || true
  echo "check_imports: members of $lib:" >&2
  "${AR:-ar}" t "$lib" >&2
  "${NM:-nm}" "$lib" 2>/dev/null | grep -i 'prng\|_head_\|_iname' >&2 || true
  exit 1
fi
echo "check_imports: ok ($(wc -l < "$tmp/imports" | tr -d ' ') imported functions)"
