#!/bin/sh
# Reviewer check for recipes/files/epiphyte-file-1.md.
# Users do not need this file. It checks the frozen Salted__ ciphertext
# with OpenSSL, and a second encrypt/decrypt with a random salt.
#
# Windows PowerShell is not executed here. A pass does not replace the
# Windows CI job, which runs verify/windows.ps1 under Windows PowerShell
# 5.1 and PowerShell 7.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
recipe=$root/recipes/files/epiphyte-file-1.md

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'missing %s\n' "$1" >&2
    exit 1
  }
}
need openssl
need python3
need od
need cmp

vec='53616c7465645f5f01020380ff7f0010a4a6fbaa4cfd5fb4f2396fd41b0df7bd6b434a4f44215e8d01e97dad390848ea'
pass='test-passphrase-not-real'
salt='01020380ff7f0010'

grep -F -q "$vec" "$recipe" || {
  printf 'recipe is missing the fixed-salt ciphertext\n' >&2
  exit 1
}
grep -F -q '[Array]::Copy' "$recipe" || {
  printf 'recipe is missing Array::Copy\n' >&2
  exit 1
}
grep -F -q '[IO.File]::Create' "$recipe" || {
  printf 'recipe is missing File.Create\n' >&2
  exit 1
}
if grep -F -q '$header + $salt + $cipher' "$recipe"; then
  printf 'recipe still concatenates byte arrays with +\n' >&2
  exit 1
fi
if grep -F -q '$dk[0..31]' "$recipe"; then
  printf 'recipe still slices the derived key with ..\n' >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

printf 'hello epiphyte file/1\n' > "$tmp/plain.txt"
printf '%s' "$pass" > "$tmp/pass.txt"

# openssl enc -S uses the salt and does not write Salted__. Prepend it.
openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
  -S "$salt" -pass file:"$tmp/pass.txt" \
  -in "$tmp/plain.txt" -out "$tmp/body.enc"

python3 - "$tmp/body.enc" "$tmp/vec.enc" "$vec" << 'PY'
import pathlib, sys
body, out, vec = sys.argv[1:]
raw = pathlib.Path(body).read_bytes()
if raw[:8] == b"Salted__":
    raise SystemExit("openssl -S wrote a Salted__ header; expected ciphertext only")
full = bytes.fromhex(vec)
if full[16:] != raw:
    raise SystemExit("ciphertext does not match the frozen vector")
pathlib.Path(out).write_bytes(full)
PY

# Same decrypt flags as the recipe. No -saltlen, no -S, no -a.
printf '%s' "$pass" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
  -pass stdin -in "$tmp/vec.enc" -out "$tmp/out.txt"
cmp "$tmp/plain.txt" "$tmp/out.txt"

# A normal encrypt (random salt) still writes Salted__ and round-trips.
printf '%s' "$pass" | openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 -salt \
  -pass stdin -in "$tmp/plain.txt" -out "$tmp/rnd.enc"
hdr=$(od -An -tx1 -N 8 "$tmp/rnd.enc" | tr -d ' \n')
[ "$hdr" = "53616c7465645f5f" ] || {
  printf 'random-salt file magic is %s\n' "$hdr" >&2
  exit 1
}
printf '%s' "$pass" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
  -pass stdin -in "$tmp/rnd.enc" -out "$tmp/rnd.out"
cmp "$tmp/plain.txt" "$tmp/rnd.out"

# A UTF-8 BOM in front of a valid file is bad magic number, not bad decrypt.
python3 -c 'import pathlib,sys; p=pathlib.Path(sys.argv[1]); p.write_bytes(b"\xef\xbb\xbf"+p.read_bytes())' "$tmp/rnd.enc"
set +e
err=$(printf '%s' "$pass" | openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 -md sha256 \
  -pass stdin -in "$tmp/rnd.enc" -out "$tmp/bom.out" 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ] || {
  printf 'BOM file decrypted\n' >&2
  exit 1
}
printf '%s\n' "$err" | grep -F -q 'bad magic number' || {
  printf 'BOM file did not report bad magic number:\n%s\n' "$err" >&2
  exit 1
}

printf 'epiphyte-file-1: ok\n'
