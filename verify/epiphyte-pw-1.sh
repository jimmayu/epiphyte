#!/bin/sh
# Reviewer check for recipes/passwords/epiphyte-pw-1.md.
# Users do not need this file.
# Windows PowerShell is not executed here. A pass does not replace the
# Windows CI job, which runs verify/windows.ps1 under Windows PowerShell
# 5.1 and PowerShell 7.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
recipe=$root/recipes/passwords/epiphyte-pw-1.md
cd "$root"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'missing %s\n' "$1" >&2
    exit 1
  }
}
need bash
need dd
need openssl
need python3

password='*d0^ys#+BZ#Fu50rd-EM'
grep -F -q "$password" "$recipe" || {
  printf 'recipe is missing the published password\n' >&2
  exit 1
}

# Status checks that keep a failed derive from printing a password.
grep -F -q 'PBKDF2) || exit 1' "$recipe"
grep -F -q '[ "${#hex}" -eq 256 ] || exit 1' "$recipe"
grep -F -q '[ "${#out}" -eq "$LEN" ] || exit 1' "$recipe"
grep -F -q "trap 'stty echo' EXIT" "$recipe"
grep -F -q 'pair=${hex:i:2}' "$recipe"
grep -F -q 'b=$((16#$pair))' "$recipe"
grep -F -q 'skip=$((b % n))' "$recipe"

if grep -F -q 'PBKDF2 | tr' "$recipe"; then
  printf 'openssl kdf is piped into tr, so its status is lost\n' >&2
  exit 1
fi
if grep -F -q 'LC_ALL=C' "$recipe"; then
  printf 'bare LC_ALL=C is back in the password recipe\n' >&2
  exit 1
fi
if grep -F -q 'may differ' "$recipe"; then
  printf 'LibreSSL may-differ wording is back\n' >&2
  exit 1
fi

pyhex=$(python3 - << 'PY'
import hashlib
import sys

raw = hashlib.pbkdf2_hmac(
    "sha256", b"test-master", b"example.com", 600000, dklen=128
)
alph = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^*_+-=?"
n = len(alph)
if n != 73:
    sys.exit("alphabet length is not 73")
thresh = 256 - (256 % n)
accepted = [b for b in raw if b < thresh][:20]
if len(accepted) != 20 or not any(b >= 128 for b in accepted):
    sys.exit("published vector does not accept a high byte")
sys.stdout.write(raw.hex())
PY
)

raw=$(openssl kdf -keylen 128 \
  -kdfopt digest:SHA256 \
  -kdfopt pass:test-master \
  -kdfopt salt:example.com \
  -kdfopt iter:600000 \
  PBKDF2) || exit 1
ossl=$(printf '%s' "$raw" | tr -d ':\n ' | tr 'A-F' 'a-f')
[ "$ossl" = "$pyhex" ] || {
  printf 'openssl kdf and python hashlib differ\n' >&2
  exit 1
}
[ "${#ossl}" -eq 256 ] || {
  printf 'derived hex is %s characters, want 256\n' "${#ossl}" >&2
  exit 1
}

mapped=$(bash -c '
hex=$1
ALPH="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^*_+-=?"
LEN=20
n=${#ALPH}
thresh=$((256 - 256 % n))
out=
i=0
hlen=${#hex}
while [ "${#out}" -lt "$LEN" ] && [ "$i" -lt "$hlen" ]; do
  pair=${hex:i:2}
  i=$((i + 2))
  b=$((16#$pair))
  [ "$b" -ge "$thresh" ] && continue
  out="${out}$(printf "%s" "$ALPH" | dd bs=1 count=1 skip=$((b % n)) 2>/dev/null)"
done
[ "${#out}" -eq "$LEN" ] || exit 1
printf "%s\n" "$out"
' _ "$ossl")
[ "$mapped" = "$password" ] || {
  printf 'shell mapper printed %s\n' "$mapped" >&2
  exit 1
}

# A failed openssl kdf must not print a password. Same status check as the paste.
if fail_out=$(bash -c '
raw=$(openssl kdf -keylen 128 \
  -kdfopt digest:SHA256 \
  -kdfopt pass:x \
  -kdfopt salt:y \
  -kdfopt iter:1 \
  NOTAKDF) || exit 1
printf "%s\n" SHOULD_NOT_PRINT
' 2>/dev/null); then
  printf 'failing openssl kdf returned success\n' >&2
  exit 1
fi
[ -z "$fail_out" ] || {
  printf 'failing openssl kdf printed: %s\n' "$fail_out" >&2
  exit 1
}

# 128 rejected bytes pass the length check and must still not print.
rejected=$(python3 -c 'print("ff" * 128)')
if short_out=$(bash -c '
hex=$1
ALPH="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^*_+-=?"
LEN=20
n=${#ALPH}
thresh=$((256 - 256 % n))
out=
i=0
hlen=${#hex}
while [ "${#out}" -lt "$LEN" ] && [ "$i" -lt "$hlen" ]; do
  pair=${hex:i:2}
  i=$((i + 2))
  b=$((16#$pair))
  [ "$b" -ge "$thresh" ] && continue
  out="${out}$(printf "%s" "$ALPH" | dd bs=1 count=1 skip=$((b % n)) 2>/dev/null)"
done
[ "${#hex}" -eq 256 ] || exit 1
[ "${#out}" -eq "$LEN" ] || exit 1
printf "%s\n" "$out"
' _ "$rejected" 2>/dev/null); then
  printf 'exhausted derive returned success\n' >&2
  exit 1
fi
[ -z "$short_out" ] || {
  printf 'exhausted derive printed: %s\n' "$short_out" >&2
  exit 1
}

printf 'epiphyte-pw-1: ok\n'
