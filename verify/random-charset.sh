#!/bin/sh
# Reviewer check for recipes/passwords/random-charset.md.
# Users do not need this file. It runs the Unix paste and checks length,
# alphabet, two distinct outputs, a failed /dev/random read, and a zero byte.
#
# Windows PowerShell is not executed here. A pass does not replace the
# Windows CI job, which runs verify/windows.ps1 under Windows PowerShell
# 5.1 and PowerShell 7.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
recipe=$root/recipes/passwords/random-charset.md
cd "$root"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'missing %s\n' "$1" >&2
    exit 1
  }
}
need dd
need od
need sed
need tr
need mktemp
need awk
need grep

ALPH='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^*_+-=?'
[ "${#ALPH}" -eq 73 ] || {
  printf 'alphabet length is %s, want 73\n' "${#ALPH}" >&2
  exit 1
}

grep -F -q "$ALPH" "$recipe" || {
  printf 'recipe is missing the 73-character alphabet\n' >&2
  exit 1
}
grep -F -q 'LEN=20' "$recipe"
grep -F -q 'if ! dd if=/dev/random of="$raw" bs=1 count=1 2>/dev/null; then' "$recipe"
grep -F -q 'if ! [ -s "$raw" ]; then' "$recipe"
grep -F -q '[ -n "$b" ] || b=0' "$recipe"
grep -F -q 'Cannot read /dev/random. Stop.' "$recipe"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Exact Unix paste from the recipe page.
awk '
  $0 == "```sh" { inpaste = 1; next }
  inpaste && $0 == "```" { exit }
  inpaste { print }
' "$recipe" > "$tmp/paste.sh"
[ -s "$tmp/paste.sh" ] || {
  printf 'could not extract the Unix paste\n' >&2
  exit 1
}

in_alphabet() {
  password=$1
  i=1
  len=${#password}
  while [ "$i" -le "$len" ]; do
    ch=$(printf '%s' "$password" | dd bs=1 skip=$((i - 1)) count=1 2>/dev/null)
    printf '%s' "$ALPH" | grep -F -q -- "$ch" || {
      printf 'character not in alphabet: %s\n' "$ch" >&2
      return 1
    }
    i=$((i + 1))
  done
}

run_paste() {
  script=$1
  sh "$script"
}

a=$(run_paste "$tmp/paste.sh")
b=$(run_paste "$tmp/paste.sh")
printf 'run 1 length %s\n' "${#a}"
printf 'run 2 length %s\n' "${#b}"
[ "${#a}" -eq 20 ] || {
  printf 'first password length is %s, want 20\n' "${#a}" >&2
  exit 1
}
[ "${#b}" -eq 20 ] || {
  printf 'second password length is %s, want 20\n' "${#b}" >&2
  exit 1
}
in_alphabet "$a"
in_alphabet "$b"
[ "$a" != "$b" ] || {
  printf 'two runs produced the same password\n' >&2
  exit 1
}

# Missing device: dd fails. Stop with no password on stdout.
# Replace only the dd input path so the stop line still names /dev/random.
sed 's|if=/dev/random|if='"$tmp"'/no-such-random|g' "$tmp/paste.sh" > "$tmp/missing.sh"
if fail_out=$(sh "$tmp/missing.sh" 2>"$tmp/missing.err"); then
  printf 'missing /dev/random returned success\n' >&2
  exit 1
fi
[ -z "$fail_out" ] || {
  printf 'missing /dev/random printed a password: %s\n' "$fail_out" >&2
  exit 1
}
grep -F -q 'Cannot read /dev/random. Stop.' "$tmp/missing.err" || {
  printf 'missing /dev/random did not print the stop line\n' >&2
  exit 1
}

# Empty read: dd can succeed and write nothing. A regular file cannot
# model that here because each dd reopens from byte 0. Intercept only the
# recipe sample: five zero bytes, then a successful empty read.
real_dd=$(command -v dd)
mkdir "$tmp/bin"
cat > "$tmp/bin/dd" << EOF
#!/bin/sh
in=
out=
for arg in "\$@"; do
  case \$arg in
    if=/dev/random) in=random ;;
    of=*) out=\${arg#of=} ;;
  esac
done
if [ "\$in" = random ]; then
  n=0
  [ -f "\$COUNTFILE" ] && n=\$(cat "\$COUNTFILE")
  n=\$((n + 1))
  printf '%s\n' "\$n" > "\$COUNTFILE"
  if [ "\$n" -le 5 ]; then
    "\$REAL_DD" if=/dev/zero of="\$out" bs=1 count=1 2>/dev/null
    exit 0
  fi
  : > "\$out"
  exit 0
fi
exec "\$REAL_DD" "\$@"
EOF
chmod +x "$tmp/bin/dd"
COUNTFILE=$tmp/dd.count
REAL_DD=$real_dd
export COUNTFILE REAL_DD
if short_out=$(PATH="$tmp/bin:$PATH" sh "$tmp/paste.sh" 2>"$tmp/short.err"); then
  printf 'empty read returned success\n' >&2
  exit 1
fi
[ -z "$short_out" ] || {
  printf 'empty read printed a partial password: %s\n' "$short_out" >&2
  exit 1
}
grep -F -q 'Cannot read /dev/random. Stop.' "$tmp/short.err" || {
  printf 'empty read did not print the stop line\n' >&2
  exit 1
}
reads=$(cat "$tmp/dd.count")
[ "$reads" -eq 6 ] || {
  printf 'empty-read probe saw %s samples, want 6\n' "$reads" >&2
  exit 1
}

# A file of zero bytes is a real sample (size 1), not a failed read.
# Byte 0 maps to the first alphabet character.
dd if=/dev/zero of="$tmp/zeros.bin" bs=1 count=32 2>/dev/null
sed 's|if=/dev/random|if='"$tmp"'/zeros.bin|g' "$tmp/paste.sh" > "$tmp/zeros.sh"
zeros=$(sh "$tmp/zeros.sh")
[ "$zeros" = 'AAAAAAAAAAAAAAAAAAAA' ] || {
  printf 'zero-byte sample produced %s\n' "$zeros" >&2
  exit 1
}

printf 'random-charset: ok\n'
