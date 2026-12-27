#!/bin/sh
# Privacy scan for tracked files. Users do not need this file.
# Flags accidental local paths, Windows build revisions, and editor config
# names that MAINTAINERS.md says not to publish.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'missing %s\n' "$1" >&2
    exit 1
  }
}
need git
need grep

# Build tokens so this script does not match its own source.
home_unix='/''home/'
users_mac='/''Users/'
editor_cfg='open''code'
transcript='WINDOWS-SHA256-''CHECK'

fail=0
scan() {
  label=$1
  pattern=$2
  # -I skips binary files. Tracked files only.
  if git grep -n -I -E -e "$pattern" -- . >/dev/null 2>&1; then
    printf 'privacy scan matched %s:\n' "$label" >&2
    git grep -n -I -E -e "$pattern" -- . >&2 || true
    fail=1
  fi
}

scan 'Unix home path' "${home_unix}[A-Za-z0-9._-]+"
scan 'macOS home path' "${users_mac}[A-Za-z0-9._-]+"
scan 'Windows home path' 'C:\\Users\\[A-Za-z0-9._-]+'
scan 'Windows home path' 'C:/Users/[A-Za-z0-9._-]+'
scan 'Windows PowerShell build revision' '5\.1\.[0-9]+'
scan 'editor config name' "$editor_cfg"
scan 'local check transcript name' "$transcript"

if [ "$fail" -ne 0 ]; then
  printf 'privacy-scan: failed\n' >&2
  exit 1
fi

printf 'privacy-scan: ok\n'
