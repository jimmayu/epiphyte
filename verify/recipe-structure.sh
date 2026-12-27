#!/bin/sh
# Recipe-structure lint. Users do not need this file.
# Each recipes/**/*.md page needs the standard heading order, balanced
# Markdown fences, and an index entry in README.md and PHILOSOPHY.md.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$root"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    printf 'missing %s\n' "$1" >&2
    exit 1
  }
}
need awk
need grep
need find

fail=0
note() {
  printf '%s\n' "$1" >&2
  fail=1
}

found=0
# recipes/<category>/<id>.md
for recipe in recipes/*/*.md; do
  [ -f "$recipe" ] || continue
  found=$((found + 1))

  awk -v file="$recipe" '
    BEGIN {
      nreq = 9
      req[1] = "## When to use"
      req[2] = "## When not to use"
      req[3] = "## Prerequisites"
      req[4] = "## Threat model"
      req[5] = "## Defaults"
      req[6] = "## Recipe"
      req[7] = "## Verify"
      req[8] = "## Notes"
      req[9] = "## See also"
      want = 1
      saw_title = 0
      saw_linux = 0
      saw_windows = 0
      fences = 0
      in_recipe = 0
      in_fence = 0
    }
    /^```/ {
      fences++
      in_fence = !in_fence
      next
    }
    in_fence { next }
    /^# / {
      if (saw_title) {
        printf "%s: extra title heading: %s\n", file, $0
        bad = 1
      }
      saw_title = 1
      next
    }
    /^## / {
      if ($0 ~ /^## Defaults/) {
        heading = "## Defaults"
      } else {
        heading = $0
      }
      if (want <= nreq && heading == req[want]) {
        if (heading == "## Recipe") in_recipe = 1
        if (heading == "## Verify") in_recipe = 0
        want++
      } else if (heading == "## When to use" || heading == "## When not to use" ||
                 heading == "## Prerequisites" || heading == "## Threat model" ||
                 heading ~ /^## Defaults/ || heading == "## Recipe" ||
                 heading == "## Verify" || heading == "## Notes" ||
                 heading == "## See also") {
        printf "%s: heading out of order: %s\n", file, $0
        bad = 1
      }
      next
    }
    /^### / {
      if (in_recipe && $0 ~ /Linux \/ macOS/) saw_linux = 1
      if (in_recipe && $0 ~ /Windows/) saw_windows = 1
    }
    END {
      if (!saw_title) {
        printf "%s: missing title heading\n", file
        bad = 1
      }
      if (want <= nreq) {
        printf "%s: missing heading %s\n", file, req[want]
        bad = 1
      }
      if (!saw_linux) {
        printf "%s: Recipe is missing a Linux / macOS heading\n", file
        bad = 1
      }
      if (!saw_windows) {
        printf "%s: Recipe is missing a Windows heading\n", file
        bad = 1
      }
      if (fences % 2 != 0) {
        printf "%s: unbalanced Markdown code fences (%s)\n", file, fences
        bad = 1
      }
      exit bad
    }
  ' "$recipe" || fail=1

  grep -F -q "$recipe" README.md || note "README.md does not list $recipe"
  grep -F -q "$recipe" PHILOSOPHY.md || note "PHILOSOPHY.md does not list $recipe"
done

[ "$found" -gt 0 ] || note 'no recipes found under recipes/'

if [ "$fail" -ne 0 ]; then
  printf 'recipe-structure: failed\n' >&2
  exit 1
fi

printf 'recipe-structure: ok\n'
