#!/bin/sh
# Coverage ratchet. Run after: go test -coverprofile=cover.out ./...
#  1. Total coverage must be >= the floor in .coverage-floor.
#  2. Every function with 0% coverage must be listed in .coverage-baseline;
#     a NEW untested function fails the build (write a test for it).
#  3. A baseline entry that is now covered fails too: run `scripts/covercheck.sh --update`
#     so the list only ever shrinks.
# --update rewrites the baseline and raises the floor to the current total (floored to an integer).
set -eu
export LC_ALL=C   # comm/sort must agree on collation (CI images differ)
cd "$(dirname "$0")/.."
PROFILE=${PROFILE:-cover.out}
BASE=.coverage-baseline
FLOOR=.coverage-floor

go tool cover -func="$PROFILE" > cover.func
total=$(awk '/^total:/{gsub("%","",$NF); print $NF}' cover.func)
# key = file:Func (line number dropped so edits above a function don't churn the list)
awk '$1!="total:" && $NF=="0.0%"{split($1,a,":"); print a[1]":"$2}' cover.func | sort -u > cover.zero

if [ "${1:-}" = "--update" ]; then
  cp cover.zero "$BASE"
  echo "${total%.*}" > "$FLOOR"
  echo "baseline: $(wc -l < "$BASE") untested funcs, floor: $(cat "$FLOOR")%"
  rm -f cover.func cover.zero
  exit 0
fi

rc=0
floor=$(cat "$FLOOR" 2>/dev/null || echo 0)
if awk -v t="$total" -v f="$floor" 'BEGIN{exit !(t+0 < f+0)}'; then
  echo "FAIL: total coverage ${total}% is below the floor ${floor}%"; rc=1
else
  echo "total coverage ${total}% (floor ${floor}%)"
fi

touch "$BASE"
new=$(comm -23 cover.zero "$BASE")
if [ -n "$new" ]; then
  echo "FAIL: functions without any test (add tests, do not extend the baseline):"
  echo "$new" | sed 's/^/  /'; rc=1
fi
fixed=$(comm -13 cover.zero "$BASE")
if [ -n "$fixed" ]; then
  echo "FAIL: now covered, drop them from the baseline (scripts/covercheck.sh --update):"
  echo "$fixed" | sed 's/^/  /'; rc=1
fi
rm -f cover.func cover.zero
exit $rc
