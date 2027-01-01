#!/bin/bash
# Judges one image: every journey, with the rules in each language given.
# Usage: judge.sh <image> <results directory> [ppl] [cel]
# JOBS deployments run at once (default 4), each in its own slot.
# The braces make bash read the whole file before it starts.
{
set -uo pipefail
cd "$(dirname "$0")" || exit
image=$1 out=$2
shift 2
[ $# -gt 0 ] || set -- ppl
mkdir -p "$out"
: >"$out/summary.txt"
todo=() # name|scenario|traffic command and flags, longest first
add() { for rules in "$@"; do todo+=("$rules|$job"); done; }
job='postgres-outage|outage|outage -service postgres'; add "$@"
job='databroker-frozen|outage|outage -freeze'; add "$@"
job='databroker-outage|outage|outage'; add "$@"
job='edits|group-removal|edits'; add "$@"
job='restart|group-removal|run -restart'; add "$@"
job='group-removal|group-removal|run -people 40 -interval 100ms'; add "$@"
job='session-end|session-end|run -people 10 -interval 100ms'; add "$@"
job='directory-removal|directory-removal|run -directory 10s -people 20 -interval 100ms'; add "$@"
if [[ " $* " = *" cel "* ]]; then
  job='data-outage|data-outage|outage'; add cel
  job='outside-facts|outside-facts|facts'; add cel
  job='group-names|group-names|names'; add cel
fi
job='first-request|deny-wins|first'; add "$@"
job='deny-wins|deny-wins|run'; add "$@"

worker() {
  local slot=$1 i rules name scenario args file
  for i in "${!todo[@]}"; do
    mkdir "$claims/$i" 2>/dev/null || continue
    IFS='|' read -r rules name scenario args <<<"${todo[$i]}"
    file=$out/$rules-$name
    [[ $args =~ ^(first|facts|names)$ ]] || args+=" -out $file.json"
    # shellcheck disable=SC2086
    if ./run.sh "$slot" "$image" "$rules" "$scenario" $args >"$file.txt" 2>&1; then
      echo "pass  $rules $name"
    else
      echo "FAIL  $rules $name: see $file.txt"
    fi | tee -a "$out/summary.txt"
  done
}
claims=$(mktemp -d)
for slot in $(seq 1 "${JOBS:-4}"); do worker "$slot" & done
wait
rm -r "$claims"
! grep -q ^FAIL "$out/summary.txt"
exit
}
