#!/bin/bash
# Plays one journey in its own deployment and removes it again.
# Usage: run.sh <slot 0-9> <image> <ppl|cel> <scenario> <traffic command> [flags]
# Slots have their own ports, files and compose project, so they can run side by side.
# The braces make bash read the whole file before it starts.
{
set -uo pipefail
cd "$(dirname "$0")" || exit
slot=$1 rules=$3 scenario=$4 cmd=$5
export POMERIUM_IMAGE=$2
shift 5
export COMPOSE_PROJECT_NAME=pomerium-policy-$slot GEN=./.gen/slot-$slot
export PORT_A=$((8443 + slot * 100)) PORT_B=$((8444 + slot * 100)) PORT_KEYCLOAK=$((8080 + slot * 100))
export PORT_DATABROKER=$((5443 + slot * 100)) PORT_RECORDER=$((9100 + slot * 100)) SUBNET=10.213.$slot
down() { docker compose down -v --remove-orphans >/dev/null 2>&1; }
trap down EXIT
down
mkdir -p "$GEN"
if ! make up SCENARIO="$scenario" RULES="$rules" >"$GEN/up.log" 2>&1; then
  tail -5 "$GEN/up.log"
  docker compose logs --no-log-prefix databroker authorize-a | grep '"fatal"' | cut -c1-800 | tail -3
  echo "FAIL: the deployment did not start"
  exit 1
fi
case $cmd in
run | outage | names) set -- -scenario "scenarios/$scenario.yaml" "$@" ;;
esac
[ "$cmd-$rules" != edits-cel ] || set -- "$@" -cel
"$GEN/traffic" "$cmd" "$@" && exit
docker compose logs --no-log-prefix databroker authorize-a authorize-b | grep -E '"level":"(error|fatal)"' | grep -v Deprecated | cut -c1-800 | tail -20
exit 1
}
