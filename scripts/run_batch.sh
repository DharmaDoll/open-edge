#!/bin/sh
# Usage: sh scripts/run_batch.sh [config] [output]
set -eu
umask 077
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"
config=${1:-config/local.toml}
output=${2:-data/live}
mkdir -p "$output/logs"
log=$(mktemp "$output/logs/batch-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX.log")
printf 'Log: %s\n' "$log"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$project_dir/.cache/uv}"
exec >>"$log" 2>&1
printf 'started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
code=0
"${OPEN_EDGE_UV:-uv}" run --no-sync python -m open_edge run --config "$config" --output "$output" || code=$?
printf 'ended=%s exit_code=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$code"
exit "$code"
