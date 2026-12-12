#!/bin/sh
# Usage: sh scripts/run_batch.sh [config] [output]
set -eu
umask 077
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$project_dir"
config=${1:-config/local.toml}
output=${2:-data/live}
log=
if [ -n "${OPEN_EDGE_SLACK_WEBHOOK_URL:-}" ]; then
    on_exit() {
        result=$?
        trap - EXIT
        case "$result" in
            0|3) ;;
            *) python3 "$project_dir/scripts/notify_batch.py" "$output" "$log" "$result" || : ;;
        esac
        exit "$result"
    }
    trap on_exit EXIT
fi
mkdir -p "$output/logs" || exit 2
log=$(mktemp "$output/logs/batch-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX.log") || exit 2
printf 'Log: %s\n' "$log"
export UV_CACHE_DIR="${UV_CACHE_DIR:-$project_dir/.cache/uv}"
exec >>"$log" 2>&1
printf 'started=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
code=0
"${OPEN_EDGE_UV:-uv}" run --no-sync python -m open_edge run --config "$config" --output "$output" || code=$?
printf 'ended=%s exit_code=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$code"
exit "$code"
