#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob

if [[ $# -ne 3 ]]; then
    printf 'Usage: %s CLI CONFIG QUEUE_DIR\n' "$0" >&2
    exit 2
fi

cli=$1
export SP108_CONFIG=$2
queue=$3

mkdir -p "$queue"/{inbox,processing,done,failed}
exec 9>"$queue/worker.lock"
flock -n 9 || {
    printf 'A worker is already running for this queue.\n' >&2
    exit 1
}

interrupted=("$queue"/processing/*.json)
if (( ${#interrupted[@]} > 0 )); then
    printf 'Review interrupted exports in %s/processing before restarting.\n' "$queue" >&2
    exit 1
fi

printf 'Watching %s/inbox\n' "$queue"

while true; do
    for file in "$queue"/inbox/*.json; do
        name=${file##*/}
        active="$queue/processing/$name"

        if [[ -e "$queue/done/$name" || -e "$queue/failed/$name" ]]; then
            printf 'Export name already used: %s\n' "$name" >&2
            exit 1
        fi

        mv -- "$file" "$active"

        if "$cli" import "$active"; then
            mv -- "$active" "$queue/done/$name"
        else
            mv -- "$active" "$queue/failed/$name"
            printf 'Import failed: %s. Check the CLI output before retrying.\n' "$name" >&2
            exit 1
        fi
    done
    sleep 2
done
