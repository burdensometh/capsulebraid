#!/bin/sh
set -eu
if [ "$#" -ne 1 ]; then
    printf '%s\n' 'usage: sh scripts/smoke.sh /absolute/path/to/braid' >&2
    exit 64
fi
braid=$1
temp=$(mktemp -d)
trap 'rm -f "$temp/bench.cb" "$temp/pack.json" "$temp/survey.json" "$temp/decode.ndjson" "$temp/replay.json" "$temp/trace.json"; rmdir "$temp"' EXIT

"$braid" pack -out "$temp/bench.cb" testdata/bench-v1.json > "$temp/pack.json"
"$braid" survey -fragments "$temp/bench.cb" > "$temp/survey.json"
"$braid" decode "$temp/bench.cb" > "$temp/decode.ndjson"
"$braid" replay -time-mode contained -from 3005 -until 3008 -check-locations "$temp/bench.cb" > "$temp/replay.json"
"$braid" trace -stream 1 -record 3 -logical 150 "$temp/bench.cb" > "$temp/trace.json"

grep -Fq '"published":true' "$temp/pack.json"
grep -Fq '"bad_fragments":0' "$temp/survey.json"
grep -Fq '"ns":3006' "$temp/decode.ndjson"
grep -Fq '"checked_locations":1' "$temp/replay.json"
grep -Fq '"found":true' "$temp/trace.json"
"$braid" audit -expected testdata/bench-expected.json "$temp/bench.cb"
