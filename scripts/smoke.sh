#!/bin/sh
set -eu
if [ "$#" -ne 1 ]; then
    printf '%s\n' 'usage: sh scripts/smoke.sh /absolute/path/to/braid' >&2
    exit 64
fi
braid=$1
temp=$(mktemp -d)
trap 'rm -f "$temp/bench.cb" "$temp/pack.json" "$temp/survey.json" "$temp/decode.ndjson" "$temp/replay.json" "$temp/trace.json" "$temp/cb05.cb" "$temp/cb05-pack.json" "$temp/cb05-decode.ndjson" "$temp/cb05-replay.json" "$temp/cb05-trace.json" "$temp/cb05-audit.json"; rmdir "$temp"' EXIT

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

# CB05 atomic calibration groups: two generations of pair calibration,
# playback provenance and trace verification of a group member.
"$braid" pack -out "$temp/cb05.cb" testdata/cb05-calibration.json > "$temp/cb05-pack.json"
"$braid" decode "$temp/cb05.cb" > "$temp/cb05-decode.ndjson"
"$braid" replay -check-locations "$temp/cb05.cb" > "$temp/cb05-replay.json"
"$braid" trace -stream 1 -record 3 -logical 36 "$temp/cb05.cb" > "$temp/cb05-trace.json"
"$braid" audit -expected testdata/cb05-calibration-expected.json "$temp/cb05.cb" > "$temp/cb05-audit.json"

grep -Fq '"committed_groups":2' "$temp/cb05-decode.ndjson"
grep -Fq '"calibration_group":101' "$temp/cb05-decode.ndjson"
grep -Fq '"calibration_group":103' "$temp/cb05-decode.ndjson"
grep -Fq '"checked_locations":4' "$temp/cb05-replay.json"
grep -Fq '"found":true' "$temp/cb05-trace.json"
grep -Fq '"match":true' "$temp/cb05-audit.json"
