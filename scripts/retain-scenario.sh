#!/bin/sh
# End-to-end acceptance for failed-capture retention.
#
# Simulates a storage quota abort (RLIMIT_FSIZE = 1 KiB) after the writer has
# durable complete blocks, then verifies:
#   * the official target is never replaced by the partial volume;
#   * a clearly named, marked incomplete retained volume is preserved;
#   * the retained volume opens with the production readers and delivers the
#     closed records with locations while the tail stays classified;
#   * a pre-existing official volume remains byte-identical and readable;
#   * re-collection publishes the complete canonical volume without mixing in
#     retained bytes.
#
# Usage: sh scripts/retain-scenario.sh /absolute/path/to/braid
set -eu

if [ "$#" -ne 1 ]; then
    printf '%s\n' 'usage: sh scripts/retain-scenario.sh /absolute/path/to/braid' >&2
    exit 64
fi
braid=$1
root=$(cd "$(dirname "$0")/.." && pwd)
manifest=$root/testdata/bench-v1.json
expected=$root/testdata/bench-expected.json

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$manifest" "$work/bench-v1.json"
cd "$work"

# Run the braid command under a byte-exact 1 KiB RLIMIT_FSIZE quota. Shell
# `ulimit -f` units differ between bash (1024-byte blocks) and dash/POSIX
# (512-byte blocks), so set the limit directly with Python before exec.
quota_pack() {
    python3 -I -c 'import resource, os, sys; resource.setrlimit(resource.RLIMIT_FSIZE, (1024, resource.RLIM_INFINITY)); os.execv(sys.argv[1], sys.argv[1:])' "$@"
}

verify_first_retention() {
    python3 -I -c '
import json, sys
d = json.load(sys.stdin)
r = d["retention"]
assert r["kind"] == "capsulebraid-retained-volume"
assert r["complete"] is False and r["status"] == "incomplete"
assert r["volume_path"].endswith(".cb") and "incomplete" in r["volume_path"]
assert r["bytes"] > 0 and len(r["sha256"]) == 64
# The 1 KiB quota point of the fixed fixture leaves eight complete blocks and
# five fully closed records (two catalogs, two controls, one data record).
assert r["blocks_verified"] == 8, r["blocks_verified"]
closed = [(x["stream"], x["record"]) for x in r["closed_records"]]
assert closed == [(1, 1), (2, 1), (1, 2), (2, 2), (2, 3)], closed
assert all(x["position"]["parts"] for x in r["closed_records"])
assert any(rd["ns"] == 940 for rd in r.get("readings", []))
codes = [i["code"] for i in r["issues"]]
assert "block_truncated" in codes and "incomplete_record" in codes, codes
assert {"stream": 1, "record": 3} in r["tail"]["incomplete_records"], r["tail"]
open("rv.path", "w").write(r["volume_path"])
'
}

echo "== scenario 1: quota abort with no official target =="
set +e
(
    quota_pack "$braid" pack -out official.cb bench-v1.json 2>s1.err
) | verify_first_retention
rc=$?
set -e
# Without pipefail the pipeline status is the verifier's; the producer's
# expected exit 1 is asserted through its stderr error envelope below.
test "$rc" -eq 0
grep -Fq '"code":"operation_failed"' s1.err
rv=$(cat rv.path)
test -f "$rv"
case "$rv" in
    *incomplete*.cb) ;;
    *) echo "retained volume has no incomplete marker: $rv" >&2; exit 1 ;;
esac
test ! -e official.cb
"$braid" decode "$rv" > s1.decode
grep -Fq '"ns":940' s1.decode
grep -Fq 'block_truncated' s1.decode
grep -Fq 'incomplete_record' s1.decode
"$braid" survey -fragments "$rv" > s1.survey
grep -Fq '"bad_fragments":0' s1.survey
"$braid" retained "$rv" > s1.retained
grep -Fq '"kind":"capsulebraid-retained-volume"' s1.retained
"$braid" replay -rows 10 -check-locations "$rv" > s1.replay
grep -Fq '"checked_locations":1' s1.replay

echo "== retry publishes the complete canonical volume =="
"$braid" pack -out official.cb bench-v1.json > s2.pack
grep -Fq '"published":true' s2.pack
"$braid" audit -expected "$expected" official.cb > s2.audit
grep -Fq '"match":true' s2.audit
test -f "$rv"

echo "== scenario 2: an official volume already exists =="
"$braid" pack -out keep.cb bench-v1.json >/dev/null
sha256sum keep.cb > keep.sha
cp keep.cb keep.before.cb
set +e
(
    quota_pack "$braid" pack -out keep.cb bench-v1.json 2>s3.err
) | python3 -I -c '
import json, sys
r = json.load(sys.stdin)["retention"]
assert r["complete"] is False
assert r["reason"] == "file_size_quota"
assert r["volume_path"].startswith("keep.retained-incomplete-") and r["volume_path"].endswith(".cb")
assert len(r["closed_records"]) == 5
open("rv2.path", "w").write(r["volume_path"])
'
rc2=$?
set -e
test "$rc2" -eq 0
grep -Fq '"code":"operation_failed"' s3.err
rv2=$(cat rv2.path)
test -f "$rv2"
sha256sum -c keep.sha
cmp keep.cb keep.before.cb
"$braid" decode keep.cb >/dev/null
"$braid" audit -expected "$expected" keep.cb > s3.audit
grep -Fq '"match":true' s3.audit

echo "== replace recovery after the failed recapture =="
"$braid" pack -replace -out keep.cb bench-v1.json > s4.pack
grep -Fq '"published":true' s4.pack
"$braid" audit -expected "$expected" keep.cb > s4.audit
grep -Fq '"match":true' s4.audit
"$braid" decode keep.cb | tail -n 1 | grep -Fq '"records":9'

echo "retain scenario OK"
