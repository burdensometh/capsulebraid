# CapsuleBraid

CapsuleBraid records synthetic field-instrument telemetry in a compact binary file. Device streams share physical blocks, and one logical record can occupy fragments in several blocks. Samples carry a bounded group path, local tick, normalized nanoseconds, channel revision, and byte locations for the sample and its interpreting controls.

The Go packages use the standard library. The commands operate on regular local files. A typical workflow in Go 1.23 is:

```sh
go build -o /tmp/braid ./cmd/braid
/tmp/braid measure testdata/bench-v1.json
/tmp/braid pack -out /tmp/bench.cb testdata/bench-v1.json
/tmp/braid survey -fragments /tmp/bench.cb
/tmp/braid decode /tmp/bench.cb
/tmp/braid replay -rows 2 -check-locations /tmp/bench.cb
/tmp/braid channels /tmp/bench.cb
/tmp/braid trace -stream 1 -record 3 -logical 150 /tmp/bench.cb
/tmp/braid audit -expected testdata/bench-expected.json /tmp/bench.cb
```

Use a fresh output path for each capture. An explicit `-replace` publishes a completed replacement at the destination. The temporary capture lives in the destination directory. The writer syncs its contents before publishing; publication assumes one local filesystem that supports hard links and atomic rename. The capture and measure receipts include byte counts and a SHA-256 over written bytes. Capture manifests declare a 16-byte source identity and at least one stream. The writer inserts each stream's catalog record before emitting its explicit control and data records.

## Reading and recovery

- `survey` reports verified blocks and fragment ranges. Sequence and byte windows limit the detail shown. Counters cover the entire traversal.
- `decode` streams JSON events in physical completion order. It preserves logical item order inside a complete record. It reports independently recoverable problems and continues with later records.
- `replay` reopens the capture, restores context from its start, and selects channels or times. Time bounds are inclusive at the start and exclusive at the end. The center mode checks the estimate, overlap checks whether the uncertainty interval meets the window, and contained requires the whole interval to fit. A cursor binds a reading to the exact source bytes and canonical filter. The caller can change the page size when resuming. Cursors provide consistency checks for local operation.
- `trace` takes a reading's stream, record and `item.logical` address. It verifies the fragment membership and actual bytes of the sample, clock anchor and sideband. Normalized time is recomputed against the anchor and the reading's translated tick.
- `audit` compares an independently supplied ordered list of selected readings and a complete ordered issue list. Each reading may specify physical payload intervals. By default the command also rereads all selected sample bytes from those positions.
- `channels` summarizes selected consumers by device, stream, channel, revision, encoding and unit. It reports byte counts, extrema, physical endpoints and time regressions.

Commands accept flags before the input path. Use `braid <command> -h` for options. Exit 0 means the command reached a normal result, which may include classified recoverable issues. Exit 1 indicates a fatal invocation, input or I/O problem. Survey, decode and replay report exit 2 after a processing budget stops their traversal. Audit mismatch and missing trace addresses exit 3.

## Failed captures and retained volumes

A capture writes through a private staging file in the destination directory and publishes only after the complete stream has been written and synced (a hard link for a new destination, or an atomic rename with `-replace`). If writing aborts after complete blocks have reached disk — for example a storage quota or a write I/O error — the partial staging prefix is preserved instead of being deleted, and the official destination is never created or replaced by the half-finished bytes.

The prefix is moved next to the intended destination as a retained volume with an explicit incomplete marker:

- `<target-base>.retained-incomplete-<UTC timestamp>-<random token>.cb` — the unmodified bytes already written, which remain a valid CapsuleBraid prefix with intact closed blocks; the name carries both `retained` and `incomplete` markers so the artifact is never mistaken for a published volume;
- `<same stem>.json` — a retention receipt with `"kind":"capsulebraid-retained-volume"`, `"complete":false` and `"status":"incomplete"`, plus the abort reason (for example `file_size_quota`), the retained byte count and SHA-256, the verified physical blocks, every fully closed record with its exact physical `position`, the delivered readings, and the classified tail (`block_truncated` and `incomplete_record` entries naming the unfinished stream records).

`pack` still exits 1 and writes the usual error envelope to stderr; the error detail names the retained volume, and the full receipt is emitted as `{"retention": {...}}` on stdout. `-retain-on-failure=false` restores the old delete-staging behavior, and `-retention-dir` places retained artifacts in another directory. When the quota also blocks writing the sidecar, the volume and the stdout receipt remain authoritative and the receipt's `receipt_error` records the failed sidecar write.

Investigators open a retained volume with the ordinary readers — `braid decode`, `braid survey -fragments`, or `braid replay -check-locations` — which deliver every closed record and location and classify the truncated tail exactly as for any truncated capture. The dedicated delivery command prints the sidecar receipt when one exists and otherwise analyzes the volume live:

```sh
braid retained /tmp/bench/official.retained-incomplete-20261210T023112Z-dcdbdf65.cb
```

`retained` exits 0 for a normal result with classified issues and 2 when a processing budget stops traversal.

The writer keeps no state between runs: a re-collection creates a fresh staging file and compiles the manifest from the start, so a successful retry publishes the complete canonical volume and never reads or mixes in retained content. If the destination already contains an official volume, a failed re-capture leaves that volume byte-identical and readable; the default no-clobber publication then refuses to overwrite it, and `-replace` publishes a completed replacement only after the full capture succeeds. `sh scripts/retain-scenario.sh /tmp/braid` exercises the quota abort, independent opening of the retained volume, the untouched official volume, and the clean retry.

## Fixtures and checks

`testdata/bench-v1.json` describes two interleaved instrument streams. It places a nested waveform across physical blocks, uses both inherited and local clocks, and updates the first device's root clock later in the file. `testdata/bench-expected.json` contains its expected reading order, timestamp normalization, values and physical waveform payload ranges.

```sh
go test -count=1 ./...
go build -o /tmp/braid ./cmd/braid
sh scripts/smoke.sh /tmp/braid
```

The fixed byte contract is documented in [FORMAT.md](FORMAT.md). The integration tests emit real files to isolated temporary directories and reopen them through the production packages.
