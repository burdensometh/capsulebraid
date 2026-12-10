# CapsuleBraid

CapsuleBraid records synthetic field-instrument telemetry in a compact binary file. Device streams share physical blocks, and one logical record can occupy fragments in several blocks. Samples carry a bounded group path, local tick, normalized nanoseconds, channel revision, and byte locations for the sample and its interpreting controls.

The Go packages use the standard library. The commands operate on regular local files. A typical workflow in Go 1.23 is:

```sh
go build -o /tmp/braid ./cmd/braid
/tmp/braid measure testdata/bench-v1.json
/tmp/braid pack -out /tmp/bench.cb testdata/bench-v1.json
/tmp/braid pack -mirror -out /tmp/bench-mirror.cb testdata/bench-v1.json
/tmp/braid survey -fragments /tmp/bench.cb
/tmp/braid decode /tmp/bench.cb
/tmp/braid replay -rows 2 -check-locations /tmp/bench.cb
/tmp/braid channels /tmp/bench.cb
/tmp/braid trace -stream 1 -record 3 -logical 150 /tmp/bench.cb
/tmp/braid audit -expected testdata/bench-expected.json /tmp/bench.cb
```

A manifest may set `"mirror": true` (the `pack`/`measure` `-mirror` flag and `capture.PublishOptions{Mirror: true}` are equivalent): every physical block is then written as two back-to-back copies carrying the `MRR1` block-header marker and a copy index. Readers reconcile each marked pair: the unique checksum-valid copy completes cross-block records regardless of which copy arrives first; two valid identical copies are delivered once with locations in the used (first) copy; two valid but divergent copies produce a `mirror_conflict` issue naming both physical ranges and reject the associated readings, while later independent blocks stay readable. Unmarked duplicate blocks in older volumes keep the ordinary sequence-repeat handling and are not treated as mirrors. The `survey` report lists each reconciled pair under `mirrors` and every physical copy under `blocks`.

Use a fresh output path for each capture. An explicit `-replace` publishes a completed replacement at the destination. The temporary capture lives in the destination directory. The writer syncs its contents before publishing; publication assumes one local filesystem that supports hard links and atomic rename. The capture and measure receipts include byte counts and a SHA-256 over written bytes. Capture manifests declare a 16-byte source identity and at least one stream. The writer inserts each stream's catalog record before emitting its explicit control and data records.

## Reading and recovery

- `survey` reports verified blocks and fragment ranges. Sequence and byte windows limit the detail shown. Counters cover the entire traversal.
- `decode` streams JSON events in physical completion order. It preserves logical item order inside a complete record. It reports independently recoverable problems and continues with later records.
- `replay` reopens the capture, restores context from its start, and selects channels or times. Time bounds are inclusive at the start and exclusive at the end. The center mode checks the estimate, overlap checks whether the uncertainty interval meets the window, and contained requires the whole interval to fit. A cursor binds a reading to the exact source bytes and canonical filter. The caller can change the page size when resuming. Cursors provide consistency checks for local operation.
- `trace` takes a reading's stream, record and `item.logical` address. It verifies the fragment membership and actual bytes of the sample, clock anchor and sideband. Normalized time is recomputed against the anchor and the reading's translated tick.
- `audit` compares an independently supplied ordered list of selected readings and a complete ordered issue list. Each reading may specify physical payload intervals. By default the command also rereads all selected sample bytes from those positions.
- `channels` summarizes selected consumers by device, stream, channel, revision, encoding and unit. It reports byte counts, extrema, physical endpoints and time regressions.

Commands accept flags before the input path. Use `braid <command> -h` for options. Exit 0 means the command reached a normal result, which may include classified recoverable issues. Exit 1 indicates a fatal invocation, input or I/O problem. Survey, decode and replay report exit 2 after a processing budget stops their traversal. Audit mismatch and missing trace addresses exit 3.

## Fixtures and checks

`testdata/bench-v1.json` describes two interleaved instrument streams. It places a nested waveform across physical blocks, uses both inherited and local clocks, and updates the first device's root clock later in the file. `testdata/bench-expected.json` contains its expected reading order, timestamp normalization, values and physical waveform payload ranges.

```sh
go test -count=1 ./...
go build -o /tmp/braid ./cmd/braid
sh scripts/smoke.sh /tmp/braid
```

The fixed byte contract is documented in [FORMAT.md](FORMAT.md). The integration tests emit real files to isolated temporary directories and reopen them through the production packages.
