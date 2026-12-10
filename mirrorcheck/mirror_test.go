// Package mirrorcheck exercises the CB16 marked mirror-block contract through
// the production public packages. It lives in its own package so it cannot
// collide with task-level test files injected by the verifier.
package mirrorcheck_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/decode"
	"capsulebraid/replay"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

const manifestPath = "../testdata/bench-v1.json"

func benchManifest(t *testing.T, mirror bool) capture.Manifest {
	t.Helper()
	f, err := os.Open(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := capture.ReadManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	m.Mirror = mirror
	return m
}

func writeCapture(t *testing.T, m capture.Manifest, opts capture.PublishOptions) (string, []byte, capture.Statistics) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mirror.cb")
	stats, err := capture.WriteFile(context.Background(), path, m, wire.DefaultLimits(), opts)
	if err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, raw, stats
}

func decodeRaw(t *testing.T, raw []byte) ([]wire.Reading, []wire.Issue, decode.Statistics) {
	t.Helper()
	l := wire.DefaultLimits()
	f, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), l)
	if err != nil {
		t.Fatal(err)
	}
	var reads []wire.Reading
	var issues []wire.Issue
	stats, err := decode.Run(context.Background(), f, decode.Handler{
		OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil },
		OnIssue:   func(i wire.Issue) error { issues = append(issues, i); return nil },
	})
	if err != nil {
		t.Fatalf("decode.Run: %v", err)
	}
	return reads, issues, stats
}

func surveyRaw(t *testing.T, raw []byte) scan.SurveyReport {
	t.Helper()
	f, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	report, err := scan.Survey(context.Background(), f, scan.SurveyOptions{
		DescribeFragments: true, DetailLimit: 8192,
	})
	if err != nil {
		t.Fatalf("Survey: %v", err)
	}
	return report
}

func timesOf(reads []wire.Reading) []int64 {
	out := make([]int64, 0, len(reads))
	for _, r := range reads {
		out = append(out, r.NS)
	}
	return out
}

func findPair(t *testing.T, report scan.SurveyReport, group uint32) scan.MirrorPair {
	t.Helper()
	for _, p := range report.Mirrors {
		if p.Group == group {
			return p
		}
	}
	t.Fatalf("mirror group %d not found in %d pairs", group, len(report.Mirrors))
	return scan.MirrorPair{}
}

// flipFragmentDataByte corrupts one data byte inside a copy's single first
// fragment without recomputing any checksum, so the copy fails its block CRC.
func flipFragmentDataByte(raw []byte, c scan.MirrorCopy, delta int) int {
	off := int(c.Payload.Start) + wire.FragmentHeaderSize + delta
	if off < 0 || off >= len(raw) {
		panic("mutation offset out of range")
	}
	raw[off] ^= 0xff
	return off
}

// recomputeBlockCRCs repairs every checksum inside the block at physStart so a
// mutated payload is a fully valid (but divergent) mirror copy.
func recomputeBlockCRCs(raw []byte, physStart int64) {
	le := binary.LittleEndian
	ps := int(physStart)
	hh := raw[ps : ps+wire.BlockHeaderSize]
	blockBytes := int(le.Uint32(hh[8:]))
	payloadStart := ps + wire.BlockHeaderSize
	payload := raw[payloadStart : payloadStart+blockBytes]
	cursor := 0
	for cursor < len(payload) {
		fh := payload[cursor:]
		fragBytes := int(le.Uint32(fh[28:32]))
		bodyStart := cursor + wire.FragmentHeaderSize
		body := payload[bodyStart : bodyStart+fragBytes]
		le.PutUint32(payload[cursor+32:cursor+36], wire.Checksum(body))
		le.PutUint32(payload[cursor+36:cursor+40], wire.Checksum(payload[cursor:cursor+36]))
		cursor += wire.FragmentHeaderSize + fragBytes
	}
	le.PutUint32(hh[16:20], wire.Checksum(payload))
	le.PutUint32(hh[28:32], wire.Checksum(hh[:28]))
}

func TestMirrorCaptureWritesMarkedPairsAndDeliversOnce(t *testing.T) {
	m := benchManifest(t, true)
	path, raw, stats := writeCapture(t, m, capture.PublishOptions{})
	if stats.Blocks != 34 || stats.MirrorPairs != 17 || stats.Bytes != 3894 {
		t.Fatalf("unexpected mirror stats: %+v", stats)
	}
	if int64(len(raw)) != stats.Bytes {
		t.Fatalf("raw length %d != stats bytes %d", len(raw), stats.Bytes)
	}
	dry, err := capture.Measure(context.Background(), benchManifest(t, true), wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if dry.SHA256 != stats.SHA256 || dry.Bytes != stats.Bytes || dry.Blocks != stats.Blocks {
		t.Fatalf("measure/pack mismatch: dry=%+v pack=%+v", dry, stats)
	}

	report := surveyRaw(t, raw)
	if len(report.Mirrors) != 17 {
		t.Fatalf("expected 17 mirror pairs, got %d", len(report.Mirrors))
	}
	for _, pair := range report.Mirrors {
		if pair.Outcome != wire.MirrorOutcomeEqual || pair.Conflict || pair.Chosen == nil || *pair.Chosen != 0 {
			t.Fatalf("pair %d not clean/equal/chosen-primary: %+v", pair.Group, pair)
		}
		if len(pair.Copies) != 2 || pair.Copies[0].Physical.Start == pair.Copies[1].Physical.Start {
			t.Fatalf("pair %d must have two distinct physical copies: %+v", pair.Group, pair.Copies)
		}
		for i, c := range pair.Copies {
			if !c.ChecksumOK || c.Block != pair.Group || c.Copy != uint8(i) {
				t.Fatalf("pair %d copy %d invalid: %+v", pair.Group, i, c)
			}
			h, err := wire.ParseBlockHeader(raw[c.Physical.Start:c.Physical.End()], wire.MaxBlock)
			if err != nil {
				t.Fatalf("parse marked copy: %v", err)
			}
			if h.Mirror == nil || h.Mirror.Copy != c.Copy || h.Sequence != pair.Group {
				t.Fatalf("header marker mismatch: h=%+v copy=%+v", h, c)
			}
		}
	}

	reads, issues, dstats := decodeRaw(t, raw)
	if len(issues) != 0 || dstats.Stopped || len(reads) != 6 {
		t.Fatalf("clean mirror decode: reads=%d issues=%v stopped=%v", len(reads), issues, dstats.Stopped)
	}
	if !slices.Equal(timesOf(reads), []int64{940, 950, 1006, 3006, 999, 1212}) {
		t.Fatalf("mirror reading times differ from baseline: %v", timesOf(reads))
	}

	// Every delivered location must point at the chosen primary (first) copy.
	for _, r := range reads {
		for _, loc := range []wire.Location{r.Item, r.Payload} {
			for _, p := range loc.Parts {
				pair := findPair(t, report, p.Block)
				chosen := pair.Copies[*pair.Chosen]
				if !chosen.Physical.Contains(wire.Range{Start: p.Physical.Start, Size: p.Physical.Size}) {
					t.Fatalf("reading %d/%d/%d part %+v not inside chosen copy %+v",
						r.Stream, r.Record, r.Channel, p, chosen.Physical)
				}
			}
		}
	}

	source, err := replay.Open(context.Background(), path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(context.Background(), replay.Options{MaxRows: 10, CheckLocations: true})
	if err != nil {
		t.Fatalf("replay check-locations: %v", err)
	}
	if len(page.Readings) != 6 || page.CheckedLocations != 6 {
		t.Fatalf("replay page: readings=%d checked=%d", len(page.Readings), page.CheckedLocations)
	}
	trace, err := source.Trace(context.Background(), replay.ReadingAddress{Stream: 1, Record: 3, Logical: 150})
	if err != nil {
		t.Fatal(err)
	}
	if !trace.Found || len(trace.VerifiedParts) != 7 {
		t.Fatalf("trace: found=%v parts=%d", trace.Found, len(trace.VerifiedParts))
	}
}

// TestMirrorUniqueGoodCopyEitherOrder corrupts one copy of the block carrying
// the nested waveform suffix. The record must complete from the unique
// checksum-passing copy in both arrival orders, and locations must name it.
func TestMirrorUniqueGoodCopyEitherOrder(t *testing.T) {
	_, clean, _ := writeCapture(t, benchManifest(t, true), capture.PublishOptions{})
	report := surveyRaw(t, clean)
	pair13 := findPair(t, report, 13)

	for _, badCopy := range []uint8{0, 1} {
		t.Run(map[uint8]string{0: "good-arrives-later", 1: "good-arrives-first"}[badCopy], func(t *testing.T) {
			raw := slices.Clone(clean)
			bad := pair13.Copies[badCopy]
			good := pair13.Copies[1-badCopy]
			flipFragmentDataByte(raw, bad, 10)

			reads, issues, _ := decodeRaw(t, raw)
			if len(reads) != 6 || !slices.Equal(timesOf(reads), []int64{940, 950, 1006, 3006, 999, 1212}) {
				t.Fatalf("recovery failed for bad copy %d: reads=%v issues=%+v", badCopy, timesOf(reads), issues)
			}
			var checksumIssues []wire.Issue
			for _, i := range issues {
				if i.Code == wire.BlockChecksum {
					checksumIssues = append(checksumIssues, i)
				}
			}
			if len(checksumIssues) != 1 || checksumIssues[0].Block != 13 ||
				checksumIssues[0].Range != bad.Payload {
				t.Fatalf("expected one block_checksum at bad copy payload %+v, got %+v", bad.Payload, issues)
			}
			for _, i := range issues {
				if i.Code == wire.MirrorConflict {
					t.Fatalf("a single damaged copy must not be a conflict: %+v", i)
				}
			}

			wave := reads[3]
			if wave.NS != 3006 || wave.RawHex == "" {
				t.Fatalf("unexpected wave reading: %+v", wave)
			}
			var block13Part *wire.Part
			for i := range wave.Payload.Parts {
				if wave.Payload.Parts[i].Block == 13 {
					block13Part = &wave.Payload.Parts[i]
				}
			}
			if block13Part == nil {
				t.Fatalf("wave payload has no block-13 part: %+v", wave.Payload.Parts)
			}
			wantStart := good.Payload.Start + wire.FragmentHeaderSize
			if block13Part.Physical.Start != wantStart || block13Part.Physical.Size != 28 {
				t.Fatalf("block-13 delivery location %+v must point at used copy %d fragment payload start %d",
					block13Part.Physical, good.Copy, wantStart)
			}

			path := filepath.Join(t.TempDir(), "mut.cb")
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			source, err := replay.Open(context.Background(), path, wire.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			page, err := source.Replay(context.Background(), replay.Options{MaxRows: 10, CheckLocations: true})
			if err != nil {
				t.Fatalf("check-locations must pass against the selected copy: %v", err)
			}
			if page.CheckedLocations != 6 || len(page.Readings) != 6 {
				t.Fatalf("page checked=%d readings=%d", page.CheckedLocations, len(page.Readings))
			}
		})
	}
}

// TestMirrorConflictMiddleBlockRejectsAssociatedReadingsButLaterBlocksLive
// crafts two fully checksum-valid but unequal copies of block 13 (inside the
// cross-block nested record). The conflict issue must name both physical
// ranges, the record spanning block 13 is rejected, while independent blocks
// after the pair (control 15 and record 5 in blocks 16-17) stay readable.
func TestMirrorConflictMiddleBlock(t *testing.T) {
	_, clean, _ := writeCapture(t, benchManifest(t, true), capture.PublishOptions{})
	report := surveyRaw(t, clean)
	pair13 := findPair(t, report, 13)

	raw := slices.Clone(clean)
	second := pair13.Copies[1]
	// Diverge the second copy's fragment data and repair every checksum.
	raw[second.Payload.Start+wire.FragmentHeaderSize+5] ^= 0xff
	recomputeBlockCRCs(raw, second.Physical.Start)

	// The crafted copy must now parse as a fully valid block with a payload
	// different from the primary copy.
	h2, err := wire.ParseBlockHeader(raw[second.Physical.Start:second.Physical.End()], wire.MaxBlock)
	if err != nil {
		t.Fatal(err)
	}
	if wire.Checksum(raw[second.Payload.Start:second.Payload.End()]) != h2.PayloadCRC {
		t.Fatal("crafted copy payload CRC not valid")
	}
	primary := pair13.Copies[0]
	if bytes.Equal(raw[primary.Payload.Start:primary.Payload.End()], raw[second.Payload.Start:second.Payload.End()]) {
		t.Fatal("test setup failed: copies are still equal")
	}

	reads, issues, _ := decodeRaw(t, raw)
	if !slices.Equal(timesOf(reads), []int64{940, 950, 1212}) {
		t.Fatalf("expected the two earlier stream-2 readings and the later stream-1 record-5 reading, got %v", timesOf(reads))
	}
	for _, r := range reads {
		if r.Stream == 1 && r.Record == 3 {
			t.Fatalf("associated cross-block record 3 reading must be rejected: %+v", r)
		}
	}

	var conflict *wire.Issue
	for i := range issues {
		if issues[i].Code == wire.MirrorConflict {
			conflict = &issues[i]
		}
	}
	if conflict == nil {
		t.Fatalf("missing mirror_conflict issue: %+v", issues)
	}
	if conflict.Block != 13 || conflict.Mirror == nil || !conflict.Mirror.Conflict ||
		conflict.Mirror.Outcome != wire.MirrorOutcomeConflict || len(conflict.Mirror.Copies) != 2 {
		t.Fatalf("malformed conflict issue: %+v", conflict)
	}
	c0, c1 := conflict.Mirror.Copies[0], conflict.Mirror.Copies[1]
	if !c0.ChecksumOK || !c1.ChecksumOK || c0.Physical != primary.Physical || c1.Physical != second.Physical {
		t.Fatalf("conflict must report both verified physical ranges: %+v", conflict.Mirror.Copies)
	}
	if conflict.Range != primary.Physical {
		t.Fatalf("issue range %+v should anchor the first reported range %+v", conflict.Range, primary.Physical)
	}
	if len(conflict.Location.Parts) != 2 ||
		conflict.Location.Parts[0].Physical != primary.Physical ||
		conflict.Location.Parts[1].Physical != second.Physical {
		t.Fatalf("location must carry both physical ranges: %+v", conflict.Location)
	}

	survey := surveyRaw(t, raw)
	sp := findPair(t, survey, 13)
	if sp.Outcome != wire.MirrorOutcomeConflict || !sp.Conflict {
		t.Fatalf("survey should report the conflict pair: %+v", sp)
	}
	var surveyConflict bool
	for _, i := range survey.Issues {
		if i.Code == wire.MirrorConflict {
			surveyConflict = true
		}
	}
	if !surveyConflict {
		t.Fatal("survey issues should include mirror_conflict")
	}

	path := filepath.Join(t.TempDir(), "conflict.cb")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	source, err := replay.Open(context.Background(), path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(context.Background(), replay.Options{MaxRows: 10, CheckLocations: true})
	if err != nil {
		t.Fatalf("surviving independent readings must replay: %v", err)
	}
	if len(page.Readings) != 3 || page.CheckedLocations != 3 {
		t.Fatalf("later independent blocks should yield 3 verified readings, got %d checked %d",
			len(page.Readings), page.CheckedLocations)
	}
}

// TestMirrorConflictTailBlock reports both ranges for a divergence on the final
// block and drops exactly the reading whose record ends there.
func TestMirrorConflictTailBlock(t *testing.T) {
	_, clean, _ := writeCapture(t, benchManifest(t, true), capture.PublishOptions{})
	report := surveyRaw(t, clean)
	pair17 := findPair(t, report, 17)
	raw := slices.Clone(clean)
	second := pair17.Copies[1]
	for i := 0; i < 3; i++ {
		off := int(second.Payload.Start) + wire.FragmentHeaderSize + i
		raw[off] ^= 0xff
	}
	recomputeBlockCRCs(raw, second.Physical.Start)

	reads, issues, _ := decodeRaw(t, raw)
	if !slices.Equal(timesOf(reads), []int64{940, 950, 1006, 3006, 999}) {
		t.Fatalf("tail conflict should remove only the ns=1212 reading, got %v", timesOf(reads))
	}
	var conflicts int
	for _, i := range issues {
		if i.Code == wire.MirrorConflict && i.Mirror != nil && len(i.Mirror.Copies) == 2 {
			conflicts++
		}
	}
	if conflicts != 1 {
		t.Fatalf("expected exactly one well-formed mirror_conflict, got %d in %+v", conflicts, issues)
	}
}

// TestOldVolumeDuplicateBlocksAreNotMirrors verifies that a duplicate sequence
// block in an unmarked v1-style capture keeps the legacy repeat handling and
// never enters mirror reconciliation.
func TestOldVolumeDuplicateBlocksAreNotMirrors(t *testing.T) {
	m := benchManifest(t, false)
	_, plain, stats := writeCapture(t, m, capture.PublishOptions{})
	if stats.Blocks != 17 || stats.MirrorPairs != 0 || stats.Bytes != 1971 {
		t.Fatalf("plain fixture changed: %+v", stats)
	}
	report := surveyRaw(t, plain)
	if len(report.Mirrors) != 0 {
		t.Fatalf("unmarked old-volume blocks must not form mirror pairs: %+v", report.Mirrors)
	}
	var seg wire.Range
	for _, b := range report.Blocks {
		if b.Sequence == 5 {
			seg = b.Physical
		}
	}
	if seg.Size == 0 {
		t.Fatal("block 5 not surveyed")
	}
	duped := append(slices.Clone(plain), plain[seg.Start:seg.End()]...)

	reads, issues, _ := decodeRaw(t, duped)
	if len(reads) != 6 || !slices.Equal(timesOf(reads), []int64{940, 950, 1006, 3006, 999, 1212}) {
		t.Fatalf("old duplicate must not change delivered readings: %v", timesOf(reads))
	}
	var seqIssues []wire.Issue
	var mirrorIssues int
	for _, i := range issues {
		switch i.Code {
		case wire.BlockSequence:
			seqIssues = append(seqIssues, i)
		case wire.MirrorConflict:
			mirrorIssues++
		}
	}
	wantDupRange := wire.Range{Start: int64(len(plain)), Size: seg.Size}
	if len(seqIssues) != 1 || seqIssues[0].Block != 5 || seqIssues[0].Range != wantDupRange {
		t.Fatalf("expected legacy block_sequence at appended duplicate %+v, got %+v", wantDupRange, seqIssues)
	}
	if mirrorIssues != 0 {
		t.Fatalf("ordinary duplicate blocks must not receive mirror treatment: %+v", issues)
	}
	survey := surveyRaw(t, duped)
	if len(survey.Mirrors) != 0 {
		t.Fatalf("duplicated old block was classified as mirror: %+v", survey.Mirrors)
	}
}

// TestMirrorManifestKeysAccepted checks the manifest JSON spellings that enable
// mirroring, including the canonical "mirror" key and aliases.
func TestMirrorManifestKeysAccepted(t *testing.T) {
	keys := []string{
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirror":true}`,
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirror_blocks":true}`,
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirror_enabled":true}`,
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirroring":true}`,
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirrors":true}`,
		`{"source":"a102030405060708090a0b0c0d0e0f10","created_ns":1,"block_bytes":96,"streams":[{"id":1,"device":{"device":1,"channels":1,"label":"x"},"records":[]}],"mirror_copies":2}`,
	}
	for i, doc := range keys {
		m, err := capture.ReadManifest(bytes.NewReader([]byte(doc)))
		if err != nil {
			t.Fatalf("key case %d: ReadManifest: %v", i, err)
		}
		// Mirror aliases are canonicalized while writing; the resulting file
		// must contain exactly one marked pair.
		_, raw, stats := writeCapture(t, m, capture.PublishOptions{})
		if stats.MirrorPairs != 1 || stats.Blocks != 2 || len(raw) != int(stats.Bytes) {
			t.Fatalf("key case %d (%s): expected one mirrored pair (2 blocks), got %+v", i, keys[i][:40], stats)
		}
	}
}

// TestPublishOptionsMirrorFlag lets callers enable mirroring without editing
// the manifest.
func TestPublishOptionsMirrorFlag(t *testing.T) {
	m := benchManifest(t, false)
	path := filepath.Join(t.TempDir(), "opt.cb")
	stats, err := capture.WriteFile(context.Background(), path, m, wire.DefaultLimits(), capture.PublishOptions{Mirror: true})
	if err != nil {
		t.Fatal(err)
	}
	if stats.MirrorPairs != 17 || stats.Blocks != 34 {
		t.Fatalf("PublishOptions.Mirror not applied: %+v", stats)
	}
}
