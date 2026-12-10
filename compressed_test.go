package capsulebraid_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/compact"
	"capsulebraid/replay"
	"capsulebraid/wire"
)

// compressedManifest builds a two-stream capture whose stream 1 data record
// holds a normal sample followed by a compressed group with two samples.
func compressedManifest() capture.Manifest {
	band := wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "kPa"}
	anchor := wire.Anchor{ID: 1, Tick: 0, NS: 1000, Numerator: 1, Denominator: 1}
	sample := func(tick, value int64) capture.Node {
		return capture.Node{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: tick, Signed: &value}}
	}
	return capture.Manifest{
		Source:     "b102030405060708090a0b0c0d0e0f10",
		CreatedNS:  900,
		BlockBytes: 256,
		Quantum:    96,
		Lanes:      2,
		Streams: []capture.Stream{
			{
				ID:     1,
				Device: wire.Declaration{Device: 17, Channels: 1, Label: "pump"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{anchor}},
					{Kind: "data", Items: []capture.Node{
						{Band: &band},
						sample(1, 100),
						{Compressed: &capture.CompressedGroup{Items: []capture.Node{
							{Band: &band},
							sample(2, 200),
							sample(3, 300),
							{Marker: ptr("inside-compressed")},
						}}},
						sample(4, 400),
					}},
				},
			},
			{
				ID:     2,
				Device: wire.Declaration{Device: 29, Channels: 1, Label: "valve"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{anchor}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "pct"}},
						sample(9, 7),
					}},
				},
			},
		},
	}
}

func ptr(s string) *string { return &s }

func writeCompressed(t *testing.T, limits wire.Limits) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "compressed.cb")
	stats, err := capture.WriteFile(context.Background(), path, compressedManifest(), limits, capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.CompressedGroups != 1 || stats.ExpandedBytes <= stats.CompressedBytes {
		t.Fatalf("unexpected compression stats: %+v", stats)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func TestCompressedGroupRoundTripAndProvenance(t *testing.T) {
	ctx := context.Background()
	l := wire.DefaultLimits()
	path, raw := writeCompressed(t, l)
	reads, issues, stats := decodeBytes(t, raw, l)
	if len(issues) != 0 || stats.Stopped {
		t.Fatalf("issues=%v stats=%+v", issues, stats)
	}
	if len(reads) != 5 || stats.CompressedGroups != 1 || stats.ExpandedBytes <= 0 {
		t.Fatalf("reads=%d stats=%+v", len(reads), stats)
	}
	// Stream 1 order: plain, two expanded, plain; stream 2 keeps its own sample.
	var stream1, stream2 []wire.Reading
	for _, r := range reads {
		switch r.Stream {
		case 1:
			stream1 = append(stream1, r)
		case 2:
			stream2 = append(stream2, r)
		}
	}
	wantTicks := []int64{1, 2, 3, 4}
	wantValues := []int64{100, 200, 300, 400}
	if len(stream1) != 4 {
		t.Fatalf("stream 1 readings=%d", len(stream1))
	}
	for i, r := range stream1 {
		if r.Tick != wantTicks[i] || r.Signed == nil || *r.Signed != wantValues[i] {
			t.Fatalf("reading %d mismatch: %+v", i, r)
		}
	}
	if len(stream2) != 1 || stream2[0].Tick != 9 {
		t.Fatalf("stream 2 readings=%+v", stream2)
	}
	if stream1[0].Compressed != nil || stream1[3].Compressed != nil {
		t.Fatal("plain readings must not carry compression provenance")
	}
	for _, r := range stream1[1:3] {
		c := r.Compressed
		if c == nil || c.Algorithm != wire.ZlibAlgorithm || c.ExpandedBytes <= 0 {
			t.Fatalf("missing compression provenance: %+v", r)
		}
		if err := c.Group.Verify(int64(len(raw))); err != nil {
			t.Fatalf("group location unverifiable: %v", err)
		}
		if err := c.Payload.Verify(int64(len(raw))); err != nil {
			t.Fatalf("compressed payload location unverifiable: %v", err)
		}
		if len(r.Item.Parts) != 0 || len(r.Payload.Parts) != 0 {
			t.Fatal("expanded reading locations must be logical only")
		}
		// The original compressed bytes must physically cover the payload range.
		if !c.Group.First().Contains(c.Payload.First()) {
			t.Fatal("compressed payload range lies outside its group")
		}
	}
	// Physical readback through the replay pipeline, including decompression.
	source, err := replay.Open(ctx, path, l)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(ctx, replay.Options{CheckLocations: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Readings) != 5 || page.CheckedLocations != 5 {
		t.Fatalf("page=%+v", page)
	}
	// Trace an expanded reading: its anchor, sideband and group are all proven.
	// The data record is number 3 (catalog 1, control 2, data 3).
	trace, err := source.Trace(ctx, replay.ReadingAddress{
		Stream: 1, Record: 3, Logical: stream1[1].Item.Logical,
	})
	if err != nil || !trace.Found {
		t.Fatalf("trace=%+v err=%v", trace, err)
	}
	if trace.Reading.Compressed == nil {
		t.Fatal("trace lost compression provenance")
	}
	var roles []string
	for _, p := range trace.VerifiedParts {
		roles = append(roles, p.Role)
	}
	if !slices.Contains(roles, "compressed") {
		t.Fatalf("trace did not verify the compressed group: %v", roles)
	}
}

// corruptCompressedStream flips a byte inside the compressed payload and then
// re-seals every fragment and block that the change touches, so the physical
// layer still trusts the record and the failure is detected by the zlib
// checksum at the compressed-group boundary rather than by framing CRCs.
func corruptCompressedStream(t *testing.T, raw []byte, reads []wire.Reading) []byte {
	t.Helper()
	var loc wire.Location
	for _, r := range reads {
		if r.Compressed != nil {
			loc = r.Compressed.Payload
			break
		}
	}
	if len(loc.Parts) == 0 {
		t.Fatal("no compressed payload located")
	}
	out := bytes.Clone(raw)
	at := loc.Parts[0].Physical.Start + loc.Parts[0].Physical.Size/2
	out[at] ^= 0xff
	reseal(t, out)
	return out
}

// reseal recomputes every fragment payload CRC, fragment header CRC and block
// payload CRC in the file, preserving all framing while admitting the changed
// payload bytes.
func reseal(t *testing.T, raw []byte) {
	t.Helper()
	le := binary.LittleEndian
	pos := int64(wire.FileHeaderSize)
	for pos < int64(len(raw)) {
		if int64(len(raw))-pos < wire.BlockHeaderSize {
			t.Fatal("truncated block while resealing")
		}
		bh, err := wire.ParseBlockHeader(raw[pos:pos+wire.BlockHeaderSize], wire.MaxBlock)
		if err != nil {
			t.Fatalf("block header at %d: %v", pos, err)
		}
		payloadStart := pos + wire.BlockHeaderSize
		payloadEnd := payloadStart + int64(bh.Bytes)
		cursor := payloadStart
		for cursor < payloadEnd {
			fh, err := wire.ParseFragmentHeader(raw[cursor:])
			if err != nil {
				t.Fatalf("fragment header at %d: %v", cursor, err)
			}
			bodyStart := cursor + wire.FragmentHeaderSize
			bodyEnd := bodyStart + int64(fh.Bytes)
			le.PutUint32(raw[bodyStart-wire.FragmentHeaderSize+32:], wire.Checksum(raw[bodyStart:bodyEnd]))
			le.PutUint32(raw[cursor+36:], wire.Checksum(raw[cursor:cursor+36]))
			cursor = bodyEnd
		}
		le.PutUint32(raw[pos+16:], wire.Checksum(raw[payloadStart:payloadEnd]))
		le.PutUint32(raw[pos+28:], wire.Checksum(raw[pos:pos+28]))
		pos = payloadEnd
	}
}

func TestCompressedCorruptionOnlyLosesGroup(t *testing.T) {
	l := wire.DefaultLimits()
	_, raw := writeCompressed(t, l)
	goodReads, _, _ := decodeBytes(t, raw, l)
	damaged := corruptCompressedStream(t, raw, goodReads)
	reads, issues, stats := decodeBytes(t, damaged, l)
	if stats.Stopped {
		t.Fatalf("corruption must not stop the traversal: %+v", stats)
	}
	// Surviving readings: both plain stream-1 samples and the other stream.
	if len(reads) != 3 {
		t.Fatalf("expected three surviving readings, got %d: %+v", len(reads), reads)
	}
	survivors := map[int64]int{}
	for _, r := range reads {
		survivors[r.Tick]++
	}
	if survivors[1] != 1 || survivors[4] != 1 || survivors[9] != 1 || len(survivors) != 3 {
		t.Fatalf("survivors=%v", survivors)
	}
	if len(issues) != 1 {
		t.Fatalf("issues=%v", issues)
	}
	i := issues[0]
	if i.Code != wire.CompressedCorrupt || i.Impact != wire.LostRange ||
		i.Stream != 1 || i.Record != 3 || i.Block == 0 || i.Location == nil {
		t.Fatalf("corruption misclassified: %+v", i)
	}
}

func TestCompressedQuotaIsDistinctFromCorruption(t *testing.T) {
	l := wire.DefaultLimits()
	_, raw := writeCompressed(t, l)

	// Tight allowance: the declared expansion is already over budget.
	tight := l
	tight.ExpandedBytes = 8
	reads, issues, stats := decodeBytes(t, raw, tight)
	if stats.Stopped || len(reads) != 3 {
		t.Fatalf("quota must be recoverable: reads=%d stats=%+v", len(reads), stats)
	}
	if len(issues) != 1 || issues[0].Code != wire.CompressedQuota {
		t.Fatalf("expected one quota issue, got %+v", issues)
	}
	// Plain readings on both streams still replay.
	survivors := map[int64]int{}
	for _, r := range reads {
		survivors[r.Tick]++
	}
	if survivors[1] != 1 || survivors[4] != 1 || survivors[9] != 1 {
		t.Fatalf("survivors after quota: %v", survivors)
	}
}

func TestCompressedDirectQuotaAndCorruption(t *testing.T) {
	expanded := bytes.Repeat([]byte("bounded-waveform-0123456789"), 64)
	src, err := compact.Encode(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := compact.Decode(src, len(expanded)); err != nil || !bytes.Equal(got, expanded) {
		t.Fatalf("round trip failed: %v", err)
	}
	if _, err := compact.Decode(src, len(expanded)-1); wire.ErrorCode(err, "") != wire.CompressedQuota {
		t.Fatalf("expected quota error, got %v", err)
	}
	if _, err := compact.Decode(src[:len(src)-4], len(expanded)); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
		t.Fatalf("expected corrupt error, got %v", err)
	}
	bad := bytes.Clone(src)
	bad[len(bad)/2] ^= 0xff
	if _, err := compact.Decode(bad, len(expanded)); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
		t.Fatalf("expected corrupt error, got %v", err)
	}
}

func TestCompressedBoundaryFieldsRejectDamage(t *testing.T) {
	expanded := []byte("bounded-waveform")
	payload, err := compact.Encode(expanded)
	if err != nil {
		t.Fatal(err)
	}
	body, err := (wire.CompressedHeader{
		Algorithm:  wire.ZlibAlgorithm,
		Expanded:   uint32(len(expanded)),
		Compressed: uint32(len(payload)),
	}).Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	// A forged compressed length that disagrees with the item boundary is a
	// structural failure even before decompression is attempted.
	forged := bytes.Clone(body)
	le := binary.LittleEndian
	le.PutUint32(forged[5:], uint32(len(payload))+7)
	if _, _, err := wire.ParseCompressed(forged); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
		t.Fatalf("forged length accepted: %v", err)
	}
	// An unknown algorithm is structural rather than a quota breach.
	unknown := bytes.Clone(body)
	unknown[0] = 99
	if _, _, err := wire.ParseCompressed(unknown); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
		t.Fatalf("unknown algorithm accepted: %v", err)
	}
	// Trailing bytes inside the claimed compressed payload are rejected.
	if _, err := compact.Decode(append(payload, 0x01, 0x02), len(expanded)); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
		t.Fatalf("trailing bytes accepted: %v", err)
	}
}

func TestCompressedGroupsCannotNest(t *testing.T) {
	m := compressedManifest()
	nested := capture.CompressedGroup{Items: []capture.Node{
		{Compressed: &capture.CompressedGroup{Items: []capture.Node{
			{Marker: ptr("nested")},
		}}},
	}}
	m.Streams[0].Records[1].Items = append(m.Streams[0].Records[1].Items, capture.Node{Compressed: &nested})
	_, err := capture.Write(context.Background(), &bytes.Buffer{}, m, wire.DefaultLimits())
	if err == nil || !strings.Contains(err.Error(), "cannot be nested") {
		t.Fatalf("expected nesting rejection, got %v", err)
	}
}

func TestLegacyReadingsRemainReplayable(t *testing.T) {
	// The original v1 fixture contains no compressed groups and must keep
	// working unchanged, with provenance left empty.
	path, _ := captureFile(t)
	raw := rawCapture(t, path)
	reads, issues, stats := decodeBytes(t, raw, wire.DefaultLimits())
	if len(issues) != 0 || stats.Stopped || stats.CompressedGroups != 0 || len(reads) != 6 {
		t.Fatalf("legacy fixture changed behaviour: %+v issues=%v", stats, issues)
	}
	for _, r := range reads {
		if r.Compressed != nil {
			t.Fatal("legacy reading unexpectedly tagged as compressed")
		}
	}
}

func TestCompressedAuditExpectation(t *testing.T) {
	ctx := context.Background()
	l := wire.DefaultLimits()
	path, raw := writeCompressed(t, l)
	reads, _, _ := decodeBytes(t, raw, l)
	expectation := replay.Expectation{
		Filter:   replay.Filter{},
		Readings: []replay.ExpectedReading{},
		Issues:   []replay.ExpectedIssue{},
	}
	for _, r := range reads {
		row := replay.ExpectedReading{
			Stream: r.Stream, Device: r.Device, Record: r.Record, Channel: r.Channel,
			Clock: r.Clock, Tick: r.Tick, NS: r.NS, Uncertainty: r.Uncertainty,
			Quality: r.Quality, Revision: r.Revision, Unit: r.Unit,
			Signed: r.Signed, PayloadBytes: r.PayloadBytes,
		}
		if c := r.Compressed; c != nil {
			row.Compressed = &replay.ExpectedCompression{
				Algorithm:        c.Algorithm,
				ExpandedBytes:    c.ExpandedBytes,
				GroupRanges:      rangesOf(c.Group),
				CompressedRanges: rangesOf(c.Payload),
			}
		}
		expectation.Readings = append(expectation.Readings, row)
	}
	source, err := replay.Open(ctx, path, l)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	report, err := source.Audit(ctx, expectation, replay.AuditOptions{ReadBack: true})
	if err != nil || !report.Match || report.CheckedLocations != 5 {
		t.Fatalf("audit=%+v err=%v", report, err)
	}
}

func rangesOf(loc wire.Location) []wire.Range {
	out := make([]wire.Range, 0, len(loc.Parts))
	for _, p := range loc.Parts {
		out = append(out, p.Physical)
	}
	return out
}
