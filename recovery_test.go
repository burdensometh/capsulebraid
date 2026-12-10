package capsulebraid_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

// recoveryManifest interleaves two streams so a physical block holds more than
// one fragment. The last data record of every stream defines its own local
// clock and sideband, so a recovered successor can be trusted without any
// surviving root control.
func recoveryManifest() capture.Manifest {
	return capture.Manifest{
		Source:     "c30405060708090a0b0c0d0e0f101112",
		CreatedNS:  700,
		BlockBytes: 96,
		Quantum:    40,
		Lanes:      2,
		Streams: []capture.Stream{
			{
				ID:     1,
				Device: wire.Declaration{Device: 31, Channels: 1, Label: "alpha"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{
						{ID: 1, Tick: 0, NS: 1000, Numerator: 1, Denominator: 1},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "u"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 11, Signed: ptrInt64(101)}},
					}},
					{Kind: "data", Items: []capture.Node{
						{Anchor: &wire.Anchor{ID: 9, Tick: 0, NS: 5000, Numerator: 1, Denominator: 1}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "u"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 9, Tick: 22, Signed: ptrInt64(202)}},
					}},
				},
			},
			{
				ID:     2,
				Device: wire.Declaration{Device: 47, Channels: 1, Label: "beta"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{
						{ID: 1, Tick: 0, NS: 2000, Numerator: 1, Denominator: 1},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "v"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 33, Signed: ptrInt64(303)}},
					}},
					{Kind: "data", Items: []capture.Node{
						{Anchor: &wire.Anchor{ID: 8, Tick: 0, NS: 6000, Numerator: 1, Denominator: 1}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "v"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 8, Tick: 44, Signed: ptrInt64(404)}},
					}},
				},
			},
		},
	}
}

func ptrInt64(v int64) *int64 { return &v }

// packedRecoveryCapture writes the recovery manifest to an in-memory buffer.
func packedRecoveryCapture(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := capture.Write(context.Background(), &buf, recoveryManifest(), wire.DefaultLimits()); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// locateSharedBlock returns the payload range of the first physical block that
// contains two or more fragments, plus the absolute offset of its first
// fragment header.
func locateSharedBlock(t *testing.T, raw []byte, limits wire.Limits) (payload wire.Range, firstHeader int64) {
	t.Helper()
	f, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), limits)
	if err != nil {
		t.Fatal(err)
	}
	var blockPayload wire.Range
	fragSeen := 0
	var found bool
	_, err = f.Walk(context.Background(), scan.Handler{
		OnBlock: func(b scan.Block) error {
			blockPayload = b.Payload
			fragSeen = 0
			return nil
		},
		OnFragment: func(fr scan.Fragment) error {
			fragSeen++
			if fragSeen == 1 && !found {
				firstHeader = fr.Physical.Start
			}
			if fragSeen == 2 && !found {
				payload = blockPayload
				found = true
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatal("recovery fixture contains no multi-fragment block")
	}
	return payload, firstHeader
}

func TestFragmentHeaderFailureKeepsCredibleSuccessors(t *testing.T) {
	limits := wire.DefaultLimits()
	raw := packedRecoveryCapture(t)

	cleanReads, cleanIssues, cleanStats := decodeBytes(t, raw, limits)
	if len(cleanIssues) != 0 || len(cleanReads) != 4 {
		t.Fatalf("clean fixture changed: reads=%d issues=%v", len(cleanReads), cleanIssues)
	}

	payload, headerAt := locateSharedBlock(t, raw, limits)
	header, err := wire.ParseFragmentHeader(raw[headerAt:])
	if err != nil {
		t.Fatal(err)
	}
	// The failed fragment's own header+payload span is the only unowned region.
	firstSpan := int64(wire.FragmentHeaderSize + header.Bytes)
	unowned := wire.Range{Start: headerAt, Size: firstSpan}
	if unowned.End() > payload.End() {
		t.Fatalf("first fragment %+v extends outside block payload ending %d", unowned, payload.End())
	}

	damaged := bytes.Clone(raw)
	// Flip the final header-CRC byte: the magic and declared fields stay in
	// place, but the fragment header can no longer be trusted.
	damaged[headerAt+wire.FragmentHeaderSize-1] ^= 0xA5

	reads, issues, stats := decodeBytes(t, damaged, limits)
	if stats.Stopped {
		t.Fatalf("traversal stopped after a local header failure: %+v", stats)
	}

	if stats.Physical.GapBytes != unowned.Size {
		t.Fatalf("gap bytes = %d, want exactly %d (%+v)", stats.Physical.GapBytes, unowned.Size, unowned)
	}
	var headerIssue *wire.Issue
	var codes []wire.Code
	for i := range issues {
		codes = append(codes, issues[i].Code)
		if issues[i].Code == wire.FragmentHeaderInvalid {
			headerIssue = &issues[i]
		}
	}
	if headerIssue == nil {
		t.Fatalf("missing fragment_header_invalid issue, got %v", codes)
	}
	if headerIssue.Range != unowned {
		t.Fatalf("unowned range = %+v, want %+v", headerIssue.Range, unowned)
	}
	if headerIssue.Impact != wire.LostRange {
		t.Fatalf("header failure impact = %q, want %q", headerIssue.Impact, wire.LostRange)
	}

	type readingKey struct {
		stream uint32
		record uint64
	}
	got := make(map[readingKey]wire.Reading, len(reads))
	for _, r := range reads {
		got[readingKey{r.Stream, r.Record}] = r
	}
	// The self-contained successor (stream 2, record 4: local clock 8 and its
	// own sideband) is recovered from later blocks and replayed byte-for-byte as
	// in the undamaged capture.
	want, ok := got[readingKey{2, 4}]
	if !ok {
		t.Fatalf("self-contained successor reading was not recovered; reads=%+v", reads)
	}
	var clean wire.Reading
	for _, r := range cleanReads {
		if r.Stream == 2 && r.Record == 4 {
			clean = r
		}
	}
	if want.NS != clean.NS || want.Tick != clean.Tick || want.Revision != clean.Revision ||
		want.RawHex != clean.RawHex || !slices.Equal(want.Item.Parts, clean.Item.Parts) {
		t.Fatalf("recovered reading disagrees with clean read:\n got %+v\nwant %+v", want, clean)
	}

	// Later physical blocks are still traversed independently.
	if stats.Physical.End != int64(len(damaged)) || stats.Physical.Blocks != cleanStats.Physical.Blocks {
		t.Fatalf("later blocks were not traversed: end=%d blocks=%d clean blocks=%d",
			stats.Physical.End, stats.Physical.Blocks, cleanStats.Physical.Blocks)
	}
	for _, r := range reads {
		if err := r.Item.Verify(int64(len(damaged))); err != nil {
			t.Fatalf("recovered reading has unverifiable position: %v", err)
		}
	}
}

func TestFragmentHeaderFailureRejectsUnprovableSuccessor(t *testing.T) {
	limits := wire.DefaultLimits()
	raw := packedRecoveryCapture(t)
	_, headerAt := locateSharedBlock(t, raw, limits)

	damaged := bytes.Clone(raw)
	damaged[headerAt+wire.FragmentHeaderSize-1] ^= 0xA5

	reads, issues, stats := decodeBytes(t, damaged, limits)

	// The fragment named by the bad header can never be trusted, so no reading
	// is allowed to claim a byte from its untrusted header span.
	for _, r := range reads {
		for _, part := range r.Item.Parts {
			if part.Physical.Start >= headerAt && part.Physical.Start < headerAt+wire.FragmentHeaderSize {
				t.Fatalf("reading %d/%d claims a byte inside the untrusted header span", r.Stream, r.Record)
			}
		}
	}
	// Every unowned region is reported with a concrete, in-file byte range.
	for _, is := range issues {
		if is.Impact == wire.LostRange && (is.Range.Size <= 0 || is.Range.Start < wire.FileHeaderSize) {
			t.Fatalf("unowned region lacks a real position: %+v", is)
		}
	}
	// Records fully provable without the damaged fragment are still delivered,
	// so recovery must not collapse into an all-or-nothing block drop.
	if len(reads) == 0 {
		t.Fatal("no independently provable readings were recovered")
	}
	if stats.Physical.End != int64(len(damaged)) {
		t.Fatalf("traversal stopped before later blocks: end=%d", stats.Physical.End)
	}
}

// rootClockManifest mirrors recoveryManifest but the final records keep using
// their stream's persistent root clock instead of defining local ones. A gap
// that invalidates the trusted roots must therefore hold those successors back.
func rootClockManifest() capture.Manifest {
	return capture.Manifest{
		Source:     "b2030405060708090a0b0c0d0e0f1011",
		CreatedNS:  700,
		BlockBytes: 96,
		Quantum:    40,
		Lanes:      2,
		Streams: []capture.Stream{
			{
				ID:     1,
				Device: wire.Declaration{Device: 31, Channels: 1, Label: "alpha"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{
						{ID: 1, Tick: 0, NS: 1000, Numerator: 1, Denominator: 1},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "u"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 11, Signed: ptrInt64(101)}},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "u"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 22, Signed: ptrInt64(202)}},
					}},
				},
			},
			{
				ID:     2,
				Device: wire.Declaration{Device: 47, Channels: 1, Label: "beta"},
				Records: []capture.Record{
					{Kind: "control", Anchors: []wire.Anchor{
						{ID: 1, Tick: 0, NS: 2000, Numerator: 1, Denominator: 1},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "v"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 33, Signed: ptrInt64(303)}},
					}},
					{Kind: "data", Items: []capture.Node{
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "v"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 44, Signed: ptrInt64(404)}},
					}},
				},
			},
		},
	}
}

func TestFragmentHeaderFailureInvalidatesRootClockDependents(t *testing.T) {
	limits := wire.DefaultLimits()
	var buf bytes.Buffer
	if _, err := capture.Write(context.Background(), &buf, rootClockManifest(), limits); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()

	cleanReads, cleanIssues, _ := decodeBytes(t, raw, limits)
	if len(cleanIssues) != 0 || len(cleanReads) != 4 {
		t.Fatalf("root-clock fixture changed: reads=%d issues=%v", len(cleanReads), cleanIssues)
	}

	_, headerAt := locateSharedBlock(t, raw, limits)
	damaged := bytes.Clone(raw)
	damaged[headerAt+wire.FragmentHeaderSize-1] ^= 0xA5

	reads, issues, stats := decodeBytes(t, damaged, limits)

	var missing []wire.Issue
	for _, is := range issues {
		if is.Code == wire.ClockMissing {
			missing = append(missing, is)
		}
		if is.Impact == wire.LostRange && (is.Range.Size <= 0 || is.Range.Start < wire.FileHeaderSize) {
			t.Fatalf("unowned region lacks a real position: %+v", is)
		}
	}
	if len(missing) == 0 {
		t.Fatalf("root-clock-dependent successor was replayed without a trusted control; issues=%+v", issues)
	}
	// Every clock_missing must point at a concrete sample position in a later block.
	for _, is := range missing {
		if is.Range.Start <= headerAt || is.Impact != wire.LostSample {
			t.Fatalf("clock rejection has an unexpected position/impact: %+v", is)
		}
	}
	// Readings delivered before the damage stay byte-identical to the clean run.
	if len(reads) >= len(cleanReads) {
		t.Fatalf("root-clock dependents were not held back: got %d clean %d", len(reads), len(cleanReads))
	}
	if stats.Physical.End != int64(len(damaged)) {
		t.Fatalf("traversal stopped before later blocks: end=%d", stats.Physical.End)
	}
}

// TestUnreadableFragmentHeaderLeavesTailUnowned verifies that when no credible
// fragment header follows the failure, the block's remaining bytes are all
// reported as one unowned gap rather than silently skipped.
func TestUnreadableFragmentHeaderLeavesTailUnowned(t *testing.T) {
	limits := wire.DefaultLimits()
	raw := packedRecoveryCapture(t)
	payload, headerAt := locateSharedBlock(t, raw, limits)

	damaged := bytes.Clone(raw)
	// Corrupt the first header, then erase every later fragment magic in this
	// block so in-block resynchronization cannot find another credible header.
	damaged[headerAt+wire.FragmentHeaderSize-1] ^= 0xA5
	for at := headerAt + 1; at+2 <= payload.End(); at++ {
		if damaged[at] == 0xc1 && damaged[at+1] == 0xb4 {
			damaged[at] ^= 0xFF
		}
	}

	_, issues, stats := decodeBytes(t, damaged, limits)
	wantRange := wire.Range{Start: headerAt, Size: payload.End() - headerAt}
	if stats.Physical.GapBytes != wantRange.Size {
		t.Fatalf("tail gap = %d, want %d", stats.Physical.GapBytes, wantRange.Size)
	}
	found := false
	for _, is := range issues {
		if is.Code == wire.FragmentHeaderInvalid && is.Range == wantRange {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing whole-tail unowned issue %+v among %+v", wantRange, issues)
	}
	// The next physical block is still read independently after the bad block.
	if stats.Physical.End != int64(len(damaged)) {
		t.Fatalf("traversal did not reach later blocks: end=%d", stats.Physical.End)
	}
}
