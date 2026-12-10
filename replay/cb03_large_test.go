package replay_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/replay"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

const cb03RegKiB = 1024

type cb03RegConfig struct {
	BulkSamples int
	BulkChunk   int
	TailOpaque  int
	TailMany    int
	Corrupt     bool
}

type cb03RegTarget struct {
	Block        uint32
	Payload      wire.Range
	BlockPayload wire.Range
}

// cb03RegBuild writes the CB03 volume shape: catalog + root clock control,
// one long data record (>512 KiB of unselected channel-2 bulk) with the
// selected channel at its tail, and one independent later data record.
func cb03RegBuild(t *testing.T, path string, cfg cb03RegConfig) *cb03RegTarget {
	t.Helper()
	ctx := context.Background()
	bulkSamples := cfg.BulkSamples
	if bulkSamples == 0 {
		bulkSamples = 1200 // 1200 * 512 = 614400 bytes > 512 KiB
	}
	bulkChunk := cfg.BulkChunk
	if bulkChunk == 0 {
		bulkChunk = 512
	}
	var items []capture.Node
	items = append(items,
		capture.Node{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "sel"}},
		capture.Node{Band: &wire.Band{Channel: 2, Encoding: wire.Bytes, Revision: 1, Unit: "bulk"}},
	)
	for i := 0; i < bulkSamples; i++ {
		h := hex.EncodeToString(bytes.Repeat([]byte{byte(i + 1)}, bulkChunk))
		items = append(items, capture.Node{Sample: &capture.Sample{
			Channel: 2, Clock: 1, Tick: int64(1000 + i), Hex: &h,
		}})
	}
	switch {
	case cfg.TailOpaque > 0:
		h := stringsRepeat("5a", cfg.TailOpaque)
		items = append(items,
			capture.Node{Band: &wire.Band{Channel: 3, Encoding: wire.Bytes, Revision: 1, Unit: "tailwave"}},
			capture.Node{Sample: &capture.Sample{Channel: 3, Clock: 1, Tick: 88888, Hex: &h, Quality: 2}},
		)
	case cfg.TailMany > 0:
		for i := 0; i < cfg.TailMany; i++ {
			v := int64(1000 + i)
			items = append(items, capture.Node{Sample: &capture.Sample{
				Channel: 1, Clock: 1, Tick: int64(90000 + i), Signed: &v,
			}})
		}
	default:
		v := int64(4242)
		items = append(items, capture.Node{Sample: &capture.Sample{
			Channel: 1, Clock: 1, Tick: 99999, Signed: &v, Quality: 1,
		}})
	}
	manifest := capture.Manifest{
		Source:     "00112233445566778899aabbccddeeff",
		CreatedNS:  1000,
		BlockBytes: 512,
		Quantum:    128,
		Lanes:      1,
		Streams: []capture.Stream{{
			ID:     1,
			Device: wire.Declaration{Device: 7, Channels: 3, Label: "long-meas"},
			Records: []capture.Record{
				{Kind: "control", Anchors: []wire.Anchor{{ID: 1, Tick: 0, NS: 0, Numerator: 1, Denominator: 1}}},
				{Kind: "data", Items: items},
				{Kind: "data", Items: []capture.Node{
					{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "sel"}},
					{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: 555, Signed: cb03RegInt64(777)}},
				}},
			},
		}},
	}
	capLimits := wire.DefaultLimits()
	if _, err := capture.WriteFile(ctx, path, manifest, capLimits, capture.PublishOptions{}); err != nil {
		t.Fatalf("capture volume: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), capLimits)
	if err != nil {
		t.Fatal(err)
	}
	var fragments []scan.Fragment
	var blocks []scan.Block
	if _, err := file.Walk(ctx, scan.Handler{
		OnBlock: func(b scan.Block) error { blocks = append(blocks, b); return nil },
		OnFragment: func(f scan.Fragment) error {
			fragments = append(fragments, f)
			return nil
		},
	}); err != nil {
		t.Fatalf("survey volume: %v", err)
	}
	if !cfg.Corrupt {
		return nil
	}
	var target *cb03RegTarget
	for i := range fragments {
		f := &fragments[i]
		if f.Header.Stream == 1 && f.Header.Record == 3 && f.ChecksumOK &&
			f.Header.Offset >= 200000 && f.Header.Offset < 500000 && f.Header.Bytes == 128 {
			target = &cb03RegTarget{Block: f.Block, Payload: f.Payload}
			for _, b := range blocks {
				if b.Sequence == f.Block {
					target.BlockPayload = b.Payload
					break
				}
			}
			raw[f.Payload.Start+3] ^= 0xff
			break
		}
	}
	if target == nil {
		t.Fatal("could not locate an unselected bulk fragment to corrupt")
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return target
}

func cb03RegInt64(v int64) *int64 { return &v }

func stringsRepeat(s string, n int) string {
	out := make([]byte, 0, n*len(s))
	for i := 0; i < n; i++ {
		out = append(out, s...)
	}
	return string(out)
}

func cb03RegTightLimits() wire.Limits {
	l := wire.DefaultLimits()
	l.RecordBytes = 64 * cb03RegKiB
	l.ActiveBytes = 64 * cb03RegKiB
	return l
}

func cb03RegReplay(t *testing.T, path string, l wire.Limits, filter replay.Filter, rows int, after string, check bool) replay.Page {
	t.Helper()
	source, err := replay.Open(context.Background(), path, l)
	if err != nil {
		t.Fatalf("open replay: %v", err)
	}
	defer source.Close()
	page, err := source.Replay(context.Background(), replay.Options{
		Filter: filter, MaxRows: rows, After: after, CheckLocations: check,
	})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	return page
}

// The tail selection must survive a 64 KiB logical-record residency budget
// even though the record carries >512 KiB of unselected content, and the
// independent record after it must still be delivered.
func TestCB03TailSelectionWithinResidencyBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cb03-tail.cb")
	cb03RegBuild(t, path, cb03RegConfig{})
	filter := replay.Filter{Channels: []uint16{1}}

	page := cb03RegReplay(t, path, cb03RegTightLimits(), filter, 100, "", true)
	if page.Statistics.Stopped {
		t.Fatalf("replay stopped under the 64 KiB budget: issues=%+v", page.Issues)
	}
	if page.Statistics.PeakReservedBytes > 64*cb03RegKiB {
		t.Fatalf("peak resident logical bytes %d exceed 64 KiB", page.Statistics.PeakReservedBytes)
	}
	if len(page.Readings) != 2 || page.Matched != 2 {
		t.Fatalf("want tail + successor readings, got %d (matched=%d): %+v", len(page.Readings), page.Matched, page.Readings)
	}
	tail := page.Readings[0]
	if tail.Record != 3 || tail.Channel != 1 || tail.Tick != 99999 || tail.NS != 99999 ||
		tail.Signed == nil || *tail.Signed != 4242 || tail.PayloadBytes != 8 || len(tail.Payload.Parts) != 1 {
		t.Fatalf("unexpected tail reading: %+v", tail)
	}
	next := page.Readings[1]
	if next.Record != 4 || next.Tick != 555 || next.NS != 555 || next.Signed == nil || *next.Signed != 777 {
		t.Fatalf("unexpected successor reading: %+v", next)
	}
	if len(page.Issues) != 0 || page.CheckedLocations != 2 {
		t.Fatalf("unexpected issues/checks: issues=%+v checked=%d", page.Issues, page.CheckedLocations)
	}

	// The streaming path must deliver byte-identical readings to the
	// whole-record decoder under generous limits.
	generous := cb03RegReplay(t, path, wire.DefaultLimits(), filter, 100, "", true)
	gotJSON, _ := json.Marshal(page.Readings)
	wantJSON, _ := json.Marshal(generous.Readings)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("tight-budget readings differ from default-budget readings\n got %s\nwant %s", gotJSON, wantJSON)
	}
}

// A selected value that spans many physical fragments keeps its original
// length and its per-segment locations; location readback must verify it.
func TestCB03SelectedValueAcrossPhysicalSlices(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cb03-wave.cb")
	const waveBytes = 4096
	cb03RegBuild(t, path, cb03RegConfig{TailOpaque: waveBytes})
	page := cb03RegReplay(t, path, cb03RegTightLimits(), replay.Filter{Channels: []uint16{3}}, 100, "", true)
	if page.Statistics.Stopped {
		t.Fatalf("replay stopped: %+v", page.Issues)
	}
	if len(page.Readings) != 1 {
		t.Fatalf("want exactly one selected wave reading, got %d: %+v", len(page.Readings), page.Readings)
	}
	r := page.Readings[0]
	if r.Record != 3 || r.Channel != 3 || r.PayloadBytes != waveBytes || len(r.RawHex)/2 != waveBytes {
		t.Fatalf("wave length wrong: payloadBytes=%d hexBytes=%d", r.PayloadBytes, len(r.RawHex)/2)
	}
	raw, err := hex.DecodeString(r.RawHex)
	if err != nil || !bytes.Equal(raw, bytes.Repeat([]byte{0x5a}, waveBytes)) {
		t.Fatalf("wave value bytes disagree with the captured payload: err=%v", err)
	}
	if len(r.Payload.Parts) < 2 {
		t.Fatalf("expected the value to span multiple physical parts, got %d", len(r.Payload.Parts))
	}
	var covered int64
	var prevEnd int64 = wire.FileHeaderSize
	for _, part := range r.Payload.Parts {
		if part.Block == 0 || part.Physical.Size <= 0 || part.Physical.Start < prevEnd {
			t.Fatalf("non-monotonic or invalid payload part: %+v", part)
		}
		prevEnd = part.Physical.End()
		covered += part.Physical.Size
	}
	if covered != waveBytes {
		t.Fatalf("segment sizes cover %d bytes, want %d", covered, waveBytes)
	}
	if page.CheckedLocations != 1 {
		t.Fatalf("expected physical readback of the wave, checked=%d", page.CheckedLocations)
	}
}

// A checksum failure in an unselected bulk fragment must keep the exact
// fragment classification and range, invalidate the whole named record (so
// its tail reading is absent), and leave the later independent record live.
func TestCB03UnselectedFragmentChecksumFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cb03-corrupt.cb")
	target := cb03RegBuild(t, path, cb03RegConfig{Corrupt: true})
	if target == nil {
		t.Fatal("missing corruption target")
	}
	page := cb03RegReplay(t, path, cb03RegTightLimits(), replay.Filter{Channels: []uint16{1}}, 100, "", true)
	if page.Statistics.Stopped {
		t.Fatalf("corruption must be classified, not stop traversal: %+v", page.Issues)
	}
	var fragIssue, blockIssue *wire.Issue
	for i := range page.Issues {
		is := page.Issues[i]
		switch is.Code {
		case wire.FragmentChecksum:
			fragIssue = &page.Issues[i]
		case wire.BlockChecksum:
			blockIssue = &page.Issues[i]
		}
	}
	if fragIssue == nil {
		t.Fatalf("missing fragment_checksum issue: %+v", page.Issues)
	}
	if fragIssue.Impact != wire.LostRecord || fragIssue.Stream != 1 || fragIssue.Record != 3 ||
		fragIssue.Block != target.Block || fragIssue.Range != target.Payload {
		t.Fatalf("bad fragment classification/range not preserved:\n got %+v\nwant block=%d range=%+v",
			*fragIssue, target.Block, target.Payload)
	}
	if blockIssue == nil || blockIssue.Block != target.Block || blockIssue.Impact != wire.Notice {
		t.Fatalf("missing/incorrect block_checksum issue: %+v", blockIssue)
	}
	if !blockIssue.Range.Contains(target.Payload) {
		t.Fatalf("block range %+v does not contain bad fragment payload %+v", blockIssue.Range, target.Payload)
	}
	for _, r := range page.Readings {
		if r.Record == 3 {
			t.Fatalf("damaged record 3 produced a trusted reading: %+v", r)
		}
	}
	if len(page.Readings) != 1 || page.Readings[0].Record != 4 ||
		page.Readings[0].Signed == nil || *page.Readings[0].Signed != 777 {
		t.Fatalf("later independent record must still deliver: %+v", page.Readings)
	}
	if page.CheckedLocations != 1 {
		t.Fatalf("only the surviving record should be read back, checked=%d", page.CheckedLocations)
	}
}

// Cursor pagination over a long selected tail must remain stable through the
// streaming engine and resume at the exact reading boundary.
func TestCB03CursorPaginationAcrossLongSelection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cb03-pages.cb")
	const tailMany = 60
	cb03RegBuild(t, path, cb03RegConfig{TailMany: tailMany})
	source, err := replay.Open(context.Background(), path, cb03RegTightLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	filter := replay.Filter{Channels: []uint16{1}}
	var got []wire.Reading
	after := ""
	pages := 0
	for {
		page, err := source.Replay(context.Background(), replay.Options{
			Filter: filter, MaxRows: 5, After: after,
		})
		if err != nil {
			t.Fatalf("page %d: %v", pages+1, err)
		}
		pages++
		got = append(got, page.Readings...)
		if page.Next == "" {
			break
		}
		after = page.Next
		if pages > 100 {
			t.Fatal("pagination did not terminate")
		}
	}
	if len(got) != tailMany+1 {
		t.Fatalf("want %d selected readings, got %d", tailMany+1, len(got))
	}
	for i := 0; i < tailMany; i++ {
		r := got[i]
		wantTick := int64(90000 + i)
		wantValue := int64(1000 + i)
		if r.Record != 3 || r.Tick != wantTick || r.NS != wantTick || r.Signed == nil || *r.Signed != wantValue {
			t.Fatalf("tail reading %d out of order: %+v", i, r)
		}
	}
	last := got[tailMany]
	if last.Record != 4 || last.Signed == nil || *last.Signed != 777 {
		t.Fatalf("successor reading missing at end of pagination: %+v", last)
	}
	if pages != (tailMany+1+4)/5 {
		t.Fatalf("unexpected page count %d", pages)
	}
}
