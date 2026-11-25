package capsulebraid_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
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

func fixture(t *testing.T) capture.Manifest {
	t.Helper()
	f, err := os.Open("testdata/bench-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := capture.ReadManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func expected(t *testing.T) replay.Expectation {
	t.Helper()
	f, err := os.Open("testdata/bench-expected.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	e, err := replay.ReadExpectation(f)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func captureFile(t *testing.T) (string, capture.Statistics) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.cb")
	stats, err := capture.WriteFile(context.Background(), path, fixture(t), wire.DefaultLimits(), capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return path, stats
}

func rawCapture(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func decodeBytes(t *testing.T, raw []byte, limits wire.Limits) ([]wire.Reading, []wire.Issue, decode.Statistics) {
	t.Helper()
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), limits)
	if err != nil {
		t.Fatal(err)
	}
	var reads []wire.Reading
	var issues []wire.Issue
	stats, err := decode.Run(context.Background(), file, decode.Handler{
		OnReading: func(r wire.Reading) error {
			reads = append(reads, r)
			return nil
		},
		OnIssue: func(issue wire.Issue) error {
			issues = append(issues, issue)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return reads, issues, stats
}

func TestCaptureSurveyDecodeAndReadback(t *testing.T) {
	path, packed := captureFile(t)
	m := fixture(t)
	l := wire.DefaultLimits()
	ctx := context.Background()
	dry, err := capture.Measure(ctx, m, l)
	if err != nil {
		t.Fatal(err)
	}
	if !packed.Published || dry.Published || packed.SHA256 != dry.SHA256 ||
		packed.Bytes != 1971 || packed.Blocks != 17 || packed.Samples != 6 || packed.Records != 9 {
		t.Fatalf("pack=%+v measure=%+v", packed, dry)
	}
	f := rawCapture(t, path)
	file, err := scan.Open(bytes.NewReader(f), int64(len(f)), l)
	if err != nil {
		t.Fatal(err)
	}
	survey, err := scan.Survey(ctx, file, scan.SurveyOptions{
		FirstBlock: 12, LastBlock: 13, DescribeFragments: true, DetailLimit: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(survey.Issues) != 0 || len(survey.Blocks) != 2 || len(survey.Fragments) != 2 ||
		survey.Blocks[0].Physical.Start != 1321 || survey.Fragments[1].Payload.Start != 1513 {
		t.Fatalf("unexpected physical survey: %+v", survey)
	}
	reads, issues, stats := decodeBytes(t, f, l)
	if len(issues) > 0 || stats.Stopped || len(reads) != 6 {
		t.Fatalf("issues=%v stats=%+v", issues, stats)
	}
	wave := reads[3]
	if wave.PayloadBytes != 72 || wave.NS != 3006 || wave.AnchorTick != 43 ||
		wave.Item.Logical != 150 || !slices.Equal(wave.Groups, []uint32{7, 8}) {
		t.Fatalf("unexpected nested sample: %+v", wave)
	}
	found := append(slices.Clone(f[1397:1441]), f[1513:1541]...)
	if hex.EncodeToString(found) != wave.RawHex {
		t.Fatal("opaque bytes disagree with the two physical locations")
	}
	source, err := replay.Open(ctx, path, l)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	audit, err := source.Audit(ctx, expected(t), replay.AuditOptions{ReadBack: true})
	if err != nil || !audit.Match || audit.CheckedLocations != 6 || audit.Source.SHA256 != packed.SHA256 {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	trace, err := source.Trace(ctx, replay.ReadingAddress{Stream: 1, Record: 3, Logical: 150})
	if err != nil || !trace.Found || len(trace.VerifiedParts) != 7 ||
		trace.Clock.ID != 2 || trace.Sideband.Revision != 2 {
		t.Fatalf("trace=%+v err=%v", trace, err)
	}
}

func TestKnownBadControlIsScoped(t *testing.T) {
	path, _ := captureFile(t)
	f := rawCapture(t, path)
	f[313] ^= 1
	readings, issues, stats := decodeBytes(t, f, wire.DefaultLimits())
	times := make([]int64, 0, len(readings))
	for _, reading := range readings {
		times = append(times, reading.NS)
	}
	if !slices.Equal(times, []int64{940, 950, 3006, 1212}) || stats.Stopped {
		t.Fatalf("times=%v stats=%+v", times, stats)
	}
	var codes []wire.Code
	for _, issue := range issues {
		codes = append(codes, issue.Code)
	}
	if !slices.Equal(codes, []wire.Code{wire.BlockChecksum, wire.FragmentChecksum, wire.ClockMissing, wire.ClockMissing}) {
		t.Fatalf("issues=%+v", issues)
	}
	if got := issues[1]; got.Stream != 1 || got.Record != 2 || got.Block != 3 ||
		got.Range != (wire.Range{Start: 313, Size: 40}) {
		t.Fatalf("control corruption has wrong position: %+v", got)
	}
	for _, issue := range issues[2:] {
		if issue.Stream != 1 || issue.Clock != 1 || issue.Channel != 1 {
			t.Fatalf("wrong clock dependency: %+v", issue)
		}
	}
}

func TestBudgetAndTruncatedTail(t *testing.T) {
	path, _ := captureFile(t)
	raw := rawCapture(t, path)
	l := wire.DefaultLimits()
	l.ActiveRecords = 1
	reads, issues, stats := decodeBytes(t, raw, l)
	if len(reads) != 0 || len(issues) != 1 || !stats.Stopped || stats.PeakActiveRecords != 1 ||
		stats.PeakReservedBytes != 297 || issues[0].Impact != wire.Stopped {
		t.Fatalf("unexpected constrained result: readings=%v issues=%v stats=%+v", reads, issues, stats)
	}
	reads, issues, stats = decodeBytes(t, raw[:len(raw)-4], wire.DefaultLimits())
	if stats.Stopped || len(reads) != 5 || len(issues) != 2 ||
		issues[0].Code != wire.BlockTruncated || issues[1].Code != wire.IncompleteRecord ||
		issues[1].Record != 5 {
		t.Fatalf("unexpected tail result: readings=%v issues=%v stats=%+v", len(reads), issues, stats)
	}
}

func TestReplayCursorAndNoClobber(t *testing.T) {
	path, _ := captureFile(t)
	ctx := context.Background()
	l := wire.DefaultLimits()
	m := fixture(t)
	original := rawCapture(t, path)
	m.CreatedNS++
	if _, err := capture.WriteFile(ctx, path, m, l, capture.PublishOptions{}); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected no-clobber publication to fail: %v", err)
	}
	if !bytes.Equal(original, rawCapture(t, path)) {
		t.Fatal("original file was changed")
	}
	run := func(options replay.Options) (replay.Page, error) {
		source, err := replay.Open(ctx, path, l)
		if err != nil {
			return replay.Page{}, err
		}
		defer source.Close()
		return source.Replay(ctx, options)
	}
	first, err := run(replay.Options{MaxRows: 2, CheckLocations: true})
	if err != nil || first.Next == "" || len(first.Readings) != 2 || first.CheckedLocations != 2 {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	second, err := run(replay.Options{MaxRows: 4, After: first.Next, CheckLocations: true})
	if err != nil || second.Next != "" || len(second.Readings) != 4 || second.Readings[0].NS != 1006 {
		t.Fatalf("second=%+v err=%v", second, err)
	}
	_, err = run(replay.Options{After: first.Next, Filter: replay.Filter{Channels: []uint16{2}}})
	if wire.ErrorCode(err, "") != wire.CursorInvalid {
		t.Fatalf("expected a selection mismatch, got %v", err)
	}
	if _, err := capture.WriteFile(ctx, path, m, l, capture.PublishOptions{Replace: true}); err != nil {
		t.Fatal(err)
	}
	_, err = run(replay.Options{After: first.Next})
	if wire.ErrorCode(err, "") != wire.SourceChanged {
		t.Fatalf("expected a source mismatch, got %v", err)
	}
}
