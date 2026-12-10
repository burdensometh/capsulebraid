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

func batchFixture(t *testing.T) (capture.Manifest, replay.Expectation) {
	t.Helper()
	mf, err := os.Open("testdata/bench-batch.json")
	if err != nil {
		t.Fatal(err)
	}
	defer mf.Close()
	m, err := capture.ReadManifest(mf)
	if err != nil {
		t.Fatal(err)
	}
	ef, err := os.Open("testdata/bench-batch-expected.json")
	if err != nil {
		t.Fatal(err)
	}
	defer ef.Close()
	e, err := replay.ReadExpectation(ef)
	if err != nil {
		t.Fatal(err)
	}
	return m, e
}

func TestBatchedTicksRebase(t *testing.T) {
	ctx := context.Background()
	l := wire.DefaultLimits()
	m, want := batchFixture(t)
	path := filepath.Join(t.TempDir(), "batch.cb")
	stats, err := capture.WriteFile(ctx, path, m, l, capture.PublishOptions{})
	if err != nil || !stats.Published {
		t.Fatalf("pack=%+v err=%v", stats, err)
	}
	raw := rawCapture(t, path)
	reads, issues, dec := decodeBytes(t, raw, l)
	if dec.Stopped {
		t.Fatalf("decoder stopped: %+v", dec)
	}
	// Members 0 and 1 of the middle batch follow valid deltas and stay
	// confirmed; the delta-2 member (index 2) and the one after it are lost.
	var got []int64
	for _, r := range reads {
		got = append(got, r.NS)
	}
	if !slices.Equal(got, []int64{1000, 1001, 1002, 1003, 1500, 1501, 2000, 2001, 2002}) {
		t.Fatalf("confirmed timestamps=%v", got)
	}
	var codes []wire.Code
	for _, issue := range issues {
		codes = append(codes, issue.Code)
	}
	if !slices.Equal(codes, []wire.Code{wire.BatchStep, wire.BatchStep}) {
		t.Fatalf("issues=%+v", issues)
	}
	// A confirmed batch member matches the same value as a single sample.
	if reads[4].Tick != 150 || reads[4].NS != 1500 || reads[4].AnchorTick != 150 {
		t.Fatalf("first confirmed batch member=%+v", reads[4])
	}
	if reads[6].NS != 2000 || reads[6].Batch == nil || reads[6].Batch.Members != 3 || !reads[6].Batch.Confirmed {
		t.Fatalf("fresh-base batch member=%+v", reads[6])
	}
	if len(reads[6].Batch.Item.Parts) == 0 {
		t.Fatalf("batch member cites no dependency prefix")
	}
	source, err := replay.Open(ctx, path, l)
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	audit, err := source.Audit(ctx, want, replay.AuditOptions{ReadBack: true})
	if err != nil || !audit.Match || audit.CheckedLocations != 9 {
		t.Fatalf("audit=%+v err=%v", audit, err)
	}
	for _, r := range reads {
		if r.Batch == nil {
			continue
		}
		if err := source.CheckReading(ctx, r); err != nil {
			t.Fatalf("readback of batch member %d/%d: %v", r.Batch.Index, r.Batch.Members, err)
		}
	}
	// Every confirmed member traces to its dependency prefix and base.
	trace, err := source.Trace(ctx, replay.ReadingAddress{Stream: 1, Record: 3, Logical: reads[3].Item.Logical})
	if err != nil || !trace.Found || trace.Reading == nil || trace.Reading.Batch == nil {
		t.Fatalf("trace=%+v err=%v", trace, err)
	}
	roles := map[string]bool{}
	for _, part := range trace.VerifiedParts {
		roles[part.Role] = true
	}
	if !roles["batch"] || !roles["batch_base"] || !roles["sideband"] {
		t.Fatalf("trace did not verify batch dependencies: %+v", trace.VerifiedParts)
	}
}

func TestBatchCursorPagingDistinguishesMembers(t *testing.T) {
	ctx := context.Background()
	l := wire.DefaultLimits()
	m, _ := batchFixture(t)
	path := filepath.Join(t.TempDir(), "batch.cb")
	if _, err := capture.WriteFile(ctx, path, m, l, capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	run := func(options replay.Options) replay.Page {
		t.Helper()
		source, err := replay.Open(ctx, path, l)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		page, err := source.Replay(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	first := run(replay.Options{MaxRows: 3, CheckLocations: true})
	if len(first.Readings) != 3 || first.Next == "" {
		t.Fatalf("first page=%+v", first)
	}
	second := run(replay.Options{MaxRows: 3, After: first.Next, CheckLocations: true})
	if len(second.Readings) != 3 || second.Readings[0].Tick != 103 {
		t.Fatalf("cursor skipped or repeated batch members: %+v", second.Readings[0])
	}
	third := run(replay.Options{MaxRows: 3, After: second.Next, CheckLocations: true})
	if third.Next != "" || len(third.Readings) != 3 || third.Readings[0].Tick != 200 {
		t.Fatalf("third page=%+v", third)
	}
}

func TestBatchStepIsolatedPerMember(t *testing.T) {
	ctx := context.Background()
	l := wire.DefaultLimits()
	m, _ := batchFixture(t)
	// Keep the first good batch and the risky middle batch, drop the fresh
	// one. The middle batch's second delta is out of range, so only its first
	// two members survive.
	m.Streams[0].Records[1].Items = m.Streams[0].Records[1].Items[:3]
	path := filepath.Join(t.TempDir(), "step.cb")
	if _, err := capture.WriteFile(ctx, path, m, l, capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	reads, issues, stats := decodeBytes(t, rawCapture(t, path), l)
	if stats.Stopped || len(reads) != 6 {
		t.Fatalf("reads=%d issues=%v stats=%+v", len(reads), issues, stats)
	}
	ns := make([]int64, 0, len(reads))
	for _, r := range reads {
		ns = append(ns, r.NS)
	}
	if !slices.Equal(ns, []int64{1000, 1001, 1002, 1003, 1500, 1501}) {
		t.Fatalf("confirmed members=%v", ns)
	}
	if len(issues) != 2 || issues[0].Code != wire.BatchStep ||
		issues[0].Range.Start >= issues[1].Range.Start {
		t.Fatalf("expected two ascending batch_step issues: %+v", issues)
	}
	if reads[0].Batch == nil || reads[0].Batch.Confirmed != true ||
		reads[0].Batch.Members != 4 || reads[0].Batch.Index != 0 {
		t.Fatalf("first member origin=%+v", reads[0].Batch)
	}
}
