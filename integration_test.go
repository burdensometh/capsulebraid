package capsulebraid_test

import (
	"bytes"
	"context"
	"encoding/binary"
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

// inheritanceFixture declares root sidebands for both channels, then two sibling
// groups that each inherit them explicitly. Group 7 restates channel 1 with an
// advanced revision; group 8 inherits both channels without restating either.
func inheritanceFixture(t *testing.T) capture.Manifest {
	t.Helper()
	origin := int64(10)
	tick4, tick5, tick6, tick7, tick8 := int64(4), int64(5), int64(6), int64(7), int64(8)
	v12, v30, v40, v50, v60 := int64(-12), int64(30), int64(40), int64(50), int64(60)
	return capture.Manifest{
		Source: "c102030405060708090a0b0c0d0e0f10", CreatedNS: 900,
		BlockBytes: 128, Quantum: 64, Lanes: 2,
		Streams: []capture.Stream{{
			ID:     1,
			Device: wire.Declaration{Device: 41, Channels: 2, Label: "rig"},
			Records: []capture.Record{
				{Kind: "control", Anchors: []wire.Anchor{{
					ID: 1, Tick: 100, NS: 1000, Numerator: 3, Denominator: 2, Uncertainty: 2,
				}}},
				{Kind: "data", Items: []capture.Node{
					{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "kPa"}},
					{Band: &wire.Band{Channel: 2, Encoding: wire.Signed, Revision: 1, Unit: "C"}},
					{Group: &capture.Group{GroupHeader: wire.GroupHeader{ID: 7, Origin: origin}, Items: []capture.Node{
						{Inherit: &capture.Inherit{}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "kPa"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: tick4, Signed: &v12}},
						{Sample: &capture.Sample{Channel: 2, Clock: 1, Tick: tick5, Signed: &v30}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 3, Unit: "kPa"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: tick6, Signed: &v40}},
					}}},
					{Group: &capture.Group{GroupHeader: wire.GroupHeader{ID: 8, Origin: 20}, Items: []capture.Node{
						{Inherit: &capture.Inherit{}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: tick7, Signed: &v50}},
						{Sample: &capture.Sample{Channel: 2, Clock: 1, Tick: tick8, Signed: &v60}},
					}}},
				}},
			},
		}},
	}
}

func TestExplicitInheritanceResolvesAndTraces(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inherit.cb")
	if _, err := capture.WriteFile(ctx, path, inheritanceFixture(t), wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	raw := rawCapture(t, path)
	reads, issues, _ := decodeBytes(t, raw, wire.DefaultLimits())
	if len(issues) != 0 {
		t.Fatalf("unexpected issues: %+v", issues)
	}
	if len(reads) != 5 {
		t.Fatalf("readings=%d", len(reads))
	}
	// Group 7: channel 1 restated at revision 2, then 3; channel 2 inherited.
	// Group 8: both channels inherited from the root, revision 1.
	want := []struct {
		channel uint16
		scope   wire.Scope
		rev     uint32
	}{
		{1, "", 2},
		{2, wire.Parent, 1},
		{1, "", 3},
		{1, wire.Parent, 1},
		{2, wire.Parent, 1},
	}
	for i, r := range reads {
		w := want[i]
		if r.Channel != w.channel || r.BandOrigin.Scope != w.scope || r.Revision != w.rev {
			t.Fatalf("reading %d = channel %d scope %q rev %d", i, r.Channel, r.BandOrigin.Scope, r.Revision)
		}
		if w.scope == wire.Parent && (r.Inheritance == nil || r.Inheritance.Inherit.Group != r.Groups[len(r.Groups)-1]) {
			t.Fatalf("reading %d inherited without a cited inherit item: %+v", i, r.Inheritance)
		}
		// The applied declaration is always located by record and item offset;
		// Group is populated only when the supplier is an enclosing group.
		if w.scope == wire.Parent && r.BandOrigin.Record == 0 {
			t.Fatalf("reading %d inherited band lacks a supplier location", i)
		}
	}
	// The inherited band origin in group 8 points at the root declaration, not
	// at a restatement inside group 8.
	if reads[3].BandOrigin.Record != reads[3].Record || reads[3].BandOrigin.Item.Logical != 0 {
		t.Fatalf("inherited band origin=%+v", reads[3].BandOrigin)
	}
	source, err := replay.Open(ctx, path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	for _, r := range reads {
		trace, err := source.Trace(ctx, replay.ReadingAddress{Stream: r.Stream, Record: r.Record, Logical: r.Item.Logical})
		if err != nil || !trace.Found {
			t.Fatalf("trace %d/%d/%d: err=%v found=%v", r.Stream, r.Record, r.Item.Logical, err, trace.Found)
		}
		roles := map[string]int{}
		for _, p := range trace.VerifiedParts {
			roles[p.Role]++
		}
		if roles["sample"] == 0 || roles["sideband"] == 0 || roles["clock"] == 0 {
			t.Fatalf("reading %d trace missing a role: %+v", r.Item.Logical, trace.VerifiedParts)
		}
		if r.Inheritance != nil && roles["inherit"] == 0 {
			t.Fatalf("inherited reading trace omitted the inherit item: %+v", trace.VerifiedParts)
		}
	}
}

// patchItem replaces bytes of a logical item body and leaves the fragment and
// block checksums valid, so the decoder must reject the item on its own merits
// rather than discard the whole record for a checksum fault.
func patchItem(t *testing.T, raw []byte, itemPhysical int64, mutate func(body []byte)) {
	t.Helper()
	patchPhysical(t, raw, itemPhysical+wire.ItemHeaderSize, mutate)
}

// patchPhysical mutates bytes at an absolute physical offset inside a trusted
// fragment and repairs the enclosing checksums.
func patchPhysical(t *testing.T, raw []byte, at int64, mutate func(b []byte)) {
	t.Helper()
	le := binary.LittleEndian
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	survey, err := scan.Survey(context.Background(), file, scan.SurveyOptions{DescribeFragments: true, DetailLimit: 4096})
	if err != nil {
		t.Fatal(err)
	}
	fragStart := int64(-1)
	for _, f := range survey.Fragments {
		if f.Payload.Start <= at && at < f.Payload.End() {
			fragStart = f.Payload.Start - wire.FragmentHeaderSize
			break
		}
	}
	if fragStart < 0 {
		t.Fatalf("no fragment contains physical offset %d", at)
	}
	mutate(raw[at:])
	flen := int64(le.Uint32(raw[fragStart+28:]))
	le.PutUint32(raw[fragStart+32:], wire.Checksum(raw[fragStart+40:fragStart+40+flen]))
	le.PutUint32(raw[fragStart+36:], wire.Checksum(raw[fragStart:fragStart+36]))
	bs := fragStart
	for bs >= 0 && !bytes.Equal(raw[bs:bs+4], []byte("CBLK")) {
		bs--
	}
	if bs < 0 {
		t.Fatal("no block header found")
	}
	blockBytes := int64(le.Uint32(raw[bs+8:]))
	le.PutUint32(raw[bs+16:], wire.Checksum(raw[bs+32:bs+32+blockBytes]))
	le.PutUint32(raw[bs+28:], wire.Checksum(raw[bs:bs+28]))
}

func TestDamagedInheritedOverrideStopsOnlyThatChannel(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inherit.cb")
	if _, err := capture.WriteFile(ctx, path, inheritanceFixture(t), wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	base := rawCapture(t, path)
	reads, _, _ := decodeBytes(t, base, wire.DefaultLimits())
	if len(reads) != 5 {
		t.Fatalf("baseline readings=%d", len(reads))
	}

	// Group 7 restates channel 1 at revision 2. Damage that item by zeroing its
	// revision; the channel prefix still identifies it, so the override is
	// attributable and the decoder must stop channel 1 in group 7 only.
	damaged := slices.Clone(base)
	patchItem(t, damaged, reads[0].BandOrigin.Item.First().Start, func(body []byte) {
		binary.LittleEndian.PutUint32(body[4:], 0)
	})
	gotReads, gotIssues, _ := decodeBytes(t, damaged, wire.DefaultLimits())

	// Readings delivered: channel 2 inherited in group 7 still works, and both
	// channels of sibling group 8 still use their own root declarations.
	type point struct {
		channel uint16
		group   uint32
	}
	var delivered []point
	for _, r := range gotReads {
		delivered = append(delivered, point{r.Channel, r.Groups[len(r.Groups)-1]})
	}
	want := []point{{2, 7}, {1, 7}, {1, 8}, {2, 8}}
	if !slices.Equal(delivered, want) {
		t.Fatalf("delivered=%v want=%v issues=%+v", delivered, want, gotIssues)
	}
	var codes []wire.Code
	for _, i := range gotIssues {
		codes = append(codes, i.Code)
	}
	if !slices.Equal(codes, []wire.Code{wire.BandInvalid, wire.BandMissing}) {
		t.Fatalf("codes=%v issues=%+v", codes, gotIssues)
	}
	if gotIssues[1].Channel != 1 || gotIssues[1].Impact != wire.LostSample {
		t.Fatalf("stopped sample issue=%+v", gotIssues[1])
	}

	// The delivered group 7 channel 1 reading above is the revision-3 restatement
	// that follows the damaged revision-2 override, so a fresh declaration in
	// the same group restored that channel after the block.
}

func TestInheritOutsideGroupIsRejectedAtCapture(t *testing.T) {
	m := inheritanceFixture(t)
	v := int64(1)
	m.Streams[0].Records[1].Items = append([]capture.Node{
		{Inherit: &capture.Inherit{}},
		{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: v, Signed: &v}},
	}, m.Streams[0].Records[1].Items...)
	if _, err := capture.Measure(context.Background(), m, wire.DefaultLimits()); err == nil {
		t.Fatal("expected inheritance at the record root to be rejected")
	}
}

func TestMalformedInheritItemBlocksScopeUntilRedeclared(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inherit.cb")
	if _, err := capture.WriteFile(ctx, path, inheritanceFixture(t), wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	base := rawCapture(t, path)
	reads, _, _ := decodeBytes(t, base, wire.DefaultLimits())
	inherit := reads[3].Inheritance
	if inherit == nil {
		t.Fatal("group 8 reading should be inherited")
	}
	// Corrupt the inherit item header's reserved bytes. The item still has its
	// empty body, but it is no longer a well-formed declaration, so the scope
	// must stop delivering until a valid declaration returns.
	damaged := slices.Clone(base)
	patchPhysical(t, damaged, inherit.Inherit.Item.First().Start+2, func(b []byte) { b[0] = 1 })
	gotReads, gotIssues, _ := decodeBytes(t, damaged, wire.DefaultLimits())
	if len(gotReads) != 3 {
		t.Fatalf("delivered=%d want 3: %+v", len(gotReads), gotIssues)
	}
	for _, r := range gotReads {
		if r.Groups[len(r.Groups)-1] == 8 {
			t.Fatalf("group 8 reading delivered after a malformed inherit: %+v", r)
		}
	}
	var codes []wire.Code
	for _, i := range gotIssues {
		codes = append(codes, i.Code)
	}
	if !slices.Equal(codes, []wire.Code{wire.ItemHeaderInvalid, wire.BandMissing, wire.BandMissing}) {
		t.Fatalf("codes=%v issues=%+v", codes, gotIssues)
	}
}

func TestAuditPinsInheritanceProvenance(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "inherit.cb")
	if _, err := capture.WriteFile(ctx, path, inheritanceFixture(t), wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	source, err := replay.Open(ctx, path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	reads, _, _ := decodeBytes(t, rawCapture(t, path), wire.DefaultLimits())
	want := replay.Expectation{Filter: replay.Filter{}, Issues: []replay.ExpectedIssue{}}
	want.Readings = make([]replay.ExpectedReading, 0, len(reads))
	for _, r := range reads {
		e := replay.ExpectedReading{
			Stream: r.Stream, Device: r.Device, Record: r.Record, Channel: r.Channel,
			Groups: r.Groups, Clock: r.Clock, Tick: r.Tick, NS: r.NS, Uncertainty: r.Uncertainty,
			Quality: r.Quality, Revision: r.Revision, Unit: r.Unit, PayloadBytes: r.PayloadBytes,
		}
		if r.Signed != nil {
			v := *r.Signed
			e.Signed = &v
		}
		if r.BandOrigin.Scope != "" {
			e.AppliedScope = r.BandOrigin.Scope
		}
		if r.BandOrigin.Group != 0 {
			e.AppliedGroup = r.BandOrigin.Group
		}
		want.Readings = append(want.Readings, e)
	}
	report, err := source.Audit(ctx, want, replay.AuditOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Match {
		t.Fatalf("audit differences: %+v", report.Differences)
	}
	// A provenance expectation that names the wrong scope must be caught.
	want.Readings[1].AppliedScope = wire.Local
	report, err = source.Audit(ctx, want, replay.AuditOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if report.Match {
		t.Fatal("audit accepted a wrong applied scope for an inherited reading")
	}
}

func TestChildDamagedOverrideDoesNotSupersedeParent(t *testing.T) {
	ctx := context.Background()
	// Group 7 declares its own channel 1 sideband at revision 2, then contains a
	// child group 9 that restates channel 1 at a later revision. Damage the
	// child's restatement so it is attributable to channel 1. Group 9's channel
	// 1 sample must stop, but group 7's later channel 1 sample and group 9's
	// channel 2 sample must still use the valid declarations around it.
	v1, v2, v3, v4 := int64(1), int64(2), int64(3), int64(4)
	m := capture.Manifest{
		Source: "e102030405060708090a0b0c0d0e0f10", CreatedNS: 900,
		BlockBytes: 128, Quantum: 64, Lanes: 1,
		Streams: []capture.Stream{{
			ID:     1,
			Device: wire.Declaration{Device: 61, Channels: 2, Label: "rig"},
			Records: []capture.Record{
				{Kind: "control", Anchors: []wire.Anchor{{ID: 1, Tick: 0, NS: 0, Numerator: 1, Denominator: 1}}},
				{Kind: "data", Items: []capture.Node{
					{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "kPa"}},
					{Band: &wire.Band{Channel: 2, Encoding: wire.Signed, Revision: 1, Unit: "C"}},
					{Group: &capture.Group{GroupHeader: wire.GroupHeader{ID: 7, Origin: 0}, Items: []capture.Node{
						{Inherit: &capture.Inherit{}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 2, Unit: "kPa"}},
						{Group: &capture.Group{GroupHeader: wire.GroupHeader{ID: 9, Origin: 0}, Items: []capture.Node{
							{Inherit: &capture.Inherit{}},
							{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 4, Unit: "kPa"}},
							{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: v1, Signed: &v1}},
							{Sample: &capture.Sample{Channel: 2, Clock: 1, Tick: v2, Signed: &v2}},
						}}},
						{Band: &wire.Band{Channel: 1, Encoding: wire.Signed, Revision: 3, Unit: "kPa"}},
						{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: v3, Signed: &v3}},
					}}},
					{Sample: &capture.Sample{Channel: 1, Clock: 1, Tick: v4, Signed: &v4}},
				}},
			},
		}},
	}
	path := filepath.Join(t.TempDir(), "inherit.cb")
	if _, err := capture.WriteFile(ctx, path, m, wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	base := rawCapture(t, path)
	reads, issues, _ := decodeBytes(t, base, wire.DefaultLimits())
	if len(issues) != 0 || len(reads) != 4 {
		t.Fatalf("baseline: %d readings, %+v", len(reads), issues)
	}
	var childBand int64 = -1
	for _, r := range reads {
		if len(r.Groups) == 0 {
			continue
		}
		if r.Groups[len(r.Groups)-1] == 9 && r.Channel == 1 {
			childBand = r.BandOrigin.Item.First().Start
		}
	}
	if childBand < 0 {
		t.Fatal("child sideband position not found")
	}
	damaged := slices.Clone(base)
	patchItem(t, damaged, childBand, func(body []byte) { binary.LittleEndian.PutUint32(body[4:], 0) })
	gotReads, gotIssues, _ := decodeBytes(t, damaged, wire.DefaultLimits())
	var sawParent, sawSiblingChannel bool
	for _, r := range gotReads {
		if len(r.Groups) == 0 {
			continue
		}
		if r.Groups[len(r.Groups)-1] == 9 && r.Channel == 1 {
			t.Fatalf("damaged child channel 1 sample delivered: %+v", r)
		}
		if r.Groups[len(r.Groups)-1] == 9 && r.Channel == 2 {
			sawSiblingChannel = true
		}
		if len(r.Groups) == 1 && r.Groups[0] == 7 && r.Channel == 1 && r.Revision == 3 {
			sawParent = true
		}
	}
	if !sawParent || !sawSiblingChannel {
		t.Fatalf("parent=%v sibling=%v issues=%+v", sawParent, sawSiblingChannel, gotIssues)
	}
	var codes []wire.Code
	for _, i := range gotIssues {
		codes = append(codes, i.Code)
	}
	if !slices.Equal(codes, []wire.Code{wire.BandInvalid, wire.BandMissing}) {
		t.Fatalf("codes=%v issues=%+v", codes, gotIssues)
	}
}

func TestLegacyInGroupSidebandKeepsItsOriginalOrigin(t *testing.T) {
	path, _ := captureFile(t)
	reads, issues, _ := decodeBytes(t, rawCapture(t, path), wire.DefaultLimits())
	if len(issues) != 0 {
		t.Fatalf("issues=%+v", issues)
	}
	// The nested waveform declares its channel 2 sideband inside group 8. That
	// remains a local declaration with an unannotated origin, exactly as an older
	// volume recorded it, and it records no inheritance.
	wave := reads[3]
	if wave.Channel != 2 || !slices.Equal(wave.Groups, []uint32{7, 8}) {
		t.Fatalf("unexpected waveform reading: %+v", wave)
	}
	if wave.BandOrigin.Scope != "" || wave.BandOrigin.Group != 0 || wave.Inheritance != nil {
		t.Fatalf("local sideband gained provenance: %+v inheritance=%+v", wave.BandOrigin, wave.Inheritance)
	}
	if wave.BandOrigin.Record != 3 || wave.BandOrigin.Item.Logical != 131 {
		t.Fatalf("local sideband origin moved: %+v", wave.BandOrigin)
	}
	// The channel 1 reading in group 7 is likewise a plain local declaration.
	first := reads[2]
	if first.BandOrigin.Scope != "" || first.Inheritance != nil {
		t.Fatalf("group 7 sideband gained provenance: %+v", first.BandOrigin)
	}
}
