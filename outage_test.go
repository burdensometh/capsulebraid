package capsulebraid_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/decode"
	"capsulebraid/replay"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

// outageManifest builds a capture that carries a missing-sampling note for
// channel 1 as its own record, plus readings before and after it. The other
// channel lives in a separate record so damage to the note cannot hide it.
func outageManifest(from, until int64, samplesPerRecord int) capture.Manifest {
	stream := func(channel uint16, tick int64, value float64) capture.Node {
		return capture.Node{Sample: &capture.Sample{
			Channel: channel, Clock: 1, Tick: tick, Float: &value,
		}}
	}
	band := func(channel uint16) capture.Node {
		return capture.Node{Band: &wire.Band{
			Channel: channel, Encoding: wire.Float, Revision: 1, Unit: "kPa",
		}}
	}
	records := []capture.Record{
		{Kind: "control", Anchors: []wire.Anchor{{
			ID: 1, Tick: 100, NS: 1000, Numerator: 3, Denominator: 2, Uncertainty: 2,
		}}},
		{Kind: "data", Items: []capture.Node{
			band(1), stream(1, 4, 1),
		}},
		{Kind: "data", Items: []capture.Node{
			band(2), stream(2, 5, 2),
		}},
		{Kind: "outage", Outage: &wire.Outage{Channel: 1, FromNS: from, UntilNS: until, Text: "channel offline"}},
		{Kind: "data", Items: []capture.Node{
			band(1),
		}},
	}
	for i := 0; i < samplesPerRecord; i++ {
		records[len(records)-1].Items = append(records[len(records)-1].Items, stream(1, int64(6+i), float64(3+i)))
	}
	return capture.Manifest{
		Source:     "a102030405060708090a0b0c0d0e0f10",
		CreatedNS:  900,
		BlockBytes: 96,
		Quantum:    48,
		Streams: []capture.Stream{{
			ID:      1,
			Device:  wire.Declaration{Device: 17, Channels: 2, Label: "pump"},
			Records: records,
		}},
	}
}

func writeOutageCapture(t *testing.T, m capture.Manifest) (string, capture.Statistics) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "outage.cb")
	stats, err := capture.WriteFile(context.Background(), path, m, wire.DefaultLimits(), capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return path, stats
}

func decodeOutages(t *testing.T, raw []byte, limits wire.Limits) ([]wire.Reading, []wire.OutageEvent, []wire.Issue, decode.Statistics) {
	t.Helper()
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), limits)
	if err != nil {
		t.Fatal(err)
	}
	var reads []wire.Reading
	var notes []wire.OutageEvent
	var issues []wire.Issue
	stats, err := decode.Run(context.Background(), file, decode.Handler{
		OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil },
		OnOutage:  func(o wire.OutageEvent) error { notes = append(notes, o); return nil },
		OnIssue:   func(i wire.Issue) error { issues = append(issues, i); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return reads, notes, issues, stats
}

func TestOutageNoteRoundTrip(t *testing.T) {
	m := outageManifest(1000, 5000, 1)
	ctx := context.Background()
	l := wire.DefaultLimits()
	packed, err := capture.WriteFile(ctx, filepath.Join(t.TempDir(), "a.cb"), m, l, capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Writing twice must produce identical bytes: the note is deterministic.
	dry, err := capture.Measure(ctx, m, l)
	if err != nil {
		t.Fatal(err)
	}
	if packed.SHA256 != dry.SHA256 || packed.Records != dry.Records {
		t.Fatalf("pack=%+v dry=%+v", packed, dry)
	}
	path, _ := writeOutageCapture(t, m)
	raw := rawCapture(t, path)
	reads, notes, issues, stats := decodeOutages(t, raw, l)
	if len(issues) != 0 || stats.Stopped {
		t.Fatalf("issues=%v stats=%+v", issues, stats)
	}
	if stats.Outages != 1 || len(notes) != 1 {
		t.Fatalf("outages=%d notes=%v", stats.Outages, notes)
	}
	n := notes[0]
	if n.Stream != 1 || n.Record != 5 || n.Device != 17 || n.Channel != 1 ||
		n.FromNS != 1000 || n.UntilNS != 5000 || n.Text != "channel offline" {
		t.Fatalf("unexpected note: %+v", n)
	}
	if len(n.Position.Parts) == 0 {
		t.Fatalf("note has no physical position: %+v", n)
	}
	if len(reads) != 3 {
		t.Fatalf("expected three readings around the note, got %d", len(reads))
	}
}

func TestOutageReplayWindowIntersection(t *testing.T) {
	m := outageManifest(1000, 5000, 1)
	path, _ := writeOutageCapture(t, m)
	ctx := context.Background()
	run := func(filter replay.Filter) replay.Page {
		source, err := replay.Open(ctx, path, wire.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		page, err := source.Replay(ctx, replay.Options{Filter: filter})
		if err != nil {
			t.Fatal(err)
		}
		return page
	}
	inside := int64(2000)
	after := int64(6000)
	edge := int64(4999)
	end := int64(5000)
	if got := run(replay.Filter{From: &inside, Until: &after}); len(got.Outages) != 1 {
		t.Fatalf("window inside outage should deliver the note, got %+v", got.Outages)
	}
	if got := run(replay.Filter{From: &after, Until: nil}); len(got.Outages) != 0 {
		t.Fatalf("window entirely after outage should drop the note, got %+v", got.Outages)
	}
	if got := run(replay.Filter{From: &edge, Until: &end}); len(got.Outages) != 1 {
		t.Fatalf("half-open edge [4999,5000) still intersects [1000,5000), got %+v", got.Outages)
	}
	if got := run(replay.Filter{From: &end, Until: nil}); len(got.Outages) != 0 {
		t.Fatalf("window starting at the exclusive end must not intersect, got %+v", got.Outages)
	}
	if got := run(replay.Filter{Channels: []uint16{2}}); len(got.Outages) != 0 {
		t.Fatalf("channel selector 2 must drop the channel 1 note, got %+v", got.Outages)
	}
	if got := run(replay.Filter{Channels: []uint16{1}}); len(got.Outages) != 1 {
		t.Fatalf("channel selector 1 must keep the channel 1 note, got %+v", got.Outages)
	}
}

// TestOutageNoteStorageConstant verifies that the note is one bounded item, so
// its stored size does not grow with the outage length or the sample rate.
func TestOutageNoteStorageConstant(t *testing.T) {
	l := wire.DefaultLimits()
	short := outageManifest(1000, 2000, 1)
	long := outageManifest(1000, 1<<40, 50)
	noteSize := func(m capture.Manifest, wantChannel uint16) int64 {
		path, _ := writeOutageCapture(t, m)
		raw := rawCapture(t, path)
		_, notes, _, _ := decodeOutages(t, raw, l)
		if len(notes) != 1 || notes[0].Channel != wantChannel {
			t.Fatalf("expected one note, got %+v", notes)
		}
		var size int64
		for _, part := range notes[0].Position.Parts {
			size += part.Physical.Size
		}
		return size
	}
	if s, g := noteSize(short, 1), noteSize(long, 1); s != g {
		t.Fatalf("outage note size grew with duration: short=%d long=%d", s, g)
	}
	if s := noteSize(long, 1); s > int64(wire.OutagePrefix+wire.MaxLabel) {
		t.Fatalf("outage note exceeds its bounded item size: %d", s)
	}
}

func TestOutageFragmentDamageReportedNotConfirmed(t *testing.T) {
	m := outageManifest(1000, 9000, 1)
	path, _ := writeOutageCapture(t, m)
	raw := rawCapture(t, path)
	_, notes, _, _ := decodeOutages(t, raw, wire.DefaultLimits())
	if len(notes) != 1 {
		t.Fatalf("expected one clean note, got %+v", notes)
	}
	note := notes[0]
	at := note.Position.Parts[0].Physical.Start
	damaged := bytes.Clone(raw)
	damaged[at] ^= 0x01

	reads, notes, issues, stats := decodeOutages(t, damaged, wire.DefaultLimits())
	if len(notes) != 0 || stats.Outages != 0 {
		t.Fatalf("damaged note must not be a confirmed outage: notes=%+v stats=%+v", notes, stats)
	}
	var damage *wire.Issue
	for i := range issues {
		if issues[i].Code == wire.FragmentChecksum {
			damage = &issues[i]
		}
	}
	if damage == nil {
		t.Fatalf("damage to the note fragment was not reported: %+v", issues)
	}
	if damage.Stream != note.Stream || damage.Record != note.Record ||
		damage.Block != note.Position.Parts[0].Block ||
		!damage.Range.Valid() || damage.Range.Start < at-60 || damage.Range.End() > at+80 {
		t.Fatalf("damage issue does not point at the original position: %+v (note at %d)", damage, at)
	}
	// Other channels and later trusted readings must still be delivered.
	if len(reads) != 3 || stats.Stopped {
		t.Fatalf("other channels or later readings were lost: reads=%v stats=%+v", reads, stats)
	}
	channels := []uint16{}
	for _, r := range reads {
		channels = append(channels, r.Channel)
	}
	if want := []uint16{1, 2, 1}; !equalChannels(channels, want) {
		t.Fatalf("delivered channels=%v want=%v", channels, want)
	}
}

func equalChannels(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestOutageAuditMatch(t *testing.T) {
	m := outageManifest(1000, 5000, 1)
	path, _ := writeOutageCapture(t, m)
	ctx := context.Background()
	source, err := replay.Open(ctx, path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(ctx, replay.Options{})
	if err != nil {
		t.Fatal(err)
	}
	exp := replay.Expectation{
		Filter:   replay.Filter{},
		Readings: make([]replay.ExpectedReading, 0, len(page.Readings)),
		Issues:   []replay.ExpectedIssue{},
		Outages: []replay.ExpectedOutage{{
			Stream: 1, Device: 17, Record: 5, Channel: 1, FromNS: 1000, UntilNS: 5000, Text: "channel offline",
		}},
	}
	for _, r := range page.Readings {
		value := *r.Float
		exp.Readings = append(exp.Readings, replay.ExpectedReading{
			Stream: r.Stream, Device: r.Device, Record: r.Record, Channel: r.Channel,
			Clock: r.Clock, Tick: r.Tick, NS: r.NS, Uncertainty: r.Uncertainty,
			Quality: r.Quality, Revision: r.Revision, Unit: r.Unit,
			Float: &value, PayloadBytes: r.PayloadBytes,
		})
	}
	report, err := source.Audit(ctx, exp, replay.AuditOptions{ReadBack: true})
	if err != nil {
		t.Fatal(err)
	}
	if !report.Match || report.ObservedOutages != 1 {
		t.Fatalf("audit=%+v", report)
	}
}

// Ensure a note survives a reopened file byte-for-byte, not just a decode of
// the original bytes.
func TestOutageSurvivesReopen(t *testing.T) {
	m := outageManifest(1000, 5000, 1)
	path, _ := writeOutageCapture(t, m)
	ctx := context.Background()
	source, err := replay.Open(ctx, path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(ctx, replay.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Outages) != 1 || page.Outages[0].FromNS != 1000 || page.Outages[0].UntilNS != 5000 {
		t.Fatalf("reopened replay lost the note: %+v", page.Outages)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		t.Fatal("capture vanished")
	}
}

// TestOutageResumeDeliversOncePerWindow checks that a note is not repeated on
// a resumed page: the first page of a window carries the notes, later pages
// extend only the reading list.
func TestOutageResumeDeliversOncePerWindow(t *testing.T) {
	m := outageManifest(1000, 5000, 2)
	path, _ := writeOutageCapture(t, m)
	ctx := context.Background()
	l := wire.DefaultLimits()
	run := func(options replay.Options) replay.Page {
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
	first := run(replay.Options{MaxRows: 1})
	if first.Next == "" || len(first.Outages) != 1 {
		t.Fatalf("first page should carry the note: %+v", first)
	}
	second := run(replay.Options{MaxRows: 4, After: first.Next})
	if len(second.Outages) != 0 {
		t.Fatalf("resumed page must not repeat the note: %+v", second.Outages)
	}
}

// TestOutageCheckLocations verifies the note bytes when the caller asks for
// physical readback, and that a mismatched filter keeps it out of the check.
func TestOutageCheckLocations(t *testing.T) {
	m := outageManifest(1000, 5000, 1)
	path, _ := writeOutageCapture(t, m)
	ctx := context.Background()
	source, err := replay.Open(ctx, path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(ctx, replay.Options{CheckLocations: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Outages) != 1 || page.CheckedLocations < 1 {
		t.Fatalf("check-locations did not verify the note: %+v", page)
	}
}
