// Package calibrationcheck exercises the CB05 atomic calibration-group
// contract through the production public packages. It lives in its own
// package so it cannot collide with task-level test files injected by the
// verifier.
package calibrationcheck_test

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
	"capsulebraid/decode"
	"capsulebraid/replay"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

// cb05JSONManifest is the canonical two-generation CB05 volume in manifest
// JSON form (same shape as testdata/cb05-calibration.json).
const cb05JSONManifest = `{
  "source": "cb05ca1b05ca1b05ca1b05ca1b050001",
  "created_ns": 5000,
  "block_bytes": 4096,
  "quantum": 2048,
  "lanes": 1,
  "streams": [
    {
      "id": 1,
      "device": {"device": 51, "channels": 2, "label": "paircal"},
      "records": [
        {"kind": "control", "calibration_groups": [{"id": 101, "members": [
          {"channel": 1, "clock": {"id": 11, "tick": 0, "ns": 1000, "numerator": 2, "denominator": 1, "uncertainty_ns": 1}},
          {"channel": 2, "clock": {"id": 12, "tick": 0, "ns": 2000, "numerator": 4, "denominator": 1, "uncertainty_ns": 2}}
        ]}]},
        {"kind": "data", "items": [
          {"sideband": {"channel": 1, "encoding": 1, "revision": 1, "unit": "kPa"}},
          {"sideband": {"channel": 2, "encoding": 1, "revision": 1, "unit": "V"}},
          {"sample": {"channel": 1, "clock": 11, "tick": 5, "signed": 100}},
          {"sample": {"channel": 2, "clock": 12, "tick": 3, "signed": 200}}
        ]},
        {"kind": "control", "calibration_groups": [{"id": 103, "members": [
          {"channel": 1, "clock": {"id": 31, "tick": 0, "ns": 5000, "numerator": 1, "denominator": 1}},
          {"channel": 2, "clock": {"id": 32, "tick": 0, "ns": 9000, "numerator": 2, "denominator": 1}}
        ]}]},
        {"kind": "data", "items": [
          {"sideband": {"channel": 1, "encoding": 1, "revision": 1, "unit": "kPa"}},
          {"sideband": {"channel": 2, "encoding": 1, "revision": 1, "unit": "V"}},
          {"sample": {"channel": 1, "clock": 31, "tick": 2, "signed": 101}},
          {"sample": {"channel": 2, "clock": 32, "tick": 10, "signed": 201}}
        ]}
      ]
    }
  ]
}`

const cb05Source = "cb05ca1b05ca1b05ca1b05ca1b050002"

func cb05Anchor(id uint32, tick, ns int64, num, den uint32, unc uint32) wire.Anchor {
	return wire.Anchor{ID: id, Tick: tick, NS: ns, Numerator: num, Denominator: den, Uncertainty: unc}
}

func cb05Band(ch uint16, unit string) capture.Node {
	return capture.Node{Band: &wire.Band{Channel: ch, Encoding: wire.Signed, Revision: 1, Unit: unit}}
}

func cb05Signed(ch uint16, clock uint32, tick int64, value int64) capture.Node {
	return capture.Node{Sample: &capture.Sample{Channel: ch, Clock: clock, Tick: tick, Signed: &value}}
}

// cb05RejectManifest builds the narrative volume:
//
//	G101 valid pair (clocks 11/12) -> D1 pair samples on the old group
//	G102 declared-valid pair (clocks 21/22), later corrupted at the
//	    member-2 denominator with recomputed CRCs
//	D2 samples still reference clocks 11/12, so they must stay on G101
//	G103 complete replacement pair (clocks 31/32) -> D3 pair samples
func cb05RejectManifest() capture.Manifest {
	return capture.Manifest{
		Source:     cb05Source,
		CreatedNS:  5000,
		BlockBytes: 8192,
		Quantum:    4096,
		Lanes:      1,
		Streams: []capture.Stream{{
			ID:     1,
			Device: wire.Declaration{Device: 51, Channels: 2, Label: "paircal"},
			Records: []capture.Record{
				{Kind: "control", CalibrationGroups: []capture.CalibrationGroup{{
					ID: 101,
					Members: []capture.CalibrationMember{
						{Channel: 1, Clock: ptrAnchor(cb05Anchor(11, 0, 1000, 2, 1, 1))},
						{Channel: 2, Clock: ptrAnchor(cb05Anchor(12, 0, 2000, 4, 1, 2))},
					},
				}}},
				{Kind: "data", Items: []capture.Node{
					cb05Band(1, "kPa"), cb05Band(2, "V"),
					cb05Signed(1, 11, 5, 100),
					cb05Signed(2, 12, 3, 200),
				}},
				{Kind: "control", CalibrationGroups: []capture.CalibrationGroup{{
					ID: 102,
					Members: []capture.CalibrationMember{
						{Channel: 1, Clock: ptrAnchor(cb05Anchor(21, 0, 3000, 1, 1, 0))},
						{Channel: 2, Clock: ptrAnchor(cb05Anchor(22, 0, 4000, 2, 1, 0))},
					},
				}}},
				{Kind: "data", Items: []capture.Node{
					cb05Band(1, "kPa"), cb05Band(2, "V"),
					cb05Signed(1, 11, 6, 101),
					cb05Signed(2, 12, 4, 201),
				}},
				{Kind: "control", CalibrationGroups: []capture.CalibrationGroup{{
					ID: 103,
					Members: []capture.CalibrationMember{
						{Channel: 1, Clock: ptrAnchor(cb05Anchor(31, 0, 5000, 1, 1, 0))},
						{Channel: 2, Clock: ptrAnchor(cb05Anchor(32, 0, 9000, 2, 1, 0))},
					},
				}}},
				{Kind: "data", Items: []capture.Node{
					cb05Band(1, "kPa"), cb05Band(2, "V"),
					cb05Signed(1, 31, 2, 102),
					cb05Signed(2, 32, 10, 202),
				}},
			},
		}},
	}
}

func ptrAnchor(a wire.Anchor) *wire.Anchor { return &a }

func cb05Write(t *testing.T, m capture.Manifest) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cb05.cb")
	if _, err := capture.WriteFile(context.Background(), path, m, wire.DefaultLimits(), capture.PublishOptions{}); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func cb05Decode(t *testing.T, raw []byte) ([]wire.Reading, []wire.Issue, decode.Statistics) {
	t.Helper()
	l := wire.DefaultLimits()
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), l)
	if err != nil {
		t.Fatal(err)
	}
	var readings []wire.Reading
	var issues []wire.Issue
	stats, err := decode.Run(context.Background(), file, decode.Handler{
		OnReading: func(r wire.Reading) error { readings = append(readings, r); return nil },
		OnIssue:   func(i wire.Issue) error { issues = append(issues, i); return nil },
	})
	if err != nil {
		t.Fatalf("decode.Run: %v", err)
	}
	return readings, issues, stats
}

func cb05Walk(t *testing.T, raw []byte) ([]scan.Fragment, []scan.Block) {
	t.Helper()
	file, err := scan.Open(bytes.NewReader(raw), int64(len(raw)), wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var fragments []scan.Fragment
	var blocks []scan.Block
	if _, err := file.Walk(context.Background(), scan.Handler{
		OnBlock:    func(b scan.Block) error { blocks = append(blocks, b); return nil },
		OnFragment: func(f scan.Fragment) error { fragments = append(fragments, f); return nil },
	}); err != nil {
		t.Fatalf("walk: %v", err)
	}
	return fragments, blocks
}

// cb05CorruptMember flips the G102 group's channel-2 anchor denominator to
// zero and recomputes every covering CRC so the record stays framing- and
// checksum-valid while the member is semantically bad.
func cb05CorruptMember(t *testing.T, raw []byte) (memberStart int64, block uint32) {
	t.Helper()
	goodGroup := wire.CalibrationGroup{ID: 102, Members: []wire.CalibrationMember{
		{Channel: 1, Anchor: cb05Anchor(21, 0, 3000, 1, 1, 0)},
		{Channel: 2, Anchor: cb05Anchor(22, 0, 4000, 2, 1, 0)},
	}}
	body, err := goodGroup.Encode()
	if err != nil {
		t.Fatal(err)
	}
	item, err := wire.AppendItem(nil, wire.Calibration, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	itemStart := bytes.Index(raw, item)
	if itemStart < 0 {
		t.Fatal("G102 calibration item not found in capture bytes")
	}
	// member 2 slot starts after item header (8), group prefix (8) and the
	// first member slot (36); the denominator sits 28 bytes into the slot.
	memberStart = int64(itemStart) + wire.ItemHeaderSize + wire.CalibrationGroupPrefix +
		wire.CalibrationMemberWidth
	denOff := memberStart + wire.CalibrationMemberPrefix + 24
	if raw[denOff] != 1 || binary.LittleEndian.Uint32(raw[denOff:denOff+4]) != 1 {
		t.Fatalf("expected denominator 1 at %d, got bytes %x", denOff, raw[denOff:denOff+4])
	}
	raw[denOff] = 0

	fragments, blocks := cb05Walk(t, raw)
	var fragment *scan.Fragment
	for i := range fragments {
		f := &fragments[i]
		if f.Physical.Start <= denOff && denOff < f.Physical.End() {
			fragment = f
			break
		}
	}
	if fragment == nil {
		t.Fatal("no fragment covers the corrupted member")
	}
	hStart := fragment.Physical.Start
	pStart := fragment.Payload.Start
	pLen := int(fragment.Header.Bytes)
	binary.LittleEndian.PutUint32(raw[hStart+32:], wire.Checksum(raw[pStart:pStart+int64(pLen)]))
	binary.LittleEndian.PutUint32(raw[hStart+36:], wire.Checksum(raw[hStart:hStart+36]))

	var blockInfo *scan.Block
	for i := range blocks {
		b := &blocks[i]
		if b.Physical.Start <= denOff && denOff < b.Physical.End() {
			blockInfo = b
			break
		}
	}
	if blockInfo == nil {
		t.Fatal("no block covers the corrupted member")
	}
	bStart := blockInfo.Physical.Start
	bPayload := blockInfo.Payload
	binary.LittleEndian.PutUint32(raw[bStart+16:], wire.Checksum(raw[bPayload.Start:bPayload.Start+bPayload.Size]))
	binary.LittleEndian.PutUint32(raw[bStart+28:], wire.Checksum(raw[bStart:bStart+28]))
	return memberStart, blockInfo.Sequence
}

func TestCB05BadMemberHoldsPreviousGroup(t *testing.T) {
	path, raw := cb05Write(t, cb05RejectManifest())
	memberStart, block := cb05CorruptMember(t, raw)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}

	readings, issues, stats := cb05Decode(t, raw)
	wantTimes := []int64{1010, 2012, 1012, 2016, 5002, 9020}
	gotTimes := make([]int64, 0, len(readings))
	for _, r := range readings {
		gotTimes = append(gotTimes, r.NS)
	}
	if !slices.Equal(gotTimes, wantTimes) {
		t.Fatalf("times=%v want %v", gotTimes, wantTimes)
	}

	// The four readings around the rejected G102 must all cite G101 gen 1
	// (declared in control record 2); the final pair cites the complete
	// replacement G103 gen 2 (control record 6).
	wantSource := []struct {
		group        uint32
		gen          uint64
		sourceRecord uint64
	}{{101, 1, 2}, {101, 1, 2}, {101, 1, 2}, {101, 1, 2}, {103, 2, 6}, {103, 2, 6}}
	for i, want := range wantSource {
		r := readings[i]
		if r.Calibration == nil || r.CalibrationGroup != want.group ||
			r.CalibrationGeneration != want.gen || r.CalibGroup != want.group ||
			r.CalibGeneration != want.gen {
			t.Fatalf("reading %d calibration provenance=%+v flat=%d/%d calib=%d/%d",
				i, r.Calibration, r.CalibrationGroup, r.CalibrationGeneration, r.CalibGroup, r.CalibGeneration)
		}
		if r.Calibration.Channel != r.Channel || r.Calibration.Clock != r.Clock ||
			r.Calibration.Record != want.sourceRecord {
			t.Fatalf("reading %d calibration source identity disagrees: %+v vs reading record %d",
				i, r.Calibration, r.Record)
		}
	}
	for _, r := range readings {
		if r.CalibrationGroup == 102 {
			t.Fatal("rejected group 102 was applied to a reading")
		}
	}

	if len(issues) != 1 {
		t.Fatalf("issues=%+v", issues)
	}
	issue := issues[0]
	if issue.Code != wire.CalibrationMemberInvalid || issue.Impact != wire.LostClock {
		t.Fatalf("unexpected issue code/impact: %+v", issue)
	}
	if issue.Stream != 1 || issue.Record != 4 || issue.Channel != 2 || issue.Clock != 22 ||
		issue.Block != block {
		t.Fatalf("bad member identity wrong: %+v (block=%d)", issue, block)
	}
	if issue.Range != (wire.Range{Start: memberStart, Size: wire.CalibrationMemberWidth}) {
		t.Fatalf("bad member range=%+v want start=%d size=%d", issue.Range, memberStart, wire.CalibrationMemberWidth)
	}
	if issue.Location == nil || len(issue.Location.Parts) != 1 ||
		issue.Location.Parts[0].Physical != issue.Range || issue.Location.Parts[0].Block != block {
		t.Fatalf("bad member location parts wrong: %+v", issue.Location)
	}
	if stats.Calibrations.CommittedGroups != 2 || stats.Calibrations.RejectedGroups != 1 {
		t.Fatalf("calibration stats=%+v", stats.Calibrations)
	}
	if stats.Stopped {
		t.Fatalf("decode stopped: %+v", stats)
	}

	// Replay with physical readback must agree and expose the same provenance.
	source, err := replay.Open(context.Background(), path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()
	page, err := source.Replay(context.Background(), replay.Options{MaxRows: 100, CheckLocations: true})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if len(page.Readings) != 6 || page.CheckedLocations != 6 || len(page.Issues) != 1 {
		t.Fatalf("page readings=%d checked=%d issues=%d", len(page.Readings), page.CheckedLocations, len(page.Issues))
	}
	if page.Readings[2].NS != 1012 || page.Readings[2].CalibrationGroup != 101 ||
		page.Readings[4].CalibrationGroup != 103 {
		t.Fatalf("replay provenance mismatch: %+v", page.Readings)
	}

	// Trace a retained-group reading and a new-group reading; both must prove
	// the exact calibration member anchor bytes.
	traceCases := []struct {
		addr  replay.ReadingAddress
		clock uint32
	}{
		{replay.ReadingAddress{Stream: 1, Record: readings[2].Record, Logical: readings[2].Item.Logical}, readings[2].Clock},
		{replay.ReadingAddress{Stream: 1, Record: readings[4].Record, Logical: readings[4].Item.Logical}, readings[4].Clock},
	}
	for _, tc := range traceCases {
		trace, err := source.Trace(context.Background(), tc.addr)
		if err != nil {
			t.Fatalf("trace %+v: %v", tc.addr, err)
		}
		if !trace.Found || trace.Clock == nil || trace.Clock.ID != tc.clock ||
			len(trace.VerifiedParts) == 0 {
			t.Fatalf("trace %+v unexpected: found=%v clock=%+v parts=%d",
				tc.addr, trace.Found, trace.Clock, len(trace.VerifiedParts))
		}
	}
}

func TestCB05JSONManifestTwoGenerationsAndAudit(t *testing.T) {
	// Self-contained JSON manifest using the canonical calibration_groups
	// schema and nested "clock" anchors.
	manifest, err := capture.ReadManifest(strings.NewReader(cb05JSONManifest))
	if err != nil {
		t.Fatalf("ReadManifest: %v", err)
	}
	path, raw := cb05Write(t, manifest)
	readings, issues, stats := cb05Decode(t, raw)
	if len(issues) != 0 || len(readings) != 4 || stats.Calibrations.CommittedGroups != 2 {
		t.Fatalf("readings=%d issues=%+v stats=%+v", len(readings), issues, stats.Calibrations)
	}
	want := []struct {
		channel uint16
		clock   uint32
		ns      int64
		group   uint32
		gen     uint64
	}{
		{1, 11, 1010, 101, 1},
		{2, 12, 2012, 101, 1},
		{1, 31, 5002, 103, 2},
		{2, 32, 9020, 103, 2},
	}
	for i, w := range want {
		r := readings[i]
		if r.Channel != w.channel || r.Clock != w.clock || r.NS != w.ns ||
			r.CalibrationGroup != w.group || r.CalibrationGeneration != w.gen {
			t.Fatalf("reading %d = ch%d clk%d ns%d group%d gen%d; want ch%d clk%d ns%d group%d gen%d",
				i, r.Channel, r.Clock, r.NS, r.CalibrationGroup, r.CalibrationGeneration,
				w.channel, w.clock, w.ns, w.group, w.gen)
		}
	}

	source, err := replay.Open(context.Background(), path, wire.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer source.Close()

	// Audit with an in-process expectation that pins calibration generations.
	group101 := uint32(101)
	gen1 := uint64(1)
	group103 := uint32(103)
	gen2 := uint64(2)
	expected := replay.Expectation{
		SourceID: manifest.Source,
		Filter:   replay.Filter{},
		Readings: []replay.ExpectedReading{
			{Stream: 1, Device: 51, Record: 3, Channel: 1, Clock: 11, Tick: 5, NS: 1010,
				Uncertainty: 1, Quality: 0, Revision: 1, Unit: "kPa", Signed: ptrInt64(100),
				PayloadBytes: 8, CalibrationGroup: &group101, CalibrationGeneration: &gen1},
			{Stream: 1, Device: 51, Record: 3, Channel: 2, Clock: 12, Tick: 3, NS: 2012,
				Uncertainty: 2, Quality: 0, Revision: 1, Unit: "V", Signed: ptrInt64(200),
				PayloadBytes: 8, CalibrationGroup: &group101, CalibrationGeneration: &gen1},
			{Stream: 1, Device: 51, Record: 5, Channel: 1, Clock: 31, Tick: 2, NS: 5002,
				Quality: 0, Revision: 1, Unit: "kPa", Signed: ptrInt64(101),
				PayloadBytes: 8, CalibrationGroup: &group103, CalibrationGeneration: &gen2},
			{Stream: 1, Device: 51, Record: 5, Channel: 2, Clock: 32, Tick: 10, NS: 9020,
				Quality: 0, Revision: 1, Unit: "V", Signed: ptrInt64(201),
				PayloadBytes: 8, CalibrationGroup: &group103, CalibrationGeneration: &gen2},
		},
		Issues: []replay.ExpectedIssue{},
	}
	report, err := source.Audit(context.Background(), expected, replay.AuditOptions{ReadBack: true})
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if !report.Match || report.CheckedLocations != 4 {
		t.Fatalf("audit match=%v checked=%d differences=%+v", report.Match, report.CheckedLocations, report.Differences)
	}
}

func ptrInt64(v int64) *int64 { return &v }

// TestCB05PhysicalGroupCorruptionKeepsPreviousGroup flips one member byte
// without repairing CRCs, so the fragment fails its payload checksum and the
// whole group record is discarded at the physical layer. The committed
// previous group must still serve both channels, and the later complete group
// must still take effect.
func TestCB05PhysicalGroupCorruptionKeepsPreviousGroup(t *testing.T) {
	_, raw := cb05Write(t, cb05RejectManifest())
	goodGroup := wire.CalibrationGroup{ID: 102, Members: []wire.CalibrationMember{
		{Channel: 1, Anchor: cb05Anchor(21, 0, 3000, 1, 1, 0)},
		{Channel: 2, Anchor: cb05Anchor(22, 0, 4000, 2, 1, 0)},
	}}
	body, err := goodGroup.Encode()
	if err != nil {
		t.Fatal(err)
	}
	item, err := wire.AppendItem(nil, wire.Calibration, 0, body)
	if err != nil {
		t.Fatal(err)
	}
	itemStart := bytes.Index(raw, item)
	if itemStart < 0 {
		t.Fatal("G102 item not found")
	}
	memberStart := int64(itemStart) + wire.ItemHeaderSize + wire.CalibrationGroupPrefix + wire.CalibrationMemberWidth
	denOff := memberStart + wire.CalibrationMemberPrefix + 24
	raw[denOff] ^= 0xff // corrupt the denominator byte; CRCs stay stale

	readings, issues, stats := cb05Decode(t, raw)
	wantTimes := []int64{1010, 2012, 1012, 2016, 5002, 9020}
	gotTimes := make([]int64, len(readings))
	for i, r := range readings {
		gotTimes[i] = r.NS
	}
	if !slices.Equal(gotTimes, wantTimes) {
		t.Fatalf("times=%v want %v", gotTimes, wantTimes)
	}
	wantGroups := []uint32{101, 101, 101, 101, 103, 103}
	for i, want := range wantGroups {
		if readings[i].CalibrationGroup != want {
			t.Fatalf("reading %d group=%d want %d", i, readings[i].CalibrationGroup, want)
		}
	}
	if len(issues) != 2 || issues[0].Code != wire.BlockChecksum || issues[1].Code != wire.FragmentChecksum {
		var codes []wire.Code
		for _, is := range issues {
			codes = append(codes, is.Code)
		}
		t.Fatalf("want block_checksum+fragment_checksum, got %v (%+v)", codes, issues)
	}
	fragIssue := issues[1]
	if fragIssue.Range.Start > memberStart || fragIssue.Range.End() < memberStart+wire.CalibrationMemberWidth {
		t.Fatalf("fragment issue range %+v does not cover bad member at %d", fragIssue.Range, memberStart)
	}
	if stats.Calibrations.CommittedGroups != 2 || stats.Calibrations.RejectedGroups != 0 {
		t.Fatalf("calibration stats=%+v", stats.Calibrations)
	}
}

func TestCB05LegacyFixtureRemainsPerClock(t *testing.T) {
	f, err := os.Open("../testdata/bench-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	manifest, err := capture.ReadManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	_, raw := cb05Write(t, manifest)
	readings, issues, stats := cb05Decode(t, raw)
	if len(issues) != 0 || stats.Stopped || len(readings) != 6 {
		t.Fatalf("legacy decode readings=%d issues=%+v stopped=%t", len(readings), issues, stats.Stopped)
	}
	wantTimes := []int64{940, 950, 1006, 3006, 999, 1212}
	gotTimes := make([]int64, len(readings))
	for i, r := range readings {
		gotTimes[i] = r.NS
		if r.Calibration != nil || r.CalibrationGroup != 0 || r.CalibrationGeneration != 0 {
			t.Fatalf("legacy reading %d carries calibration provenance: %+v", i, r.Calibration)
		}
	}
	if !slices.Equal(gotTimes, wantTimes) {
		t.Fatalf("legacy times=%v want %v", gotTimes, wantTimes)
	}
}
