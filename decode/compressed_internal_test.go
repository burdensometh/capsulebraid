package decode

import (
	"context"
	"slices"
	"testing"

	"capsulebraid/compact"
	"capsulebraid/timeline"
	"capsulebraid/wire"
)

// trustedRecord compiles a data record body and wraps it as an assembly whose
// layout claims one trusted fragment, so failures inside a compressed group
// exercise the group-level recovery path rather than physical CRC handling.
func trustedRecord(t *testing.T, body []byte) *assembly {
	t.Helper()
	var layout wire.Layout
	if err := layout.Append(wire.Part{
		Block: 1, Logical: 0,
		Physical: wire.Range{Start: wire.FileHeaderSize, Size: int64(len(body))},
	}); err != nil {
		t.Fatal(err)
	}
	return &assembly{
		kind: wire.Data, stream: 1, record: 2, total: len(body),
		data: body, layout: layout,
	}
}

func compressedRecord(t *testing.T, compressed []wire.ItemKind, plain ...wire.ItemKind) *assembly {
	t.Helper()
	band, err := wire.AppendItem(nil, wire.Sideband, 0, mustEncode(t, wire.Band{
		Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "kPa",
	}))
	if err != nil {
		t.Fatal(err)
	}
	sample := func(tick, value int64) []byte {
		b, err := wire.AppendItem(nil, wire.Sample, 0, mustEncode(t, wire.Value{
			Channel: 1, Encoding: wire.Signed, Clock: 1, Tick: tick,
			Raw: wire.EncodeSigned(value),
		}))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var group []byte
	for _, k := range compressed {
		switch k {
		case wire.Sideband:
			group = append(group, band...)
		case wire.Sample:
			group = append(group, sample(2, 200)...)
			group = append(group, sample(3, 300)...)
		case wire.Marker:
			b, err := wire.AppendItem(nil, wire.Marker, 0, []byte("inside"))
			if err != nil {
				t.Fatal(err)
			}
			group = append(group, b...)
		}
	}
	payload, err := compact.Encode(group)
	if err != nil {
		t.Fatal(err)
	}
	header, err := (wire.CompressedHeader{
		Algorithm:  wire.ZlibAlgorithm,
		Expanded:   uint32(len(group)),
		Compressed: uint32(len(payload)),
	}).Encode(payload)
	if err != nil {
		t.Fatal(err)
	}
	item, err := wire.AppendItem(nil, wire.Compressed, 0, header)
	if err != nil {
		t.Fatal(err)
	}
	body := append([]byte{}, band...)
	body = append(body, sample(1, 100)...)
	body = append(body, item...)
	body = append(body, sample(4, 400)...)
	return trustedRecord(t, body)
}

func mustEncode(t *testing.T, v interface{ Encode() ([]byte, error) }) []byte {
	t.Helper()
	b, err := v.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newTestState(t *testing.T) *state {
	t.Helper()
	limits := wire.DefaultLimits()
	s := &state{
		ctx:           context.Background(),
		limits:        limits,
		clocks:        timeline.NewBook(limits.Clocks),
		streams:       map[uint32]*stream{},
		devices:       map[uint64]uint32{},
		itemCounter:   wire.NewCounter("item", limits.Items),
		sampleCounter: wire.NewCounter("sample", limits.Samples),
	}
	s.issues = wire.IssueSink{Max: limits.Issues}
	return s
}

// bindIssues routes emitted issues into the supplied slice.
func bindIssues(s *state, issues *[]wire.Issue) {
	s.issues.Deliver = func(i wire.Issue) error {
		*issues = append(*issues, i)
		return nil
	}
}

func anchorState(s *state) {
	tx := s.clocks.Begin(1)
	_ = tx.Set(wire.Anchor{ID: 1, Tick: 0, NS: 1000, Numerator: 1, Denominator: 1}, wire.Origin{})
	_ = tx.Commit()
}

func TestGroupIsolationWhenCompressedStreamFails(t *testing.T) {
	s := newTestState(t)
	anchorState(s)
	owner := &stream{decl: wire.Declaration{Device: 17, Channels: 1, Label: "pump"}}
	s.streams[1] = owner

	var reads []wire.Reading
	var issues []wire.Issue
	bindIssues(s, &issues)
	s.handler = Handler{
		OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil },
	}

	// Corrupt the compressed payload while the record framing stays trusted:
	// flipping a payload byte makes the zlib checksum reject the stream.
	a := compressedRecord(t, []wire.ItemKind{wire.Sideband, wire.Sample, wire.Marker})
	for pos := 0; pos < a.total; {
		item, err := wire.ReadItem(a.data, pos)
		if err != nil {
			t.Fatal(err)
		}
		if item.Kind == wire.Compressed {
			at := item.BodyStart() + wire.CompressedPrefix + 4
			a.data[at] ^= 0xff
			break
		}
		pos += item.Length()
	}
	if err := s.data(owner, a); err != nil {
		t.Fatal(err)
	}
	// Both plain samples survive; only the two expanded samples are lost.
	got := []int64{}
	for _, r := range reads {
		got = append(got, r.Tick)
	}
	if !slices.Equal(got, []int64{1, 4}) {
		t.Fatalf("surviving ticks=%v", got)
	}
	if len(issues) != 1 || issues[0].Code != wire.CompressedCorrupt ||
		issues[0].Impact != wire.LostRange || issues[0].Stream != 1 || issues[0].Record != 2 {
		t.Fatalf("issues=%+v", issues)
	}
}

func TestGroupQuotaLosesOnlyTheGroup(t *testing.T) {
	s := newTestState(t)
	s.limits.ExpandedBytes = 8
	anchorState(s)
	owner := &stream{decl: wire.Declaration{Device: 17, Channels: 1, Label: "pump"}}
	s.streams[1] = owner

	var reads []wire.Reading
	var issues []wire.Issue
	bindIssues(s, &issues)
	s.handler = Handler{
		OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil },
	}
	a := compressedRecord(t, []wire.ItemKind{wire.Sideband, wire.Sample})
	if err := s.data(owner, a); err != nil {
		t.Fatal(err)
	}
	got := []int64{}
	for _, r := range reads {
		got = append(got, r.Tick)
	}
	if !slices.Equal(got, []int64{1, 4}) {
		t.Fatalf("surviving ticks=%v", got)
	}
	if len(issues) != 1 || issues[0].Code != wire.CompressedQuota {
		t.Fatalf("issues=%+v", issues)
	}
}

func TestExpandedReadingsCarryProvenance(t *testing.T) {
	s := newTestState(t)
	anchorState(s)
	owner := &stream{decl: wire.Declaration{Device: 17, Channels: 1, Label: "pump"}}
	s.streams[1] = owner

	var reads []wire.Reading
	s.handler = Handler{OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil }}
	a := compressedRecord(t, []wire.ItemKind{wire.Sideband, wire.Sample})
	if err := s.data(owner, a); err != nil {
		t.Fatal(err)
	}
	if len(reads) != 4 {
		t.Fatalf("reads=%d", len(reads))
	}
	for i, r := range reads {
		expanded := i == 1 || i == 2
		if expanded && r.Compressed == nil {
			t.Fatalf("reading %d missing provenance", i)
		}
		if !expanded && r.Compressed != nil {
			t.Fatalf("plain reading %d tagged compressed", i)
		}
	}
	c := reads[1].Compressed
	if c.Algorithm != wire.ZlibAlgorithm || c.ExpandedBytes <= 0 ||
		len(c.Group.Parts) == 0 || len(c.Payload.Parts) == 0 {
		t.Fatalf("bad provenance: %+v", c)
	}
	if !c.Group.First().Contains(c.Payload.First()) {
		t.Fatal("compressed payload outside its group")
	}
}

func TestFailingGroupDoesNotPoisonLaterGroup(t *testing.T) {
	s := newTestState(t)
	anchorState(s)
	owner := &stream{decl: wire.Declaration{Device: 17, Channels: 1, Label: "pump"}}
	s.streams[1] = owner

	band, err := wire.AppendItem(nil, wire.Sideband, 0, mustEncode(t, wire.Band{
		Channel: 1, Encoding: wire.Signed, Revision: 1, Unit: "kPa",
	}))
	if err != nil {
		t.Fatal(err)
	}
	mkGroup := func() []byte {
		inner := append([]byte{}, band...)
		b, err := wire.AppendItem(nil, wire.Sample, 0, mustEncode(t, wire.Value{
			Channel: 1, Encoding: wire.Signed, Clock: 1, Tick: 7,
			Raw: wire.EncodeSigned(700),
		}))
		if err != nil {
			t.Fatal(err)
		}
		inner = append(inner, b...)
		payload, err := compact.Encode(inner)
		if err != nil {
			t.Fatal(err)
		}
		header, err := (wire.CompressedHeader{
			Algorithm: wire.ZlibAlgorithm, Expanded: uint32(len(inner)),
			Compressed: uint32(len(payload)),
		}).Encode(payload)
		if err != nil {
			t.Fatal(err)
		}
		item, err := wire.AppendItem(nil, wire.Compressed, 0, header)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}

	// First group is damaged; the second sibling is intact.
	bad := compressedRecord(t, []wire.ItemKind{wire.Sideband, wire.Sample})
	good := mkGroup()
	bad.data = append(bad.data, good...)
	bad.total = len(bad.data)
	bad.layout = wire.Layout{}
	if err := bad.layout.Append(wire.Part{
		Block: 1, Logical: 0,
		Physical: wire.Range{Start: wire.FileHeaderSize, Size: int64(bad.total)},
	}); err != nil {
		t.Fatal(err)
	}
	for pos := 0; pos < bad.total; {
		item, err := wire.ReadItem(bad.data, pos)
		if err != nil {
			t.Fatal(err)
		}
		if item.Kind == wire.Compressed {
			at := item.BodyStart() + wire.CompressedPrefix + 3
			bad.data[at] ^= 0xff
			break
		}
		pos += item.Length()
	}

	var reads []wire.Reading
	var issues []wire.Issue
	bindIssues(s, &issues)
	s.handler = Handler{OnReading: func(r wire.Reading) error { reads = append(reads, r); return nil }}
	if err := s.data(owner, bad); err != nil {
		t.Fatal(err)
	}
	// Plain samples (1, 4) and the intact second group (tick 7) all survive.
	got := map[int64]int{}
	for _, r := range reads {
		got[r.Tick]++
	}
	if got[1] != 1 || got[4] != 1 || got[7] != 1 || len(got) != 3 {
		t.Fatalf("survivors=%v", got)
	}
	if len(issues) != 1 || issues[0].Code != wire.CompressedCorrupt {
		t.Fatalf("issues=%+v", issues)
	}
}
