package decode

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"capsulebraid/scan"
	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type Handler struct {
	OnIssue   func(wire.Issue) error
	OnRecord  func(wire.RecordInfo) error
	OnReading func(wire.Reading) error
	OnDevice  func(wire.DeviceEvent) error
	OnMarker  func(wire.MarkerEvent) error
}

type Statistics struct {
	Physical          scan.Stats                `json:"physical"`
	Clocks            timeline.Stats            `json:"clocks"`
	Calibrations      timeline.CalibrationStats `json:"calibrations"`
	Records           int                       `json:"records"`
	Discarded         int                       `json:"discarded_records"`
	Devices           int                       `json:"devices"`
	Items             int                       `json:"items"`
	Readings          int                       `json:"readings"`
	Markers           int                       `json:"markers"`
	PeakActiveRecords int                       `json:"peak_active_records"`
	PeakReservedBytes int64                     `json:"peak_reserved_bytes"`
	Issues            int                       `json:"issues"`
	OmittedIssues     int                       `json:"omitted_issues"`
	Stopped           bool                      `json:"stopped"`
}

type state struct {
	ctx           context.Context
	limits        wire.Limits
	handler       Handler
	stats         Statistics
	clocks        *timeline.Book
	calibrations  *timeline.CalibrationBook
	issues        wire.IssueSink
	streams       map[uint32]*stream
	devices       map[uint64]uint32
	active        int
	reserved      int64
	itemCounter   wire.Counter
	sampleCounter wire.Counter
}

type stream struct {
	high      uint64
	decl      wire.Declaration
	current   *assembly
	discarded uint64
}

type assembly struct {
	kind   wire.RecordKind
	stream uint32
	record uint64
	total  int
	next   uint32
	data   []byte
	layout wire.Layout
}

type halted struct {
	issue wire.Issue
}

func (h halted) Error() string {
	return h.issue.Error()
}

func Run(ctx context.Context, f *scan.File, handler Handler) (Statistics, error) {
	limits := f.Limits()
	s := &state{
		ctx:           ctx,
		handler:       handler,
		limits:        limits,
		clocks:        timeline.NewBook(limits.Clocks),
		calibrations:  timeline.NewCalibrationBook(),
		issues:        wire.IssueSink{Max: limits.Issues, Deliver: handler.OnIssue},
		streams:       make(map[uint32]*stream),
		devices:       make(map[uint64]uint32),
		itemCounter:   wire.NewCounter("nested item", limits.Items),
		sampleCounter: wire.NewCounter("sample", limits.Samples),
	}
	physical, err := f.Walk(ctx, scan.Handler{
		OnIssue:    s.issues.Emit,
		OnGap:      s.onGap,
		OnFragment: s.onFragment,
	})
	var stop halted
	if errors.As(err, &stop) {
		s.stats.Stopped = true
		err = s.issues.Emit(stop.issue)
	}
	s.stats.Physical = physical
	s.stats.Stopped = s.stats.Stopped || physical.Stopped
	if err == nil && !s.stats.Stopped {
		err = s.finalize()
	}
	s.stats.Clocks = s.clocks.Stats()
	s.stats.Calibrations = s.calibrations.Stats()
	s.stats.Items = s.itemCounter.Used()
	s.stats.Readings = s.sampleCounter.Used()
	s.stats.Issues = s.issues.Count
	s.stats.OmittedIssues = s.issues.Omitted + physical.OmittedIssues
	return s.stats, err
}

func (s *state) getStream(f scan.Fragment) (*stream, error) {
	key := f.Header.Stream
	if existing := s.streams[key]; existing != nil {
		return existing, nil
	}
	if len(s.streams) >= s.limits.Streams {
		return nil, stopFragment(f, "stream budget exhausted")
	}
	out := &stream{}
	s.streams[key] = out
	return out, nil
}

func stopFragment(f scan.Fragment, message string) error {
	return halted{wire.Issue{
		Code: wire.ResourceLimit, Detail: message, Impact: wire.Stopped,
		Range: f.Physical, Block: f.Block, Stream: f.Header.Stream, Record: f.Header.Record,
	}}
}

func (s *state) onGap(at wire.Range) error {
	s.clocks.ResetAll()
	s.calibrations.ResetAll()
	for _, key := range s.streamIDs() {
		current := s.streams[key]
		if current.current == nil {
			continue
		}
		item := current.current
		s.discard(current, item.record)
		if err := s.issues.Emit(wire.Issue{
			Code: wire.IncompleteRecord, Detail: "physical gap intersects active assembly",
			Impact: wire.LostRecord, Range: at, Stream: item.stream, Record: item.record,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *state) streamIDs() []uint32 {
	keys := make([]uint32, 0, len(s.streams))
	for key := range s.streams {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func (s *state) finalize() error {
	for _, key := range s.streamIDs() {
		current := s.streams[key]
		if current.current == nil {
			continue
		}
		item := current.current
		s.discard(current, item.record)
		pos := item.layout.Position(0, len(item.data))
		if err := s.issues.Emit(wire.Issue{
			Code: wire.IncompleteRecord, Detail: "file ended before the last fragment",
			Impact: wire.LostRecord, Range: pos.First(), Stream: key, Record: item.record,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *state) finishAssembly(owner *stream) *assembly {
	item := owner.current
	owner.current = nil
	s.reserved -= int64(item.total)
	s.active--
	return item
}

func (s *state) discard(owner *stream, id uint64) {
	if owner.current != nil && owner.current.record == id {
		item := s.finishAssembly(owner)
		if isControlKind(item.kind) {
			s.clocks.Reset(item.stream)
		}
	}
	if owner.discarded != id {
		s.stats.Discarded++
		owner.discarded = id
	}
}

// isControlKind reports whether a record kind carries persistent clock or
// calibration updates and therefore invalidates trusted root mappings when
// its assembly is lost.
func isControlKind(kind wire.RecordKind) bool {
	return kind == wire.Control || kind == wire.CalibrationRecord
}

func (s *state) onFragment(f scan.Fragment) error {
	owner, err := s.getStream(f)
	if err != nil {
		return err
	}
	h := f.Header
	if h.Record < owner.high || (h.Record == owner.high && h.First()) {
		return s.chainIssue(f, wire.RecordSequence, "record ID repeats or moves backwards")
	}
	if h.Record > owner.high {
		if owner.current != nil {
			s.discard(owner, owner.current.record)
			if err := s.chainIssue(f, wire.IncompleteRecord, "new record arrived before active record was complete"); err != nil {
				return err
			}
		}
		owner.high = h.Record
	}
	if !f.ChecksumOK {
		s.discard(owner, h.Record)
		if isControlKind(h.Kind) {
			s.clocks.Reset(h.Stream)
		}
		return nil
	}
	if h.First() {
		if err := s.start(owner, f); err != nil {
			return err
		}
	} else if owner.current == nil {
		return s.orphan(owner, f)
	}
	item := owner.current
	if item.kind != h.Kind || item.total != int(h.Total) ||
		item.next != h.Ordinal || len(item.data) != int(h.Offset) {
		s.discard(owner, h.Record)
		if isControlKind(h.Kind) {
			s.clocks.Reset(h.Stream)
		}
		return s.chainIssue(f, wire.FragmentSequence, "fragment does not continue the active record")
	}
	if err := item.push(f); err != nil {
		return fmt.Errorf("scanner supplied an invalid fragment position: %w", err)
	}
	if h.Last() {
		return s.record(owner, s.finishAssembly(owner))
	}
	return nil
}

func (s *state) orphan(owner *stream, f scan.Fragment) error {
	h := f.Header
	if owner.discarded == h.Record {
		return nil
	}
	s.discard(owner, h.Record)
	if isControlKind(h.Kind) {
		s.clocks.Reset(h.Stream)
	}
	return s.chainIssue(f, wire.FragmentSequence, "continuation has no trusted first fragment")
}

func (s *state) start(owner *stream, f scan.Fragment) error {
	h := f.Header
	total := int(h.Total)
	if total > s.limits.RecordBytes {
		return stopFragment(f, "record exceeds byte budget")
	}
	if s.active >= s.limits.ActiveRecords {
		return stopFragment(f, "active record count exhausted")
	}
	if int64(total) > s.limits.ActiveBytes-s.reserved {
		return stopFragment(f, "active record bytes exhausted")
	}
	owner.current = &assembly{
		kind: h.Kind, record: h.Record, stream: h.Stream, total: total,
		data: make([]byte, 0, total),
	}
	s.reserved += int64(total)
	s.active++
	s.stats.PeakActiveRecords = max(s.stats.PeakActiveRecords, s.active)
	s.stats.PeakReservedBytes = max(s.stats.PeakReservedBytes, s.reserved)
	return nil
}

func (s *state) chainIssue(f scan.Fragment, code wire.Code, detail string) error {
	return s.issues.Emit(wire.Issue{
		Code: code, Detail: detail, Impact: wire.LostRecord,
		Range: f.Physical, Block: f.Block, Stream: f.Header.Stream, Record: f.Header.Record,
	})
}

func (a *assembly) push(f scan.Fragment) error {
	if err := a.layout.Append(wire.Part{
		Block: f.Block, Logical: len(a.data), Physical: f.Payload,
	}); err != nil {
		return err
	}
	a.data = append(a.data, f.Data...)
	a.next++
	return nil
}
