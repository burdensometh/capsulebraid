package decode

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"capsulebraid/scan"
	"capsulebraid/timeline"
	"capsulebraid/wire"
)

// BoundedOptions configures the streaming replay decoder.
type BoundedOptions struct {
	// Keep, when non-nil, selects which decoded readings are retained for
	// delivery. Readings it rejects are discarded immediately; the replay
	// filter already owns channel/time selection, so passing the filter
	// keeps the resident event set proportional to the selected lane.
	// When nil every reading is retained.
	Keep func(wire.Reading) bool
}

// cbEvent is one ordered output produced while processing one record.
// Events are buffered for the record's lifetime and flushed in logical
// order only after its last trusted fragment arrives, which preserves the
// completion ordering of Run even though items are parsed as fragments land.
type cbEvent struct {
	reading *wire.Reading
	marker  *wire.MarkerEvent
	device  *wire.DeviceEvent
	issue   *wire.Issue
}

// walkFrame is one active item region in the recursive logical-item walk.
// The root frame covers the whole record; a group frame covers the group
// item's child bytes. A skip frame drains a group body whose processing was
// rejected (for example a repeated group identity) without interpreting it.
type walkFrame struct {
	scope *scope
	end   int
	close func()
	skip  bool
}

// itemPump is a bounded byte queue fed by a record's ordered fragment
// payloads. Only the unconsumed tail (the item currently being assembled)
// stays resident; consumed prefixes are compacted away.
type itemPump struct {
	buf  []byte
	off  int
	peak int
}

func (p *itemPump) append(chunk []byte) {
	if p.off > 0 {
		tail := slices.Clone(p.buf[p.off:])
		p.buf = tail
		p.off = 0
	}
	p.buf = append(p.buf, chunk...)
	if resident := len(p.buf); resident > p.peak {
		p.peak = resident
	}
}

func (p *itemPump) head() []byte { return p.buf[p.off:] }

func (p *itemPump) consume(n int) {
	p.off += n
	if p.off >= len(p.buf) {
		p.buf = p.buf[:0]
		p.off = 0
	}
}

type boundedRecord struct {
	a          *assembly
	pump       *itemPump
	frames     []walkFrame
	tx         *timeline.Update
	events     []cbEvent
	decl       wire.Declaration
	hasDecl    bool
	controlBad bool
	walkStop   bool
	fed        int
	cursor     int
}

type boundedRun struct {
	ctx    context.Context
	limits wire.Limits
	user   Handler
	keep   func(wire.Reading) bool
	s      *state
	live   wire.IssueSink
	active *boundedRecord
}

// RunBounded walks the capture with per-record streaming assembly. It has
// the same external behavior and issue classification as Run for a complete
// capture, but a record larger than the configured logical-record byte
// budget is processed item-by-item instead of being wholly resident.
func RunBounded(ctx context.Context, f *scan.File, handler Handler, opts BoundedOptions) (Statistics, error) {
	limits := f.Limits()
	r := &boundedRun{ctx: ctx, limits: limits, user: handler, keep: opts.Keep}
	s := &state{
		ctx:           ctx,
		limits:        limits,
		handler:       Handler{OnReading: r.routeReading, OnMarker: r.routeMarker, OnDevice: r.routeDevice},
		clocks:        timeline.NewBook(limits.Clocks),
		issues:        wire.IssueSink{Max: limits.Issues, Deliver: r.routeSemanticIssue},
		streams:       make(map[uint32]*stream),
		devices:       make(map[uint64]uint32),
		itemCounter:   wire.NewCounter("nested item", limits.Items),
		sampleCounter: wire.NewCounter("sample", limits.Samples),
	}
	r.s = s
	r.live = wire.IssueSink{Max: limits.Issues, Deliver: handler.OnIssue}
	physical, err := f.Walk(ctx, scan.Handler{
		OnIssue:    r.live.Emit,
		OnGap:      r.onGap,
		OnFragment: r.onFragment,
	})
	var stop halted
	if errors.As(err, &stop) {
		s.stats.Stopped = true
		if emitErr := r.live.Emit(stop.issue); emitErr != nil {
			return s.stats, emitErr
		}
		err = nil
	}
	s.stats.Physical = physical
	s.stats.Stopped = s.stats.Stopped || physical.Stopped
	if err == nil && !s.stats.Stopped {
		if ferr := r.finalize(); ferr != nil {
			return s.stats, ferr
		}
	}
	s.stats.Clocks = s.clocks.Stats()
	s.stats.Items = s.itemCounter.Used()
	s.stats.Readings = s.sampleCounter.Used()
	s.stats.Issues = s.issues.Count + r.live.Count
	s.stats.OmittedIssues = s.issues.Omitted + r.live.Omitted + physical.OmittedIssues
	return s.stats, err
}

func (r *boundedRun) liveIssue(f scan.Fragment, code wire.Code, detail string) error {
	return r.live.Emit(wire.Issue{
		Code: code, Detail: detail, Impact: wire.LostRecord,
		Range: f.Physical, Block: f.Block, Stream: f.Header.Stream, Record: f.Header.Record,
	})
}

func (r *boundedRun) onGap(at wire.Range) error {
	s := r.s
	s.clocks.ResetAll()
	for _, key := range s.streamIDs() {
		owner := s.streams[key]
		if owner.current == nil {
			continue
		}
		item := owner.current
		r.drop(owner, item.record)
		if err := r.live.Emit(wire.Issue{
			Code: wire.IncompleteRecord, Detail: "physical gap intersects active assembly",
			Impact: wire.LostRecord, Range: at, Stream: item.stream, Record: item.record,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (r *boundedRun) finalize() error {
	s := r.s
	for _, key := range s.streamIDs() {
		owner := s.streams[key]
		if owner.current == nil {
			continue
		}
		item := owner.current
		rec := owner.bounded
		r.drop(owner, item.record)
		pos := item.layout.Position(0, rec.fed)
		if err := r.live.Emit(wire.Issue{
			Code: wire.IncompleteRecord, Detail: "file ended before the last fragment",
			Impact: wire.LostRecord, Range: pos.First(), Stream: key, Record: item.record,
		}); err != nil {
			return err
		}
	}
	return nil
}

// drop discards an active record and all of its buffered, not-yet-delivered
// events. A damaged or interrupted record must never produce readings.
func (r *boundedRun) drop(owner *stream, id uint64) {
	s := r.s
	if owner.current != nil && owner.current.record == id {
		rec := owner.bounded
		if rec != nil {
			for _, fr := range rec.frames {
				if fr.close != nil {
					fr.close()
				}
			}
			// Semantic issues accepted into the buffered record were counted
			// by the semantic sink; undo their count so Statistics.Issues
			// matches issues actually delivered.
			for _, ev := range rec.events {
				if ev.issue != nil && s.issues.Count > 0 {
					s.issues.Count--
				}
			}
			if r.active == rec {
				r.active = nil
			}
		}
		owner.current = nil
		owner.bounded = nil
		if s.active > 0 {
			s.active--
		}
	}
	if owner.discarded != id {
		s.stats.Discarded++
		owner.discarded = id
	}
}

func (r *boundedRun) orphan(owner *stream, f scan.Fragment) error {
	h := f.Header
	if owner.discarded == h.Record {
		return nil
	}
	r.drop(owner, h.Record)
	if h.Kind == wire.Control {
		r.s.clocks.Reset(h.Stream)
	}
	return r.liveIssue(f, wire.FragmentSequence, "continuation has no trusted first fragment")
}

func (r *boundedRun) onFragment(f scan.Fragment) error {
	s := r.s
	owner, err := s.getStream(f)
	if err != nil {
		return err
	}
	h := f.Header
	if h.Record < owner.high || (h.Record == owner.high && h.First()) {
		return r.liveIssue(f, wire.RecordSequence, "record ID repeats or moves backwards")
	}
	if h.Record > owner.high {
		if owner.current != nil {
			r.drop(owner, owner.current.record)
			if err := r.liveIssue(f, wire.IncompleteRecord, "new record arrived before active record was complete"); err != nil {
				return err
			}
		}
		owner.high = h.Record
	}
	if !f.ChecksumOK {
		r.drop(owner, h.Record)
		if h.Kind == wire.Control {
			s.clocks.Reset(h.Stream)
		}
		return nil
	}
	if h.First() {
		if err := r.start(owner, f); err != nil {
			return err
		}
	} else if owner.current == nil || owner.bounded == nil {
		return r.orphan(owner, f)
	}
	a := owner.current
	rec := owner.bounded
	if a.kind != h.Kind || a.total != int(h.Total) || a.next != h.Ordinal || rec.fed != int(h.Offset) {
		r.drop(owner, h.Record)
		if h.Kind == wire.Control {
			s.clocks.Reset(h.Stream)
		}
		return r.liveIssue(f, wire.FragmentSequence, "fragment does not continue the active record")
	}
	if err := a.layout.Append(wire.Part{Block: f.Block, Logical: rec.fed, Physical: f.Payload}); err != nil {
		return fmt.Errorf("scanner supplied an invalid fragment position: %w", err)
	}
	rec.pump.append(f.Data)
	rec.fed += len(f.Data)
	a.next++
	r.active = rec
	p := processor{state: s, device: owner.decl, record: a}
	if err := r.drain(rec, p); err != nil {
		return err
	}
	if peak := int64(rec.pump.peak); peak > s.stats.PeakReservedBytes {
		s.stats.PeakReservedBytes = peak
	}
	if h.Last() {
		return r.complete(owner, rec, p)
	}
	return nil
}

func (r *boundedRun) start(owner *stream, f scan.Fragment) error {
	s := r.s
	h := f.Header
	if s.active >= s.limits.ActiveRecords {
		return stopFragment(f, "active record count exhausted")
	}
	a := &assembly{kind: h.Kind, stream: h.Stream, record: h.Record, total: int(h.Total)}
	rec := &boundedRecord{a: a, pump: &itemPump{}}
	if h.Kind == wire.Data {
		root := &scope{clock: s.clocks.Scope(h.Stream, s.limits.Clocks)}
		rec.frames = []walkFrame{{scope: root, end: a.total, close: root.clock.Close}}
	}
	if h.Kind == wire.Control {
		rec.tx = s.clocks.Begin(h.Stream)
	}
	owner.current = a
	owner.bounded = rec
	s.active++
	s.stats.PeakActiveRecords = max(s.stats.PeakActiveRecords, s.active)
	return nil
}

func (r *boundedRun) complete(owner *stream, rec *boundedRecord, p processor) error {
	s := r.s
	a := rec.a
	// A final drain guarantees every complete item is processed when the
	// last fragment carried the record's tail.
	if err := r.drain(rec, p); err != nil {
		return err
	}
	switch a.kind {
	case wire.Control:
		if !rec.controlBad && rec.tx != nil {
			if err := rec.tx.Commit(); err != nil {
				return s.recordError(a, 0, err)
			}
		}
	case wire.Catalog:
		if rec.hasDecl {
			if _, exists := s.devices[rec.decl.Device]; !exists {
				s.devices[rec.decl.Device] = a.stream
				owner.decl = rec.decl
				s.stats.Devices++
			}
		}
	case wire.Data:
		// Frames are popped as their regions finish; close any survivor.
	}
	for _, fr := range rec.frames {
		if fr.close != nil {
			fr.close()
		}
	}
	rec.frames = nil
	r.active = rec
	for _, ev := range rec.events {
		if err := r.dispatch(ev); err != nil {
			return err
		}
	}
	r.active = nil
	s.stats.Records++
	owner.current = nil
	owner.bounded = nil
	if s.active > 0 {
		s.active--
	}
	return nil
}

func (r *boundedRun) dispatch(ev cbEvent) error {
	h := r.user
	switch {
	case ev.reading != nil:
		if h.OnReading != nil {
			return h.OnReading(*ev.reading)
		}
	case ev.issue != nil:
		if h.OnIssue != nil {
			return h.OnIssue(*ev.issue)
		}
	case ev.marker != nil:
		if h.OnMarker != nil {
			return h.OnMarker(*ev.marker)
		}
	case ev.device != nil:
		if h.OnDevice != nil {
			return h.OnDevice(*ev.device)
		}
	}
	return nil
}

func (r *boundedRun) routeReading(rd wire.Reading) error {
	if r.active == nil {
		if r.user.OnReading != nil {
			return r.user.OnReading(rd)
		}
		return nil
	}
	if r.keep != nil && !r.keep(rd) {
		return nil
	}
	cp := rd
	r.active.events = append(r.active.events, cbEvent{reading: &cp})
	return nil
}

func (r *boundedRun) routeMarker(m wire.MarkerEvent) error {
	if r.active == nil {
		if r.user.OnMarker != nil {
			return r.user.OnMarker(m)
		}
		return nil
	}
	cp := m
	r.active.events = append(r.active.events, cbEvent{marker: &cp})
	return nil
}

func (r *boundedRun) routeDevice(d wire.DeviceEvent) error {
	if r.active == nil {
		if r.user.OnDevice != nil {
			return r.user.OnDevice(d)
		}
		return nil
	}
	cp := d
	r.active.events = append(r.active.events, cbEvent{device: &cp})
	return nil
}

func (r *boundedRun) routeSemanticIssue(i wire.Issue) error {
	if r.active == nil {
		if r.user.OnIssue != nil {
			return r.user.OnIssue(i)
		}
		return nil
	}
	cp := i
	r.active.events = append(r.active.events, cbEvent{issue: &cp})
	return nil
}

// drain processes every item currently complete in the pump, driving the
// recursive scope walk for data records or the flat catalog/control loops.
// It returns nil while waiting for more fragment bytes.
func (r *boundedRun) drain(rec *boundedRecord, p processor) error {
	if rec.walkStop {
		return nil
	}
	switch rec.a.kind {
	case wire.Data:
		return r.drainData(rec, p)
	case wire.Control:
		return r.drainControl(rec)
	case wire.Catalog:
		return r.drainCatalog(rec)
	}
	return nil
}

func (r *boundedRun) drainData(rec *boundedRecord, p processor) error {
	s := r.s
	for len(rec.frames) > 0 {
		top := &rec.frames[len(rec.frames)-1]
		if rec.cursor >= top.end {
			if top.close != nil {
				top.close()
			}
			rec.frames = rec.frames[:len(rec.frames)-1]
			continue
		}
		if top.skip {
			// Drain a rejected group's body bytes without interpreting them.
			head := rec.pump.head()
			n := min(len(head), top.end-rec.cursor)
			if n == 0 {
				return nil
			}
			rec.pump.consume(n)
			rec.cursor += n
			continue
		}
		rem := top.end - rec.cursor
		head := rec.pump.head()
		if len(head) < wire.ItemHeaderSize {
			return nil
		}
		size := int(uint32(head[4]) | uint32(head[5])<<8 | uint32(head[6])<<16 | uint32(head[7])<<24)
		itemLen := wire.ItemHeaderSize + size
		kind := wire.ItemKind(head[0])
		flags := head[1]
		if kind == wire.Group && flags&^uint8(wire.OptionalItem) == 0 &&
			uint16(head[2])|uint16(head[3])<<8 == 0 {
			groupStart := rec.cursor
			groupEnd := groupStart + itemLen
			if itemLen > rem {
				return r.boundaryIssue(rec, rem)
			}
			if len(head) < wire.ItemHeaderSize+wire.GroupPrefix {
				return nil
			}
			// Parse the fixed 12-byte group prefix directly: wire.ParseGroup
			// validates a whole group body (prefix plus children), while here
			// children are still streaming through the nested frame.
			gid := binary.LittleEndian.Uint32(head[wire.ItemHeaderSize : wire.ItemHeaderSize+4])
			gorigin := int64(binary.LittleEndian.Uint64(head[wire.ItemHeaderSize+4 : wire.ItemHeaderSize+wire.GroupPrefix]))
			if gid != 0 {
				if err := s.takeItem(rec.a, rec.cursor); err != nil {
					return err
				}
				parent := top.scope
				if _, exists := parent.children[gid]; exists {
					if err := s.report(rec.a, groupStart, itemLen, wire.GroupInvalid, wire.LostRange,
						"group identity repeats within parent", 0, 0); err != nil {
						return err
					}
					// The legacy walk skips the whole repeated group item.
					rec.pump.consume(wire.ItemHeaderSize + wire.GroupPrefix)
					rec.cursor += wire.ItemHeaderSize + wire.GroupPrefix
					rec.frames = append(rec.frames, walkFrame{skip: true, end: groupEnd})
					continue
				}
				if len(parent.groups) >= s.limits.Depth {
					return s.recordError(rec.a, groupStart, wire.FormatError(wire.ResourceLimit, "nesting depth exhausted"))
				}
				gh := wire.GroupHeader{ID: gid, Origin: gorigin}
				if err := r.enterGroup(rec, top, gh, itemLen); err != nil {
					return err
				}
				rec.pump.consume(wire.ItemHeaderSize + wire.GroupPrefix)
				rec.cursor += wire.ItemHeaderSize + wire.GroupPrefix
				continue
			}
			if len(head) < itemLen {
				return nil
			}
			// Malformed group prefix (zero identity): fall through to full
			// item validation, which reports the group error without recursing.
		}
		if itemLen > rem {
			return r.boundaryIssue(rec, rem)
		}
		if len(head) < itemLen {
			return nil
		}
		if err := s.takeItem(rec.a, rec.cursor); err != nil {
			return err
		}
		item, err := wire.ReadItem(head[:itemLen], 0)
		item.Start = rec.cursor
		if err != nil {
			if item.Body == nil {
				if repErr := s.reportError(rec.a, rec.cursor, rem, err, wire.LostRange, 0, 0); repErr != nil {
					return repErr
				}
				rec.walkStop = true
				return nil
			}
			if err := p.invalidItem(top.scope, item, err); err != nil {
				return err
			}
		} else if err := p.visit(top.scope, item); err != nil {
			return err
		}
		rec.pump.consume(itemLen)
		rec.cursor += itemLen
	}
	return nil
}

func (r *boundedRun) boundaryIssue(rec *boundedRecord, rem int) error {
	err := wire.FormatError(wire.ItemTruncated, "item exceeds parent boundary")
	if repErr := r.s.report(rec.a, rec.cursor, rem, wire.ItemTruncated, wire.LostRange, err.Error(), 0, 0); repErr != nil {
		return repErr
	}
	rec.walkStop = true
	return nil
}

func (r *boundedRun) enterGroup(rec *boundedRecord, top *walkFrame, gh wire.GroupHeader, itemLen int) error {
	parent := top.scope
	if parent.children == nil {
		parent.children = make(map[uint32]struct{})
	}
	parent.children[gh.ID] = struct{}{}
	clock, err := parent.clock.Enter(gh.Origin)
	if err != nil {
		return err
	}
	child := &scope{clock: clock, groups: append(slices.Clone(parent.groups), gh.ID)}
	rec.frames = append(rec.frames, walkFrame{scope: child, end: rec.cursor + itemLen, close: clock.Close})
	return nil
}

func (r *boundedRun) drainControl(rec *boundedRecord) error {
	s := r.s
	a := rec.a
	for rec.cursor < a.total {
		head := rec.pump.head()
		if len(head) < wire.ItemHeaderSize {
			return nil
		}
		size := int(uint32(head[4]) | uint32(head[5])<<8 | uint32(head[6])<<16 | uint32(head[7])<<24)
		itemLen := wire.ItemHeaderSize + size
		if itemLen > a.total-rec.cursor {
			err := wire.FormatError(wire.ItemTruncated, "item exceeds parent boundary")
			s.clocks.Reset(a.stream)
			rec.controlBad = true
			rec.walkStop = true
			return s.reportError(a, rec.cursor, a.total-rec.cursor, err, wire.LostClock, 0, 0)
		}
		if len(head) < itemLen {
			return nil
		}
		if err := s.takeItem(a, rec.cursor); err != nil {
			return err
		}
		item, err := wire.ReadItem(head[:itemLen], 0)
		item.Start = rec.cursor
		if err != nil {
			s.clocks.Reset(a.stream)
			rec.controlBad = true
			rec.walkStop = true
			return s.reportError(a, rec.cursor, a.total-rec.cursor, err, wire.LostClock, 0, 0)
		}
		if err := s.controlItem(rec.tx, a, item); err != nil {
			return err
		}
		rec.pump.consume(itemLen)
		rec.cursor += itemLen
	}
	return nil
}

func (r *boundedRun) drainCatalog(rec *boundedRecord) error {
	s := r.s
	a := rec.a
	owner := r.ownerOf(a.stream)
	for rec.cursor < a.total {
		head := rec.pump.head()
		if len(head) < wire.ItemHeaderSize {
			return nil
		}
		size := int(uint32(head[4]) | uint32(head[5])<<8 | uint32(head[6])<<16 | uint32(head[7])<<24)
		itemLen := wire.ItemHeaderSize + size
		if len(head) < itemLen {
			return nil
		}
		if err := s.takeItem(a, rec.cursor); err != nil {
			return err
		}
		item, err := wire.ReadItem(head[:itemLen], 0)
		item.Start = rec.cursor
		if err != nil {
			rec.walkStop = true
			return s.reportError(a, rec.cursor, itemLen, err, wire.LostRecord, 0, 0)
		}
		if item.Kind != wire.Declare || item.Length() != a.total || (owner != nil && owner.decl.Device != 0) {
			rec.walkStop = true
			return s.report(a, 0, a.total, wire.DeclarationInvalid, wire.LostRecord,
				"catalog must contain one declaration for a new stream", 0, 0)
		}
		decl, err := wire.ParseDeclaration(item.Body)
		if err != nil {
			rec.walkStop = true
			return s.reportError(a, 0, a.total, err, wire.LostRecord, 0, 0)
		}
		if _, exists := s.devices[decl.Device]; exists {
			rec.walkStop = true
			return s.report(a, 0, a.total, wire.DeclarationInvalid, wire.LostRecord,
				"device identity already belongs to another stream", 0, 0)
		}
		rec.decl = decl
		rec.hasDecl = true
		pos := a.layout.Position(item.Start, item.Length())
		rec.events = append(rec.events, cbEvent{device: &wire.DeviceEvent{
			Stream: a.stream, Record: a.record, Info: decl, Position: pos,
		}})
		rec.pump.consume(itemLen)
		rec.cursor += itemLen
	}
	return nil
}

func (r *boundedRun) ownerOf(stream uint32) *stream {
	return r.s.streams[stream]
}
