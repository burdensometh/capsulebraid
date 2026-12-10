package decode

import (
	"slices"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type scope struct {
	clock    *timeline.Scope
	groups   []uint32
	bands    map[uint16]bandBinding
	children map[uint32]struct{}
}

type bandBinding struct {
	wire.Band
	at wire.Origin
}

type processor struct {
	state  *state
	device wire.Declaration
	record *assembly
}

func (s *state) data(owner *stream, a *assembly) error {
	p := processor{state: s, device: owner.decl, record: a}
	root := &scope{clock: s.clocks.Scope(a.stream, s.limits.Clocks)}
	defer root.clock.Close()
	return p.walk(root, 0, a.total)
}

func (p processor) walk(local *scope, start, end int) error {
	for pos := start; pos < end; {
		s, a := p.state, p.record
		if err := s.takeItem(a, pos); err != nil {
			return err
		}
		item, err := wire.ReadItem(a.data[:end], pos)
		if err != nil {
			if item.Body == nil {
				return s.reportError(a, pos, end-pos, err, wire.LostRange, 0, 0)
			}
			if err := p.invalidItem(local, item, err); err != nil {
				return err
			}
		} else if err := p.visit(local, item); err != nil {
			return err
		}
		pos += item.Length()
	}
	return nil
}

func (p processor) invalidItem(local *scope, item wire.Item, cause error) error {
	impact := wire.LostRange
	var clock uint32
	var channel uint16
	switch item.Kind {
	case wire.Clock:
		a, _ := wire.ParseAnchor(item.Body)
		clock = a.ID
		impact = wire.LostClock
		if err := local.clock.Block(clock); err != nil {
			return p.state.recordError(p.record, item.Start, err)
		}
	case wire.Sideband:
		b, _ := wire.ParseBand(item.Body)
		channel = b.Channel
		impact = wire.LostSample
		p.dropBand(local, channel)
	case wire.Sample:
		impact = wire.LostSample
	case wire.BatchRun:
		impact = wire.LostSample
		b, _ := wire.ParseBatchBase(item.Body)
		clock, channel = b.ID, b.Channel
	}
	return p.state.reportError(p.record, item.Start, item.Length(), cause, impact, clock, channel)
}

func (p processor) visit(local *scope, item wire.Item) error {
	switch item.Kind {
	case wire.Clock:
		return p.clock(local, item)
	case wire.Sideband:
		return p.band(local, item)
	case wire.Sample:
		return p.reading(local, item)
	case wire.BatchRun:
		// A batch is core, never optional; an optional type-7 item is an
		// extension and is skipped like any other unknown optional item.
		if item.Flags&wire.OptionalItem != 0 {
			return nil
		}
		return p.batch(local, item)
	case wire.Group:
		return p.group(local, item)
	case wire.Marker:
		return p.marker(local, item)
	default:
		if unknown(item.Kind) && item.Flags&wire.OptionalItem != 0 {
			return nil
		}
		return p.state.report(p.record, item.Start, item.Length(), wire.ItemUnknown, wire.LostRange,
			"item is not supported in a data scope", 0, 0)
	}
}

func (p processor) clock(local *scope, item wire.Item) error {
	anchor, err := wire.ParseAnchor(item.Body)
	if err != nil {
		if invalidErr := local.clock.Block(anchor.ID); invalidErr != nil {
			return p.state.recordError(p.record, item.Start, invalidErr)
		}
		return p.state.reportError(p.record, item.Start, item.Length(), err, wire.LostClock, anchor.ID, 0)
	}
	err = local.clock.Define(anchor, p.record.origin(item))
	if err != nil {
		return p.state.recordError(p.record, item.Start, err)
	}
	return nil
}

func (p processor) dropBand(local *scope, channel uint16) {
	if channel == 0 {
		clear(local.bands)
	} else {
		delete(local.bands, channel)
	}
}

func (p processor) band(local *scope, item wire.Item) error {
	b, err := wire.ParseBand(item.Body)
	if err == nil && b.Channel > p.device.Channels {
		err = wire.FormatError(wire.BandInvalid, "channel exceeds device declaration")
	}
	if err != nil {
		p.dropBand(local, b.Channel)
		return p.state.reportError(p.record, item.Start, item.Length(), err, wire.LostSample, 0, b.Channel)
	}
	if local.bands == nil {
		local.bands = make(map[uint16]bandBinding)
	}
	if previous, ok := local.bands[b.Channel]; ok && b.Revision <= previous.Revision {
		delete(local.bands, b.Channel)
		return p.state.report(p.record, item.Start, item.Length(), wire.BandInvalid, wire.LostSample,
			"sideband revision did not advance", 0, b.Channel)
	}
	local.bands[b.Channel] = bandBinding{Band: b, at: p.record.origin(item)}
	return nil
}

func (p processor) group(parent *scope, item wire.Item) error {
	s, a := p.state, p.record
	header, err := wire.ParseGroup(item.Body)
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	if _, exists := parent.children[header.ID]; exists {
		return s.report(a, item.Start, item.Length(), wire.GroupInvalid, wire.LostRange,
			"group identity repeats within parent", 0, 0)
	}
	if len(parent.groups) >= s.limits.Depth {
		return s.recordError(a, item.Start, wire.FormatError(wire.ResourceLimit, "nesting depth exhausted"))
	}
	if parent.children == nil {
		parent.children = make(map[uint32]struct{})
	}
	parent.children[header.ID] = struct{}{}
	clock, err := parent.clock.Enter(header.Origin)
	if err != nil {
		return err
	}
	defer clock.Close()
	child := &scope{
		clock:  clock,
		groups: append(slices.Clone(parent.groups), header.ID),
	}
	return p.walk(child, item.BodyStart()+wire.GroupPrefix, item.Start+item.Length())
}

func (p processor) reading(local *scope, item wire.Item) error {
	s, a := p.state, p.record
	v, err := wire.ParseValue(item.Body)
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.LostSample, v.Clock, v.Channel)
	}
	b, ok := local.bands[v.Channel]
	if !ok {
		return s.report(a, item.Start, item.Length(), wire.BandMissing, wire.LostSample,
			"sample has no trusted sideband in its group", v.Clock, v.Channel)
	}
	if v.Encoding != b.Encoding {
		return s.report(a, item.Start, item.Length(), wire.SampleInvalid, wire.LostSample,
			"sample encoding differs from active sideband", v.Clock, v.Channel)
	}
	stamp, err := local.clock.Resolve(v.Clock, v.Tick)
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.LostSample, v.Clock, v.Channel)
	}
	if err := s.sampleCounter.Take(); err != nil {
		return s.recordError(a, item.Start, err)
	}
	if s.handler.OnReading == nil {
		return nil
	}
	r := wire.Reading{
		Device: p.device.Device, Stream: a.stream, Record: a.record,
		Channel: v.Channel, Groups: slices.Clone(local.groups), Clock: v.Clock,
		Tick: v.Tick, NS: stamp.NS, Uncertainty: stamp.Uncertainty, Quality: v.Quality,
		Revision: b.Revision, Unit: b.Unit,
		ClockOrigin: stamp.Binding.At, AnchorTick: stamp.Tick, BandOrigin: b.at,
		Item:    a.layout.Position(item.Start, item.Length()),
		Payload: a.layout.Position(item.BodyStart()+16, len(v.Raw)),
	}
	r.SetValue(v)
	return s.handler.OnReading(r)
}

// batch delivers one reading per member of a rebasable tick run. Each batch
// carries its own base anchor, so a run starts from a reliable point even
// after earlier clock state was lost; no inherited binding is required. Every
// confirmed member resolves its normalized time directly against that base,
// so it is exactly as accurate as the equivalent single-point sample. A delta
// outside the declared step range reaches an unconfirmable member: that member
// and every later member in the same run are reported as lost, while earlier
// members and a following batch with a fresh base are unaffected.
func (p processor) batch(local *scope, item wire.Item) error {
	s, a := p.state, p.record
	batch, err := wire.ParseBatch(item.Body)
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.LostSample, 0, 0)
	}
	band, ok := local.bands[batch.Channel]
	if !ok {
		return s.report(a, item.Start, item.Length(), wire.BandMissing, wire.LostSample,
			"batch has no trusted sideband in its group", batch.ID, batch.Channel)
	}
	if batch.Enc != band.Encoding {
		return s.report(a, item.Start, item.Length(), wire.SampleInvalid, wire.LostSample,
			"batch encoding differs from active sideband", batch.ID, batch.Channel)
	}
	base := wire.Origin{Record: a.record, Item: a.layout.Position(item.BodyStart(), wire.BatchHeaderBytes)}
	binding := timeline.Binding{Anchor: batch.Anchor, At: base}
	width := batch.ValueBytes()
	tick := batch.Anchor.Tick
	// cause records why the current member can no longer be confirmed, so a
	// later member is attributed to the specific earlier failure it inherits.
	cause := wire.Code("")
	dataStart := item.BodyStart() + wire.BatchHeaderBytes
	for i := 0; i < batch.Members(); i++ {
		if err := s.takeItem(a, item.Start); err != nil {
			return err
		}
		valueAt := dataStart + i*(width+wire.BatchDeltaBytes)
		if cause != "" {
			if err := s.report(a, valueAt, width, cause, wire.LostSample,
				batchCause(cause), batch.ID, batch.Channel); err != nil {
				return err
			}
		} else {
			stamp, err := binding.Stamp(tick)
			if err != nil {
				if err := s.reportError(a, valueAt, width, err, wire.LostSample, batch.ID, batch.Channel); err != nil {
					return err
				}
				cause = wire.ErrorCode(err, wire.ClockOverflow)
			} else {
				if err := s.sampleCounter.Take(); err != nil {
					return s.recordError(a, valueAt, err)
				}
				if s.handler.OnReading != nil {
					r := wire.Reading{
						Device: p.device.Device, Stream: a.stream, Record: a.record,
						Channel: batch.Channel, Groups: slices.Clone(local.groups), Clock: batch.ID,
						Tick: tick, NS: stamp.NS, Uncertainty: stamp.Uncertainty, Quality: batch.Quality,
						Revision: band.Revision, Unit: band.Unit,
						ClockOrigin: base, AnchorTick: tick, BandOrigin: band.at,
						Item:    a.layout.Position(item.Start, item.Length()),
						Payload: a.layout.Position(valueAt, width),
						Batch: &wire.BatchOrigin{
							Item:      a.layout.Position(item.Start, wire.BatchPrefixBytes(i, width)),
							Base:      base.Item,
							Index:     i,
							Members:   batch.Members(),
							Confirmed: true,
						},
					}
					r.SetValue(wire.Value{
						Channel: batch.Channel, Encoding: batch.Enc, Quality: batch.Quality,
						Clock: batch.ID, Tick: tick, Raw: batch.Values[i],
					})
					if err := s.handler.OnReading(r); err != nil {
						return err
					}
				}
			}
		}
		if i < len(batch.Deltas) {
			// An out-of-range delta still advances the recorded run so later
			// members inherit the failure deterministically rather than
			// stopping the batch at an arbitrary point.
			if !batch.DeltaValid(batch.Deltas[i]) {
				cause = wire.BatchStep
			}
			if next, ok := wire.AddInt64(tick, batch.Deltas[i]); ok {
				tick = next
			}
		}
	}
	return nil
}

func batchCause(code wire.Code) string {
	if code == wire.BatchStep {
		return "batch member follows an out-of-range delta"
	}
	return "batch member depends on an earlier clock failure"
}

func (p processor) marker(local *scope, item wire.Item) error {
	s, a := p.state, p.record
	text, err := wire.MarkerText(item.Body)
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	s.stats.Markers++
	if s.handler.OnMarker == nil {
		return nil
	}
	return s.handler.OnMarker(wire.MarkerEvent{
		Stream: a.stream, Record: a.record, Text: text, Groups: slices.Clone(local.groups),
		Position: a.layout.Position(item.Start, item.Length()),
	})
}
