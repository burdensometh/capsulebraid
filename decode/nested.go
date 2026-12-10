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
	root.clock.SetCalibration(s.calibrations, a.stream)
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
	case wire.Group:
		return p.group(local, item)
	case wire.Calibration:
		return p.state.applyCalibration(p.record, item, p.device)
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
	if ref := stamp.Calibration; ref != nil {
		r.SetCalibration(&wire.CalibrationSource{
			GroupID:    ref.GroupID,
			Generation: ref.Generation,
			Channel:    ref.Channel,
			Clock:      ref.Clock,
			Record:     ref.Record,
			Origin:     ref.Origin,
			Member:     ref.Member,
			Anchor:     ref.Anchor,
		})
	}
	r.SetValue(v)
	return s.handler.OnReading(r)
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
