package decode

import (
	"slices"

	"capsulebraid/compact"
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

// frame is the byte container walked by the processor. A record frame maps
// logical offsets back to physical fragment positions; an expanded frame
// holds the decompressed bytes of a compressed group, whose locations stay
// logical-only and whose issues are anchored to the on-disk group item.
type frame struct {
	data       []byte
	layout     *wire.Layout
	compressed *wire.Compression
}

func recordFrame(a *assembly) frame {
	return frame{data: a.data, layout: &a.layout}
}

func expandedFrame(data []byte, info *wire.Compression) frame {
	return frame{data: data, compressed: info}
}

func (f frame) position(start, size int) wire.Location {
	if f.layout != nil {
		return f.layout.Position(start, size)
	}
	return wire.Location{Logical: start, Size: size}
}

func (f frame) origin(record uint64, start, size int) wire.Origin {
	return wire.Origin{Record: record, Item: f.position(start, size)}
}

func (s *state) data(owner *stream, a *assembly) error {
	p := processor{state: s, device: owner.decl, record: a}
	root := &scope{clock: s.clocks.Scope(a.stream, s.limits.Clocks)}
	defer root.clock.Close()
	return p.walk(root, recordFrame(a), 0, a.total)
}

func (p processor) walk(local *scope, f frame, start, end int) error {
	for pos := start; pos < end; {
		s, a := p.state, p.record
		if err := s.takeItem(a, pos); err != nil {
			return err
		}
		item, err := wire.ReadItem(f.data[:end], pos)
		if err != nil {
			if item.Body == nil {
				return p.reportError(f, pos, end-pos, err, wire.LostRange, 0, 0)
			}
			if err := p.invalidItem(local, f, item, err); err != nil {
				return err
			}
		} else if err := p.visit(local, f, item); err != nil {
			return err
		}
		pos += item.Length()
	}
	return nil
}

func (p processor) invalidItem(local *scope, f frame, item wire.Item, cause error) error {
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
	return p.reportError(f, item.Start, item.Length(), cause, impact, clock, channel)
}

func (p processor) visit(local *scope, f frame, item wire.Item) error {
	switch item.Kind {
	case wire.Clock:
		return p.clock(local, f, item)
	case wire.Sideband:
		return p.band(local, f, item)
	case wire.Sample:
		return p.reading(local, f, item)
	case wire.Group:
		return p.group(local, f, item)
	case wire.Compressed:
		return p.compressed(local, f, item)
	case wire.Marker:
		return p.marker(local, f, item)
	default:
		if unknown(item.Kind) && item.Flags&wire.OptionalItem != 0 {
			return nil
		}
		return p.report(f, item.Start, item.Length(), wire.ItemUnknown, wire.LostRange,
			"item is not supported in a data scope", 0, 0)
	}
}

func (p processor) clock(local *scope, f frame, item wire.Item) error {
	anchor, err := wire.ParseAnchor(item.Body)
	if err != nil {
		if invalidErr := local.clock.Block(anchor.ID); invalidErr != nil {
			return p.state.recordError(p.record, item.Start, invalidErr)
		}
		return p.reportError(f, item.Start, item.Length(), err, wire.LostClock, anchor.ID, 0)
	}
	err = local.clock.Define(anchor, f.origin(p.record.record, item.Start, item.Length()))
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

func (p processor) band(local *scope, f frame, item wire.Item) error {
	b, err := wire.ParseBand(item.Body)
	if err == nil && b.Channel > p.device.Channels {
		err = wire.FormatError(wire.BandInvalid, "channel exceeds device declaration")
	}
	if err != nil {
		p.dropBand(local, b.Channel)
		return p.reportError(f, item.Start, item.Length(), err, wire.LostSample, 0, b.Channel)
	}
	if local.bands == nil {
		local.bands = make(map[uint16]bandBinding)
	}
	if previous, ok := local.bands[b.Channel]; ok && b.Revision <= previous.Revision {
		delete(local.bands, b.Channel)
		return p.report(f, item.Start, item.Length(), wire.BandInvalid, wire.LostSample,
			"sideband revision did not advance", 0, b.Channel)
	}
	local.bands[b.Channel] = bandBinding{
		Band: b,
		at:   f.origin(p.record.record, item.Start, item.Length()),
	}
	return nil
}

func (p processor) group(parent *scope, f frame, item wire.Item) error {
	s, a := p.state, p.record
	header, err := wire.ParseGroup(item.Body)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	if _, exists := parent.children[header.ID]; exists {
		return p.report(f, item.Start, item.Length(), wire.GroupInvalid, wire.LostRange,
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
	return p.walk(child, f, item.BodyStart()+wire.GroupPrefix, item.Start+item.Length())
}

// compressed opens a bounded compressed group. A failure is classified as
// either structural corruption or an expansion allowance breach, and only the
// group is lost: the parent walk continues at the following item.
func (p processor) compressed(parent *scope, f frame, item wire.Item) error {
	s, a := p.state, p.record
	if f.compressed != nil {
		return p.report(f, item.Start, item.Length(), wire.CompressedCorrupt, wire.LostRange,
			"compressed groups cannot be nested", 0, 0)
	}
	header, payload, err := wire.ParseCompressed(item.Body)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	// A compressed group does not add to the group path, so the depth budget
	// does not apply; only the per-group expansion allowance bounds it.
	if int(header.Expanded) > s.limits.ExpandedBytes {
		return p.report(f, item.Start, item.Length(), wire.CompressedQuota, wire.LostRange,
			"declared compressed expansion exceeds the per-group allowance", 0, 0)
	}
	expanded, err := compact.Decode(payload, s.limits.ExpandedBytes)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	if len(expanded) != int(header.Expanded) {
		return p.report(f, item.Start, item.Length(), wire.CompressedCorrupt, wire.LostRange,
			"expanded length disagrees with the compressed header", 0, 0)
	}
	s.stats.CompressedGroups++
	s.stats.ExpandedBytes += len(expanded)
	info := &wire.Compression{
		Algorithm:     header.Algorithm,
		ExpandedBytes: len(expanded),
		Group:         a.layout.Position(item.Start, item.Length()),
		Payload: a.layout.Position(
			item.BodyStart()+wire.CompressedPrefix,
			int(header.Compressed),
		),
	}
	clock, err := parent.clock.Enter(0)
	if err != nil {
		return err
	}
	defer clock.Close()
	child := &scope{
		clock:  clock,
		groups: slices.Clone(parent.groups),
	}
	return p.walk(child, expandedFrame(expanded, info), 0, len(expanded))
}

func (p processor) reading(local *scope, f frame, item wire.Item) error {
	s, a := p.state, p.record
	v, err := wire.ParseValue(item.Body)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostSample, v.Clock, v.Channel)
	}
	b, ok := local.bands[v.Channel]
	if !ok {
		return p.report(f, item.Start, item.Length(), wire.BandMissing, wire.LostSample,
			"sample has no trusted sideband in its group", v.Clock, v.Channel)
	}
	if v.Encoding != b.Encoding {
		return p.report(f, item.Start, item.Length(), wire.SampleInvalid, wire.LostSample,
			"sample encoding differs from active sideband", v.Clock, v.Channel)
	}
	stamp, err := local.clock.Resolve(v.Clock, v.Tick)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostSample, v.Clock, v.Channel)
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
		Item:    f.position(item.Start, item.Length()),
		Payload: f.position(item.BodyStart()+16, len(v.Raw)),
	}
	if f.compressed != nil {
		r.Compressed = f.compressed
	}
	r.SetValue(v)
	return s.handler.OnReading(r)
}

func (p processor) marker(local *scope, f frame, item wire.Item) error {
	s, a := p.state, p.record
	text, err := wire.MarkerText(item.Body)
	if err != nil {
		return p.reportError(f, item.Start, item.Length(), err, wire.LostRange, 0, 0)
	}
	s.stats.Markers++
	if s.handler.OnMarker == nil {
		return nil
	}
	return s.handler.OnMarker(wire.MarkerEvent{
		Stream: a.stream, Record: a.record, Text: text, Groups: slices.Clone(local.groups),
		Position: f.position(item.Start, item.Length()),
	})
}

// report / reportError honour both frames: physical frames place the issue on
// the exact fragment range, while expanded frames keep the compressed group's
// physical position so operators can locate the failed bytes.
func (p processor) report(f frame, start, size int, code wire.Code, impact wire.Impact, detail string, clock uint32, channel uint16) error {
	return p.state.issues.Emit(p.makeIssue(f, start, size, code, impact, detail, clock, channel))
}

func (p processor) reportError(f frame, start, size int, cause error, impact wire.Impact, clock uint32, channel uint16) error {
	code := wire.ErrorCode(cause, wire.RecordLayout)
	if code == wire.ResourceLimit {
		return p.state.recordError(p.record, start, cause)
	}
	return p.report(f, start, size, code, impact, wire.ErrorDetail(cause), clock, channel)
}

func (p processor) makeIssue(f frame, start, size int, code wire.Code, impact wire.Impact, detail string, clock uint32, channel uint16) wire.Issue {
	if f.layout != nil {
		return p.state.makeIssue(p.record, start, size, code, impact, detail, clock, channel)
	}
	issue := wire.Issue{
		Code: code, Detail: detail, Impact: impact,
		Range:  f.compressed.Group.First(),
		Stream: p.record.stream, Record: p.record.record, Clock: clock, Channel: channel,
		Location: &f.compressed.Group,
	}
	if parts := f.compressed.Group.Parts; len(parts) > 0 {
		issue.Block = parts[0].Block
	}
	return issue
}
