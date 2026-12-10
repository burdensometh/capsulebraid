package decode

import (
	"slices"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

// scope is one group level (or the record's root) of sideband and clock state.
// Sidebands declared in a scope are local. A scope may also declare that it
// reuses the sidebands declared by an enclosing scope; that is what the inherit
// item expresses, and it is why a child group can omit repeated sidebands.
type scope struct {
	clock    *timeline.Scope
	parent   *scope
	groups   []uint32
	bands    map[uint16]bandBinding
	children map[uint32]struct{}

	// inherit is true once the scope has declared explicit inheritance.
	inherit   bool
	inheritAt wire.Origin

	// blocked lists channels whose override in this scope was damaged, so their
	// readings stop instead of falling back to an older enclosing sideband.
	// blockAll marks the whole scope untrusted; allowed holds channels named by
	// a valid local sideband after a whole-scope block.
	blocked  map[uint16]struct{}
	blockAll bool
	allowed  map[uint16]struct{}
}

type bandBinding struct {
	wire.Band
	at wire.Origin
}

// resolution is the sideband actually in force for a reading, with the origin
// of the declaration that supplied it.
type resolution struct {
	binding bandBinding
	origin  wire.Origin
	inherit *wire.Inheritance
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
		channel = attributableChannel(item.Body, p.device.Channels)
		impact = wire.LostSample
		p.dropBand(local, channel)
	case wire.Sample:
		impact = wire.LostSample
	case wire.Inherit:
		impact = wire.LostSample
		p.dropInheritance(local)
	}
	return p.state.reportError(p.record, item.Start, item.Length(), cause, impact, clock, channel)
}

// attributableChannel returns the channel of a damaged sideband item when its
// prefix still names one the device can carry. It returns zero when the damage
// leaves the channel unknowable, so the caller blocks the whole scope rather
// than an arbitrary channel.
func attributableChannel(body []byte, declared uint16) uint16 {
	if len(body) < 2 {
		return 0
	}
	channel := wire.LittleEndianUint16(body)
	if channel == 0 || channel > declared {
		return 0
	}
	return channel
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
	case wire.Marker:
		return p.marker(local, item)
	case wire.Inherit:
		return p.inherit(local, item)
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

// blockedChannel reports whether a channel's readings must stop in this scope.
func (s *scope) blockedChannel(channel uint16) bool {
	if _, blocked := s.blocked[channel]; blocked {
		return true
	}
	if s.blockAll {
		_, allowed := s.allowed[channel]
		return !allowed
	}
	return false
}

func (s *scope) block(channel uint16) {
	if s.blocked == nil {
		s.blocked = make(map[uint16]struct{})
	}
	s.blocked[channel] = struct{}{}
}

// dropBand discards a channel's sideband when its declaration cannot be
// trusted. The channel is blocked so a later sample cannot silently fall back
// to an older enclosing declaration; a wholesale drop (unknown channel) blocks
// the whole scope. Blocking is recorded regardless of whether inheritance is in
// force, because a damaged declaration must not be resurrected by a later scope
// transition.
func (p processor) dropBand(local *scope, channel uint16) {
	if channel == 0 {
		clear(local.bands)
		clear(local.blocked)
		local.blockAll = true
		local.allowed = nil
		return
	}
	delete(local.bands, channel)
	local.block(channel)
}

// dropInheritance handles a damaged inherit item: the scope's sideband state is
// untrusted until a valid inherit or a concrete sideband is declared again.
func (p processor) dropInheritance(local *scope) {
	clear(local.bands)
	local.inherit = false
	local.blockAll = true
	local.blocked = nil
	local.allowed = nil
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
	if previous, ok := local.effectiveBand(b.Channel); ok && b.Revision <= previous.Revision {
		delete(local.bands, b.Channel)
		local.block(b.Channel)
		return p.state.report(p.record, item.Start, item.Length(), wire.BandInvalid, wire.LostSample,
			"sideband revision did not advance", 0, b.Channel)
	}
	if local.bands == nil {
		local.bands = make(map[uint16]bandBinding)
	}
	local.bands[b.Channel] = bandBinding{Band: b, at: p.record.origin(item)}
	// A concrete declaration restores this channel after a damaged override.
	delete(local.blocked, b.Channel)
	if local.blockAll {
		if local.allowed == nil {
			local.allowed = make(map[uint16]struct{})
		}
		local.allowed[b.Channel] = struct{}{}
	}
	return nil
}

func (p processor) inherit(local *scope, item wire.Item) error {
	s, a := p.state, p.record
	if err := wire.ValidInherit(item.Body); err != nil {
		p.dropInheritance(local)
		return s.reportError(a, item.Start, item.Length(), err, wire.LostSample, 0, 0)
	}
	if len(local.groups) == 0 {
		return s.report(a, item.Start, item.Length(), wire.GroupInvalid, wire.LostSample,
			"sideband inheritance is only available inside a group", 0, 0)
	}
	local.inherit = true
	origin := a.origin(item)
	// The inherit item itself is local to this group; it is not a sideband
	// declaration, so it keeps no scope or group annotation of its own.
	origin.Group = local.groups[len(local.groups)-1]
	local.inheritAt = origin
	// A valid inherit declaration restores a scope blocked by an earlier
	// damaged inherit, but it does not revive individual channels whose own
	// concrete override was damaged; those need a new sideband.
	local.blockAll = false
	local.allowed = nil
	return nil
}

// effectiveBand returns the sideband the scope currently resolves for a channel,
// following explicit inheritance to the nearest usable enclosing declaration. It
// mirrors inherited, so a local override advances exactly the revision that a
// sample without the override would have used.
func (s *scope) effectiveBand(channel uint16) (wire.Band, bool) {
	if b, ok := s.bands[channel]; ok {
		return b.Band, true
	}
	if !s.inherit {
		return wire.Band{}, false
	}
	for cursor := s.parent; cursor != nil; cursor = cursor.parent {
		if cursor.blockedChannel(channel) {
			return wire.Band{}, false
		}
		if b, ok := cursor.bands[channel]; ok {
			return b.Band, true
		}
	}
	return wire.Band{}, false
}

// inherited searches enclosing scopes for the declaration that governs a
// channel. A damaged override in an ancestor stops the search rather than being
// skipped, so a child cannot reach past an untrusted scope to a grandparent.
func (p processor) inherited(local *scope, channel uint16) (resolution, bool) {
	for cursor := local.parent; cursor != nil; cursor = cursor.parent {
		if cursor.blockedChannel(channel) {
			return resolution{}, false
		}
		if b, ok := cursor.bands[channel]; ok {
			origin := b.at
			origin.Scope = wire.Parent
			if len(cursor.groups) > 0 {
				origin.Group = cursor.groups[len(cursor.groups)-1]
			}
			return resolution{
				binding: b, origin: origin,
				inherit: &wire.Inheritance{Inherit: local.inheritAt, Applied: origin},
			}, true
		}
	}
	return resolution{}, false
}

// resolve finds the sideband that governs a sample on a channel. Local
// declarations win; a scope that declares inheritance falls back to the nearest
// enclosing declaration. A blocked channel does not resolve. A local origin is
// left exactly as the declaration item was recorded, preserving the positions
// older volumes already trust.
func (p processor) resolve(local *scope, channel uint16) (resolution, bool) {
	if local.blockedChannel(channel) {
		return resolution{}, false
	}
	if b, ok := local.bands[channel]; ok {
		return resolution{binding: b, origin: b.at}, true
	}
	if !local.inherit {
		return resolution{}, false
	}
	return p.inherited(local, channel)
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
		parent: parent,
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
	res, ok := p.resolve(local, v.Channel)
	if !ok {
		detail := "sample has no trusted sideband in its group"
		if local.blockedChannel(v.Channel) {
			detail = "sample channel has no trusted sideband after a damaged declaration"
		}
		return s.report(a, item.Start, item.Length(), wire.BandMissing, wire.LostSample, detail, v.Clock, v.Channel)
	}
	b := res.binding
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
		ClockOrigin: stamp.Binding.At, AnchorTick: stamp.Tick,
		BandOrigin:  res.origin,
		Inheritance: res.inherit,
		Item:        a.layout.Position(item.Start, item.Length()),
		Payload:     a.layout.Position(item.BodyStart()+16, len(v.Raw)),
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
