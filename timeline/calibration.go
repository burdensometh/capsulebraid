package timeline

import "capsulebraid/wire"

// CalibrationRef is the provenance attached to a Stamp resolved through a
// committed calibration group. It carries both the declared group identity
// and the stream-local commit generation, so playback can distinguish the
// two calibration generations actually applied around a rejected group.
type CalibrationRef struct {
	GroupID    uint32
	Generation uint64
	Channel    uint16
	Clock      uint32
	Record     uint64
	Origin     wire.Origin
	Member     wire.Location
	Anchor     wire.Location
}

// CalibrationMember is one verified member of a committed group: the channel
// it calibrates, the clock binding (whose At points at the member anchor),
// and the member/anchor physical-logical locations for trace verification.
type CalibrationMember struct {
	Channel uint16
	Binding Binding
	Member  wire.Location
	Anchor  wire.Location
}

// Calibration is the single currently trusted calibration group for a stream.
// A rejected group never replaces it, so both member channels keep using the
// previous group's verified time scales until a complete group commits.
type Calibration struct {
	GroupID    uint32
	Generation uint64
	Record     uint64
	At         wire.Origin
	Members    []CalibrationMember

	byClock map[uint32]CalibrationMember
}

// MemberByClock returns the group member whose anchor carries the clock ID.
func (c *Calibration) MemberByClock(id uint32) (CalibrationMember, bool) {
	if c == nil {
		return CalibrationMember{}, false
	}
	m, ok := c.byClock[id]
	return m, ok
}

// CalibrationStats summarizes calibration-group processing for a decode run.
type CalibrationStats struct {
	CommittedGroups uint64 `json:"committed_groups"`
	RejectedGroups  uint64 `json:"rejected_groups"`
	ActiveStreams   int    `json:"active_streams"`
	PeakStreams     int    `json:"peak_streams"`
}

// CalibrationBook holds the current verified calibration group per stream.
// Like Book it is scoped to one decode/compile run; the decoder creates a new
// book for every Run so replay pages share the same deterministic traversal.
type CalibrationBook struct {
	streams map[uint32]*Calibration
	stats   CalibrationStats
}

func NewCalibrationBook() *CalibrationBook {
	return &CalibrationBook{streams: make(map[uint32]*Calibration)}
}

// NewGroupBook is an alias constructor for callers that name the state the
// calibration group book.
func NewGroupBook() *CalibrationBook { return NewCalibrationBook() }

func (b *CalibrationBook) Stats() CalibrationStats { return b.stats }

// Commit atomically installs a fully verified group as the stream's current
// calibration generation. The generation is per stream and monotonic; a group
// that fails validation is never committed and does not advance it.
func (b *CalibrationBook) Commit(stream uint32, groupID uint32, record uint64, at wire.Origin, members []CalibrationMember) *Calibration {
	previous := b.streams[stream]
	generation := uint64(1)
	if previous != nil {
		generation = previous.Generation + 1
	}
	group := &Calibration{
		GroupID:    groupID,
		Generation: generation,
		Record:     record,
		At:         at,
		Members:    append([]CalibrationMember(nil), members...),
		byClock:    make(map[uint32]CalibrationMember, len(members)),
	}
	for i := range group.Members {
		member := &group.Members[i]
		member.Binding.Generation = generation
		group.byClock[member.Binding.Anchor.ID] = *member
	}
	if previous == nil {
		b.stats.ActiveStreams++
		b.stats.PeakStreams = max(b.stats.PeakStreams, b.stats.ActiveStreams)
	}
	b.stats.CommittedGroups++
	b.streams[stream] = group
	return group
}

// Reject records that a group failed verification and was not installed.
func (b *CalibrationBook) Reject() { b.stats.RejectedGroups++ }

// Current returns the stream's last committed calibration group, or nil.
func (b *CalibrationBook) Current(stream uint32) *Calibration {
	return b.streams[stream]
}

// Resolve applies the named group member's anchor transform to tick. The
// boolean is false when the stream has no group or the clock ID is not a
// member of the current group; the stamp (when found) carries the group
// provenance. A transform error (for example overflow) is returned.
func (b *CalibrationBook) Resolve(stream, clockID uint32, tick int64) (Stamp, *CalibrationRef, bool, error) {
	group := b.streams[stream]
	if group == nil {
		return Stamp{}, nil, false, nil
	}
	member, ok := group.byClock[clockID]
	if !ok {
		return Stamp{}, nil, false, nil
	}
	stamp, err := member.Binding.Stamp(tick)
	if err != nil {
		return Stamp{}, nil, true, err
	}
	ref := &CalibrationRef{
		GroupID:    group.GroupID,
		Generation: group.Generation,
		Channel:    member.Channel,
		Clock:      clockID,
		Record:     group.Record,
		Origin:     group.At,
		Member:     member.Member,
		Anchor:     member.Anchor,
	}
	stamp.Calibration = ref
	return stamp, ref, true, nil
}

// Reset drops one stream's current group. Physical gaps invalidate trusted
// roots and calibration generations alike.
func (b *CalibrationBook) Reset(stream uint32) {
	if _, ok := b.streams[stream]; ok {
		delete(b.streams, stream)
		b.stats.ActiveStreams--
	}
}

// ResetAll drops every stream's current group.
func (b *CalibrationBook) ResetAll() {
	b.streams = make(map[uint32]*Calibration)
	b.stats.ActiveStreams = 0
}
