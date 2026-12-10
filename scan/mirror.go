package scan

import (
	"bytes"
	"context"
	"sort"
	"strconv"

	"capsulebraid/wire"
)

// MirrorCopy is one physical member of a reconciled mirror block pair.
type MirrorCopy struct {
	Copy       uint8      `json:"copy"`
	Block      uint32     `json:"block"`
	Physical   wire.Range `json:"physical"`
	Payload    wire.Range `json:"payload"`
	ChecksumOK bool       `json:"checksum_ok"`
}

// MirrorPair is the reconciled view of one explicit mirror group. The scanner
// delivers fragments only from Chosen (or from the first member in the
// best-effort unverified case); a Conflict pair delivers nothing.
type MirrorPair struct {
	Group    uint32       `json:"group"`
	Outcome  string       `json:"outcome"`
	Chosen   *uint8       `json:"chosen,omitempty"`
	Conflict bool         `json:"conflict"`
	Copies   []MirrorCopy `json:"copies"`
}

type mirrorMember struct {
	h       wire.BlockHeader
	block   Block
	payload []byte
}

type mirrorPairState struct {
	group   uint32
	members []*mirrorMember // arrival order (the writer emits copy 0 first)
}

// mirrorHub buffers the members of marked mirror groups until the pair is
// complete, a different block boundary is reached, or the file ends.
type mirrorHub struct {
	s       *scanner
	pending map[uint32]*mirrorPairState
}

func newMirrorHub(s *scanner) *mirrorHub {
	return &mirrorHub{s: s, pending: make(map[uint32]*mirrorPairState)}
}

// boundary resolves every pending group whose sequence differs from the block
// now being processed. Mirror pairs are written back-to-back, so this only
// flushes pairs whose mate is absent.
func (h *mirrorHub) boundary(ctx context.Context, seq uint32) error {
	var groups []uint32
	for group := range h.pending {
		if group != seq {
			groups = append(groups, group)
		}
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i] < groups[j] })
	for _, group := range groups {
		state := h.pending[group]
		delete(h.pending, group)
		if err := h.resolve(ctx, state); err != nil {
			return err
		}
	}
	return nil
}

// add hands a parsed marked block to its group. When the second member arrives
// the pair is reconciled immediately.
func (h *mirrorHub) add(ctx context.Context, member *mirrorMember) error {
	group := member.h.Sequence
	state := h.pending[group]
	if state == nil {
		state = &mirrorPairState{group: group}
		h.pending[group] = state
	}
	state.members = append(state.members, member)
	if len(state.members) >= 2 {
		delete(h.pending, group)
		return h.resolve(ctx, state)
	}
	return nil
}

// flushAll resolves groups left waiting at end of file as lone copies.
func (h *mirrorHub) flushAll(ctx context.Context) error {
	var groups []uint32
	for group := range h.pending {
		groups = append(groups, group)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i] < groups[j] })
	for _, group := range groups {
		state := h.pending[group]
		delete(h.pending, group)
		if err := h.resolve(ctx, state); err != nil {
			return err
		}
	}
	return nil
}

func (h *mirrorHub) resolve(ctx context.Context, state *mirrorPairState) error {
	s := h.s
	pair := MirrorPair{Group: state.group, Copies: make([]MirrorCopy, 0, len(state.members))}
	for _, m := range state.members {
		copyIndex := uint8(wire.MirrorCopyPrimary)
		if m.h.Mirror != nil {
			copyIndex = m.h.Mirror.Copy
		}
		pair.Copies = append(pair.Copies, MirrorCopy{
			Copy: copyIndex, Block: m.block.Sequence,
			Physical: m.block.Physical, Payload: m.block.Payload,
			ChecksumOK: m.block.ChecksumOK,
		})
	}

	var selected *mirrorMember
	switch len(state.members) {
	case 1:
		m := state.members[0]
		selected = m
		pair.Outcome = wire.MirrorOutcomeSingle
		if !m.block.ChecksumOK {
			pair.Outcome = wire.MirrorOutcomeUnverified
		}
		idx := pair.Copies[0].Copy
		pair.Chosen = &idx
	case 2:
		good := make([]*mirrorMember, 0, 2)
		for _, m := range state.members {
			if m.block.ChecksumOK {
				good = append(good, m)
			}
		}
		switch {
		case len(good) == 2 && bytes.Equal(good[0].payload, good[1].payload):
			// Both copies are trusted and equal: deliver the first arrival once.
			selected = state.members[0]
			pair.Outcome = wire.MirrorOutcomeEqual
			idx := pair.Copies[0].Copy
			pair.Chosen = &idx
		case len(good) == 2:
			// Both copies are trusted but diverge: report both physical ranges
			// and refuse every reading associated with this block group.
			pair.Outcome = wire.MirrorOutcomeConflict
			pair.Conflict = true
			if err := s.emitMirrorConflict(state, pair); err != nil {
				return err
			}
			// The logical sequence was still present, so advance tracking past
			// the group without delivering either copy.
			if _, err := s.checkSequence(state.members[0].h, state.members[0].block.Physical); err != nil {
				return err
			}
			return h.deliverReport(ctx, pair)
		case len(good) == 1:
			// The unique checksum-passing copy wins regardless of arrival order.
			selected = good[0]
			pair.Outcome = wire.MirrorOutcomeRecovered
			idx := mirrorCopyIndex(selected)
			pair.Chosen = &idx
		default:
			// Neither copy passes the block checksum: fall back to the first
			// copy's per-fragment verification, exactly like an ordinary block.
			selected = state.members[0]
			pair.Outcome = wire.MirrorOutcomeUnverified
			idx := pair.Copies[0].Copy
			pair.Chosen = &idx
		}
	default:
		// More than two marked copies: reconcile the first two as a pair and
		// leave extras to later boundary handling.
		selected = state.members[0]
		pair.Outcome = wire.MirrorOutcomeEqual
		idx := pair.Copies[0].Copy
		pair.Chosen = &idx
	}

	if selected != nil {
		skip, err := s.checkSequence(selected.h, selected.block.Physical)
		if err != nil {
			return err
		}
		if !skip {
			if err := s.readFragments(ctx, selected.block, selected.payload); err != nil {
				return err
			}
		}
	}
	return h.deliverReport(ctx, pair)
}

func mirrorCopyIndex(m *mirrorMember) uint8 {
	if m.h.Mirror != nil {
		return m.h.Mirror.Copy
	}
	return wire.MirrorCopyPrimary
}

func (s *scanner) emitMirrorConflict(state *mirrorPairState, pair MirrorPair) error {
	report := &wire.MirrorReport{
		Group: pair.Group, Outcome: pair.Outcome, Conflict: true,
		Copies: make([]wire.MirrorCopy, 0, len(pair.Copies)),
	}
	loc := &wire.Location{Logical: 0}
	for _, c := range pair.Copies {
		report.Copies = append(report.Copies, wire.MirrorCopy{
			Copy: c.Copy, Block: c.Block, Physical: c.Physical,
			Payload: c.Payload, ChecksumOK: c.ChecksumOK,
		})
		loc.Parts = append(loc.Parts, wire.Part{
			Block: c.Block, Logical: 0, Physical: c.Physical,
		})
	}
	issue := wire.Issue{
		Code: wire.MirrorConflict,
		Detail: "two valid mirror copies of block " + strconv.FormatUint(uint64(pair.Group), 10) +
			" disagree; both physical ranges reported and associated readings rejected",
		Impact:   wire.LostRecord,
		Range:    pair.Copies[0].Physical,
		Block:    pair.Group,
		Location: loc,
		Mirror:   report,
	}
	return s.issues.Emit(issue)
}

func (h *mirrorHub) deliverReport(ctx context.Context, pair MirrorPair) error {
	if h.s.handler.OnMirror == nil {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return h.s.handler.OnMirror(pair)
}
