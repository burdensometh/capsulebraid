package scan

import (
	"bytes"
	"context"
	"fmt"

	"capsulebraid/wire"
)

const searchWindow = 16 * 1024

func (s *scanner) walk(ctx context.Context) error {
	var head [wire.BlockHeaderSize]byte
	for s.next < s.file.size {
		if err := ctx.Err(); err != nil {
			return err
		}
		at := s.next
		if s.file.size-at < wire.BlockHeaderSize {
			return s.endWithGap(wire.BlockTruncated, "incomplete block header at end of file")
		}
		if err := s.read(head[:], at); err != nil {
			return err
		}
		h, err := wire.ParseBlockHeader(head[:], s.file.header.BlockBytes)
		if err != nil {
			if err := s.reportBadHeader(at, err); err != nil {
				return err
			}
			recovered, err := s.recover(ctx, at)
			if err != nil || !recovered {
				return err
			}
			continue
		}
		if int64(h.Bytes) > s.file.size-at-wire.BlockHeaderSize {
			return s.endWithGap(wire.BlockTruncated, "declared block payload exceeds end of file")
		}
		if err := s.blocks.Take(); err != nil {
			return s.stop(err, at)
		}
		s.next = at + wire.BlockHeaderSize + int64(h.Bytes)
		s.stats.End = at
		// Resolve any mirror group whose mate never appeared before this block.
		if err := s.mirrors.boundary(ctx, h.Sequence); err != nil {
			return err
		}
		if h.Mirror != nil {
			if err := s.consumeMirrorBlock(ctx, at, h); err != nil {
				return err
			}
		} else {
			if err := s.consumeBlock(ctx, at, h); err != nil {
				return err
			}
		}
		if s.stats.Stopped {
			return nil
		}
		s.stats.End = s.next
	}
	return nil
}

func (s *scanner) reportBadHeader(at int64, cause error) error {
	return s.issues.Emit(wire.IssueFrom(
		cause, wire.BlockHeaderInvalid, wire.Notice,
		wire.Range{Start: at, Size: wire.BlockHeaderSize},
	))
}

func (s *scanner) endWithGap(code wire.Code, detail string) error {
	at := wire.Range{Start: s.next, Size: s.file.size - s.next}
	s.next = s.file.size
	s.stats.End = s.next
	if err := s.issues.Emit(wire.Issue{Code: code, Detail: detail, Impact: wire.LostRange, Range: at}); err != nil {
		return err
	}
	return s.gap(at)
}

func (s *scanner) recover(ctx context.Context, damagedAt int64) (bool, error) {
	start := damagedAt + 1
	available := s.file.size - start
	budget := s.file.limits.ResyncBytes - s.stats.RecoveryBytes
	to := start + min(available, budget)
	candidate, err := s.search(ctx, start, to)
	if err != nil {
		return false, err
	}
	used := to - start
	if candidate >= 0 {
		used = candidate - start + 1
	}
	s.stats.RecoveryBytes += used
	if candidate < 0 && to == s.file.size {
		return false, s.endWithGap(wire.BlockGap, "no later credible block header")
	}
	gapEnd := to
	if candidate >= 0 {
		gapEnd = candidate
	}
	at := wire.Range{Start: damagedAt, Size: gapEnd - damagedAt}
	if err := s.issues.Emit(wire.Issue{
		Code: wire.BlockGap, Detail: "skipped bytes after an unreadable physical header",
		Impact: wire.LostRange, Range: at,
	}); err != nil {
		return false, err
	}
	if err := s.gap(at); err != nil {
		return false, err
	}
	if candidate < 0 {
		err := wire.FormatError(wire.ResourceLimit, "resynchronization byte budget exhausted")
		return false, s.stop(err, gapEnd)
	}
	s.next = candidate
	return true, nil
}

func (s *scanner) search(ctx context.Context, from, to int64) (int64, error) {
	magic := wire.BlockMagic()
	var window [searchWindow + 3]byte
	var header [wire.BlockHeaderSize]byte
	for from < to {
		if err := ctx.Err(); err != nil {
			return -1, err
		}
		advance := min(int64(searchWindow), to-from)
		length := min(advance+int64(len(magic)-1), s.file.size-from)
		buf := window[:int(length)]
		if err := s.read(buf, from); err != nil {
			return -1, err
		}
		for cursor := 0; cursor < int(advance); {
			distance := bytes.Index(buf[cursor:], magic[:])
			if distance < 0 {
				break
			}
			cursor += distance
			candidate := from + int64(cursor)
			if candidate < to && s.file.size-candidate >= wire.BlockHeaderSize {
				if err := s.read(header[:], candidate); err != nil {
					return -1, err
				}
				h, err := wire.ParseBlockHeader(header[:], s.file.header.BlockBytes)
				if err == nil && h.Sequence > s.seq &&
					int64(h.Bytes) <= s.file.size-candidate-wire.BlockHeaderSize {
					return candidate, nil
				}
			}
			cursor++
		}
		from += advance
	}
	return -1, nil
}

// checkSequence applies the legacy sequence ordering rules. It returns skip=true
// for a repeated/backwards block whose contents must not be consumed. Mirror
// groups call it exactly once per reconciled group with the chosen representative.
func (s *scanner) checkSequence(h wire.BlockHeader, physical wire.Range) (bool, error) {
	if h.Sequence <= s.seq {
		if err := s.sequenceIssue(h, physical, "block sequence repeats or moves backwards"); err != nil {
			return false, err
		}
		return true, s.gap(physical)
	}
	if h.Sequence-s.seq > 1 {
		point := wire.Range{Start: physical.Start}
		if err := s.sequenceIssue(h, point, fmt.Sprintf("expected block %d", s.seq+1)); err != nil {
			return false, err
		}
		if err := s.gap(point); err != nil {
			return false, err
		}
	}
	s.seq = h.Sequence
	return false, nil
}

func (s *scanner) consumeBlock(ctx context.Context, at int64, h wire.BlockHeader) error {
	physical := wire.Range{Start: at, Size: wire.BlockHeaderSize + int64(h.Bytes)}
	skip, err := s.checkSequence(h, physical)
	if err != nil || skip {
		return err
	}
	payloadAt := wire.Range{Start: at + wire.BlockHeaderSize, Size: int64(h.Bytes)}
	payload := make([]byte, int(h.Bytes))
	if err := s.read(payload, payloadAt.Start); err != nil {
		return err
	}
	b := Block{
		Sequence: h.Sequence, Physical: physical, Payload: payloadAt,
		DeclaredFragments: h.Count, ChecksumOK: wire.Checksum(payload) == h.PayloadCRC,
	}
	if err := s.observeBlock(b, payload); err != nil {
		return err
	}
	return s.readFragments(ctx, b, payload)
}

// consumeMirrorBlock reads and observes one marked mirror copy, then hands it to
// the reconciliation hub. Fragment delivery waits for the pair decision.
func (s *scanner) consumeMirrorBlock(ctx context.Context, at int64, h wire.BlockHeader) error {
	physical := wire.Range{Start: at, Size: wire.BlockHeaderSize + int64(h.Bytes)}
	payloadAt := wire.Range{Start: at + wire.BlockHeaderSize, Size: int64(h.Bytes)}
	payload := make([]byte, int(h.Bytes))
	if err := s.read(payload, payloadAt.Start); err != nil {
		return err
	}
	b := Block{
		Sequence: h.Sequence, Physical: physical, Payload: payloadAt,
		DeclaredFragments: h.Count, ChecksumOK: wire.Checksum(payload) == h.PayloadCRC,
		Mirror: h.Mirror,
	}
	if err := s.observeBlock(b, payload); err != nil {
		return err
	}
	return s.mirrors.add(ctx, &mirrorMember{h: h, block: b, payload: payload})
}

// observeBlock accounts for a physical block, reports its checksum failure and
// delivers the OnBlock callback for every physical copy (survey shows both).
func (s *scanner) observeBlock(b Block, payload []byte) error {
	s.stats.Blocks++
	if !b.ChecksumOK {
		s.stats.DamagedBlocks++
		if err := s.issues.Emit(wire.Issue{
			Code: wire.BlockChecksum, Detail: "block payload checksum mismatch; checking fragments individually",
			Impact: wire.Notice, Range: b.Payload, Block: b.Sequence,
		}); err != nil {
			return err
		}
	}
	if s.handler.OnBlock != nil {
		return s.handler.OnBlock(b)
	}
	return nil
}

func (s *scanner) sequenceIssue(h wire.BlockHeader, r wire.Range, detail string) error {
	return s.issues.Emit(wire.Issue{
		Code: wire.BlockSequence, Detail: detail, Impact: wire.LostRange,
		Range: r, Block: h.Sequence,
	})
}
