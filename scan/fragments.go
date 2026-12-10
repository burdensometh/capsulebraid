package scan

import (
	"bytes"
	"context"

	"capsulebraid/wire"
)

// fragmentMagicLE is the little-endian on-disk encoding of 0xb4c1.
var fragmentMagicLE = [2]byte{0xc1, 0xb4}

func (s *scanner) readFragments(ctx context.Context, block Block, payload []byte) error {
	cursor := 0
	count := uint32(0)
	for cursor < len(payload) {
		if err := ctx.Err(); err != nil {
			return err
		}
		at := block.Payload.Start + int64(cursor)
		remaining := payload[cursor:]
		header, err := wire.ParseFragmentHeader(remaining)
		if err != nil {
			// The header cannot be trusted, but later fragments in this same
			// block may still carry their own intact headers and payloads.
			// Bound the unowned region to the bytes before the next credible
			// fragment header instead of abandoning the rest of the block.
			recovered, rerr := s.resyncFragment(ctx, block, payload, cursor, err)
			if rerr != nil {
				return rerr
			}
			if recovered < 0 {
				return nil
			}
			cursor = recovered
			continue
		}
		bodyAt := at + wire.FragmentHeaderSize
		bodyRemaining := remaining[wire.FragmentHeaderSize:]
		if uint64(header.Bytes) > uint64(len(bodyRemaining)) {
			err := wire.FormatError(wire.FragmentHeaderInvalid, "fragment exceeds physical block boundary")
			recovered, rerr := s.resyncFragment(ctx, block, payload, cursor, err)
			if rerr != nil {
				return rerr
			}
			if recovered < 0 {
				return nil
			}
			cursor = recovered
			continue
		}
		if err := s.fragments.Take(); err != nil {
			return s.stop(err, at)
		}
		end := cursor + wire.FragmentHeaderSize + int(header.Bytes)
		body := bodyRemaining[:int(header.Bytes):int(header.Bytes)]
		part := Fragment{
			Header: header, Block: block.Sequence, Data: body,
			Physical:   wire.Range{Start: at, Size: int64(end - cursor)},
			Payload:    wire.Range{Start: bodyAt, Size: int64(header.Bytes)},
			ChecksumOK: wire.Checksum(body) == header.PayloadCRC,
		}
		if err := s.deliverFragment(part); err != nil {
			return err
		}
		count++
		cursor = end
	}
	if count != block.DeclaredFragments {
		return s.issues.Emit(wire.Issue{
			Code: wire.FragmentCount, Detail: "verified framing disagrees with block fragment count",
			Impact: wire.Notice, Range: block.Physical, Block: block.Sequence,
		})
	}
	return nil
}

// resyncFragment searches the block payload after the untrusted header at
// cursor for the next complete, internally credible fragment header. The
// skipped bytes are reported as an unowned gap; a negative result means no
// credible header remains inside the block, so its tail stays unowned.
func (s *scanner) resyncFragment(ctx context.Context, block Block, payload []byte, cursor int, cause error) (int, error) {
	at := block.Payload.Start + int64(cursor)
	searchFrom := cursor + 1
	candidate := s.findFragmentHeader(ctx, payload, searchFrom)
	unknownEnd := len(payload)
	if candidate >= 0 {
		unknownEnd = candidate
	}
	unknown := wire.Range{Start: at, Size: int64(unknownEnd - cursor)}
	issue := wire.IssueFrom(cause, wire.FragmentHeaderInvalid, wire.LostRange, unknown)
	issue.Block = block.Sequence
	if err := s.issues.Emit(issue); err != nil {
		return -1, err
	}
	if err := s.gap(unknown); err != nil {
		return -1, err
	}
	if candidate < 0 {
		return -1, nil
	}
	return candidate, nil
}

// findFragmentHeader returns the payload offset of the next fragment header
// whose magic and header checksum both verify and whose declared payload fits
// inside the block. It never trusts a header that cannot be fully read.
func (s *scanner) findFragmentHeader(ctx context.Context, payload []byte, from int) int {
	for from >= 0 && from+wire.FragmentHeaderSize <= len(payload) {
		if err := ctx.Err(); err != nil {
			return -1
		}
		next := bytes.Index(payload[from:], fragmentMagicLE[:])
		if next < 0 {
			return -1
		}
		next += from
		if next+wire.FragmentHeaderSize > len(payload) {
			return -1
		}
		// ParseFragmentHeader verifies the magic, header checksum, field ranges
		// and boundary flags; only then is the candidate treated as credible.
		candidate := payload[next:]
		if header, err := wire.ParseFragmentHeader(candidate); err == nil &&
			uint64(header.Bytes) <= uint64(len(candidate)-wire.FragmentHeaderSize) {
			return next
		}
		from = next + 1
	}
	return -1
}

func (s *scanner) deliverFragment(f Fragment) error {
	s.stats.Fragments++
	s.stats.FragmentBytes += f.Payload.Size
	if f.ChecksumOK {
		s.stats.ValidFragments++
	} else {
		if err := s.issues.Emit(wire.Issue{
			Code: wire.FragmentChecksum, Detail: "fragment payload checksum mismatch",
			Impact: wire.LostRecord, Range: f.Payload, Block: f.Block,
			Stream: f.Header.Stream, Record: f.Header.Record,
		}); err != nil {
			return err
		}
	}
	if s.handler.OnFragment != nil {
		return s.handler.OnFragment(f)
	}
	return nil
}
