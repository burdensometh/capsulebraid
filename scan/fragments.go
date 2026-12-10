package scan

import (
	"context"

	"capsulebraid/wire"
)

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
			return s.badFragmentHeader(block, at, err)
		}
		bodyAt := at + wire.FragmentHeaderSize
		bodyRemaining := remaining[wire.FragmentHeaderSize:]
		if uint64(header.Bytes) > uint64(len(bodyRemaining)) {
			err := wire.FormatError(wire.FragmentHeaderInvalid, "fragment exceeds physical block boundary")
			return s.badFragmentHeader(block, at, err)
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

func (s *scanner) badFragmentHeader(block Block, at int64, cause error) error {
	unknown := wire.Range{Start: at, Size: block.Payload.End() - at}
	issue := wire.IssueFrom(cause, wire.FragmentHeaderInvalid, wire.LostRange, unknown)
	issue.Block = block.Sequence
	if err := s.issues.Emit(issue); err != nil {
		return err
	}
	return s.gap(unknown)
}

func (s *scanner) deliverFragment(f Fragment) error {
	s.stats.Fragments++
	s.stats.FragmentBytes += f.Payload.Size
	if f.ChecksumOK {
		s.stats.ValidFragments++
	} else {
		// A damaged outage-note fragment is reported as lost outage evidence,
		// not as a confirmed outage: its bytes are gone, so the note must not
		// be treated as delivered. The issue still names its block, stream,
		// record and byte range, which is the note's original position.
		impact, detail := wire.LostRecord, "fragment payload checksum mismatch"
		if f.Header.Kind == wire.OutageRecord {
			impact, detail = wire.OutageLost, "outage note fragment payload checksum mismatch"
		}
		if err := s.issues.Emit(wire.Issue{
			Code: wire.FragmentChecksum, Detail: detail,
			Impact: impact, Range: f.Payload, Block: f.Block,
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
