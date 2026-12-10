package capture

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math"

	"capsulebraid/wire"
)

type Statistics struct {
	SHA256          string             `json:"sha256"`
	Published       bool               `json:"published"`
	Source          wire.CaptureSource `json:"source"`
	Bytes           int64              `json:"bytes"`
	Records         uint64             `json:"records"`
	Blocks          uint32             `json:"blocks"`
	MirrorPairs     int                `json:"mirror_pairs,omitempty"`
	Fragments       int                `json:"fragments"`
	Items           int                `json:"items"`
	Samples         int                `json:"samples"`
	PayloadBytes    int64              `json:"payload_bytes"`
	PeakLanes       int                `json:"peak_lanes"`
	PeakActiveBytes int64              `json:"peak_active_bytes"`
}

type blockWriter struct {
	ctx           context.Context
	dst           io.Writer
	digest        hash.Hash
	header        wire.FileHeader
	buf           []byte
	count         uint32
	limits        wire.Limits
	stats         Statistics
	mirror        bool
	logicalBlocks uint32
}

type cursor struct {
	stream  int
	number  int
	kind    wire.RecordKind
	data    []byte
	pos     int
	ordinal uint32
}

type schedule struct {
	writer     *blockWriter
	manifest   Manifest
	compiler   *compiler
	active     []cursor
	nextStream int
	reserved   int64
}

func Write(ctx context.Context, dst io.Writer, manifest Manifest, limits wire.Limits) (Statistics, error) {
	if dst == nil {
		return Statistics{}, fmt.Errorf("missing capture output")
	}
	m, err := normalize(manifest, limits)
	if err != nil {
		return Statistics{}, err
	}
	h, err := m.header()
	if err != nil {
		return Statistics{}, err
	}
	w := &blockWriter{
		ctx: ctx, dst: dst, header: h, limits: limits, digest: sha256.New(),
		buf:    make([]byte, 0, int(h.BlockBytes)),
		mirror: m.Mirror,
	}
	s := &schedule{
		writer: w, manifest: m, compiler: newCompiler(ctx, limits),
		active: make([]cursor, 0, min(m.Lanes, len(m.Streams))),
	}
	err = s.run()
	w.stats.Source = wire.DescribeSource(h, w.stats.Bytes)
	w.stats.SHA256 = hex.EncodeToString(w.digest.Sum(nil))
	w.stats.Items = s.compiler.items.Used()
	w.stats.Samples = s.compiler.samples.Used()
	return w.stats, err
}

func Measure(ctx context.Context, manifest Manifest, limits wire.Limits) (Statistics, error) {
	return Write(ctx, io.Discard, manifest, limits)
}

func (s *schedule) run() error {
	head, err := s.writer.header.Encode()
	if err != nil {
		return err
	}
	if err := s.writer.write(head); err != nil {
		return err
	}
	s.fill()
	for len(s.active) > 0 {
		for lane := 0; lane < len(s.active); {
			done, err := s.step(&s.active[lane])
			if err != nil {
				return err
			}
			if done {
				copy(s.active[lane:], s.active[lane+1:])
				s.active = s.active[:len(s.active)-1]
				continue
			}
			lane++
		}
		s.fill()
	}
	return s.writer.flush()
}

func (s *schedule) fill() {
	for len(s.active) < s.manifest.Lanes && s.nextStream < len(s.manifest.Streams) {
		s.active = append(s.active, cursor{stream: s.nextStream})
		s.nextStream++
	}
	s.writer.stats.PeakLanes = max(s.writer.stats.PeakLanes, len(s.active))
}

func (s *schedule) step(c *cursor) (bool, error) {
	if err := s.writer.ctx.Err(); err != nil {
		return false, err
	}
	stream := s.manifest.Streams[c.stream]
	if c.data == nil {
		if c.number > len(stream.Records) {
			return true, nil
		}
		body, kind, err := s.compiler.compile(stream, c.number)
		if err != nil {
			return false, err
		}
		s.reserved += int64(len(body))
		if s.reserved > s.writer.limits.ActiveBytes {
			return false, wire.FormatError(wire.ResourceLimit, "scheduled records exceed active byte budget")
		}
		s.writer.stats.PeakActiveBytes = max(s.writer.stats.PeakActiveBytes, s.reserved)
		c.data, c.kind = body, kind
	}
	if err := s.writer.part(stream.ID, c, int(s.manifest.Quantum)); err != nil {
		return false, err
	}
	if c.pos == len(c.data) {
		s.writer.stats.Records++
		s.reserved -= int64(len(c.data))
		*c = cursor{stream: c.stream, number: c.number + 1}
	}
	return false, nil
}

func (w *blockWriter) part(stream uint32, c *cursor, quantum int) error {
	if w.stats.Fragments >= w.limits.Fragments {
		return wire.FormatError(wire.ResourceLimit, "capture exceeds physical fragment budget")
	}
	room := cap(w.buf) - len(w.buf) - wire.FragmentHeaderSize
	if room <= 0 {
		if err := w.flush(); err != nil {
			return err
		}
		room = cap(w.buf) - wire.FragmentHeaderSize
	}
	bytes := min(quantum, room, len(c.data)-c.pos)
	high := c.pos + bytes
	h := wire.FragmentHeader{
		Kind:    c.kind,
		Stream:  stream,
		Record:  uint64(c.number) + 1,
		Ordinal: c.ordinal,
		Total:   uint32(len(c.data)),
		Offset:  uint32(c.pos),
	}
	if c.pos == 0 {
		h.Flags |= wire.FirstFragment
	}
	if high == len(c.data) {
		h.Flags |= wire.LastFragment
	}
	next, err := h.Append(w.buf, c.data[c.pos:high])
	if err != nil {
		return err
	}
	w.buf = next
	c.pos = high
	c.ordinal++
	w.count++
	w.stats.Fragments++
	w.stats.PayloadBytes += int64(bytes)
	return nil
}

func (w *blockWriter) flush() error {
	if w.count == 0 {
		return nil
	}
	if w.logicalBlocks == math.MaxUint32 {
		return wire.FormatError(wire.ResourceLimit, "capture exceeds physical block sequence space")
	}
	sequence := w.logicalBlocks + 1
	payloadCRC := wire.Checksum(w.buf)
	// The primary copy carries mirror role zero when mirroring is enabled; the
	// secondary copy repeats the identical payload with role one and the same
	// sequence number. Both headers are independently checksummed.
	primary := wire.BlockHeader{
		Sequence:   sequence,
		Bytes:      uint32(len(w.buf)),
		Count:      w.count,
		PayloadCRC: payloadCRC,
	}
	if w.mirror {
		primary.Mirror = &wire.MirrorInfo{Copy: wire.MirrorCopyPrimary}
	}
	header, err := primary.Encode(w.header.BlockBytes)
	if err != nil {
		return err
	}
	if err := w.writeBlock(header, w.buf); err != nil {
		return err
	}
	if w.mirror {
		secondary := primary
		secondary.Mirror = &wire.MirrorInfo{Copy: wire.MirrorCopySecondary}
		secondHeader, err := secondary.Encode(w.header.BlockBytes)
		if err != nil {
			return err
		}
		if err := w.writeBlock(secondHeader, w.buf); err != nil {
			return err
		}
		w.stats.MirrorPairs++
	}
	w.buf = w.buf[:0]
	w.count = 0
	w.logicalBlocks++
	return nil
}

// writeBlock emits one physical block (header followed by its payload) and
// accounts for the physical block budget and file byte budget.
func (w *blockWriter) writeBlock(header, payload []byte) error {
	if int64(w.stats.Blocks) >= int64(w.limits.Blocks) || w.stats.Blocks == math.MaxUint32 {
		return wire.FormatError(wire.ResourceLimit, "capture exceeds physical block budget")
	}
	if int64(len(header)+len(payload)) > w.limits.InputBytes-w.stats.Bytes {
		return wire.FormatError(wire.ResourceLimit, "capture exceeds file byte budget")
	}
	if err := w.write(header); err != nil {
		return err
	}
	if err := w.write(payload); err != nil {
		return err
	}
	w.stats.Blocks++
	return nil
}

func (w *blockWriter) write(b []byte) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	n, err := w.dst.Write(b)
	if n < 0 || n > len(b) {
		return fmt.Errorf("capture writer reported invalid byte count")
	}
	w.stats.Bytes += int64(n)
	w.digest.Write(b[:n])
	if err != nil {
		return fmt.Errorf("write capture at byte %d: %w", w.stats.Bytes, err)
	}
	if n != len(b) {
		return fmt.Errorf("write capture at byte %d: %w", w.stats.Bytes, io.ErrShortWrite)
	}
	return nil
}
