package scan

import (
	"context"
	"fmt"
	"io"

	"capsulebraid/wire"
)

type File struct {
	input  io.ReaderAt
	size   int64
	header wire.FileHeader
	limits wire.Limits
}

func Open(r io.ReaderAt, size int64, limits wire.Limits) (*File, error) {
	if r == nil || size < 0 {
		return nil, fmt.Errorf("invalid capture input")
	}
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if size > limits.InputBytes {
		return nil, wire.FormatError(wire.ResourceLimit, "file size exceeds input byte budget")
	}
	if size < wire.FileHeaderSize {
		return nil, wire.FormatError(wire.FileTruncated, "file ends inside its header")
	}
	var bytes [wire.FileHeaderSize]byte
	if err := readExactly(r, bytes[:], 0); err != nil {
		return nil, fmt.Errorf("read capture header: %w", err)
	}
	header, err := wire.ParseFileHeader(bytes[:])
	if err != nil {
		return nil, err
	}
	return &File{input: r, size: size, header: header, limits: limits}, nil
}

func (f *File) Header() wire.FileHeader {
	return f.header
}

func (f *File) Size() int64 {
	return f.size
}

func (f *File) Source() wire.CaptureSource {
	return wire.DescribeSource(f.header, f.size)
}

func (f *File) Limits() wire.Limits {
	return f.limits
}

func readExactly(r io.ReaderAt, dst []byte, at int64) error {
	n, err := r.ReadAt(dst, at)
	if n == len(dst) && (err == nil || err == io.EOF) {
		return nil
	}
	if err == nil || err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

type Block struct {
	Sequence          uint32           `json:"sequence"`
	Physical          wire.Range       `json:"physical"`
	Payload           wire.Range       `json:"payload"`
	DeclaredFragments uint32           `json:"declared_fragments"`
	ChecksumOK        bool             `json:"checksum_ok"`
	Mirror            *wire.MirrorInfo `json:"mirror,omitempty"`
}

type Fragment struct {
	Header     wire.FragmentHeader
	Block      uint32
	Physical   wire.Range
	Payload    wire.Range
	Data       []byte
	ChecksumOK bool
}

type Handler struct {
	OnBlock    func(Block) error
	OnFragment func(Fragment) error
	OnIssue    func(wire.Issue) error
	OnGap      func(wire.Range) error
	// OnMirror receives one reconciled mirror group whenever a marked pair is
	// resolved (including a lone marked copy at a boundary or EOF).
	OnMirror func(MirrorPair) error
}

type Stats struct {
	Blocks         int   `json:"blocks"`
	Fragments      int   `json:"fragments"`
	ValidFragments int   `json:"valid_fragments"`
	FragmentBytes  int64 `json:"fragment_bytes"`
	DamagedBlocks  int   `json:"damaged_blocks"`
	GapBytes       int64 `json:"gap_bytes"`
	RecoveryBytes  int64 `json:"recovery_bytes"`
	BytesRead      int64 `json:"bytes_read"`
	Stopped        bool  `json:"stopped"`
	End            int64 `json:"end"`
	OmittedIssues  int   `json:"omitted_issues"`
}

func (f *File) Walk(ctx context.Context, h Handler) (Stats, error) {
	s := &scanner{
		file:      f,
		handler:   h,
		next:      wire.FileHeaderSize,
		blocks:    wire.NewCounter("physical block", f.limits.Blocks),
		fragments: wire.NewCounter("physical fragment", f.limits.Fragments),
		// Gap delivery is independent of the visible issue budget.
		issues: wire.IssueSink{Max: f.limits.Issues, Deliver: h.OnIssue},
		stats:  Stats{BytesRead: wire.FileHeaderSize, End: wire.FileHeaderSize},
	}
	s.mirrors = newMirrorHub(s)
	err := s.walk(ctx)
	if err == nil && !s.stats.Stopped {
		err = s.mirrors.flushAll(ctx)
	}
	s.stats.OmittedIssues = s.issues.Omitted
	return s.stats, err
}

type scanner struct {
	file      *File
	handler   Handler
	next      int64
	seq       uint32
	blocks    wire.Counter
	fragments wire.Counter
	issues    wire.IssueSink
	stats     Stats
	mirrors   *mirrorHub
}

func (s *scanner) read(dst []byte, at int64) error {
	if !(wire.Range{Start: 0, Size: s.file.size}).Contains(wire.Range{Start: at, Size: int64(len(dst))}) {
		return io.ErrUnexpectedEOF
	}
	if err := readExactly(s.file.input, dst, at); err != nil {
		return fmt.Errorf("read capture at %d: %w", at, err)
	}
	s.stats.BytesRead += int64(len(dst))
	return nil
}

func (s *scanner) gap(at wire.Range) error {
	s.stats.GapBytes += at.Size
	if s.handler.OnGap != nil {
		return s.handler.OnGap(at)
	}
	return nil
}

func (s *scanner) stop(err error, at int64) error {
	s.stats.Stopped = true
	s.stats.End = at
	issue := wire.IssueFrom(err, wire.ResourceLimit, wire.Stopped, wire.Range{Start: at})
	return s.issues.Emit(issue)
}
