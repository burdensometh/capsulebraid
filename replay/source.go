package replay

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"capsulebraid/scan"
	"capsulebraid/wire"
)

type Source struct {
	fd      *os.File
	info    os.FileInfo
	capture *scan.File
	digest  [sha256.Size]byte
}

type Identity struct {
	wire.CaptureSource
	SHA256 string `json:"sha256"`
}

func Open(ctx context.Context, path string, limits wire.Limits) (*Source, error) {
	fd, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open replay source: %w", err)
	}
	source, err := open(ctx, fd, limits)
	if err != nil {
		fd.Close()
	}
	return source, err
}

func open(ctx context.Context, fd *os.File, limits wire.Limits) (*Source, error) {
	info, err := fd.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("replay requires a regular capture file")
	}
	f, err := scan.Open(fd, info.Size(), limits)
	if err != nil {
		return nil, err
	}
	s := &Source{fd: fd, info: info, capture: f}
	s.digest, err = s.hash(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.checkStat(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Source) Close() error {
	return s.fd.Close()
}

func (s *Source) Identity() Identity {
	return Identity{
		CaptureSource: s.capture.Source(),
		SHA256:        hex.EncodeToString(s.digest[:]),
	}
}

func (s *Source) checkStat() error {
	after, err := s.fd.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(s.info, after) || s.info.Size() != after.Size() ||
		!s.info.ModTime().Equal(after.ModTime()) {
		return wire.FormatError(wire.SourceChanged, "opened capture changed during replay")
	}
	return nil
}

func (s *Source) verify(ctx context.Context) error {
	if err := s.checkStat(); err != nil {
		return err
	}
	digest, err := s.hash(ctx)
	if err != nil {
		return err
	}
	if digest != s.digest {
		return wire.FormatError(wire.SourceChanged, "opened capture content changed during replay")
	}
	return s.checkStat()
}

func (s *Source) hash(ctx context.Context) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	buf := make([]byte, 128*1024)
	hash := sha256.New()
	input := io.NewSectionReader(s.fd, 0, s.info.Size())
	remaining := s.info.Size()
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		n, err := io.ReadFull(input, buf[:int(min(int64(len(buf)), remaining))])
		if err != nil {
			return out, fmt.Errorf("fingerprint capture: %w", err)
		}
		hash.Write(buf[:n])
		remaining -= int64(n)
	}
	copy(out[:], hash.Sum(nil))
	return out, nil
}

func (s *Source) ReadLocation(ctx context.Context, loc wire.Location, limit int) ([]byte, error) {
	if err := loc.Verify(s.info.Size()); err != nil {
		return nil, err
	}
	if loc.Size > limit {
		return nil, wire.FormatError(wire.ResourceLimit, "location exceeds readback budget")
	}
	buf := make([]byte, loc.Size)
	for _, p := range loc.Parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		start := p.Logical - loc.Logical
		end := start + int(p.Physical.Size)
		n, err := s.fd.ReadAt(buf[start:end], p.Physical.Start)
		if n != end-start && err == nil {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			return nil, fmt.Errorf("read location at %d: %w", p.Physical.Start, err)
		}
	}
	return buf, nil
}
