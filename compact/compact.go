// Package compact implements the bounded compression used by compressed
// groups. Expansion is always capped by a caller-supplied budget so a small
// compressed record (a "zip bomb") cannot reserve memory beyond the group's
// declared allowance. Quota failures are distinguished from structural
// failures so callers can classify the failure without inspecting internals.
package compact

import (
	"bytes"
	"compress/zlib"
	"io"

	"capsulebraid/wire"
)

// ErrQuota means the decompressed stream exceeded the configured allowance.
var ErrQuota = wire.FormatError(wire.CompressedQuota, "compressed group expansion exceeds its allowance")

// corrupt wraps a compression-library failure as a structural corruption.
func corrupt(err error) error {
	return wire.FormatError(wire.CompressedCorrupt, "compressed payload cannot be decoded: "+err.Error())
}

// Encode compresses data with zlib (RFC 1950 DEFLATE plus an Adler-32
// checksum), matching wire.ZlibAlgorithm.
func Encode(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, wire.FormatError(wire.CompressedCorrupt, "refusing to compress an empty group")
	}
	var out bytes.Buffer
	w := zlib.NewWriter(&out)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// countedReader reports how many compressed bytes have been consumed. It
// implements io.ByteReader so the zlib decoder reads directly instead of
// inserting a buffering layer, which keeps the byte count exact when the
// stream ends.
type countedReader struct {
	r    io.Reader
	read int64
}

func (c *countedReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func (c *countedReader) ReadByte() (byte, error) {
	var b [1]byte
	n, err := c.r.Read(b[:])
	if n == 1 {
		c.read++
		return b[0], err
	}
	return 0, err
}

// Decode decompresses src while capping output at budget bytes. On success it
// also proves the stream consumed exactly src without trailing bytes and that
// its Adler-32 checksum validates. Any malformed stream, checksum or framing
// problem becomes a CompressedCorrupt error; producing more than budget bytes
// returns ErrQuota.
func Decode(src []byte, budget int) ([]byte, error) {
	if budget <= 0 {
		return nil, ErrQuota
	}
	counting := &countedReader{r: bytes.NewReader(src)}
	reader, err := zlib.NewReader(counting)
	if err != nil {
		return nil, corrupt(err)
	}
	defer reader.Close()

	out := make([]byte, 0, min(budget, 1024))
	buf := make([]byte, 32*1024)
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			if len(out)+n > budget {
				return nil, ErrQuota
			}
			out = append(out, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, corrupt(err)
		}
	}
	if err := reader.Close(); err != nil {
		return nil, corrupt(err)
	}
	// A clean EOF above means the stream ended; bytes after that end are not
	// part of the compressed group and indicate structural corruption.
	if counting.read != int64(len(src)) {
		return nil, wire.FormatError(wire.CompressedCorrupt, "compressed group contains trailing bytes")
	}
	if len(out) == 0 {
		return nil, wire.FormatError(wire.CompressedCorrupt, "compressed group expanded to no content")
	}
	return out, nil
}
