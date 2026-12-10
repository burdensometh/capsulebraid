package replay

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"

	"capsulebraid/wire"
)

const (
	tokenVersion = 2
	tokenBytes   = 97
)

type key struct {
	stream    uint32
	record    uint64
	logical   uint32
	physical  uint64
	payloadAt uint32
}

// readingKey identifies a reading, not just its item. Batched members share
// one item, so the payload's logical offset inside the item is what keeps
// them distinct across a page boundary.
func readingKey(r wire.Reading) key {
	return key{
		stream: r.Stream, record: r.Record,
		logical: uint32(r.Item.Logical), physical: uint64(r.Item.First().Start),
		payloadAt: uint32(r.Payload.Logical),
	}
}

func makeCursor(source, filter [sha256.Size]byte, point key) string {
	var buf [tokenBytes]byte
	buf[0] = tokenVersion
	copy(buf[1:33], source[:])
	copy(buf[33:65], filter[:])
	binary.LittleEndian.PutUint32(buf[65:], point.stream)
	binary.LittleEndian.PutUint64(buf[69:], point.record)
	binary.LittleEndian.PutUint32(buf[77:], point.logical)
	binary.LittleEndian.PutUint64(buf[81:], point.physical)
	binary.LittleEndian.PutUint32(buf[89:], point.payloadAt)
	binary.LittleEndian.PutUint32(buf[93:], wire.Checksum(buf[:93]))
	return base64.RawURLEncoding.EncodeToString(buf[:])
}

func parseCursor(token string, source, filter [sha256.Size]byte, fileSize int64) (key, error) {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return key{}, wire.FormatError(wire.CursorInvalid, "invalid replay cursor length")
	}
	var buf [tokenBytes]byte
	n, err := base64.RawURLEncoding.Strict().Decode(buf[:], []byte(token))
	if err != nil || n != len(buf) || buf[0] != tokenVersion {
		return key{}, wire.FormatError(wire.CursorInvalid, "invalid replay cursor envelope")
	}
	le := binary.LittleEndian
	if le.Uint32(buf[93:]) != wire.Checksum(buf[:93]) {
		return key{}, wire.FormatError(wire.CursorInvalid, "replay cursor checksum mismatch")
	}
	if source != [sha256.Size]byte(buf[1:33]) {
		return key{}, wire.FormatError(wire.SourceChanged, "cursor belongs to different capture bytes")
	}
	if filter != [sha256.Size]byte(buf[33:65]) {
		return key{}, wire.FormatError(wire.CursorInvalid, "cursor belongs to a different replay selection")
	}
	point := key{
		stream: le.Uint32(buf[65:]), record: le.Uint64(buf[69:]),
		logical: le.Uint32(buf[77:]), physical: le.Uint64(buf[81:]), payloadAt: le.Uint32(buf[89:]),
	}
	if point.stream == 0 || point.record == 0 || point.logical >= wire.MaxRecord ||
		point.physical < wire.FileHeaderSize || point.physical >= uint64(fileSize) ||
		point.payloadAt < point.logical || point.payloadAt >= wire.MaxRecord {
		return key{}, wire.FormatError(wire.CursorInvalid, "replay cursor points outside reading space")
	}
	return point, nil
}
