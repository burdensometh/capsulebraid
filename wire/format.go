package wire

import (
	"encoding/binary"
	"hash/crc32"
	"slices"
)

const (
	FileHeaderSize     = 48
	BlockHeaderSize    = 32
	FragmentHeaderSize = 40
	ItemHeaderSize     = 8

	Version    = 1
	MinBlock   = 64
	MaxBlock   = 4 << 20
	MaxRecord  = 32 << 20
	MaxLabel   = 128
	MaxPayload = 8 << 20
)

var fileMagic = [...]byte{'C', 'A', 'P', 'B', 'R', 'A', 'I', 'D'}
var blockMagic = [...]byte{'C', 'B', 'L', 'K'}

const fragmentMagic = 0xb4c1

var le = binary.LittleEndian
var crcTable = crc32.MakeTable(crc32.Castagnoli)

func Checksum(b []byte) uint32 {
	return crc32.Checksum(b, crcTable)
}

func BlockMagic() [4]byte {
	return blockMagic
}

type FileHeader struct {
	Version    uint16
	BlockBytes uint32
	Source     [16]byte
	CreatedNS  int64
}

func (h FileHeader) Validate() error {
	if h.Version != Version {
		return FormatError(FileVersion, "unsupported capsule version")
	}
	if h.BlockBytes < MinBlock || h.BlockBytes > MaxBlock {
		return FormatError(FileHeaderInvalid, "block capacity outside format bounds")
	}
	if h.Source == [16]byte{} {
		return FormatError(FileHeaderInvalid, "missing source identity")
	}
	return nil
}

func (h FileHeader) Encode() ([]byte, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, FileHeaderSize)
	copy(b, fileMagic[:])
	le.PutUint16(b[8:], h.Version)
	le.PutUint16(b[10:], FileHeaderSize)
	le.PutUint32(b[12:], h.BlockBytes)
	copy(b[16:], h.Source[:])
	le.PutUint64(b[32:], uint64(h.CreatedNS))
	le.PutUint32(b[40:], Checksum(b[:40]))
	return b, nil
}

func ParseFileHeader(b []byte) (FileHeader, error) {
	var h FileHeader
	if len(b) < FileHeaderSize {
		return h, FormatError(FileTruncated, "incomplete file header")
	}
	if !slices.Equal(b[:8], fileMagic[:]) {
		return h, FormatError(FileHeaderInvalid, "unrecognized file magic")
	}
	if Checksum(b[:40]) != le.Uint32(b[40:]) {
		return h, FormatError(FileHeaderInvalid, "file header checksum mismatch")
	}
	if le.Uint16(b[10:]) != FileHeaderSize || le.Uint32(b[44:]) != 0 {
		return h, FormatError(FileHeaderInvalid, "invalid file header length or reserved data")
	}
	h.Version = le.Uint16(b[8:])
	h.BlockBytes = le.Uint32(b[12:])
	copy(h.Source[:], b[16:32])
	h.CreatedNS = int64(le.Uint64(b[32:]))
	return h, h.Validate()
}

type BlockHeader struct {
	Sequence   uint32
	Bytes      uint32
	Count      uint32
	PayloadCRC uint32
	Mirror     *MirrorInfo
}

func (h BlockHeader) Validate(capacity uint32) error {
	if h.Sequence == 0 {
		return FormatError(BlockHeaderInvalid, "block sequence starts at one")
	}
	if h.Bytes > capacity || h.Bytes <= FragmentHeaderSize {
		return FormatError(BlockHeaderInvalid, "invalid block payload size")
	}
	if h.Count == 0 || h.Count > h.Bytes/(FragmentHeaderSize+1) {
		return FormatError(BlockHeaderInvalid, "impossible fragment count")
	}
	if h.Mirror != nil && !h.Mirror.Valid() {
		return FormatError(BlockHeaderInvalid, "invalid mirror copy index")
	}
	return nil
}

func (h BlockHeader) Encode(capacity uint32) ([]byte, error) {
	if err := h.Validate(capacity); err != nil {
		return nil, err
	}
	b := make([]byte, BlockHeaderSize)
	copy(b, blockMagic[:])
	le.PutUint32(b[4:], h.Sequence)
	le.PutUint32(b[8:], h.Bytes)
	le.PutUint32(b[12:], h.Count)
	le.PutUint32(b[16:], h.PayloadCRC)
	if h.Mirror != nil {
		h.Mirror.Encode(b)
	}
	le.PutUint32(b[28:], Checksum(b[:28]))
	return b, nil
}

func ParseBlockHeader(b []byte, capacity uint32) (BlockHeader, error) {
	var h BlockHeader
	if len(b) < BlockHeaderSize {
		return h, FormatError(BlockTruncated, "incomplete block header")
	}
	if !slices.Equal(b[:4], blockMagic[:]) {
		return h, FormatError(BlockHeaderInvalid, "unrecognized block magic")
	}
	if Checksum(b[:28]) != le.Uint32(b[28:]) {
		return h, FormatError(BlockHeaderInvalid, "block header checksum mismatch")
	}
	if mirror, marked := ParseMirror(b); marked {
		if mirror.Copy > MirrorCopySecondary || b[25] != 0 || le.Uint16(b[26:28]) != 0 {
			return h, FormatError(BlockHeaderInvalid, "invalid mirror descriptor reserved data")
		}
		h.Mirror = &mirror
	} else if le.Uint64(b[20:]) != 0 {
		return h, FormatError(BlockHeaderInvalid, "nonzero block reserved data")
	}
	h.Sequence = le.Uint32(b[4:])
	h.Bytes = le.Uint32(b[8:])
	h.Count = le.Uint32(b[12:])
	h.PayloadCRC = le.Uint32(b[16:])
	return h, h.Validate(capacity)
}

type RecordKind uint8

const (
	Catalog RecordKind = 1
	Control RecordKind = 2
	Data    RecordKind = 3
)

func (k RecordKind) Valid() bool {
	return k >= Catalog && k <= Data
}

func (k RecordKind) String() string {
	switch k {
	case Catalog:
		return "catalog"
	case Control:
		return "control"
	case Data:
		return "data"
	default:
		return "unknown"
	}
}

const (
	FirstFragment uint8 = 1 << iota
	LastFragment
)

type FragmentHeader struct {
	Kind       RecordKind
	Flags      uint8
	Stream     uint32
	Record     uint64
	Ordinal    uint32
	Total      uint32
	Offset     uint32
	Bytes      uint32
	PayloadCRC uint32
}

func (h FragmentHeader) First() bool {
	return h.Flags&FirstFragment != 0
}

func (h FragmentHeader) Last() bool {
	return h.Flags&LastFragment != 0
}

func (h FragmentHeader) Validate() error {
	if !h.Kind.Valid() || h.Flags & ^uint8(FirstFragment|LastFragment) != 0 {
		return FormatError(FragmentHeaderInvalid, "invalid record kind or fragment flags")
	}
	if h.Stream == 0 || h.Record == 0 {
		return FormatError(FragmentHeaderInvalid, "invalid fragment identity")
	}
	if h.Total == 0 || h.Total > MaxRecord || h.Offset >= h.Total ||
		h.Bytes == 0 || h.Bytes > h.Total-h.Offset || h.Ordinal > h.Offset {
		return FormatError(FragmentHeaderInvalid, "invalid record interval")
	}
	if h.First() != (h.Offset == 0) || h.First() != (h.Ordinal == 0) ||
		h.Last() != (h.Offset+h.Bytes == h.Total) {
		return FormatError(FragmentHeaderInvalid, "invalid record boundary flags")
	}
	return nil
}

func (h FragmentHeader) Append(dst, payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > MaxRecord {
		return dst, FormatError(FragmentHeaderInvalid, "invalid fragment payload length")
	}
	h.Bytes = uint32(len(payload))
	if err := h.Validate(); err != nil {
		return dst, err
	}
	var b [FragmentHeaderSize]byte
	le.PutUint16(b[:], fragmentMagic)
	b[2] = byte(h.Kind)
	b[3] = h.Flags
	le.PutUint32(b[4:], h.Stream)
	le.PutUint64(b[8:], h.Record)
	le.PutUint32(b[16:], h.Ordinal)
	le.PutUint32(b[20:], h.Total)
	le.PutUint32(b[24:], h.Offset)
	le.PutUint32(b[28:], h.Bytes)
	le.PutUint32(b[32:], Checksum(payload))
	le.PutUint32(b[36:], Checksum(b[:36]))
	dst = append(dst, b[:]...)
	return append(dst, payload...), nil
}

func ParseFragmentHeader(b []byte) (FragmentHeader, error) {
	var h FragmentHeader
	if len(b) < FragmentHeaderSize {
		return h, FormatError(FragmentHeaderInvalid, "incomplete fragment header")
	}
	if le.Uint16(b) != fragmentMagic || Checksum(b[:36]) != le.Uint32(b[36:]) {
		return h, FormatError(FragmentHeaderInvalid, "fragment header checksum or magic mismatch")
	}
	h.Kind = RecordKind(b[2])
	h.Flags = b[3]
	h.Stream = le.Uint32(b[4:])
	h.Record = le.Uint64(b[8:])
	h.Ordinal = le.Uint32(b[16:])
	h.Total = le.Uint32(b[20:])
	h.Offset = le.Uint32(b[24:])
	h.Bytes = le.Uint32(b[28:])
	h.PayloadCRC = le.Uint32(b[32:])
	return h, h.Validate()
}
