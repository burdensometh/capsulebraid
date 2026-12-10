package wire

import (
	"encoding/hex"
	"math"
)

type CaptureSource struct {
	Format     uint16 `json:"format"`
	ID         string `json:"id"`
	BlockBytes uint32 `json:"block_bytes"`
	CreatedNS  int64  `json:"created_ns"`
	FileBytes  int64  `json:"file_bytes"`
}

func DescribeSource(h FileHeader, size int64) CaptureSource {
	return CaptureSource{
		Format:     h.Version,
		ID:         hex.EncodeToString(h.Source[:]),
		BlockBytes: h.BlockBytes,
		CreatedNS:  h.CreatedNS,
		FileBytes:  size,
	}
}

// Origin identifies the item that supplied a sample's interpretation.
type Origin struct {
	Record uint64   `json:"record"`
	Item   Location `json:"item"`
}

// Compression traces a reading back to the compressed group that produced it.
// Group and Payload are physical locations of the compressed item and its
// compressed bytes; ExpandedBytes is the verified decompressed length.
type Compression struct {
	Algorithm     uint8    `json:"algorithm"`
	ExpandedBytes int      `json:"expanded_bytes"`
	Group         Location `json:"group"`
	Payload       Location `json:"payload"`
}

type Reading struct {
	Device       uint64       `json:"device"`
	Stream       uint32       `json:"stream"`
	Record       uint64       `json:"record"`
	Channel      uint16       `json:"channel"`
	Groups       []uint32     `json:"groups,omitempty"`
	Clock        uint32       `json:"clock"`
	Tick         int64        `json:"tick"`
	NS           int64        `json:"ns"`
	Uncertainty  uint32       `json:"uncertainty_ns"`
	Encoding     Encoding     `json:"encoding"`
	Quality      uint8        `json:"quality"`
	Revision     uint32       `json:"revision"`
	Unit         string       `json:"unit"`
	Signed       *int64       `json:"signed,omitempty"`
	Float        *float64     `json:"float,omitempty"`
	RawHex       string       `json:"raw_hex,omitempty"`
	PayloadBytes int          `json:"payload_bytes"`
	Item         Location     `json:"item"`
	ClockOrigin  Origin       `json:"clock_origin"`
	AnchorTick   int64        `json:"anchor_tick"`
	BandOrigin   Origin       `json:"band_origin"`
	Payload      Location     `json:"payload"`
	Compressed   *Compression `json:"compressed,omitempty"`
}

// PhysicalStart returns the on-disk byte anchoring this reading: the sample
// item itself, or its compressed group when the sample only exists expanded.
func (r *Reading) PhysicalStart() int64 {
	if r.Compressed != nil {
		return r.Compressed.Group.First().Start
	}
	return r.Item.First().Start
}

func (r *Reading) SetValue(v Value) {
	r.Encoding = v.Encoding
	r.PayloadBytes = len(v.Raw)
	switch v.Encoding {
	case Signed:
		number := v.SignedValue()
		r.Signed = &number
	case Float:
		number := v.FloatValue()
		r.Float = &number
	case Bytes:
		r.RawHex = hex.EncodeToString(v.Raw)
	}
}

type RecordInfo struct {
	Stream   uint32   `json:"stream"`
	Record   uint64   `json:"record"`
	Kind     string   `json:"kind"`
	Position Location `json:"position"`
}

type MarkerEvent struct {
	Stream   uint32   `json:"stream"`
	Record   uint64   `json:"record"`
	Text     string   `json:"text"`
	Groups   []uint32 `json:"groups,omitempty"`
	Position Location `json:"position"`
}

type DeviceEvent struct {
	Stream   uint32      `json:"stream"`
	Record   uint64      `json:"record"`
	Info     Declaration `json:"info"`
	Position Location    `json:"position"`
}

func AddInt64(a, b int64) (int64, bool) {
	if (b > 0 && a > math.MaxInt64-b) || (b < 0 && a < math.MinInt64-b) {
		return 0, false
	}
	return a + b, true
}
