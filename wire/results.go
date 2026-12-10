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

// BatchOrigin cites the physical span a batched reading actually relies on.
// A member reached by a valid delta depends on the batch base plus every delta
// up to and including its own; Item is that exact prefix of the batch item,
// and Base is the batch header carrying the anchor. When Confirmed is false a
// delta at or before this member left the step range, so the tick is derived
// but not independently attested.
type BatchOrigin struct {
	Item      Location `json:"item"`
	Base      Location `json:"base"`
	Index     int      `json:"index"`
	Members   int      `json:"members"`
	Confirmed bool     `json:"confirmed"`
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
	Batch        *BatchOrigin `json:"batch,omitempty"`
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
