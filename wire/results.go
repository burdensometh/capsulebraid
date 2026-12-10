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

// Scope tells, for an inherited reading, which declaration actually governed it.
type Scope string

const (
	// Local means the reading's own group restated the sideband.
	Local Scope = "local"
	// Parent means the sideband came from an enclosing scope. Group is the
	// group that declared it, or zero when that scope is the record root.
	Parent Scope = "parent"
)

// Origin identifies the item that supplied a sample's interpretation. For an
// inherited sideband, Scope and Group locate the declaration actually in force
// rather than a restated sideband in the sample's own group.
type Origin struct {
	Record uint64   `json:"record"`
	Item   Location `json:"item"`
	Scope  Scope    `json:"scope,omitempty"`
	Group  uint32   `json:"group,omitempty"`
}

// Inheritance records that a reading's sideband came from an explicit inherit
// declaration and where that declaration resolved. Inherit is the origin of
// the inherit item itself; Applied is the origin of the inherited sideband.
type Inheritance struct {
	Inherit Origin `json:"inherit"`
	Applied Origin `json:"applied"`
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
	Inheritance  *Inheritance `json:"inheritance,omitempty"`
	Payload      Location     `json:"payload"`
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
