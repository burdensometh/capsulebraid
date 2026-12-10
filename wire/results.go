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

// CalibrationSource identifies the atomic calibration-group generation that
// actually supplied a reading's time scale. When a group is rejected because
// one member is bad, readings on both channels keep pointing at the previous
// committed group; after a complete group commits, later readings point at
// the new generation. Playback can therefore tell the two applied
// calibration generations apart.
type CalibrationSource struct {
	GroupID    uint32   `json:"group_id"`
	Generation uint64   `json:"generation"`
	Channel    uint16   `json:"channel"`
	Clock      uint32   `json:"clock"`
	Record     uint64   `json:"record"`
	Origin     Origin   `json:"origin"`
	Member     Location `json:"member"`
	Anchor     Location `json:"anchor"`
}

type Reading struct {
	Device       uint64   `json:"device"`
	Stream       uint32   `json:"stream"`
	Record       uint64   `json:"record"`
	Channel      uint16   `json:"channel"`
	Groups       []uint32 `json:"groups,omitempty"`
	Clock        uint32   `json:"clock"`
	Tick         int64    `json:"tick"`
	NS           int64    `json:"ns"`
	Uncertainty  uint32   `json:"uncertainty_ns"`
	Encoding     Encoding `json:"encoding"`
	Quality      uint8    `json:"quality"`
	Revision     uint32   `json:"revision"`
	Unit         string   `json:"unit"`
	Signed       *int64   `json:"signed,omitempty"`
	Float        *float64 `json:"float,omitempty"`
	RawHex       string   `json:"raw_hex,omitempty"`
	PayloadBytes int      `json:"payload_bytes"`
	Item         Location `json:"item"`
	ClockOrigin  Origin   `json:"clock_origin"`
	AnchorTick   int64    `json:"anchor_tick"`
	BandOrigin   Origin   `json:"band_origin"`
	Payload      Location `json:"payload"`
	// Calibration is set when the normalized time came from a committed
	// calibration-group member rather than a legacy per-clock control.
	Calibration *CalibrationSource `json:"calibration,omitempty"`
	// Flat projections of Calibration for callers and expectation files.
	CalibrationGroup      uint32 `json:"calibration_group,omitempty"`
	CalibrationGeneration uint64 `json:"calibration_generation,omitempty"`
	CalibGroup            uint32 `json:"calib_group,omitempty"`
	CalibGeneration       uint64 `json:"calib_generation,omitempty"`
}

// SetCalibration records the applied calibration-group generation and keeps
// the flat projection fields in sync with the structured provenance.
func (r *Reading) SetCalibration(source *CalibrationSource) {
	r.Calibration = source
	if source == nil {
		r.CalibrationGroup = 0
		r.CalibrationGeneration = 0
		r.CalibGroup = 0
		r.CalibGeneration = 0
		return
	}
	r.CalibrationGroup = source.GroupID
	r.CalibrationGeneration = source.Generation
	r.CalibGroup = source.GroupID
	r.CalibGeneration = source.Generation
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
