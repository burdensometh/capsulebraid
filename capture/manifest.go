package capture

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"capsulebraid/wire"
)

const (
	DefaultBlock     = 64 << 10
	DefaultQuantum   = 16 << 10
	DefaultLanes     = 4
	MaxManifestBytes = 64 << 20
)

type Manifest struct {
	Source     string   `json:"source"`
	CreatedNS  int64    `json:"created_ns"`
	BlockBytes uint32   `json:"block_bytes"`
	Quantum    uint32   `json:"quantum"`
	Lanes      int      `json:"lanes"`
	Streams    []Stream `json:"streams"`
}

type Stream struct {
	ID      uint32           `json:"id"`
	Device  wire.Declaration `json:"device"`
	Records []Record         `json:"records"`
}

type Record struct {
	Kind    string        `json:"kind"`
	Anchors []wire.Anchor `json:"anchors,omitempty"`
	Items   []Node        `json:"items,omitempty"`
	// CalibrationGroups declares atomic channel-pair calibration groups in a
	// control (or calibration) record. Calibrations is an accepted alias.
	CalibrationGroups []CalibrationGroup `json:"calibration_groups,omitempty"`
	Calibrations      []CalibrationGroup `json:"calibrations,omitempty"`
}

type Node struct {
	Anchor    *wire.Anchor `json:"clock,omitempty"`
	Band      *wire.Band   `json:"sideband,omitempty"`
	Sample    *Sample      `json:"sample,omitempty"`
	Group     *Group       `json:"group,omitempty"`
	Marker    *string      `json:"marker,omitempty"`
	Extension *Extension   `json:"extension,omitempty"`
	// CalibrationGroup is the canonical node spelling of an atomic
	// calibration group inside a control record. Calibration and CalibGroup
	// are accepted aliases for fixtures and callers.
	CalibrationGroup *CalibrationGroup `json:"calibration_group,omitempty"`
	Calibration      *CalibrationGroup `json:"calibration,omitempty"`
	CalibGroup       *CalibrationGroup `json:"calib_group,omitempty"`
}

// CalibrationNode returns the calibration group carried by this node under
// any of its accepted spellings, or nil.
func (n Node) CalibrationNode() *CalibrationGroup {
	switch {
	case n.CalibrationGroup != nil:
		return n.CalibrationGroup
	case n.Calibration != nil:
		return n.Calibration
	default:
		return n.CalibGroup
	}
}

type Group struct {
	wire.GroupHeader
	Items []Node `json:"items"`
}

type Sample struct {
	Channel uint16   `json:"channel"`
	Clock   uint32   `json:"clock"`
	Tick    int64    `json:"tick"`
	Quality uint8    `json:"quality,omitempty"`
	Signed  *int64   `json:"signed,omitempty"`
	Float   *float64 `json:"float,omitempty"`
	Hex     *string  `json:"hex,omitempty"`
}

type Extension struct {
	Type uint8  `json:"type"`
	Hex  string `json:"hex"`
}

func ReadManifest(input io.Reader) (Manifest, error) {
	if input == nil {
		return Manifest{}, fmt.Errorf("missing manifest input")
	}
	lr := &io.LimitedReader{R: input, N: MaxManifestBytes + 1}
	d := json.NewDecoder(lr)
	d.DisallowUnknownFields()
	var m Manifest
	if err := d.Decode(&m); err != nil {
		return m, fmt.Errorf("read capture manifest: %w", err)
	}
	if err := d.Decode(new(json.RawMessage)); err != io.EOF {
		if err != nil {
			return m, fmt.Errorf("trailing data in capture manifest: %w", err)
		}
		return m, fmt.Errorf("capture manifest contains more than one JSON value")
	}
	if lr.N == 0 {
		return m, fmt.Errorf("capture manifest exceeds %d bytes", MaxManifestBytes)
	}
	return m, nil
}

func (m Manifest) header() (wire.FileHeader, error) {
	var id [16]byte
	if len(m.Source) != hex.EncodedLen(len(id)) {
		return wire.FileHeader{}, fmt.Errorf("source must have 32 hexadecimal digits")
	}
	if _, err := hex.Decode(id[:], []byte(m.Source)); err != nil {
		return wire.FileHeader{}, fmt.Errorf("invalid source ID: %w", err)
	}
	h := wire.FileHeader{
		Version:    wire.Version,
		Source:     id,
		CreatedNS:  m.CreatedNS,
		BlockBytes: m.BlockBytes,
	}
	return h, h.Validate()
}

func normalize(m Manifest, limits wire.Limits) (Manifest, error) {
	if err := limits.Validate(); err != nil {
		return m, err
	}
	if m.BlockBytes == 0 {
		m.BlockBytes = DefaultBlock
	}
	if _, err := m.header(); err != nil {
		return m, err
	}
	space := m.BlockBytes - wire.FragmentHeaderSize
	if m.Quantum == 0 {
		m.Quantum = min(DefaultQuantum, space)
	}
	if m.Quantum > space {
		return m, fmt.Errorf("fragment quantum exceeds block capacity")
	}
	if len(m.Streams) == 0 || len(m.Streams) > limits.Streams {
		return m, fmt.Errorf("stream count outside [1, %d]", limits.Streams)
	}
	if m.Lanes == 0 {
		m.Lanes = min(DefaultLanes, len(m.Streams), limits.ActiveRecords)
	}
	if m.Lanes < 1 || m.Lanes > limits.ActiveRecords {
		return m, fmt.Errorf("active lanes exceed record budget")
	}
	if err := validateStreams(m.Streams); err != nil {
		return m, err
	}
	return m, nil
}

func validateStreams(streams []Stream) error {
	ids := make(map[uint32]struct{}, len(streams))
	devices := make(map[uint64]struct{}, len(streams))
	for _, s := range streams {
		if s.ID == 0 {
			return fmt.Errorf("stream ID starts at one")
		}
		if _, exists := ids[s.ID]; exists {
			return fmt.Errorf("stream %d occurs more than once", s.ID)
		}
		if _, exists := devices[s.Device.Device]; exists {
			return fmt.Errorf("device %d occurs more than once", s.Device.Device)
		}
		if _, err := s.Device.Encode(); err != nil {
			return fmt.Errorf("stream %d: %w", s.ID, err)
		}
		ids[s.ID] = struct{}{}
		devices[s.Device.Device] = struct{}{}
	}
	return nil
}

func (n Node) single() bool {
	count := 0
	for _, exists := range []bool{
		n.Anchor != nil, n.Band != nil, n.Sample != nil,
		n.Group != nil, n.Marker != nil, n.Extension != nil,
		n.CalibrationNode() != nil,
	} {
		if exists {
			count++
		}
	}
	return count == 1
}

func (s Sample) value() (wire.Value, error) {
	out := wire.Value{Channel: s.Channel, Clock: s.Clock, Tick: s.Tick, Quality: s.Quality}
	count := 0
	if s.Signed != nil {
		out.Encoding = wire.Signed
		out.Raw = wire.EncodeSigned(*s.Signed)
		count++
	}
	if s.Float != nil {
		out.Encoding = wire.Float
		out.Raw = wire.EncodeFloat(*s.Float)
		count++
	}
	if s.Hex != nil {
		if len(*s.Hex) > hex.EncodedLen(wire.MaxPayload) {
			return out, fmt.Errorf("sample hex exceeds payload budget")
		}
		raw, err := hex.DecodeString(*s.Hex)
		if err != nil {
			return out, fmt.Errorf("invalid sample hex: %w", err)
		}
		out.Encoding = wire.Bytes
		out.Raw = raw
		count++
	}
	if count != 1 {
		return out, fmt.Errorf("sample needs one typed value")
	}
	return out, out.Validate()
}

func (e Extension) encode() ([]byte, error) {
	if wire.ItemKind(e.Type) <= wire.Marker {
		return nil, fmt.Errorf("extension type must follow the built-in type range")
	}
	if len(e.Hex) > 2*(wire.MaxRecord-wire.ItemHeaderSize) {
		return nil, fmt.Errorf("invalid extension hex size")
	}
	return hex.DecodeString(e.Hex)
}
