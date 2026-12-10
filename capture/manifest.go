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
}

type Node struct {
	Anchor    *wire.Anchor `json:"clock,omitempty"`
	Band      *wire.Band   `json:"sideband,omitempty"`
	Sample    *Sample      `json:"sample,omitempty"`
	Group     *Group       `json:"group,omitempty"`
	Batch     *Batch       `json:"batch,omitempty"`
	Marker    *string      `json:"marker,omitempty"`
	Extension *Extension   `json:"extension,omitempty"`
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

// Batch records one run of adjacent-ticks values under a shared base anchor.
// Deltas has one fewer entry than the number of values. Out-of-range deltas
// are encoded as recorded so decoding can isolate the members they reach.
type Batch struct {
	Anchor  wire.Anchor `json:"anchor"`
	Channel uint16      `json:"channel"`
	Quality uint8       `json:"quality,omitempty"`
	MaxStep int64       `json:"max_step"`
	Deltas  []int64     `json:"deltas"`
	Signed  []int64     `json:"signed,omitempty"`
	Float   []float64   `json:"float,omitempty"`
	Hex     []string    `json:"hex,omitempty"`
}

func (b Batch) valueBytes() int {
	switch {
	case b.Signed != nil && len(b.Signed) > 0:
		return 8
	case b.Float != nil && len(b.Float) > 0:
		return 8
	case b.Hex != nil && len(b.Hex) > 0:
		if raw, err := hex.DecodeString(b.Hex[0]); err == nil {
			return len(raw)
		}
	}
	return 0
}

func (b Batch) valueAt(i int) (wire.Value, error) {
	out := wire.Value{Channel: b.Channel, Clock: b.Anchor.ID, Quality: b.Quality}
	switch {
	case b.Signed != nil:
		out.Encoding = wire.Signed
		out.Raw = wire.EncodeSigned(b.Signed[i])
	case b.Float != nil:
		out.Encoding = wire.Float
		out.Raw = wire.EncodeFloat(b.Float[i])
	case b.Hex != nil:
		raw, err := hex.DecodeString(b.Hex[i])
		if err != nil {
			return out, fmt.Errorf("invalid batch hex at member %d: %w", i+1, err)
		}
		out.Encoding = wire.Bytes
		out.Raw = raw
	default:
		return out, fmt.Errorf("batch needs one typed value series")
	}
	return out, nil
}

func (b Batch) members() int {
	switch {
	case b.Signed != nil:
		return len(b.Signed)
	case b.Float != nil:
		return len(b.Float)
	case b.Hex != nil:
		return len(b.Hex)
	}
	return 0
}

func (b Batch) value() (wire.Batch, error) {
	values := b.members()
	if values == 0 {
		return wire.Batch{}, fmt.Errorf("batch needs one typed value series")
	}
	if len(b.Deltas) != values-1 {
		return wire.Batch{}, fmt.Errorf("batch needs one fewer delta than values")
	}
	width := b.valueBytes()
	out := wire.Batch{Anchor: b.Anchor, Channel: b.Channel, Quality: b.Quality, MaxStep: b.MaxStep}
	for i := 0; i < values; i++ {
		v, err := b.valueAt(i)
		if err != nil {
			return out, err
		}
		if i == 0 {
			out.Enc = v.Encoding
			width = len(v.Raw)
		}
		if len(v.Raw) != width {
			return out, fmt.Errorf("batch value widths are inconsistent at member %d", i+1)
		}
		out.Values = append(out.Values, v.Raw)
	}
	out.Deltas = b.Deltas
	return out, out.Validate()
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
		n.Anchor != nil, n.Band != nil, n.Sample != nil, n.Batch != nil,
		n.Group != nil, n.Marker != nil, n.Extension != nil,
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
	if wire.ItemKind(e.Type) <= wire.BatchRun {
		return nil, fmt.Errorf("extension type must follow the built-in type range")
	}
	if len(e.Hex) > 2*(wire.MaxRecord-wire.ItemHeaderSize) {
		return nil, fmt.Errorf("invalid extension hex size")
	}
	return hex.DecodeString(e.Hex)
}
