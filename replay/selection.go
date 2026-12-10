package replay

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type TimeMode string

const (
	Center    TimeMode = "center"
	Overlap   TimeMode = "overlap"
	Contained TimeMode = "contained"
)

type Filter struct {
	Streams    []uint32 `json:"streams,omitempty"`
	Devices    []uint64 `json:"devices,omitempty"`
	Channels   []uint16 `json:"channels,omitempty"`
	From       *int64   `json:"from_ns,omitempty"`
	Until      *int64   `json:"until_ns,omitempty"`
	Mode       TimeMode `json:"time_mode"`
	MaxQuality *uint8   `json:"max_quality,omitempty"`
}

func normalize(f Filter) (Filter, error) {
	if f.Mode == "" {
		f.Mode = Center
	}
	if f.Mode != Center && f.Mode != Overlap && f.Mode != Contained {
		return f, fmt.Errorf("unknown time selection mode %q", f.Mode)
	}
	if f.From != nil && f.Until != nil && *f.From >= *f.Until {
		return f, fmt.Errorf("start time must precede exclusive end")
	}
	if f.MaxQuality != nil && *f.MaxQuality > 3 {
		return f, fmt.Errorf("quality outside [0, 3]")
	}
	var err error
	if f.Streams, err = selector(f.Streams); err != nil {
		return f, fmt.Errorf("stream selector: %w", err)
	}
	if f.Devices, err = selector(f.Devices); err != nil {
		return f, fmt.Errorf("device selector: %w", err)
	}
	if f.Channels, err = selector(f.Channels); err != nil {
		return f, fmt.Errorf("channel selector: %w", err)
	}
	return f, nil
}

type unsigned interface {
	~uint16 | ~uint32 | ~uint64
}

func selector[T unsigned](raw []T) ([]T, error) {
	if len(raw) > 4096 {
		return nil, fmt.Errorf("too many selector values")
	}
	if len(raw) == 0 {
		return nil, nil
	}
	out := slices.Clone(raw)
	slices.Sort(out)
	if out[0] == 0 {
		return nil, fmt.Errorf("identity starts at one")
	}
	return slices.Compact(out), nil
}

func accepts[T unsigned](items []T, value T) bool {
	if len(items) == 0 {
		return true
	}
	_, ok := slices.BinarySearch(items, value)
	return ok
}

func (f Filter) matches(r wire.Reading) bool {
	if !accepts(f.Streams, r.Stream) || !accepts(f.Devices, r.Device) ||
		!accepts(f.Channels, r.Channel) || f.MaxQuality != nil && r.Quality > *f.MaxQuality {
		return false
	}
	if f.From == nil && f.Until == nil {
		return true
	}
	if f.Mode == Center {
		return (f.From == nil || r.NS >= *f.From) && (f.Until == nil || r.NS < *f.Until)
	}
	bounds, ok := timeline.Bounds(r.NS, r.Uncertainty)
	if !ok {
		bounds = clippedBounds(r.NS, r.Uncertainty)
	}
	relation := bounds.Relation(f.From, f.Until)
	if f.Mode == Contained {
		return relation == timeline.Inside
	}
	return relation != timeline.Outside
}

// matchesOutage selects missing-sampling notes whose normalized interval has
// any part in the replay window. The note interval and the window are both
// half-open, so [10,20) intersects [20,30) at nothing. Quality does not apply
// to a note. Like readings, the check respects stream, device and channel
// selectors.
func (f Filter) matchesOutage(o wire.OutageEvent) bool {
	if !accepts(f.Streams, o.Stream) || !accepts(f.Devices, o.Device) ||
		!accepts(f.Channels, o.Channel) {
		return false
	}
	if f.From == nil && f.Until == nil {
		return true
	}
	return (f.Until == nil || o.FromNS < *f.Until) && (f.From == nil || o.UntilNS > *f.From)
}

func clippedBounds(ns int64, u uint32) timeline.Interval {
	const floor, ceiling = -1 << 63, 1<<63 - 1
	lo, ok := wire.AddInt64(ns, -int64(u))
	if !ok {
		lo = floor
	}
	hi, ok := wire.AddInt64(ns, int64(u))
	if !ok {
		hi = ceiling
	}
	return timeline.Interval{First: lo, Last: hi}
}

func (f Filter) fingerprint() ([sha256.Size]byte, error) {
	b, err := json.Marshal(f)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(b), nil
}
