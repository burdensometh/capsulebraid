package timeline

import (
	"math"
	"math/big"

	"capsulebraid/wire"
)

type Stamp struct {
	NS          int64
	Tick        int64
	Uncertainty uint32
	Binding     Binding
	// Calibration is non-nil when the stamp was resolved through a committed
	// atomic calibration group rather than a legacy per-clock root binding.
	Calibration *CalibrationRef
}

type Binding struct {
	Anchor     wire.Anchor
	At         wire.Origin
	Generation uint64
}

type Interval struct {
	First int64 `json:"first"`
	Last  int64 `json:"last"`
}

func (i Interval) Relation(start, end *int64) Relation {
	if start != nil && i.Last < *start || end != nil && i.First >= *end {
		return Outside
	}
	if (start == nil || i.First >= *start) && (end == nil || i.Last < *end) {
		return Inside
	}
	return Intersects
}

type Relation string

const (
	Outside    Relation = "outside"
	Inside     Relation = "inside"
	Intersects Relation = "intersects"
)

func (b Binding) Stamp(tick int64) (Stamp, error) {
	if err := b.Anchor.Validate(); err != nil {
		return Stamp{}, err
	}
	if tick == b.Anchor.Tick {
		return Stamp{NS: b.Anchor.NS, Tick: tick, Uncertainty: b.Anchor.Uncertainty, Binding: b}, nil
	}
	if ns, ok := b.fastTime(tick); ok {
		return Stamp{NS: ns, Tick: tick, Uncertainty: b.Anchor.Uncertainty, Binding: b}, nil
	}
	return b.wideTime(tick)
}

// The fast path handles the usual short distances from recently declared anchors.
// Wide evaluation is necessary when an intermediate overflows but the final value fits.
func (b Binding) fastTime(tick int64) (int64, bool) {
	base := b.Anchor
	if base.Tick > 0 && tick < math.MinInt64+base.Tick {
		return 0, false
	}
	if base.Tick < 0 && tick > math.MaxInt64+base.Tick {
		return 0, false
	}
	delta := tick - base.Tick
	num := int64(base.Numerator)
	if delta < math.MinInt64/num || delta > math.MaxInt64/num {
		return 0, false
	}
	scaled := delta * num / int64(base.Denominator)
	return wire.AddInt64(base.NS, scaled)
}

func (b Binding) wideTime(tick int64) (Stamp, error) {
	var result, origin, scale big.Int
	result.SetInt64(tick)
	origin.SetInt64(b.Anchor.Tick)
	result.Sub(&result, &origin)
	scale.SetUint64(uint64(b.Anchor.Numerator))
	result.Mul(&result, &scale)
	scale.SetUint64(uint64(b.Anchor.Denominator))
	result.Quo(&result, &scale)
	origin.SetInt64(b.Anchor.NS)
	result.Add(&result, &origin)
	if !result.IsInt64() {
		return Stamp{}, wire.FormatError(wire.ClockOverflow, "normalized time exceeds signed nanoseconds")
	}
	return Stamp{NS: result.Int64(), Tick: tick, Uncertainty: b.Anchor.Uncertainty, Binding: b}, nil
}

func Bounds(ns int64, uncertainty uint32) (Interval, bool) {
	lo, loOK := wire.AddInt64(ns, -int64(uncertainty))
	hi, hiOK := wire.AddInt64(ns, int64(uncertainty))
	return Interval{First: lo, Last: hi}, loOK && hiOK
}
