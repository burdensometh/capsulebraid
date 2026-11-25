package replay

import (
	"context"
	"fmt"
	"math"
	"sort"

	"capsulebraid/decode"
	"capsulebraid/wire"
)

type ChannelOptions struct {
	Filter    Filter
	MaxSeries int
}

type ChannelReport struct {
	Source     Identity          `json:"source"`
	Filter     Filter            `json:"filter"`
	Channels   []ChannelSummary  `json:"channels"`
	Issues     []wire.Issue      `json:"issues"`
	Statistics decode.Statistics `json:"statistics"`
}

type ChannelSummary struct {
	Device             uint64        `json:"device"`
	Stream             uint32        `json:"stream"`
	Channel            uint16        `json:"channel"`
	Revision           uint32        `json:"revision"`
	Encoding           wire.Encoding `json:"encoding"`
	Unit               string        `json:"unit"`
	Readings           uint64        `json:"readings"`
	PayloadBytes       uint64        `json:"payload_bytes"`
	PhysicalParts      uint64        `json:"physical_parts"`
	Quality            [4]uint64     `json:"quality"`
	First              Position      `json:"first"`
	Last               Position      `json:"last"`
	Earliest           Position      `json:"earliest"`
	Latest             Position      `json:"latest"`
	Regressions        uint64        `json:"time_regressions"`
	LargestUncertainty uint32        `json:"largest_uncertainty_ns"`
	SignedMin          *int64        `json:"signed_min,omitempty"`
	SignedMax          *int64        `json:"signed_max,omitempty"`
	FloatMin           *float64      `json:"float_min,omitempty"`
	FloatMax           *float64      `json:"float_max,omitempty"`
}

type Position struct {
	NS      int64  `json:"ns"`
	Record  uint64 `json:"record"`
	Offset  int64  `json:"offset"`
	Logical int    `json:"logical"`
}

type series struct {
	device   uint64
	stream   uint32
	channel  uint16
	revision uint32
	encoding wire.Encoding
	unit     string
}

type channelAccumulator struct {
	filter Filter
	max    int
	rows   map[series]*ChannelSummary
}

func (s *Source) Channels(ctx context.Context, options ChannelOptions) (ChannelReport, error) {
	filter, err := normalize(options.Filter)
	if err != nil {
		return ChannelReport{}, err
	}
	if options.MaxSeries == 0 {
		options.MaxSeries = 4096
	}
	if options.MaxSeries < 1 || options.MaxSeries > 1<<16 {
		return ChannelReport{}, fmt.Errorf("invalid channel series budget")
	}
	out := ChannelReport{
		Source: s.Identity(), Filter: filter,
		Channels: []ChannelSummary{}, Issues: []wire.Issue{},
	}
	a := &channelAccumulator{
		filter: filter,
		max:    options.MaxSeries,
		rows:   make(map[series]*ChannelSummary),
	}
	out.Statistics, err = decode.Run(ctx, s.capture, decode.Handler{
		OnReading: a.reading,
		OnIssue: func(i wire.Issue) error {
			out.Issues = append(out.Issues, i)
			return nil
		},
	})
	if err != nil {
		return ChannelReport{}, err
	}
	if err := s.verify(ctx); err != nil {
		return ChannelReport{}, err
	}
	out.Channels = a.summaries()
	return out, nil
}

func (a *channelAccumulator) reading(r wire.Reading) error {
	if !a.filter.matches(r) {
		return nil
	}
	k := series{
		device: r.Device, stream: r.Stream, channel: r.Channel,
		revision: r.Revision, encoding: r.Encoding, unit: r.Unit,
	}
	row := a.rows[k]
	if row == nil {
		if len(a.rows) >= a.max {
			return wire.FormatError(wire.ResourceLimit, "channel series budget exhausted")
		}
		row = &ChannelSummary{
			Device: r.Device, Stream: r.Stream, Channel: r.Channel,
			Revision: r.Revision, Encoding: r.Encoding, Unit: r.Unit,
		}
		a.rows[k] = row
	}
	row.observe(r)
	return nil
}

func (a *channelAccumulator) summaries() []ChannelSummary {
	rows := make([]ChannelSummary, 0, len(a.rows))
	for _, row := range a.rows {
		rows = append(rows, *row)
	}
	sort.Slice(rows, func(i, j int) bool { return ordered(rows[i], rows[j]) })
	return rows
}

func ordered(a, b ChannelSummary) bool {
	switch {
	case a.Device != b.Device:
		return a.Device < b.Device
	case a.Stream != b.Stream:
		return a.Stream < b.Stream
	case a.Channel != b.Channel:
		return a.Channel < b.Channel
	case a.Revision != b.Revision:
		return a.Revision < b.Revision
	case a.Encoding != b.Encoding:
		return a.Encoding < b.Encoding
	default:
		return a.Unit < b.Unit
	}
}

func (c *ChannelSummary) observe(r wire.Reading) {
	at := Position{NS: r.NS, Record: r.Record, Offset: r.Item.First().Start, Logical: r.Item.Logical}
	if c.Readings == 0 {
		c.First, c.Earliest, c.Latest = at, at, at
	} else {
		if at.NS < c.Last.NS {
			c.Regressions++
		}
		if comparePosition(at, c.Earliest) < 0 {
			c.Earliest = at
		}
		if comparePosition(at, c.Latest) > 0 {
			c.Latest = at
		}
	}
	c.Last = at
	c.Readings++
	c.PayloadBytes += uint64(r.PayloadBytes)
	c.PhysicalParts += uint64(len(r.Payload.Parts))
	c.Quality[r.Quality]++
	c.LargestUncertainty = max(c.LargestUncertainty, r.Uncertainty)
	c.includeValue(r)
}

func comparePosition(a, b Position) int {
	if a.NS < b.NS || a.NS == b.NS && a.Offset < b.Offset {
		return -1
	}
	if a.NS > b.NS || a.NS == b.NS && a.Offset > b.Offset {
		return 1
	}
	return 0
}

func (c *ChannelSummary) includeValue(r wire.Reading) {
	if r.Signed != nil {
		value := *r.Signed
		if c.SignedMin == nil || value < *c.SignedMin {
			c.SignedMin = &value
		}
		if c.SignedMax == nil || value > *c.SignedMax {
			c.SignedMax = &value
		}
	}
	if r.Float != nil {
		value := *r.Float
		if c.FloatMin == nil || math.Signbit(value) && value == *c.FloatMin || value < *c.FloatMin {
			c.FloatMin = &value
		}
		if c.FloatMax == nil || !math.Signbit(value) && value == *c.FloatMax || value > *c.FloatMax {
			c.FloatMax = &value
		}
	}
}
