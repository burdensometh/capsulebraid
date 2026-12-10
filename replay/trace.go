package replay

import (
	"context"
	"fmt"
	"slices"

	"capsulebraid/decode"
	"capsulebraid/scan"
	"capsulebraid/timeline"
	"capsulebraid/wire"
)

type ReadingAddress struct {
	Stream  uint32 `json:"stream"`
	Record  uint64 `json:"record"`
	Logical int    `json:"logical"`
}

type TraceReport struct {
	Source        Identity          `json:"source"`
	Address       ReadingAddress    `json:"address"`
	Found         bool              `json:"found"`
	Reading       *wire.Reading     `json:"reading,omitempty"`
	Clock         *wire.Anchor      `json:"clock,omitempty"`
	Sideband      *wire.Band        `json:"sideband,omitempty"`
	VerifiedParts []VerifiedPart    `json:"verified_parts"`
	Issues        []wire.Issue      `json:"issues"`
	Statistics    decode.Statistics `json:"statistics"`
}

type VerifiedPart struct {
	Role          string     `json:"role"`
	Part          wire.Part  `json:"part"`
	Record        uint64     `json:"record"`
	Fragment      uint32     `json:"fragment"`
	FragmentRange wire.Range `json:"fragment_range"`
}

type tracedPart struct {
	value VerifiedPart
}

func (s *Source) Trace(ctx context.Context, address ReadingAddress) (TraceReport, error) {
	if address.Stream == 0 || address.Record == 0 || address.Logical < 0 || address.Logical >= wire.MaxRecord {
		return TraceReport{}, fmt.Errorf("invalid logical reading address")
	}
	report := TraceReport{
		Source: s.Identity(), Address: address,
		VerifiedParts: []VerifiedPart{}, Issues: []wire.Issue{},
	}
	stats, err := decode.Run(ctx, s.capture, decode.Handler{
		OnReading: func(r wire.Reading) error {
			if r.Stream == address.Stream && r.Record == address.Record && r.Item.Logical == address.Logical {
				report.Reading = &r
			}
			return nil
		},
		OnIssue: func(i wire.Issue) error {
			if i.Stream == 0 || i.Stream == address.Stream {
				report.Issues = append(report.Issues, i)
			}
			return nil
		},
	})
	if err != nil {
		return TraceReport{}, err
	}
	report.Statistics = stats
	report.Found = report.Reading != nil
	if report.Found {
		if err := s.prove(ctx, &report); err != nil {
			return TraceReport{}, err
		}
	}
	if err := s.verify(ctx); err != nil {
		return TraceReport{}, err
	}
	return report, nil
}

func (s *Source) prove(ctx context.Context, report *TraceReport) error {
	r := *report.Reading
	if err := s.CheckReading(ctx, r); err != nil {
		return err
	}
	clock, band, err := s.verifyControls(ctx, r)
	if err != nil {
		return err
	}
	report.Clock, report.Sideband = &clock, &band
	type claim struct {
		role    string
		record  uint64
		segment wire.Location
	}
	claims := []claim{
		{"sample", r.Record, r.Item},
		{"clock", r.ClockOrigin.Record, r.ClockOrigin.Item},
		{"sideband", r.BandOrigin.Record, r.BandOrigin.Item},
	}
	if r.Batch != nil {
		// A batched reading depends on the batch base and on every delta up to
		// its own member. Cite that exact prefix so the verified parts reflect
		// the slices the tick actually rests on, not the whole batch. The clock
		// claim is the same bytes as the base, so it is folded into batch_base.
		claims[0] = claim{"batch", r.Record, r.Batch.Item}
		claims[1] = claim{"batch_base", r.Record, r.Batch.Base}
	}
	var all []*tracedPart
	for _, item := range claims {
		for _, part := range item.segment.Parts {
			all = append(all, &tracedPart{value: VerifiedPart{Role: item.role, Part: part, Record: item.record}})
		}
	}
	if err := s.confirmParts(ctx, r.Stream, all); err != nil {
		return err
	}
	for _, target := range all {
		report.VerifiedParts = append(report.VerifiedParts, target.value)
	}
	return nil
}

func (s *Source) readControl(ctx context.Context, origin wire.Origin, want wire.ItemKind, maxSize int) (wire.Item, error) {
	if origin.Record == 0 {
		return wire.Item{}, fmt.Errorf("missing control origin")
	}
	buf, err := s.ReadLocation(ctx, origin.Item, maxSize)
	if err != nil {
		return wire.Item{}, err
	}
	item, err := wire.ReadItem(buf, 0)
	if err != nil {
		return item, err
	}
	if item.Kind != want || item.Length() != len(buf) {
		return item, fmt.Errorf("control origin does not identify the expected item")
	}
	return item, nil
}

func (s *Source) verifyControls(ctx context.Context, r wire.Reading) (wire.Anchor, wire.Band, error) {
	var a wire.Anchor
	var band wire.Band
	if r.BandOrigin.Record != r.Record || r.ClockOrigin.Record > r.Record {
		return a, band, fmt.Errorf("control origin lies outside accepted record order")
	}
	var err error
	if r.Batch != nil {
		// A batch base lives in the reading's own record, not in a control
		// record, so it is verified against its base interval.
		buf, readErr := s.ReadLocation(ctx, r.Batch.Base, wire.BatchHeaderBytes)
		if readErr != nil {
			return a, band, readErr
		}
		batch, parseErr := wire.ParseBatchBase(buf)
		if parseErr != nil {
			return a, band, parseErr
		}
		a = batch.Anchor
	} else {
		item, readErr := s.readControl(ctx, r.ClockOrigin, wire.Clock, wire.ItemHeaderSize+32)
		if readErr != nil {
			return a, band, readErr
		}
		a, err = wire.ParseAnchor(item.Body)
	}
	if err != nil {
		return a, band, err
	}
	stamp, err := (timeline.Binding{Anchor: a}).Stamp(r.AnchorTick)
	if err != nil {
		return a, band, err
	}
	if a.ID != r.Clock || stamp.NS != r.NS || stamp.Uncertainty != r.Uncertainty {
		return a, band, fmt.Errorf("clock origin disagrees with reading")
	}
	bandItem, err := s.readControl(ctx, r.BandOrigin, wire.Sideband, wire.ItemHeaderSize+8+wire.MaxLabel)
	if err != nil {
		return a, band, err
	}
	band, err = wire.ParseBand(bandItem.Body)
	if err != nil {
		return a, band, err
	}
	if band.Channel != r.Channel || band.Encoding != r.Encoding ||
		band.Revision != r.Revision || band.Unit != r.Unit {
		return a, band, fmt.Errorf("sideband origin disagrees with reading")
	}
	return a, band, nil
}

func (s *Source) confirmParts(ctx context.Context, stream uint32, targets []*tracedPart) error {
	ordered := slices.Clone(targets)
	slices.SortStableFunc(ordered, func(a, b *tracedPart) int {
		return compareOffset(a.value.Part.Physical.Start, b.value.Part.Physical.Start)
	})
	n := 0
	_, err := s.capture.Walk(ctx, scan.Handler{
		OnFragment: func(f scan.Fragment) error {
			for n < len(ordered) && ordered[n].value.Part.Physical.Start < f.Payload.End() {
				target := ordered[n]
				n++
				p := target.value.Part
				if !f.ChecksumOK || f.Header.Stream != stream || f.Header.Record != target.value.Record ||
					f.Block != p.Block || !f.Payload.Contains(p.Physical) ||
					int64(p.Logical) != int64(f.Header.Offset)+p.Physical.Start-f.Payload.Start {
					return fmt.Errorf("trace part at %d does not belong to its claimed fragment", p.Physical.Start)
				}
				target.value.Fragment = f.Header.Ordinal
				target.value.FragmentRange = f.Physical

			}
			return nil
		},
	})
	if err != nil {
		return err
	}
	if n != len(ordered) {
		return fmt.Errorf("trace ended with %d positions unconfirmed", len(ordered)-n)
	}
	return nil
}

func compareOffset(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
