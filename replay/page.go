package replay

import (
	"context"
	"encoding/json"
	"fmt"

	"capsulebraid/decode"
	"capsulebraid/wire"
)

const (
	DefaultRows      = 1000
	DefaultPageBytes = 24 << 20
	MaxPageBytes     = 128 << 20
)

type Options struct {
	Filter         Filter
	MaxRows        int
	MaxBytes       int
	After          string
	CheckLocations bool
}

type Page struct {
	Source           Identity           `json:"source"`
	Filter           Filter             `json:"filter"`
	Readings         []wire.Reading     `json:"readings"`
	Outages          []wire.OutageEvent `json:"outages"`
	Issues           []wire.Issue       `json:"issues"`
	Statistics       decode.Statistics  `json:"statistics"`
	Next             string             `json:"next,omitempty"`
	Matched          int                `json:"matched"`
	ReadingBytes     int                `json:"reading_bytes"`
	CheckedLocations int                `json:"checked_locations"`
}

type pager struct {
	ctx     context.Context
	source  *Source
	page    Page
	options Options
	cursor  key
	found   bool
	more    bool
	last    key
}

func (s *Source) Replay(ctx context.Context, options Options) (Page, error) {
	filter, err := normalize(options.Filter)
	if err != nil {
		return Page{}, err
	}
	if options.MaxRows == 0 {
		options.MaxRows = DefaultRows
	}
	if options.MaxBytes == 0 {
		options.MaxBytes = DefaultPageBytes
	}
	if options.MaxRows < 1 || options.MaxRows > 1<<16 {
		return Page{}, fmt.Errorf("invalid replay row budget")
	}
	if options.MaxBytes < 1 || options.MaxBytes > MaxPageBytes {
		return Page{}, fmt.Errorf("invalid replay page byte budget")
	}
	filterHash, err := filter.fingerprint()
	if err != nil {
		return Page{}, err
	}
	p := pager{
		ctx: ctx, source: s, options: options, found: options.After == "",
		page: Page{
			Source: s.Identity(), Filter: filter,
			Readings: []wire.Reading{}, Outages: []wire.OutageEvent{}, Issues: []wire.Issue{},
		},
	}
	if !p.found {
		p.cursor, err = parseCursor(options.After, s.digest, filterHash, s.info.Size())
		if err != nil {
			return Page{}, err
		}
	}
	p.page.Statistics, err = decode.Run(ctx, s.capture, decode.Handler{
		OnReading: p.reading,
		OnOutage:  p.outage,
		OnIssue:   p.issue,
	})
	if err != nil {
		return Page{}, err
	}
	if !p.found {
		if p.page.Statistics.Stopped {
			return Page{}, wire.FormatError(wire.ResourceLimit, "stopped before saved replay cursor")
		}
		return Page{}, wire.FormatError(wire.CursorInvalid, "saved reading absent from verified replay")
	}
	if p.more && !p.page.Statistics.Stopped {
		p.page.Next = makeCursor(s.digest, filterHash, p.last)
	}
	if err := s.verify(ctx); err != nil {
		return Page{}, err
	}
	return p.page, nil
}

func (p *pager) issue(i wire.Issue) error {
	p.page.Issues = append(p.page.Issues, i)
	return nil
}

// outage delivers missing-sampling notes independently of reading paging. A
// note is a single bounded object, so it does not consume the row budget, and
// it is reported for the whole selected window even when the page stops on its
// reading budget. Notes are delivered only when their interval intersects the
// replay window. On a resumed page (one with a cursor) notes are withheld: the
// first page already reported the whole window's notes, so repeating them would
// duplicate evidence across pages rather than extend it.
func (p *pager) outage(o wire.OutageEvent) error {
	if p.options.After != "" || !p.page.Filter.matchesOutage(o) {
		return nil
	}
	if p.options.CheckLocations {
		if err := p.source.CheckOutage(p.ctx, o); err != nil {
			return err
		}
		p.page.CheckedLocations++
	}
	p.page.Outages = append(p.page.Outages, o)
	return nil
}

func (p *pager) reading(r wire.Reading) error {
	if !p.page.Filter.matches(r) {
		return nil
	}
	p.page.Matched++
	point := readingKey(r)
	if !p.found {
		p.found = p.cursor == point
		return nil
	}
	if p.more {
		return nil
	}
	if len(p.page.Readings) == p.options.MaxRows {
		p.more = true
		return nil
	}
	encoded, err := json.Marshal(r)
	if err != nil {
		return err
	}
	extra := len(encoded)
	if len(p.page.Readings) > 0 {
		extra++
	}
	if extra > p.options.MaxBytes-p.page.ReadingBytes {
		if len(p.page.Readings) == 0 {
			return wire.FormatError(wire.ResourceLimit, "a selected reading exceeds replay page byte budget")
		}
		p.more = true
		return nil
	}
	if p.options.CheckLocations {
		if err := p.source.CheckReading(p.ctx, r); err != nil {
			return err
		}
		p.page.CheckedLocations++
	}
	p.last = point
	p.page.ReadingBytes += extra
	p.page.Readings = append(p.page.Readings, r)
	return nil
}
