package scan

import (
	"context"
	"fmt"
	"sort"

	"capsulebraid/wire"
)

type SurveyOptions struct {
	FromByte          *int64
	UntilByte         *int64
	FirstBlock        uint32
	LastBlock         uint32
	DescribeFragments bool
	DetailLimit       int
}

type SurveyReport struct {
	Source         wire.CaptureSource `json:"source"`
	Statistics     Stats              `json:"statistics"`
	Blocks         []Block            `json:"blocks"`
	Fragments      []FragmentInfo     `json:"fragments,omitempty"`
	Mirrors        []MirrorPair       `json:"mirrors,omitempty"`
	Streams        []StreamSurvey     `json:"streams"`
	Issues         []wire.Issue       `json:"issues"`
	OmittedDetails int                `json:"omitted_details"`
}

type FragmentInfo struct {
	Block       uint32     `json:"block"`
	Stream      uint32     `json:"stream"`
	Record      uint64     `json:"record"`
	Kind        string     `json:"kind"`
	Ordinal     uint32     `json:"ordinal"`
	RecordBytes uint32     `json:"record_bytes"`
	Logical     uint32     `json:"logical"`
	Begin       bool       `json:"begin"`
	End         bool       `json:"end"`
	ChecksumOK  bool       `json:"checksum_ok"`
	Physical    wire.Range `json:"physical"`
	Payload     wire.Range `json:"payload"`
}

type StreamSurvey struct {
	Stream       uint32 `json:"stream"`
	Fragments    int    `json:"fragments"`
	BadFragments int    `json:"bad_fragments"`
	Starts       int    `json:"starts"`
	Ends         int    `json:"ends"`
	TrustedBytes int64  `json:"trusted_bytes"`
	First        int64  `json:"first"`
	Last         int64  `json:"last"`
}

type survey struct {
	options    SurveyOptions
	report     SurveyReport
	streams    map[uint32]*StreamSurvey
	maxStreams int
}

func Survey(ctx context.Context, f *File, options SurveyOptions) (SurveyReport, error) {
	if options.DetailLimit < 0 || options.DetailLimit > 1<<20 {
		return SurveyReport{}, fmt.Errorf("invalid detail limit")
	}
	if options.LastBlock != 0 && options.LastBlock < options.FirstBlock {
		return SurveyReport{}, fmt.Errorf("last block precedes first block")
	}
	if err := options.validateBytes(f.Size()); err != nil {
		return SurveyReport{}, err
	}
	s := &survey{
		options: options,
		report: SurveyReport{
			Source:  f.Source(),
			Blocks:  []Block{},
			Mirrors: []MirrorPair{},
			Issues:  []wire.Issue{},
			Streams: []StreamSurvey{},
		},
		streams:    make(map[uint32]*StreamSurvey),
		maxStreams: f.limits.Streams,
	}
	stats, err := f.Walk(ctx, Handler{
		OnBlock:    s.block,
		OnFragment: s.fragment,
		OnIssue:    s.issue,
		OnMirror:   s.mirror,
	})
	s.report.Statistics = stats
	for _, info := range s.streams {
		s.report.Streams = append(s.report.Streams, *info)
	}
	sort.Slice(s.report.Streams, func(i, j int) bool {
		return s.report.Streams[i].Stream < s.report.Streams[j].Stream
	})
	return s.report, err
}

func (s *survey) selected(block uint32) bool {
	return block >= s.options.FirstBlock && (s.options.LastBlock == 0 || block <= s.options.LastBlock)
}

func (o SurveyOptions) validateBytes(size int64) error {
	if o.FromByte != nil && (*o.FromByte < 0 || *o.FromByte > size) ||
		o.UntilByte != nil && (*o.UntilByte < 0 || *o.UntilByte > size) {
		return fmt.Errorf("survey byte window is outside the file")
	}
	if o.FromByte != nil && o.UntilByte != nil && *o.FromByte >= *o.UntilByte {
		return fmt.Errorf("start byte must precede exclusive end")
	}
	return nil
}

func (s *survey) intersects(r wire.Range) bool {
	if r.Size == 0 {
		return (s.options.FromByte == nil || r.Start >= *s.options.FromByte) &&
			(s.options.UntilByte == nil || r.Start < *s.options.UntilByte)
	}
	return (s.options.FromByte == nil || r.End() > *s.options.FromByte) &&
		(s.options.UntilByte == nil || r.Start < *s.options.UntilByte)
}

func (s *survey) room() bool {
	if len(s.report.Blocks)+len(s.report.Fragments) >= s.options.DetailLimit {
		s.report.OmittedDetails++
		return false
	}
	return true
}

func (s *survey) block(b Block) error {
	if s.selected(b.Sequence) && s.intersects(b.Physical) && s.room() {
		s.report.Blocks = append(s.report.Blocks, b)
	}
	return nil
}

func (s *survey) mirror(p MirrorPair) error {
	if !s.selected(p.Group) {
		return nil
	}
	if s.options.FromByte != nil || s.options.UntilByte != nil {
		intersects := false
		for _, c := range p.Copies {
			if s.intersects(c.Physical) {
				intersects = true
				break
			}
		}
		if !intersects {
			return nil
		}
	}
	if len(s.report.Mirrors) >= s.options.DetailLimit {
		s.report.OmittedDetails++
		return nil
	}
	s.report.Mirrors = append(s.report.Mirrors, p)
	return nil
}

func (s *survey) fragment(f Fragment) error {
	if !s.selected(f.Block) || !s.intersects(f.Physical) {
		return nil
	}
	h := f.Header
	info := s.streams[h.Stream]
	if info == nil && len(s.streams) < s.maxStreams {
		info = &StreamSurvey{Stream: h.Stream, First: f.Physical.Start}
		s.streams[h.Stream] = info
	}
	if info == nil {
		s.report.OmittedDetails++
	} else {
		info.observe(f)
	}
	if s.options.DescribeFragments && s.room() {
		s.report.Fragments = append(s.report.Fragments, FragmentInfo{
			Block: f.Block, Stream: h.Stream, Record: h.Record, Kind: h.Kind.String(),
			Ordinal: h.Ordinal, RecordBytes: h.Total, Logical: h.Offset,
			Begin: h.First(), End: h.Last(), ChecksumOK: f.ChecksumOK,
			Physical: f.Physical, Payload: f.Payload,
		})
	}
	return nil
}

func (s *survey) issue(i wire.Issue) error {
	if i.Impact == wire.Stopped || (i.Block == 0 || s.selected(i.Block)) && s.intersects(i.Range) {
		s.report.Issues = append(s.report.Issues, i)
	}
	return nil
}

func (s *StreamSurvey) observe(f Fragment) {
	s.Fragments++
	s.Last = f.Physical.End()
	if !f.ChecksumOK {
		s.BadFragments++
		return
	}
	s.TrustedBytes += f.Payload.Size
	if f.Header.First() {
		s.Starts++
	}
	if f.Header.Last() {
		s.Ends++
	}
}
