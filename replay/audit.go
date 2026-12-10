package replay

import (
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	"capsulebraid/decode"
	"capsulebraid/wire"
)

type Difference struct {
	Subject  string `json:"subject"`
	Ordinal  int    `json:"ordinal,omitempty"`
	Field    string `json:"field"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

type AuditOptions struct {
	MaxDifferences int
	ReadBack       bool
}

type AuditReport struct {
	Source             Identity          `json:"source"`
	Statistics         decode.Statistics `json:"statistics"`
	Match              bool              `json:"match"`
	Checks             int               `json:"checks"`
	ObservedReadings   int               `json:"observed_readings"`
	ObservedIssues     int               `json:"observed_issues"`
	CheckedLocations   int               `json:"checked_locations"`
	Differences        []Difference      `json:"differences"`
	OmittedDifferences int               `json:"omitted_differences"`
}

type auditor struct {
	report AuditReport
	want   Expectation

	limit int
}

func (s *Source) Audit(ctx context.Context, expected Expectation, options AuditOptions) (AuditReport, error) {
	if err := expected.validate(); err != nil {
		return AuditReport{}, err
	}
	filter, err := normalize(expected.Filter)
	if err != nil {
		return AuditReport{}, err
	}
	if options.MaxDifferences == 0 {
		options.MaxDifferences = 128
	}
	if options.MaxDifferences < 1 || options.MaxDifferences > 1<<16 {
		return AuditReport{}, fmt.Errorf("invalid difference limit")
	}
	a := auditor{
		report: AuditReport{Source: s.Identity(), Match: true, Differences: []Difference{}},
		want:   expected, limit: options.MaxDifferences,
	}
	a.checkSource()
	a.report.Statistics, err = decode.Run(ctx, s.capture, decode.Handler{
		OnReading: func(r wire.Reading) error {
			if !filter.matches(r) {
				return nil
			}
			a.reading(r)
			if options.ReadBack {
				if err := s.CheckReading(ctx, r); err != nil {
					return err
				}
				a.report.CheckedLocations++
			}
			return nil
		},
		OnIssue: a.issue,
	})
	if err != nil {
		return AuditReport{}, err
	}
	a.finalize()
	if err := s.verify(ctx); err != nil {
		return AuditReport{}, err
	}
	return a.report, nil
}

func (a *auditor) checkSource() {
	if a.want.SourceID != "" {
		a.check("source", 0, "id", strings.ToLower(a.want.SourceID), a.report.Source.ID)
	}
	if a.want.SHA256 != "" {
		a.check("source", 0, "sha256", strings.ToLower(a.want.SHA256), a.report.Source.SHA256)
	}
	if a.want.FileBytes != nil {
		a.compare("source", 0, "file_bytes", *a.want.FileBytes, a.report.Source.FileBytes)
	}
}

func (a *auditor) check(subject string, ordinal int, field, expected, actual string) {
	a.report.Checks++
	if expected != actual {
		a.diff(Difference{
			Subject: subject, Ordinal: ordinal, Field: field,
			Expected: expected, Actual: actual,
		})
	}
}

func (a *auditor) compare(subject string, ordinal int, field string, expected, actual any) {
	a.check(subject, ordinal, field, fmt.Sprint(expected), fmt.Sprint(actual))
}

func (a *auditor) diff(d Difference) {
	a.report.Match = false
	if len(a.report.Differences) >= a.limit {
		a.report.OmittedDifferences++
		return
	}
	a.report.Differences = append(a.report.Differences, d)
}

func (a *auditor) reading(r wire.Reading) {
	n := a.report.ObservedReadings
	a.report.ObservedReadings++
	if n >= len(a.want.Readings) {
		a.diff(Difference{
			Subject: "reading", Ordinal: n + 1, Field: "presence",
			Expected: "absent", Actual: fmt.Sprintf("%d/%d/%d", r.Stream, r.Record, r.Channel),
		})
		return
	}
	e := a.want.Readings[n]
	for _, field := range []struct {
		name string
		want any
		got  any
	}{
		{"stream", e.Stream, r.Stream},
		{"device", e.Device, r.Device},
		{"record", e.Record, r.Record},
		{"channel", e.Channel, r.Channel},
		{"clock", e.Clock, r.Clock},
		{"tick", e.Tick, r.Tick},
		{"ns", e.NS, r.NS},
		{"uncertainty_ns", e.Uncertainty, r.Uncertainty},
		{"quality", e.Quality, r.Quality},
		{"revision", e.Revision, r.Revision},
		{"unit", e.Unit, r.Unit},
		{"payload_bytes", e.PayloadBytes, r.PayloadBytes},
	} {
		a.compare("reading", n+1, field.name, field.want, field.got)
	}
	a.report.Checks++
	if !slices.Equal(e.Groups, r.Groups) {
		a.diff(Difference{"reading", n + 1, "groups", fmt.Sprint(e.Groups), fmt.Sprint(r.Groups)})
	}
	a.calibration(n+1, e, r)
	a.value(n+1, e, r)
	a.position(n+1, e, r)
}

// calibration compares the applied calibration-generation provenance when the
// expectation pins it. A reading resolved through a legacy per-clock control
// has no calibration source and all projections are zero.
func (a *auditor) calibration(n int, e ExpectedReading, r wire.Reading) {
	if e.Calibration != nil {
		want := e.Calibration
		got := r.Calibration
		var gotGroup, gotGeneration uint64
		var gotChannel uint16
		var gotClock uint32
		if got != nil {
			gotGroup = uint64(got.GroupID)
			gotGeneration = got.Generation
			gotChannel = got.Channel
			gotClock = got.Clock
		}
		a.check("reading", n, "calibration.group_id", fmt.Sprint(want.GroupID), fmt.Sprint(uint32(gotGroup)))
		a.check("reading", n, "calibration.generation", fmt.Sprint(want.Generation), fmt.Sprint(gotGeneration))
		a.check("reading", n, "calibration.channel", fmt.Sprint(want.Channel), fmt.Sprint(gotChannel))
		a.check("reading", n, "calibration.clock", fmt.Sprint(want.Clock), fmt.Sprint(gotClock))
	}
	if e.CalibrationGroup != nil {
		a.compare("reading", n, "calibration_group", *e.CalibrationGroup, r.CalibrationGroup)
	}
	if e.CalibrationGeneration != nil {
		a.compare("reading", n, "calibration_generation", *e.CalibrationGeneration, r.CalibrationGeneration)
	}
	if e.CalibGroup != nil && e.CalibrationGroup == nil {
		a.compare("reading", n, "calib_group", *e.CalibGroup, r.CalibGroup)
	}
	if e.CalibGeneration != nil && e.CalibrationGeneration == nil {
		a.compare("reading", n, "calib_generation", *e.CalibGeneration, r.CalibGeneration)
	}
}

func (a *auditor) value(n int, e ExpectedReading, r wire.Reading) {
	a.report.Checks++
	switch r.Encoding {
	case wire.Signed:
		if e.Signed != nil && r.Signed != nil && *e.Signed == *r.Signed {
			return
		}
	case wire.Float:
		if e.Float != nil && r.Float != nil && math.Float64bits(*e.Float) == math.Float64bits(*r.Float) {
			return
		}
	case wire.Bytes:
		if e.Hex != nil && strings.EqualFold(*e.Hex, r.RawHex) {
			return
		}
	}
	got := ExpectedReading{Signed: r.Signed, Float: r.Float, Hex: &r.RawHex}
	a.diff(Difference{"reading", n, "value", e.Value(), got.Value()})
}

func (a *auditor) position(n int, e ExpectedReading, r wire.Reading) {
	if e.PayloadRanges == nil {
		return
	}
	actual := make([]wire.Range, 0, len(r.Payload.Parts))
	for _, part := range r.Payload.Parts {
		actual = append(actual, part.Physical)
	}
	a.report.Checks++
	if !slices.Equal(e.PayloadRanges, actual) {
		a.diff(Difference{"reading", n, "payload_ranges", summarizeRanges(e.PayloadRanges), summarizeRanges(actual)})
	}
}

func summarizeRanges(ranges []wire.Range) string {
	if len(ranges) <= 8 {
		return fmt.Sprint(ranges)
	}
	return fmt.Sprintf("%v (%d additional ranges)", ranges[:8], len(ranges)-8)
}

func (a *auditor) issue(i wire.Issue) error {
	n := a.report.ObservedIssues
	a.report.ObservedIssues++
	label := issueKey(ExpectedIssue{
		Code: i.Code, Impact: i.Impact, Stream: i.Stream, Record: i.Record,
		Clock: i.Clock, Channel: i.Channel,
	})
	if n >= len(a.want.Issues) {
		a.diff(Difference{"issue", n + 1, "presence", "absent", label})
		return nil
	}
	e := a.want.Issues[n]
	a.check("issue", n+1, "identity", issueKey(e), label)
	if e.Block != nil {
		a.compare("issue", n+1, "block", *e.Block, i.Block)
	}
	if e.Range != nil {
		a.compare("issue", n+1, "range", *e.Range, i.Range)
	}
	return nil
}

func (a *auditor) finalize() {
	a.compare("capture", 0, "reading_count", len(a.want.Readings), a.report.ObservedReadings)
	a.compare("capture", 0, "issue_count", len(a.want.Issues), a.report.ObservedIssues)
	a.compare("capture", 0, "omitted_issue_count", 0, a.report.Statistics.OmittedIssues)
	if a.report.Statistics.Stopped {
		if len(a.want.Issues) == 0 || a.want.Issues[len(a.want.Issues)-1].Impact != wire.Stopped {
			a.check("capture", 0, "completion", "completed", "stopped on a budget")
		}
	}
}
