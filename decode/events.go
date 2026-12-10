package decode

import (
	"context"

	"capsulebraid/scan"
	"capsulebraid/wire"
)

type Event struct {
	Source  *wire.CaptureSource `json:"source,omitempty"`
	Record  *wire.RecordInfo    `json:"record,omitempty"`
	Device  *wire.DeviceEvent   `json:"device,omitempty"`
	Reading *wire.Reading       `json:"reading,omitempty"`
	Marker  *wire.MarkerEvent   `json:"marker,omitempty"`
	Outage  *wire.OutageEvent   `json:"outage,omitempty"`
	Issue   *wire.Issue         `json:"issue,omitempty"`
	Summary *Statistics         `json:"summary,omitempty"`
}

func Events(ctx context.Context, f *scan.File, emit func(Event) error) (Statistics, error) {
	var stats Statistics
	source := f.Source()
	if err := emit(Event{Source: &source}); err != nil {
		return stats, err
	}
	h := Handler{
		OnRecord:  func(r wire.RecordInfo) error { return emit(Event{Record: &r}) },
		OnDevice:  func(d wire.DeviceEvent) error { return emit(Event{Device: &d}) },
		OnReading: func(r wire.Reading) error { return emit(Event{Reading: &r}) },
		OnMarker:  func(m wire.MarkerEvent) error { return emit(Event{Marker: &m}) },
		OnOutage:  func(o wire.OutageEvent) error { return emit(Event{Outage: &o}) },
		OnIssue:   func(i wire.Issue) error { return emit(Event{Issue: &i}) },
	}
	stats, err := Run(ctx, f, h)
	if err != nil {
		return stats, err
	}
	return stats, emit(Event{Summary: &stats})
}
