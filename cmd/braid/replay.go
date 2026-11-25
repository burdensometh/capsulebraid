package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	"capsulebraid/replay"
)

type queryFlags struct {
	stream  string
	device  string
	channel string
	from    string
	until   string
	mode    string
	quality string
}

func bindQuery(fs *flag.FlagSet) *queryFlags {
	q := &queryFlags{}
	fs.StringVar(&q.stream, "stream", "", "stream IDs, separated by commas")
	fs.StringVar(&q.device, "device", "", "device IDs, separated by commas")
	fs.StringVar(&q.channel, "channel", "", "channel IDs, separated by commas")
	fs.StringVar(&q.from, "from", "", "inclusive normalized start in nanoseconds")
	fs.StringVar(&q.until, "until", "", "exclusive normalized end in nanoseconds")
	fs.StringVar(&q.mode, "time-mode", "center", "center, overlap or contained")
	fs.StringVar(&q.quality, "quality", "", "maximum quality level")
	return q
}

func (q *queryFlags) filter() (replay.Filter, error) {
	f := replay.Filter{Mode: replay.TimeMode(q.mode)}
	var err error
	if f.Streams, err = splitIDs[uint32](q.stream, 32); err != nil {
		return f, fmt.Errorf("stream selection: %w", err)
	}
	if f.Devices, err = splitIDs[uint64](q.device, 64); err != nil {
		return f, fmt.Errorf("device selection: %w", err)
	}
	if f.Channels, err = splitIDs[uint16](q.channel, 16); err != nil {
		return f, fmt.Errorf("channel selection: %w", err)
	}
	if f.From, err = signedBoundary(q.from); err != nil {
		return f, fmt.Errorf("start time: %w", err)
	}
	if f.Until, err = signedBoundary(q.until); err != nil {
		return f, fmt.Errorf("end time: %w", err)
	}
	if q.quality != "" {
		n, err := strconv.ParseUint(q.quality, 10, 8)
		if err != nil {
			return f, fmt.Errorf("quality: %w", err)
		}
		value := uint8(n)
		f.MaxQuality = &value
	}
	return f, nil
}

func signedBoundary(raw string) (*int64, error) {
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return &n, err
}

func splitIDs[T uint16 | uint32 | uint64](raw string, bits int) ([]T, error) {
	if raw == "" {
		return nil, nil
	}
	var output []T
	for _, id := range strings.Split(raw, ",") {
		if len(output) >= 4096 {
			return nil, fmt.Errorf("too many identifiers")
		}
		value, err := strconv.ParseUint(strings.TrimSpace(id), 10, bits)
		if err != nil || value == 0 {
			return nil, fmt.Errorf("invalid identifier %q", id)
		}
		output = append(output, T(value))
	}
	return output, nil
}

func (a app) replay(ctx context.Context, command string, args []string) (int, error) {
	fs := a.flags(command)
	l := bindLimits(fs)
	encoder := json.NewEncoder(a.out)
	var q *queryFlags
	var page replay.Options
	var channels replay.ChannelOptions
	var audit replay.AuditOptions
	var expected string
	if command != "audit" {
		q = bindQuery(fs)
	}
	switch command {
	case "replay":
		fs.IntVar(&page.MaxRows, "rows", replay.DefaultRows, "maximum readings in this page")
		fs.IntVar(&page.MaxBytes, "page-bytes", replay.DefaultPageBytes, "maximum JSON bytes of selected reading objects")
		fs.StringVar(&page.After, "after", "", "continue after a previously returned cursor")
		fs.BoolVar(&page.CheckLocations, "check-locations", false, "compare returned readings with physical sample bytes")
	case "channels":
		fs.IntVar(&channels.MaxSeries, "series", 4096, "maximum channel and revision series")
	case "audit":
		fs.StringVar(&expected, "expected", "", "expected replay manifest")
		fs.IntVar(&audit.MaxDifferences, "differences", 128, "maximum reported differences")
		fs.BoolVar(&audit.ReadBack, "check-locations", true, "compare every selected reading with physical sample bytes")
	}
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	source, err := replay.Open(ctx, path, *l)
	if err != nil {
		return 1, err
	}
	defer source.Close()
	if q != nil {
		f, err := q.filter()
		if err != nil {
			return 1, err
		}
		page.Filter, channels.Filter = f, f
	}
	switch command {
	case "replay":
		report, err := source.Replay(ctx, page)
		if err != nil {
			return 1, err
		}
		return exitFor(report.Statistics.Stopped), encoder.Encode(report)
	case "channels":
		report, err := source.Channels(ctx, channels)
		if err != nil {
			return 1, err
		}
		return exitFor(report.Statistics.Stopped), encoder.Encode(report)
	default:
		return auditCapture(ctx, source, expected, audit, encoder)
	}
}

func auditCapture(ctx context.Context, source *replay.Source, path string, options replay.AuditOptions, encoder *json.Encoder) (int, error) {
	if path == "" {
		return 1, fmt.Errorf("audit requires -expected")
	}
	fd, err := os.Open(path)
	if err != nil {
		return 1, err
	}
	defer fd.Close()
	e, err := replay.ReadExpectation(fd)
	if err != nil {
		return 1, err
	}
	report, err := source.Audit(ctx, e, options)
	if err != nil {
		return 1, err
	}
	code := 0
	if !report.Match {
		code = 3
	}
	return code, encoder.Encode(report)
}
