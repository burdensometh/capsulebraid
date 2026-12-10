package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"

	"capsulebraid/capture"
	"capsulebraid/decode"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

func (a app) capture(ctx context.Context, command string, args []string) (int, error) {
	fs := a.flags(command)
	l := bindLimits(fs)
	var to *string
	var replace *bool
	mirror := fs.Bool("mirror", false, "write every block as a marked pair of identical mirror copies")
	if command == "pack" {
		to = fs.String("out", "", "destination capture file")
		replace = fs.Bool("replace", false, "atomically replace the destination")
	}
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	fd, err := os.Open(path)
	if err != nil {
		return 1, err
	}
	defer fd.Close()
	m, err := capture.ReadManifest(fd)
	if err != nil {
		return 1, err
	}
	if *mirror {
		m.Mirror = true
	}
	var stats capture.Statistics
	if command == "measure" {
		stats, err = capture.Measure(ctx, m, *l)
	} else {
		stats, err = capture.WriteFile(ctx, *to, m, *l, capture.PublishOptions{Replace: *replace})
	}
	if err != nil {
		return 1, err
	}
	return 0, json.NewEncoder(a.out).Encode(stats)
}

func openScan(path string, l wire.Limits) (*scan.File, *os.File, error) {
	fd, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	stat, err := fd.Stat()
	if err != nil {
		fd.Close()
		return nil, nil, err
	}
	if !stat.Mode().IsRegular() {
		fd.Close()
		return nil, nil, fmt.Errorf("capture input must be a regular file")
	}
	f, err := scan.Open(fd, stat.Size(), l)
	if err != nil {
		fd.Close()
		return nil, nil, err
	}
	return f, fd, nil
}

func (a app) survey(ctx context.Context, args []string) (int, error) {
	fs := a.flags("survey")
	l := bindLimits(fs)
	first := fs.Uint64("first-block", 0, "include details starting at this block")
	last := fs.Uint64("last-block", 0, "include details ending at this block (zero for all)")
	from := fs.String("from-byte", "", "inclusive start of physical detail selection")
	until := fs.String("until-byte", "", "exclusive end of physical detail selection")
	fragments := fs.Bool("fragments", false, "include details for each fragment")
	details := fs.Int("details", 2048, "maximum physical detail rows")
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	if *first > math.MaxUint32 || *last > math.MaxUint32 {
		return 1, fmt.Errorf("block selection exceeds sequence space")
	}
	file, fd, err := openScan(path, *l)
	if err != nil {
		return 1, err
	}
	defer fd.Close()
	fromByte, err := signedBoundary(*from)
	if err != nil {
		return 1, fmt.Errorf("start byte: %w", err)
	}
	untilByte, err := signedBoundary(*until)
	if err != nil {
		return 1, fmt.Errorf("end byte: %w", err)
	}
	report, err := scan.Survey(ctx, file, scan.SurveyOptions{
		FromByte: fromByte, UntilByte: untilByte,
		FirstBlock: uint32(*first), LastBlock: uint32(*last),
		DescribeFragments: *fragments, DetailLimit: *details,
	})
	if err != nil {
		return 1, err
	}
	return exitFor(report.Statistics.Stopped), json.NewEncoder(a.out).Encode(report)
}

func (a app) decode(ctx context.Context, args []string) (int, error) {
	fs := a.flags("decode")
	l := bindLimits(fs)
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	file, fd, err := openScan(path, *l)
	if err != nil {
		return 1, err
	}
	defer fd.Close()
	encoder := json.NewEncoder(a.out)
	stats, err := decode.Events(ctx, file, func(e decode.Event) error {
		return encoder.Encode(e)
	})
	return exitFor(stats.Stopped), err
}
