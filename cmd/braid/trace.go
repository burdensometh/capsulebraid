package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math"

	"capsulebraid/replay"
)

func (a app) trace(ctx context.Context, args []string) (int, error) {
	fs := a.flags("trace")
	l := bindLimits(fs)
	stream := fs.Uint64("stream", 0, "stream of the reading")
	record := fs.Uint64("record", 0, "record of the reading")
	logical := fs.Int("logical", -1, "item offset inside the logical record")
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	if *stream == 0 || *stream > math.MaxUint32 {
		return 1, fmt.Errorf("invalid stream")
	}
	source, err := replay.Open(ctx, path, *l)
	if err != nil {
		return 1, err
	}
	defer source.Close()
	report, err := source.Trace(ctx, replay.ReadingAddress{
		Stream: uint32(*stream), Record: *record, Logical: *logical,
	})
	if err != nil {
		return 1, err
	}
	if err := json.NewEncoder(a.out).Encode(report); err != nil {
		return 1, err
	}
	if report.Statistics.Stopped {
		return 2, nil
	}
	if !report.Found {
		return 3, nil
	}
	return 0, nil
}
