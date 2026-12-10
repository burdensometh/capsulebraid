package main

import (
	"context"
	"encoding/json"
	"fmt"

	"capsulebraid/capture"
)

// retained opens a marked incomplete retained volume (or its receipt) and
// delivers the confirmed closed records with their physical locations together
// with the classified tail problems. It never modifies the volume.
func (a app) retained(ctx context.Context, args []string) (int, error) {
	fs := a.flags("retained")
	l := bindLimits(fs)
	path, err := fileArg(fs, args)
	if err != nil {
		return 1, err
	}
	encoder := json.NewEncoder(a.out)

	if receipt, found, loadErr := capture.LoadRetentionReceipt(path); loadErr != nil {
		return 1, loadErr
	} else if found {
		if err := encoder.Encode(receipt); err != nil {
			return 1, err
		}
		return exitFor(receipt.Stopped), nil
	}

	retention, err := capture.InspectRetention(ctx, path, *l)
	if err != nil {
		return 1, fmt.Errorf("open retained volume: %w", err)
	}
	if err := encoder.Encode(retention); err != nil {
		return 1, err
	}
	return exitFor(retention.Stopped), nil
}
