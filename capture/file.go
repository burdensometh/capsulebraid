package capture

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"capsulebraid/wire"
)

type PublishOptions struct {
	Replace bool
	// Mirror requests marked two-copy mirror blocks for this publication,
	// equivalent to setting Manifest.Mirror on the supplied manifest.
	Mirror bool
}

func WriteFile(ctx context.Context, path string, m Manifest, limits wire.Limits, options PublishOptions) (stats Statistics, err error) {
	if path == "" {
		return stats, fmt.Errorf("missing destination")
	}
	if options.Mirror {
		m.Mirror = true
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".braid-*")
	if err != nil {
		return stats, fmt.Errorf("allocate capture staging file: %w", err)
	}
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, tmp.Close())
		}
		if cleanup := os.Remove(tmp.Name()); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, cleanup)
		}
	}()
	stats, err = Write(ctx, tmp, m, limits)
	if err != nil {
		return stats, err
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if err := tmp.Sync(); err != nil {
		return stats, fmt.Errorf("sync capture data: %w", err)
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return stats, fmt.Errorf("close capture staging file: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if options.Replace {
		err = os.Rename(tmp.Name(), path)
	} else {
		err = os.Link(tmp.Name(), path)
	}
	if err != nil {
		return stats, fmt.Errorf("publish capture: %w", err)
	}
	stats.Published = true
	return stats, nil
}
