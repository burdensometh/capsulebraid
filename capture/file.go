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
	// Retention controls preservation of a partially written staging volume
	// when capture fails after producing bytes. The zero value preserves it
	// as a marked incomplete retained volume (see Retention).
	Retention RetentionPolicy
	// RetentionDir overrides the directory for retained volumes.
	RetentionDir string
	// RetentionPath optionally pins the retained volume file path.
	RetentionPath string
}

func WriteFile(ctx context.Context, path string, m Manifest, limits wire.Limits, options PublishOptions) (stats Statistics, err error) {
	if path == "" {
		return stats, fmt.Errorf("missing destination")
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".braid-*")
	if err != nil {
		return stats, fmt.Errorf("allocate capture staging file: %w", err)
	}
	staging := tmp.Name()
	closed := false
	defer func() {
		if !closed {
			err = errors.Join(err, tmp.Close())
		}
		if cleanup := os.Remove(staging); cleanup != nil && !errors.Is(cleanup, os.ErrNotExist) {
			err = errors.Join(err, cleanup)
		}
	}()

	stats, err = Write(ctx, tmp, m, limits)
	if err != nil {
		return stats, handleCaptureFailure(ctx, tmp, &closed, staging, path, err, stats.Bytes, limits, options)
	}
	if err := ctx.Err(); err != nil {
		return stats, handleCaptureFailure(ctx, tmp, &closed, staging, path, err, stats.Bytes, limits, options)
	}
	if err := tmp.Sync(); err != nil {
		syncErr := fmt.Errorf("sync capture data: %w", err)
		return stats, handleCaptureFailure(ctx, tmp, &closed, staging, path, syncErr, stats.Bytes, limits, options)
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return stats, fmt.Errorf("close capture staging file: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}
	if options.Replace {
		err = os.Rename(staging, path)
	} else {
		err = os.Link(staging, path)
	}
	if err != nil {
		return stats, fmt.Errorf("publish capture: %w", err)
	}
	stats.Published = true
	return stats, nil
}

// handleCaptureFailure preserves the written prefix as a retained incomplete
// volume unless retention was disabled or no bytes were ever written. The
// returned error is always the original failure (wrapped in a RetentionError
// when a volume was preserved), so callers and the CLI keep the original
// classification and exit status.
func handleCaptureFailure(
	ctx context.Context,
	tmp *os.File,
	closed *bool,
	staging, target string,
	cause error,
	written int64,
	limits wire.Limits,
	options PublishOptions,
) error {
	if options.Retention == DiscardOnFailure || written <= 0 {
		return cause
	}
	ret, retainErr := RetainFailedCapture(ctx, staging, target, cause, limits, RetainOptions{
		Dir:        options.RetentionDir,
		VolumePath: options.RetentionPath,
	})
	// The staging handle still refers to the preserved inode (renamed) or the
	// original file (copy fallback removed the name). Sync and close it
	// deterministically so the deferred close does not join a secondary error.
	_ = tmp.Sync()
	*closed = true
	if closeErr := tmp.Close(); closeErr != nil {
		return errors.Join(cause, closeErr)
	}
	if retainErr != nil {
		return errors.Join(cause, fmt.Errorf("preserve incomplete volume: %w", retainErr))
	}
	return &RetentionError{Cause: cause, Retention: ret}
}
