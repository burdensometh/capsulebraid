package capture

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"capsulebraid/decode"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

const (
	// RetentionKind identifies a retention receipt document.
	RetentionKind = "capsulebraid-retained-volume"
	// RetentionSchemaVersion is the receipt schema version.
	RetentionSchemaVersion = 1
	// RetentionIncomplete is the permanent status of a preserved aborted volume.
	RetentionIncomplete = "incomplete"

	retentionTokenBytes = 4
)

// RetentionPolicy selects what WriteFile does with the staging volume when
// capture writing fails after bytes have been produced.
type RetentionPolicy int

const (
	// RetainOnFailure preserves the written prefix as a clearly marked
	// incomplete retained volume and writes a delivery receipt. This is the
	// zero value so existing PublishOptions{} callers get the safe behavior.
	RetainOnFailure RetentionPolicy = iota
	// DiscardOnFailure removes the staging file on capture failure, matching
	// the pre-retention cleanup behavior.
	DiscardOnFailure
)

// RetainOptions controls where a failed capture's prefix is preserved.
type RetainOptions struct {
	// Dir is the directory that receives the retained volume and receipt.
	// Empty means the destination directory (the directory of TargetPath,
	// falling back to the staging file's directory).
	Dir string
	// VolumePath optionally pins the retained volume file path. When empty a
	// unique name carrying the target base name and an "incomplete" marker is
	// generated in Dir.
	VolumePath string
}

// RetainedRecordRef identifies a record that never reached its Last fragment.
type RetainedRecordRef struct {
	Stream uint32 `json:"stream"`
	Record uint64 `json:"record"`
}

// TailReport classifies the unfinished tail of a retained volume.
type TailReport struct {
	// TruncatedRange is the physical byte interval that could not be traversed
	// as a complete block (nil when the prefix ends on a clean block boundary).
	TruncatedRange *wire.Range `json:"truncated_range,omitempty"`
	// BlockCode is the scanner code describing the tail obstruction.
	BlockCode wire.Code `json:"block_code,omitempty"`
	// IncompleteRecords are the logical records whose assembly was open when
	// traversal ended, in physical encounter order.
	IncompleteRecords []RetainedRecordRef `json:"incomplete_records"`
}

// Retention is the delivery receipt for a preserved incomplete volume.
//
// The VolumePath file is an unmodified prefix of a CapsuleBraid volume: every
// fully written block is intact and the standard scan/decode tools recover
// exactly the records listed in ClosedRecords with their physical locations.
// The capture never completed, so Complete is always false.
type Retention struct {
	SchemaVersion  int                `json:"schema_version"`
	Kind           string             `json:"kind"`
	Complete       bool               `json:"complete"`
	Status         string             `json:"status"`
	Reason         string             `json:"reason,omitempty"`
	Code           wire.Code          `json:"code,omitempty"`
	Error          string             `json:"error,omitempty"`
	AnalysisError  string             `json:"analysis_error,omitempty"`
	Target         string             `json:"target,omitempty"`
	VolumePath     string             `json:"volume_path"`
	ReceiptPath    string             `json:"receipt_path,omitempty"`
	ReceiptError   string             `json:"receipt_error,omitempty"`
	RetainedAt     time.Time          `json:"retained_at"`
	Source         wire.CaptureSource `json:"source"`
	Bytes          int64              `json:"bytes"`
	SHA256         string             `json:"sha256"`
	Blocks         int                `json:"blocks_verified"`
	Fragments      int                `json:"fragments"`
	Stopped        bool               `json:"stopped"`
	VerifiedBlocks []scan.Block       `json:"verified_blocks,omitempty"`
	ClosedRecords  []wire.RecordInfo  `json:"closed_records"`
	Readings       []wire.Reading     `json:"readings,omitempty"`
	Issues         []wire.Issue       `json:"issues"`
	Tail           *TailReport        `json:"tail,omitempty"`
}

// RetentionError wraps a capture failure together with the retained volume
// that preserves its confirmable prefix. Callers can recover the receipt with
// errors.As.
type RetentionError struct {
	Cause     error
	Retention *Retention
}

func (e *RetentionError) Error() string {
	if e.Retention != nil && e.Retention.VolumePath != "" {
		return fmt.Sprintf("capture aborted: %v; incomplete volume retained at %s", e.Cause, e.Retention.VolumePath)
	}
	return fmt.Sprintf("capture aborted: %v", e.Cause)
}

func (e *RetentionError) Unwrap() error { return e.Cause }

// RetainFailedCapture moves the written staging prefix to a uniquely named,
// explicitly incomplete retained volume, analyzes the closed records and the
// tail with the production readers, and writes a JSON receipt next to the
// volume. It returns the receipt; WriteFile wraps the original capture failure
// together with the receipt in a RetentionError. The retention machinery only
// returns an error when the artifact cannot be preserved at all.
func RetainFailedCapture(ctx context.Context, stagingPath, targetPath string, cause error, limits wire.Limits, opts RetainOptions) (*Retention, error) {
	if stagingPath == "" {
		return nil, fmt.Errorf("missing staging file to retain")
	}
	dir := opts.Dir
	if dir == "" {
		if targetPath != "" {
			dir = filepath.Dir(targetPath)
		}
		if dir == "" || dir == "." {
			dir = filepath.Dir(stagingPath)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create retention directory %s: %w", dir, err)
	}
	volumePath := opts.VolumePath
	if volumePath == "" {
		token, err := retentionToken()
		if err != nil {
			return nil, err
		}
		volumePath = filepath.Join(dir, retentionBase(targetPath, token))
		for attempt := 0; attempt < 8; attempt++ {
			if _, err := os.Stat(volumePath); errorsIsNotExist(err) {
				if _, err := os.Stat(receiptPathFor(volumePath)); errorsIsNotExist(err) {
					break
				}
			}
			token, err = retentionToken()
			if err != nil {
				return nil, err
			}
			volumePath = filepath.Join(dir, retentionBase(targetPath, token))
			if attempt == 7 {
				return nil, fmt.Errorf("could not allocate a unique retained volume name in %s", dir)
			}
		}
	} else if filepath.Dir(volumePath) != "." && filepath.Dir(volumePath) != "" {
		if err := os.MkdirAll(filepath.Dir(volumePath), 0o755); err != nil {
			return nil, fmt.Errorf("create retention directory: %w", err)
		}
	}

	if err := moveStaging(stagingPath, volumePath); err != nil {
		return nil, fmt.Errorf("preserve partial capture as %s: %w", volumePath, err)
	}
	_ = os.Chmod(volumePath, 0o644)
	syncFileBestEffort(volumePath)

	ret := &Retention{
		SchemaVersion: RetentionSchemaVersion,
		Kind:          RetentionKind,
		Complete:      false,
		Status:        RetentionIncomplete,
		Target:        targetPath,
		VolumePath:    volumePath,
		RetainedAt:    time.Now().UTC(),
		ClosedRecords: []wire.RecordInfo{},
		Readings:      []wire.Reading{},
		Issues:        []wire.Issue{},
	}
	if cause != nil {
		ret.Error = cause.Error()
		ret.Reason = classifyReason(cause)
		if code := wire.ErrorCode(cause, ""); code != "" {
			ret.Code = code
		}
	}

	// Analysis is read-only and must survive cancellation of the capture
	// context (for example an interrupt that triggered the abort).
	analysisCtx := context.WithoutCancel(ctx)
	if err := analyzeRetained(analysisCtx, volumePath, limits, ret); err != nil {
		ret.AnalysisError = err.Error()
	}
	ret.ReceiptPath = writeReceipt(ret)
	return ret, nil
}

// InspectRetention analyzes an existing CapsuleBraid prefix or retained volume
// without moving or modifying it. The returned receipt has Complete=false when
// the file is a preserved prefix supplied by a failed capture; callers opening
// an arbitrary file should use decode.Run directly for a full traversal.
func InspectRetention(ctx context.Context, volumePath string, limits wire.Limits) (*Retention, error) {
	if volumePath == "" {
		return nil, fmt.Errorf("missing retained volume path")
	}
	ret := &Retention{
		SchemaVersion: RetentionSchemaVersion,
		Kind:          RetentionKind,
		Complete:      false,
		Status:        RetentionIncomplete,
		VolumePath:    volumePath,
		RetainedAt:    time.Now().UTC(),
		ClosedRecords: []wire.RecordInfo{},
		Readings:      []wire.Reading{},
		Issues:        []wire.Issue{},
	}
	if err := analyzeRetained(ctx, volumePath, limits, ret); err != nil {
		return nil, err
	}
	return ret, nil
}

func analyzeRetained(ctx context.Context, volumePath string, limits wire.Limits, ret *Retention) error {
	fd, err := os.Open(volumePath)
	if err != nil {
		return fmt.Errorf("open retained volume: %w", err)
	}
	defer fd.Close()
	info, err := fd.Stat()
	if err != nil {
		return fmt.Errorf("stat retained volume: %w", err)
	}
	ret.Bytes = info.Size()
	digest, err := hashFile(volumePath)
	if err != nil {
		return fmt.Errorf("hash retained volume: %w", err)
	}
	ret.SHA256 = digest

	f, err := scan.Open(fd, info.Size(), limits)
	if err != nil {
		return fmt.Errorf("recognize retained volume header: %w", err)
	}
	ret.Source = f.Source()

	stats, err := decode.Run(ctx, f, decode.Handler{
		OnRecord: func(info wire.RecordInfo) error {
			ret.ClosedRecords = append(ret.ClosedRecords, info)
			return nil
		},
		OnReading: func(reading wire.Reading) error {
			ret.Readings = append(ret.Readings, reading)
			return nil
		},
		OnIssue: func(issue wire.Issue) error {
			ret.Issues = append(ret.Issues, issue)
			return nil
		},
	})
	if err != nil {
		return fmt.Errorf("decode retained volume: %w", err)
	}
	ret.Blocks = stats.Physical.Blocks
	ret.Fragments = stats.Physical.Fragments
	ret.Stopped = stats.Stopped || stats.Physical.Stopped
	ret.Tail = buildTail(ret.Issues)

	// Physical block confirmation list for the delivery receipt.
	detailLimit := limits.Blocks
	if detailLimit < 256 {
		detailLimit = 256
	}
	if detailLimit > 1<<20 {
		detailLimit = 1 << 20
	}
	if survey, surveyErr := scan.Survey(ctx, f, scan.SurveyOptions{DetailLimit: detailLimit}); surveyErr == nil {
		ret.VerifiedBlocks = survey.Blocks
	}
	return nil
}

func buildTail(issues []wire.Issue) *TailReport {
	tail := &TailReport{IncompleteRecords: []RetainedRecordRef{}}
	for _, issue := range issues {
		if issue.Code == wire.BlockTruncated && tail.TruncatedRange == nil {
			r := issue.Range
			tail.TruncatedRange = &r
			tail.BlockCode = issue.Code
		}
		if issue.Code == wire.IncompleteRecord && (issue.Stream != 0 || issue.Record != 0) {
			ref := RetainedRecordRef{Stream: issue.Stream, Record: issue.Record}
			exists := false
			for _, seen := range tail.IncompleteRecords {
				if seen == ref {
					exists = true
					break
				}
			}
			if !exists {
				tail.IncompleteRecords = append(tail.IncompleteRecords, ref)
			}
		}
	}
	if tail.TruncatedRange == nil && len(tail.IncompleteRecords) == 0 {
		return nil
	}
	return tail
}

func writeReceipt(ret *Retention) string {
	receiptPath := receiptPathFor(ret.VolumePath)
	payload, err := json.MarshalIndent(ret, "", "  ")
	if err != nil {
		ret.ReceiptError = fmt.Sprintf("encode receipt: %v", err)
		return ""
	}
	if err := os.WriteFile(receiptPath, payload, 0o644); err != nil {
		ret.ReceiptError = err.Error()
		// A quota or I/O failure can leave a truncated receipt behind; remove
		// it so the volume's own analysis path stays authoritative.
		_ = os.Remove(receiptPath)
		return ""
	}
	return receiptPath
}

// LoadRetentionReceipt reads a receipt document from path, which may be either
// the receipt JSON itself or the retained volume it describes.
func LoadRetentionReceipt(path string) (*Retention, bool, error) {
	candidates := []string{}
	if strings.HasSuffix(strings.ToLower(path), ".json") {
		candidates = append(candidates, path)
	} else {
		candidates = append(candidates, receiptPathFor(path), path+".json")
	}
	for _, candidate := range candidates {
		payload, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		var ret Retention
		if err := json.Unmarshal(payload, &ret); err != nil {
			// A truncated or corrupt sidecar must not hide the volume: callers
			// fall back to analyzing the .cb directly.
			continue
		}
		if ret.Kind != RetentionKind {
			continue
		}
		return &ret, true, nil
	}
	return nil, false, nil
}

func receiptPathFor(volumePath string) string {
	if strings.HasSuffix(volumePath, ".cb") {
		return strings.TrimSuffix(volumePath, ".cb") + ".json"
	}
	return volumePath + ".json"
}

func retentionBase(targetPath, token string) string {
	base := filepath.Base(targetPath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "" || stem == "." || stem == string(filepath.Separator) {
		stem = "capture"
	}
	// Carry both the retention and incomplete markers so the artifact is
	// discoverable by either convention and unmistakably not a published volume.
	return fmt.Sprintf("%s.retained-incomplete-%s.cb", stem, token)
}

func retentionToken() (string, error) {
	var raw [retentionTokenBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate retention token: %w", err)
	}
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(raw[:]), nil
}

func moveStaging(stagingPath, volumePath string) error {
	if err := os.Rename(stagingPath, volumePath); err == nil {
		return nil
	}
	// Cross-device rename or a restrictive rename target: copy the bytes and
	// remove the staging name so no partial content is ever published.
	in, err := os.Open(stagingPath)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(volumePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(volumePath)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(stagingPath)
}

func syncFileBestEffort(path string) {
	fd, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	_ = fd.Sync()
	_ = fd.Close()
}

func hashFile(path string) (string, error) {
	fd, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer fd.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fd); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func errorsIsNotExist(err error) bool {
	return err != nil && os.IsNotExist(err)
}

// classifyReason gives the abort a stable machine-readable cause token while
// the full error text remains in Retention.Error.
func classifyReason(cause error) string {
	switch {
	case errors.Is(cause, context.Canceled):
		return "context_canceled"
	case errors.Is(cause, context.DeadlineExceeded):
		return "deadline_exceeded"
	}
	var pathErr *os.PathError
	if errors.As(cause, &pathErr) {
		var errno syscall.Errno
		if errors.As(pathErr.Err, &errno) {
			switch errno {
			case syscall.EFBIG:
				return "file_size_quota"
			case syscall.EDQUOT:
				return "disk_quota"
			case syscall.ENOSPC:
				return "no_space"
			case syscall.EIO:
				return "io_error"
			case syscall.EROFS:
				return "read_only_filesystem"
			}
		}
		return "write_failed"
	}
	var formatErr *wire.Error
	if errors.As(cause, &formatErr) {
		return "resource_limit"
	}
	return "capture_failed"
}
