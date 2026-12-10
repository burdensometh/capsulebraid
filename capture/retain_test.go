package capture_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"capsulebraid/capture"
	"capsulebraid/decode"
	"capsulebraid/scan"
	"capsulebraid/wire"
)

func retainManifest(t *testing.T) capture.Manifest {
	t.Helper()
	f, err := os.Open("../testdata/bench-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := capture.ReadManifest(f)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func setFileSizeQuota(t *testing.T, limit uint64) func() {
	t.Helper()
	var saved syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &saved); err != nil {
		t.Fatal(err)
	}
	limited := syscall.Rlimit{Cur: limit, Max: saved.Max}
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limited); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		_ = syscall.Setrlimit(syscall.RLIMIT_FSIZE, &saved)
	}
	t.Cleanup(restore)
	return restore
}

// TestRetainFailedCaptureDelivery verifies the retention receipt preserves the
// exact written prefix and accurately reports closed records with locations
// and the unfinished tail.
func TestRetainFailedCaptureDelivery(t *testing.T) {
	m := retainManifest(t)
	l := wire.DefaultLimits()
	ctx := context.Background()
	dir := t.TempDir()

	goodPath := filepath.Join(dir, "good.cb")
	if _, err := capture.WriteFile(ctx, goodPath, m, l, capture.PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}
	prefix := append([]byte(nil), good[:1100]...)
	staging := filepath.Join(dir, "staging.cb")
	if err := os.WriteFile(staging, prefix, 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "official.cb")

	ret, err := capture.RetainFailedCapture(ctx, staging, target, errors.New("write: file too large"), l, capture.RetainOptions{})
	if err != nil {
		t.Fatalf("RetainFailedCapture: %v", err)
	}
	if ret.Kind != capture.RetentionKind || ret.Complete || ret.Status != capture.RetentionIncomplete {
		t.Fatalf("receipt not marked incomplete: %+v", ret)
	}
	if ret.Target != target || ret.Bytes != int64(len(prefix)) {
		t.Fatalf("receipt identity/size wrong: target=%q bytes=%d want %d", ret.Target, ret.Bytes, len(prefix))
	}
	sum := sha256.Sum256(prefix)
	if ret.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("retained sha256 does not match the preserved bytes")
	}
	if ret.VolumePath == staging {
		t.Fatal("staging path was not moved to a retention path")
	}
	if _, err := os.Stat(staging); !os.IsNotExist(err) {
		t.Fatalf("staging name still present after retention: %v", err)
	}
	preserved, err := os.ReadFile(ret.VolumePath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(preserved, prefix) {
		t.Fatal("retained volume bytes differ from the written prefix")
	}
	if filepath.Dir(ret.VolumePath) != dir {
		t.Fatalf("retained volume %q should live in the target directory %q", ret.VolumePath, dir)
	}
	if ret.ReceiptPath == "" || ret.ReceiptError != "" {
		t.Fatalf("sidecar receipt not written: path=%q error=%q", ret.ReceiptPath, ret.ReceiptError)
	}
	receiptBytes, err := os.ReadFile(ret.ReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var receipt capture.Retention
	if err := json.Unmarshal(receiptBytes, &receipt); err != nil {
		t.Fatalf("receipt is not valid JSON: %v", err)
	}
	loaded, found, err := capture.LoadRetentionReceipt(ret.ReceiptPath)
	if err != nil || !found || loaded == nil {
		t.Fatalf("LoadRetentionReceipt(receipt)=%+v found=%v err=%v", loaded, found, err)
	}
	loadedVolume, foundVolume, err := capture.LoadRetentionReceipt(ret.VolumePath)
	if err != nil || !foundVolume || loadedVolume == nil || len(loadedVolume.ClosedRecords) != len(ret.ClosedRecords) {
		t.Fatalf("LoadRetentionReceipt(volume)=%+v found=%v err=%v", loadedVolume, foundVolume, err)
	}

	wantRecords := [][2]uint64{{1, 1}, {2, 1}, {1, 2}, {2, 2}, {2, 3}}
	if len(ret.ClosedRecords) != len(wantRecords) {
		t.Fatalf("closed records=%+v", ret.ClosedRecords)
	}
	for i, want := range wantRecords {
		got := [2]uint64{uint64(ret.ClosedRecords[i].Stream), ret.ClosedRecords[i].Record}
		if got != want {
			t.Fatalf("closed record %d = %v, want %v", i, got, want)
		}
		if len(ret.ClosedRecords[i].Position.Parts) == 0 {
			t.Fatalf("record %v has no physical location", want)
		}
	}
	if len(ret.Readings) != 1 || ret.Readings[0].NS != 940 {
		t.Fatalf("delivered readings=%+v", ret.Readings)
	}
	wantTail := []capture.RetainedRecordRef{{Stream: 1, Record: 3}, {Stream: 2, Record: 4}}
	if ret.Tail == nil || !reflect.DeepEqual(ret.Tail.IncompleteRecords, wantTail) {
		t.Fatalf("tail=%+v want %v", ret.Tail, wantTail)
	}
	if ret.Tail.TruncatedRange == nil || *ret.Tail.TruncatedRange != (wire.Range{Start: 1073, Size: 27}) {
		t.Fatalf("truncated range=%+v", ret.Tail.TruncatedRange)
	}

	// The retained volume must be independently openable through the production
	// scanner/decoder with the same delivery and classification.
	f, err := scan.Open(bytes.NewReader(preserved), int64(len(preserved)), l)
	if err != nil {
		t.Fatal(err)
	}
	var records []wire.RecordInfo
	var issues []wire.Issue
	var readings []wire.Reading
	if _, err := decode.Run(ctx, f, decode.Handler{
		OnRecord:  func(r wire.RecordInfo) error { records = append(records, r); return nil },
		OnReading: func(r wire.Reading) error { readings = append(readings, r); return nil },
		OnIssue:   func(i wire.Issue) error { issues = append(issues, i); return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if len(records) != 5 || len(readings) != 1 {
		t.Fatalf("independent decode records=%d readings=%d", len(records), len(readings))
	}
	var codes []wire.Code
	for _, issue := range issues {
		codes = append(codes, issue.Code)
	}
	if !reflect.DeepEqual(codes, []wire.Code{wire.BlockTruncated, wire.IncompleteRecord, wire.IncompleteRecord}) {
		t.Fatalf("tail issue codes=%v", codes)
	}
}

// TestWriteFileQuotaFailureRetainsAndRetries drives the real file publication
// path under an RLIMIT_FSIZE quota, then proves a fresh re-collection publishes
// the complete canonical volume with no retained content mixed in.
func TestWriteFileQuotaFailureRetainsAndRetries(t *testing.T) {
	m := retainManifest(t)
	l := wire.DefaultLimits()
	ctx := context.Background()
	dir := t.TempDir()
	target := filepath.Join(dir, "official.cb")

	restore := setFileSizeQuota(t, 1024)
	stats, err := capture.WriteFile(ctx, target, m, l, capture.PublishOptions{})
	restore()
	if err == nil {
		t.Fatalf("expected quota failure, stats=%+v", stats)
	}
	var retainedErr *capture.RetentionError
	if !errors.As(err, &retainedErr) || retainedErr.Retention == nil {
		t.Fatalf("expected *RetentionError, got %T: %v", err, err)
	}
	ret := retainedErr.Retention
	if ret.Reason != "file_size_quota" {
		t.Fatalf("retention reason=%q, want file_size_quota (error: %s)", ret.Reason, ret.Error)
	}
	if _, statErr := os.Stat(target); !os.IsNotExist(statErr) {
		t.Fatalf("official target must not be published after failure: %v", statErr)
	}
	if info, statErr := os.Stat(ret.VolumePath); statErr != nil || info.Size() != 1024 {
		t.Fatalf("retained volume stat=%+v err=%v", info, statErr)
	}
	base := filepath.Base(ret.VolumePath)
	if !strings.HasPrefix(base, "official.retained-incomplete-") || !strings.HasSuffix(base, ".cb") {
		t.Fatalf("retained path lacks target/retention/incomplete marking: %s", ret.VolumePath)
	}
	if ret.ReceiptError != "" && ret.ReceiptPath == "" {
		// Under the process-wide 1 KiB quota the sidecar write may fail; the
		// in-memory receipt and the volume itself are still the deliverables.
		t.Logf("sidecar receipt unavailable under tight quota: %s", ret.ReceiptError)
	}
	retainedBytes, err := os.ReadFile(ret.VolumePath)
	if err != nil {
		t.Fatal(err)
	}

	// A clean capture of the same deterministic manifest must be the exact
	// continuation of the retained prefix.
	cleanPath := filepath.Join(dir, "clean.cb")
	cleanStats, err := capture.WriteFile(ctx, cleanPath, m, l, capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	clean, err := os.ReadFile(cleanPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retainedBytes, clean[:len(retainedBytes)]) {
		t.Fatal("retained prefix is not the deterministic prefix of a clean capture")
	}

	// Re-collection to the never-published target publishes completely.
	retryStats, err := capture.WriteFile(ctx, target, m, l, capture.PublishOptions{})
	if err != nil {
		t.Fatalf("retry publish: %v", err)
	}
	if !retryStats.Published || retryStats.Bytes != cleanStats.Bytes || retryStats.SHA256 != cleanStats.SHA256 {
		t.Fatalf("retry stats=%+v clean=%+v", retryStats, cleanStats)
	}
	published, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(published, clean) {
		t.Fatal("republished volume differs from the clean capture")
	}
	f, err := scan.Open(bytes.NewReader(published), int64(len(published)), l)
	if err != nil {
		t.Fatal(err)
	}
	var readings int
	var issues []wire.Issue
	if _, err := decode.Run(ctx, f, decode.Handler{
		OnReading: func(wire.Reading) error { readings++; return nil },
		OnIssue:   func(i wire.Issue) error { issues = append(issues, i); return nil },
	}); err != nil {
		t.Fatal(err)
	}
	if readings != 6 || len(issues) != 0 {
		t.Fatalf("republished capture readings=%d issues=%+v", readings, issues)
	}
	if _, err := os.Stat(ret.VolumePath); err != nil {
		t.Fatalf("retained volume must survive the retry: %v", err)
	}
}

// TestExistingOfficialVolumeSurvivesFailedRecapture ensures a quota-aborted
// re-capture never touches an already published official volume, and that
// -replace recovery then publishes the complete new volume.
func TestExistingOfficialVolumeSurvivesFailedRecapture(t *testing.T) {
	m := retainManifest(t)
	l := wire.DefaultLimits()
	ctx := context.Background()
	dir := t.TempDir()
	target := filepath.Join(dir, "keep.cb")

	original, err := capture.WriteFile(ctx, target, m, l, capture.PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	originalBytes, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}

	restore := setFileSizeQuota(t, 1024)
	_, err = capture.WriteFile(ctx, target, m, l, capture.PublishOptions{})
	restore()
	var retainedErr *capture.RetentionError
	if !errors.As(err, &retainedErr) {
		t.Fatalf("expected retention error on quota recapture, got %v", err)
	}
	if retainedErr.Retention == nil || !strings.HasPrefix(filepath.Base(retainedErr.Retention.VolumePath), "keep.retained-incomplete-") {
		t.Fatalf("wrong retention: %+v", retainedErr)
	}
	after, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, originalBytes) {
		t.Fatal("existing official volume was modified by the failed recapture")
	}
	f, err := scan.Open(bytes.NewReader(after), int64(len(after)), l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decode.Run(ctx, f, decode.Handler{}); err != nil {
		t.Fatalf("official volume no longer decodes: %v", err)
	}

	replaced, err := capture.WriteFile(ctx, target, m, l, capture.PublishOptions{Replace: true})
	if err != nil {
		t.Fatalf("replace recovery: %v", err)
	}
	if !replaced.Published || replaced.SHA256 != original.SHA256 {
		t.Fatalf("replace stats=%+v original=%+v", replaced, original)
	}
}
