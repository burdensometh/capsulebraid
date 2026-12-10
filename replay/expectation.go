package replay

import (
	"encoding/json"
	"fmt"
	"io"
	"math"

	"capsulebraid/wire"
)

const (
	MaxExpectationBytes = 16 << 20
	MaxExpectations     = 65536
)

type Expectation struct {
	SourceID  string            `json:"source_id,omitempty"`
	SHA256    string            `json:"sha256,omitempty"`
	FileBytes *int64            `json:"file_bytes,omitempty"`
	Filter    Filter            `json:"filter"`
	Readings  []ExpectedReading `json:"readings"`
	Issues    []ExpectedIssue   `json:"issues"`
}

type ExpectedReading struct {
	Stream        uint32       `json:"stream"`
	Device        uint64       `json:"device"`
	Record        uint64       `json:"record"`
	Channel       uint16       `json:"channel"`
	Groups        []uint32     `json:"groups,omitempty"`
	Clock         uint32       `json:"clock"`
	Tick          int64        `json:"tick"`
	NS            int64        `json:"ns"`
	Uncertainty   uint32       `json:"uncertainty_ns"`
	Quality       uint8        `json:"quality"`
	Revision      uint32       `json:"revision"`
	Unit          string       `json:"unit"`
	Signed        *int64       `json:"signed,omitempty"`
	Float         *float64     `json:"float,omitempty"`
	Hex           *string      `json:"hex,omitempty"`
	PayloadBytes  int          `json:"payload_bytes"`
	PayloadRanges []wire.Range `json:"payload_ranges,omitempty"`
	// Calibration lets an expectation pin the calibration generation actually
	// applied. The flat pointers are accepted spellings of the same fields.
	Calibration           *wire.CalibrationSource `json:"calibration,omitempty"`
	CalibrationGroup      *uint32                 `json:"calibration_group,omitempty"`
	CalibrationGeneration *uint64                 `json:"calibration_generation,omitempty"`
	CalibGroup            *uint32                 `json:"calib_group,omitempty"`
	CalibGeneration       *uint64                 `json:"calib_generation,omitempty"`
}

// UnmarshalJSON accepts the canonical expectation fields plus the short
// calib_* spellings used by some fixtures.
func (r *ExpectedReading) UnmarshalJSON(data []byte) error {
	type canonical ExpectedReading
	var decoded struct {
		canonical
		CalibGroupValue      *uint32 `json:"calib_group"`
		CalibGenerationValue *uint64 `json:"calib_generation"`
		GroupIDAlias         *uint32 `json:"calibration_group_id"`
		GenerationAlias      *uint64 `json:"calibration_gen"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*r = ExpectedReading(decoded.canonical)
	if r.CalibrationGroup == nil {
		switch {
		case decoded.CalibGroupValue != nil:
			r.CalibrationGroup = decoded.CalibGroupValue
		case decoded.GroupIDAlias != nil:
			r.CalibrationGroup = decoded.GroupIDAlias
		}
	}
	if r.CalibrationGeneration == nil {
		switch {
		case decoded.CalibGenerationValue != nil:
			r.CalibrationGeneration = decoded.CalibGenerationValue
		case decoded.GenerationAlias != nil:
			r.CalibrationGeneration = decoded.GenerationAlias
		}
	}
	return nil
}

type ExpectedIssue struct {
	Code    wire.Code   `json:"code"`
	Impact  wire.Impact `json:"impact"`
	Stream  uint32      `json:"stream,omitempty"`
	Record  uint64      `json:"record,omitempty"`
	Clock   uint32      `json:"clock,omitempty"`
	Channel uint16      `json:"channel,omitempty"`
	Block   *uint32     `json:"block,omitempty"`
	Range   *wire.Range `json:"range,omitempty"`
}

func ReadExpectation(in io.Reader) (Expectation, error) {
	var e Expectation
	if in == nil {
		return e, fmt.Errorf("missing expectation input")
	}
	limited := &io.LimitedReader{R: in, N: MaxExpectationBytes + 1}
	decoder := json.NewDecoder(limited)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil {
		return e, fmt.Errorf("read replay expectation: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		if err != nil {
			return e, fmt.Errorf("trailing data in replay expectation: %w", err)
		}
		return e, fmt.Errorf("replay expectation contains more than one JSON value")
	}
	if limited.N == 0 {
		return e, fmt.Errorf("expectation exceeds byte budget")
	}
	return e, e.validate()
}

func (e Expectation) validate() error {
	if e.SourceID != "" && !validHex(e.SourceID, 16) {
		return fmt.Errorf("expected source ID must have 32 hexadecimal digits")
	}
	if e.SHA256 != "" && !validHex(e.SHA256, 32) {
		return fmt.Errorf("expected SHA-256 must have 64 hexadecimal digits")
	}
	if e.FileBytes != nil && *e.FileBytes < wire.FileHeaderSize {
		return fmt.Errorf("expected file size is below file header size")
	}
	if e.Readings == nil || e.Issues == nil {
		return fmt.Errorf("expectation must provide both readings and issues arrays")
	}
	if len(e.Readings) > MaxExpectations || len(e.Issues) > MaxExpectations {
		return fmt.Errorf("expectation count exceeds row budget")
	}
	for idx, row := range e.Readings {
		if err := row.validate(); err != nil {
			return fmt.Errorf("expectation reading %d: %w", idx+1, err)
		}
	}
	for idx, issue := range e.Issues {
		if !issue.valid() {
			return fmt.Errorf("expectation issue %d has invalid code, impact or range", idx+1)
		}
	}
	return nil
}

func (e ExpectedIssue) valid() bool {
	switch e.Impact {
	case wire.Notice, wire.LostRange, wire.LostSample, wire.LostRecord, wire.LostClock, wire.Stopped:
		return e.Code != "" && (e.Range == nil || e.Range.Valid())
	default:
		return false
	}
}

func validHex(s string, bytes int) bool {
	if bytes < 0 || bytes > wire.MaxPayload || len(s) != 2*bytes {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func (r ExpectedReading) validate() error {
	if r.Stream == 0 || r.Device == 0 || r.Record == 0 ||
		r.Channel == 0 || r.Clock == 0 || r.Revision == 0 || r.Unit == "" ||
		r.Quality > 3 || r.PayloadBytes <= 0 || r.PayloadBytes > wire.MaxPayload {
		return fmt.Errorf("missing or invalid reading identity, unit, quality or size")
	}
	count := 0
	if r.Signed != nil {
		count++
	}
	if r.Float != nil {
		if math.IsNaN(*r.Float) || math.IsInf(*r.Float, 0) {
			return fmt.Errorf("expected floating point value must be finite")
		}
		count++
	}
	if r.Hex != nil {
		if !validHex(*r.Hex, r.PayloadBytes) {
			return fmt.Errorf("invalid expected hexadecimal payload")
		}
		count++
	} else if r.PayloadBytes != 8 {
		return fmt.Errorf("numeric readings have eight payload bytes")
	}
	if count != 1 {
		return fmt.Errorf("expected reading needs one typed value")
	}
	if len(r.Groups) > 128 {
		return fmt.Errorf("group path exceeds supported depth")
	}
	for _, g := range r.Groups {
		if g == 0 {
			return fmt.Errorf("group identity starts at one")
		}
	}
	if len(r.PayloadRanges) > 0 {
		return checkRanges(r.PayloadRanges, int64(r.PayloadBytes))
	}
	return nil
}

func checkRanges(ranges []wire.Range, want int64) error {
	var end int64 = wire.FileHeaderSize
	for _, span := range ranges {
		if !span.Valid() || span.Start < end || span.Size < 1 || span.Size > want {
			return fmt.Errorf("expected payload ranges are invalid or unordered")
		}
		want -= span.Size
		end = span.End()
	}
	if want != 0 {
		return fmt.Errorf("expected payload ranges do not cover payload size")
	}
	return nil
}

func (r ExpectedReading) Value() string {
	switch {
	case r.Signed != nil:
		return fmt.Sprintf("%d", *r.Signed)
	case r.Float != nil:
		return fmt.Sprintf("%g", *r.Float)
	case r.Hex != nil:
		if len(*r.Hex) <= 32 {
			return *r.Hex
		}
		return (*r.Hex)[:32] + "..."
	default:
		return ""
	}
}

func issueKey(i ExpectedIssue) string {
	return fmt.Sprintf("%s/%s stream=%d record=%d clock=%d channel=%d",
		i.Code, i.Impact, i.Stream, i.Record, i.Clock, i.Channel)
}
