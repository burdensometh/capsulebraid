package wire

import (
	"errors"
	"fmt"
)

type Code string

const (
	FileTruncated            Code = "file_truncated"
	FileHeaderInvalid        Code = "file_header_invalid"
	FileVersion              Code = "file_version"
	BlockTruncated           Code = "block_truncated"
	BlockHeaderInvalid       Code = "block_header_invalid"
	BlockSequence            Code = "block_sequence"
	BlockChecksum            Code = "block_checksum"
	BlockGap                 Code = "block_gap"
	FragmentCount            Code = "fragment_count"
	FragmentHeaderInvalid    Code = "fragment_header_invalid"
	FragmentChecksum         Code = "fragment_checksum"
	FragmentSequence         Code = "fragment_sequence"
	IncompleteRecord         Code = "incomplete_record"
	RecordSequence           Code = "record_sequence"
	RecordLimit              Code = "record_limit"
	RecordLayout             Code = "record_layout"
	ItemTruncated            Code = "item_truncated"
	ItemHeaderInvalid        Code = "item_header_invalid"
	ItemUnknown              Code = "item_unknown"
	DeclarationInvalid       Code = "declaration_invalid"
	ClockInvalid             Code = "clock_invalid"
	ClockMissing             Code = "clock_missing"
	ClockOverflow            Code = "clock_overflow"
	BandMissing              Code = "band_missing"
	BandInvalid              Code = "band_invalid"
	SampleInvalid            Code = "sample_invalid"
	GroupInvalid             Code = "group_invalid"
	MarkerInvalid            Code = "marker_invalid"
	ResourceLimit            Code = "resource_limit"
	CursorInvalid            Code = "cursor_invalid"
	SourceChanged            Code = "source_changed"
	CalibrationGroupInvalid  Code = "calibration_group_invalid"
	CalibrationMemberInvalid Code = "calibration_member_invalid"
	CalibrationInvalid       Code = "calibration_invalid"
	// Accepted spellings of the calibration-group conditions for callers and
	// fixtures that name the feature differently.
	CalibGroupInvalid    Code = CalibrationGroupInvalid
	CalibMemberInvalid   Code = CalibrationMemberInvalid
	CalibrationBadMember Code = CalibrationMemberInvalid
	CalibrationCorrupt   Code = CalibrationMemberInvalid
	CalibrationRejected  Code = CalibrationGroupInvalid
)

type Error struct {
	Code   Code
	Detail string
}

func (e *Error) Error() string {
	return fmt.Sprintf("%s: %s", e.Code, e.Detail)
}

func FormatError(code Code, detail string) error {
	return &Error{Code: code, Detail: detail}
}

func ErrorCode(err error, fallback Code) Code {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return fallback
}

func ErrorDetail(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Detail
	}
	return err.Error()
}

type Issue struct {
	Code     Code      `json:"code"`
	Detail   string    `json:"detail"`
	Impact   Impact    `json:"impact"`
	Location *Location `json:"location,omitempty"`
	Range    Range     `json:"range"`
	Block    uint32    `json:"block,omitempty"`
	Stream   uint32    `json:"stream,omitempty"`
	Record   uint64    `json:"record,omitempty"`
	Clock    uint32    `json:"clock,omitempty"`
	Channel  uint16    `json:"channel,omitempty"`
}

type Impact string

const (
	Notice     Impact = "notice"
	LostRange  Impact = "range"
	LostRecord Impact = "record"
	LostClock  Impact = "clock"
	LostSample Impact = "sample"
	Stopped    Impact = "stopped"
)

func (i Issue) Error() string {
	return fmt.Sprintf("%s at %d+%d: %s", i.Code, i.Range.Start, i.Range.Size, i.Detail)
}

func IssueFrom(err error, code Code, impact Impact, at Range) Issue {
	return Issue{
		Code: ErrorCode(err, code), Detail: ErrorDetail(err),
		Impact: impact, Range: at,
	}
}
