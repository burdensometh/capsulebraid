package wire

import (
	"fmt"
)

// Calibration is logical item type 7: an atomic group of channel time-scale
// calibrations declared inside a control record (a calibration record is a
// control-kind record that carries one or more such items). Every member of
// the group is verified before the group commits; a single bad member
// rejects the whole group, so both channels keep using the previous
// committed group's verified time scales. A later complete group commits
// all of its members simultaneously and advances the stream's calibration
// generation.
const Calibration ItemKind = 7

// CalibrationGroupItem is the explicit alias for the calibration item kind.
const CalibrationGroupItem ItemKind = Calibration

const (
	// CalibrationGroupPrefix is the group header that precedes its members:
	// GroupID u32, MemberCount u16, reserved u16.
	CalibrationGroupPrefix = 8
	// CalibrationMemberPrefix is the per-member prefix: Channel u16 and
	// reserved u16.
	CalibrationMemberPrefix = 4
	// CalibrationMemberWidth is one member slot: its four-byte prefix plus
	// the 32-byte clock Anchor.
	CalibrationMemberWidth = CalibrationMemberPrefix + 32
	// MaxCalibrationMembers bounds the member count of one group. The
	// instrument task pair uses two members.
	MaxCalibrationMembers = 64
)

// CalibrationMember binds one device channel to the clock anchor that
// supplies its normalized time scale inside a calibration group.
type CalibrationMember struct {
	Channel uint16 `json:"channel"`
	Anchor  Anchor `json:"anchor"`
}

// CalibrationGroup is the body of a Calibration item.
type CalibrationGroup struct {
	ID      uint32              `json:"id"`
	Members []CalibrationMember `json:"members"`
}

// Alias spellings for callers and fixtures that name the construct with a
// shorter or differently ordered identifier. (The item kind itself is the
// constant Calibration above.)
type CalibGroup = CalibrationGroup
type CalibMember = CalibrationMember

// Encode serializes the group body with the fixed little-endian layout.
func (g CalibrationGroup) Encode() ([]byte, error) {
	if g.ID == 0 {
		return nil, FormatError(CalibrationGroupInvalid, "calibration group identity starts at one")
	}
	if len(g.Members) == 0 || len(g.Members) > MaxCalibrationMembers {
		return nil, FormatError(CalibrationGroupInvalid, "calibration group member count outside [1, 64]")
	}
	body := make([]byte, CalibrationGroupPrefix+CalibrationMemberWidth*len(g.Members))
	le.PutUint32(body[0:4], g.ID)
	le.PutUint16(body[4:6], uint16(len(g.Members)))
	// body[6:8] is reserved zero.
	for i, member := range g.Members {
		if member.Channel == 0 {
			return nil, FormatError(CalibrationMemberInvalid, "calibration member channel starts at one")
		}
		if err := member.Anchor.Validate(); err != nil {
			return nil, err
		}
		off := CalibrationGroupPrefix + i*CalibrationMemberWidth
		le.PutUint16(body[off:off+2], member.Channel)
		// body[off+2:off+4] is reserved zero.
		anchor, err := member.Anchor.Encode()
		if err != nil {
			return nil, err
		}
		copy(body[off+CalibrationMemberPrefix:off+CalibrationMemberWidth], anchor)
	}
	return body, nil
}

// CalibrationMemberView is the structural view of one member: its channel and
// the exact 32 anchor bytes. Anchor values are not validated here so that a
// semantically bad member can still be localized to its slot.
type CalibrationMemberView struct {
	Channel     uint16
	AnchorBytes []byte
}

// CalibrationGroupView is the structural view of a calibration group body.
type CalibrationGroupView struct {
	ID      uint32
	Members []CalibrationMemberView
}

// ParseCalibrationGroupView validates only the group framing and reserved
// bytes. It returns every member's channel and raw anchor slice (the slices
// alias b), allowing the caller to validate anchors individually and report
// the precise bad member location.
func ParseCalibrationGroupView(b []byte) (CalibrationGroupView, error) {
	var view CalibrationGroupView
	if len(b) < CalibrationGroupPrefix {
		return view, FormatError(CalibrationGroupInvalid, "incomplete calibration group header")
	}
	view.ID = le.Uint32(b[0:4])
	count := int(le.Uint16(b[4:6]))
	if view.ID == 0 {
		return view, FormatError(CalibrationGroupInvalid, "calibration group identity starts at one")
	}
	if le.Uint16(b[6:8]) != 0 {
		return view, FormatError(CalibrationGroupInvalid, "nonzero calibration group reserved data")
	}
	if count == 0 || count > MaxCalibrationMembers {
		return view, FormatError(CalibrationGroupInvalid, "invalid calibration group member count")
	}
	want := CalibrationGroupPrefix + count*CalibrationMemberWidth
	if len(b) != want {
		return view, FormatError(CalibrationGroupInvalid, "calibration group width does not match its member count")
	}
	view.Members = make([]CalibrationMemberView, count)
	for i := 0; i < count; i++ {
		off := CalibrationGroupPrefix + i*CalibrationMemberWidth
		channel := le.Uint16(b[off : off+2])
		if le.Uint16(b[off+2:off+4]) != 0 {
			return view, FormatError(CalibrationMemberInvalid, "nonzero calibration member reserved data")
		}
		view.Members[i] = CalibrationMemberView{
			Channel:     channel,
			AnchorBytes: b[off+CalibrationMemberPrefix : off+CalibrationMemberWidth],
		}
	}
	return view, nil
}

// ParseCalibrationGroup parses and fully validates a group body. The first
// invalid member is returned as an error; callers that need member-level
// recovery use ParseCalibrationGroupView.
func ParseCalibrationGroup(b []byte) (CalibrationGroup, error) {
	view, err := ParseCalibrationGroupView(b)
	if err != nil {
		return CalibrationGroup{}, err
	}
	group := CalibrationGroup{ID: view.ID, Members: make([]CalibrationMember, len(view.Members))}
	for i, member := range view.Members {
		anchor, err := ParseAnchor(member.AnchorBytes)
		if err != nil {
			group.Members[i] = CalibrationMember{Channel: member.Channel, Anchor: anchor}
			return group, FormatError(CalibrationMemberInvalid,
				fmt.Sprintf("calibration group %d member %d (channel %d): %v", view.ID, i+1, member.Channel, err))
		}
		group.Members[i] = CalibrationMember{Channel: member.Channel, Anchor: anchor}
	}
	return group, nil
}

// CalibrationMemberStart returns the record-relative logical offset of member
// i's slot given the calibration item's Start offset inside its record.
func CalibrationMemberStart(itemStart, i int) int {
	return itemStart + ItemHeaderSize + CalibrationGroupPrefix + i*CalibrationMemberWidth
}

// CalibrationAnchorStart returns the record-relative logical offset of member
// i's 32-byte anchor given the calibration item's Start offset.
func CalibrationAnchorStart(itemStart, i int) int {
	return CalibrationMemberStart(itemStart, i) + CalibrationMemberPrefix
}
