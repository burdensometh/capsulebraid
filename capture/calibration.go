package capture

import (
	"encoding/json"
	"fmt"

	"capsulebraid/wire"
)

// CalibrationMember is one channel member of a manifest calibration group.
// The anchor may be supplied as a nested "clock" or "anchor" object, or as
// flat anchor fields on the member itself.
type CalibrationMember struct {
	Channel uint16       `json:"channel"`
	Clock   *wire.Anchor `json:"clock,omitempty"`
	Anchor  *wire.Anchor `json:"anchor,omitempty"`
}

// Anchor resolves the member's clock anchor from any accepted spelling.
func (m CalibrationMember) AnchorValue() (wire.Anchor, error) {
	switch {
	case m.Clock != nil:
		return *m.Clock, nil
	case m.Anchor != nil:
		return *m.Anchor, nil
	default:
		return wire.Anchor{}, fmt.Errorf("calibration member on channel %d needs a clock anchor", m.Channel)
	}
}

// UnmarshalJSON accepts the nested anchor spellings and flat anchor fields
// (id, tick, ns, numerator, denominator, uncertainty_ns).
func (m *CalibrationMember) UnmarshalJSON(data []byte) error {
	type nested CalibrationMember
	var decoded struct {
		nested
		ID            *uint32 `json:"id"`
		Tick          *int64  `json:"tick"`
		NS            *int64  `json:"ns"`
		Numerator     *uint32 `json:"numerator"`
		Denominator   *uint32 `json:"denominator"`
		UncertaintyNS *uint32 `json:"uncertainty_ns"`
		Uncertainty   *uint32 `json:"uncertainty"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*m = CalibrationMember(decoded.nested)
	if m.Clock == nil && m.Anchor == nil && (decoded.ID != nil || decoded.Tick != nil ||
		decoded.NS != nil || decoded.Numerator != nil || decoded.Denominator != nil) {
		a := wire.Anchor{}
		if decoded.ID != nil {
			a.ID = *decoded.ID
		}
		if decoded.Tick != nil {
			a.Tick = *decoded.Tick
		}
		if decoded.NS != nil {
			a.NS = *decoded.NS
		}
		if decoded.Numerator != nil {
			a.Numerator = *decoded.Numerator
		}
		if decoded.Denominator != nil {
			a.Denominator = *decoded.Denominator
		}
		if decoded.UncertaintyNS != nil {
			a.Uncertainty = *decoded.UncertaintyNS
		} else if decoded.Uncertainty != nil {
			a.Uncertainty = *decoded.Uncertainty
		}
		m.Clock = &a
	}
	return nil
}

// CalibrationGroup is the manifest declaration of one atomic channel-pair
// calibration. It compiles to a wire Calibration item inside a control
// record.
type CalibrationGroup struct {
	ID      uint32              `json:"id"`
	Members []CalibrationMember `json:"members"`
}

// Calibration and CalibGroup are alias spellings for callers that name the
// manifest declaration without the "Group" suffix.
type Calibration = CalibrationGroup
type CalibGroup = CalibrationGroup

// UnmarshalJSON accepts the canonical "id" and the alias "group_id" /
// "calibration_id" spellings for the group identity.
func (g *CalibrationGroup) UnmarshalJSON(data []byte) error {
	type canonical CalibrationGroup
	var decoded struct {
		canonical
		GroupID       uint32 `json:"group_id"`
		CalibrationID uint32 `json:"calibration_id"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	*g = CalibrationGroup(decoded.canonical)
	if g.ID == 0 {
		g.ID = decoded.GroupID
	}
	if g.ID == 0 {
		g.ID = decoded.CalibrationID
	}
	return nil
}

// calibrationGroupBody validates and encodes a manifest group into its wire
// item body. Device channel count is checked so a pair member cannot name a
// channel the declaration does not provide.
func (c *compiler) calibrationGroupBody(channels uint16, group CalibrationGroup) ([]byte, error) {
	if group.ID == 0 {
		return nil, fmt.Errorf("calibration group id must be nonzero")
	}
	if len(group.Members) == 0 {
		return nil, fmt.Errorf("calibration group %d has no members", group.ID)
	}
	if len(group.Members) > wire.MaxCalibrationMembers {
		return nil, fmt.Errorf("calibration group %d has more than %d members", group.ID, wire.MaxCalibrationMembers)
	}
	encoded := wire.CalibrationGroup{ID: group.ID, Members: make([]wire.CalibrationMember, 0, len(group.Members))}
	seen := make(map[uint16]struct{}, len(group.Members))
	for i, member := range group.Members {
		if member.Channel == 0 {
			return nil, fmt.Errorf("calibration group %d member %d has no channel", group.ID, i+1)
		}
		if channels != 0 && member.Channel > channels {
			return nil, fmt.Errorf("calibration group %d member %d channel %d exceeds declared channel count %d",
				group.ID, i+1, member.Channel, channels)
		}
		if _, duplicate := seen[member.Channel]; duplicate {
			return nil, fmt.Errorf("calibration group %d repeats channel %d", group.ID, member.Channel)
		}
		seen[member.Channel] = struct{}{}
		anchor, err := member.AnchorValue()
		if err != nil {
			return nil, fmt.Errorf("calibration group %d member %d: %w", group.ID, i+1, err)
		}
		if err := anchor.Validate(); err != nil {
			return nil, fmt.Errorf("calibration group %d member channel %d: %w", group.ID, member.Channel, err)
		}
		encoded.Members = append(encoded.Members, wire.CalibrationMember{Channel: member.Channel, Anchor: anchor})
	}
	return encoded.Encode()
}
