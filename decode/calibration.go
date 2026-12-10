package decode

import (
	"strconv"
	"strings"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

// applyCalibration processes one verified Calibration item. The group is an
// atomic unit: every member must parse and satisfy the device declaration
// before the group is committed. If any member is bad, precise member-scoped
// issues are emitted and the stream keeps its previous committed calibration
// group, so both channels retain the previous verified time scales.
func (s *state) applyCalibration(a *assembly, item wire.Item, decl wire.Declaration) error {
	view, err := wire.ParseCalibrationGroupView(item.Body)
	if err != nil {
		return s.report(a, item.Start, item.Length(), wire.CalibrationGroupInvalid, wire.LostClock,
			wire.ErrorDetail(err), 0, 0)
	}

	type plannedMember struct {
		channel uint16
		anchor  wire.Anchor
		mStart  int
		aStart  int
	}
	planned := make([]plannedMember, 0, len(view.Members))
	seenChannels := make(map[uint16]int, len(view.Members))
	bad := 0

	for i, member := range view.Members {
		mStart := wire.CalibrationMemberStart(item.Start, i)
		aStart := wire.CalibrationAnchorStart(item.Start, i)
		anchor, anchorErr := wire.ParseAnchor(member.AnchorBytes)

		var problems []string
		if member.Channel == 0 {
			problems = append(problems, "calibration member channel identity starts at one")
		} else if decl.Channels != 0 && member.Channel > decl.Channels {
			problems = append(problems, "channel exceeds device declaration")
		}
		if member.Channel != 0 {
			if previous, duplicate := seenChannels[member.Channel]; duplicate {
				problems = append(problems, "channel repeats calibration group member "+strconv.Itoa(previous+1))
			} else {
				seenChannels[member.Channel] = i
			}
		}
		if anchorErr != nil {
			problems = append(problems, wire.ErrorDetail(anchorErr))
		}

		if len(problems) > 0 {
			bad++
			detail := "calibration group " + strconv.FormatUint(uint64(view.ID), 10) +
				" member " + strconv.Itoa(i+1) + " rejected: " + strings.Join(problems, "; ")
			if err := s.report(a, mStart, wire.CalibrationMemberWidth,
				wire.CalibrationMemberInvalid, wire.LostClock, detail, anchor.ID, member.Channel); err != nil {
				return err
			}
			continue
		}
		planned = append(planned, plannedMember{
			channel: member.Channel, anchor: anchor, mStart: mStart, aStart: aStart,
		})
	}

	if bad > 0 {
		// Whole group rejected: none of its members replace the active group.
		s.calibrations.Reject()
		return nil
	}

	groupAt := a.origin(item)
	members := make([]timeline.CalibrationMember, 0, len(planned))
	for _, plan := range planned {
		memberLocation := a.layout.Position(plan.mStart, wire.CalibrationMemberWidth)
		anchorLocation := a.layout.Position(plan.aStart, 32)
		members = append(members, timeline.CalibrationMember{
			Channel: plan.channel,
			Binding: timeline.Binding{
				Anchor: plan.anchor,
				At:     wire.Origin{Record: a.record, Item: anchorLocation},
			},
			Member: memberLocation,
			Anchor: anchorLocation,
		})
	}
	s.calibrations.Commit(a.stream, view.ID, a.record, groupAt, members)
	return nil
}
