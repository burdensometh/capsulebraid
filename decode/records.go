package decode

import (
	"capsulebraid/timeline"
	"capsulebraid/wire"
)

func (s *state) record(owner *stream, a *assembly) error {
	s.stats.Records++
	if s.handler.OnRecord != nil {
		info := wire.RecordInfo{
			Stream: a.stream, Record: a.record, Kind: a.kind.String(),
			Position: a.layout.Position(0, a.total),
		}
		if err := s.handler.OnRecord(info); err != nil {
			return err
		}
	}
	switch a.kind {
	case wire.Catalog:
		return s.catalog(owner, a)
	case wire.Control:
		if owner.decl.Device == 0 {
			return s.missingDevice(a)
		}
		return s.control(a)
	case wire.Data:
		if owner.decl.Device == 0 {
			return s.missingDevice(a)
		}
		return s.data(owner, a)
	case wire.OutageRecord:
		if owner.decl.Device == 0 {
			return s.missingDevice(a)
		}
		return s.outage(owner, a)
	}
	return nil
}

func (s *state) missingDevice(a *assembly) error {
	return s.reportError(a, 0, a.total,
		wire.FormatError(wire.DeclarationInvalid, "stream has no trusted device declaration"),
		lossImpact(a.kind), 0, 0)
}

func (s *state) catalog(owner *stream, a *assembly) error {
	if err := s.takeItem(a, 0); err != nil {
		return err
	}
	item, err := wire.ReadItem(a.data, 0)
	if err != nil {
		return s.reportError(a, 0, a.total, err, wire.LostRecord, 0, 0)
	}
	if item.Kind != wire.Declare || item.Length() != a.total || owner.decl.Device != 0 {
		return s.report(a, 0, a.total, wire.DeclarationInvalid, wire.LostRecord,
			"catalog must contain one declaration for a new stream", 0, 0)
	}
	decl, err := wire.ParseDeclaration(item.Body)
	if err != nil {
		return s.reportError(a, 0, a.total, err, wire.LostRecord, 0, 0)
	}
	if _, exists := s.devices[decl.Device]; exists {
		return s.report(a, 0, a.total, wire.DeclarationInvalid, wire.LostRecord,
			"device identity already belongs to another stream", 0, 0)
	}
	s.devices[decl.Device] = a.stream
	owner.decl = decl
	s.stats.Devices++
	if s.handler.OnDevice != nil {
		return s.handler.OnDevice(wire.DeviceEvent{
			Stream: a.stream, Record: a.record, Info: decl,
			Position: a.layout.Position(0, a.total),
		})
	}
	return nil
}

func (s *state) control(a *assembly) error {
	tx := s.clocks.Begin(a.stream)
	for pos := 0; pos < a.total; {
		if err := s.takeItem(a, pos); err != nil {
			return err
		}
		item, err := wire.ReadItem(a.data, pos)
		if err != nil {
			s.clocks.Reset(a.stream)
			return s.reportError(a, pos, a.total-pos, err, wire.LostClock, 0, 0)
		}
		if err := s.controlItem(tx, a, item); err != nil {
			return err
		}
		pos += item.Length()
	}
	if err := tx.Commit(); err != nil {
		return s.recordError(a, 0, err)
	}
	return nil
}

func (s *state) controlItem(tx *timeline.Update, a *assembly, item wire.Item) error {
	if item.Kind != wire.Clock {
		if unknown(item.Kind) && item.Flags&wire.OptionalItem != 0 {
			return nil
		}
		if err := tx.Invalidate(0); err != nil {
			return s.recordError(a, item.Start, err)
		}
		return s.report(a, item.Start, item.Length(), wire.RecordLayout, wire.LostClock,
			"unexpected item in clock control record", 0, 0)
	}
	anchor, err := wire.ParseAnchor(item.Body)
	if err != nil {
		if editErr := tx.Invalidate(anchor.ID); editErr != nil {
			return s.recordError(a, item.Start, editErr)
		}
		return s.reportError(a, item.Start, item.Length(), err, wire.LostClock, anchor.ID, 0)
	}
	err = tx.Set(anchor, a.origin(item))
	if err != nil {
		return s.recordError(a, item.Start, err)
	}
	return nil
}

func (a *assembly) origin(item wire.Item) wire.Origin {
	return wire.Origin{Record: a.record, Item: a.layout.Position(item.Start, item.Length())}
}

func unknown(k wire.ItemKind) bool {
	return k > wire.Marker
}

// outage parses a missing-sampling note record and delivers it as independent
// evidence. The record must hold exactly one well-formed note for a channel the
// device declared. A note never needs a clock or a sideband, so it is reported
// even when the stream's clock bindings are unusable and stays valid across the
// whole window it names.
func (s *state) outage(owner *stream, a *assembly) error {
	if a.total < wire.ItemHeaderSize+wire.OutagePrefix {
		return s.report(a, 0, a.total, wire.OutageInvalid, wire.OutageLost,
			"outage record is too short for a note", 0, 0)
	}
	if err := s.takeItem(a, 0); err != nil {
		return err
	}
	item, err := wire.ReadItem(a.data, 0)
	if err != nil {
		return s.reportError(a, 0, a.total, err, wire.OutageLost, 0, 0)
	}
	if item.Kind != wire.OutageNote || item.Length() != a.total {
		return s.report(a, 0, a.total, wire.OutageInvalid, wire.OutageLost,
			"outage record must hold exactly one note item", 0, 0)
	}
	o, err := wire.ParseOutage(item.Body)
	if err == nil && o.Channel > owner.decl.Channels {
		err = wire.FormatError(wire.OutageInvalid, "outage channel exceeds device declaration")
	}
	if err != nil {
		return s.reportError(a, item.Start, item.Length(), err, wire.OutageLost, 0, o.Channel)
	}
	s.stats.Outages++
	if s.handler.OnOutage == nil {
		return nil
	}
	return s.handler.OnOutage(wire.OutageEvent{
		Stream: a.stream, Record: a.record, Device: owner.decl.Device,
		Channel: o.Channel, FromNS: o.FromNS, UntilNS: o.UntilNS, Text: o.Text,
		Position: a.layout.Position(item.Start, item.Length()),
	})
}

func (s *state) takeItem(a *assembly, where int) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := s.itemCounter.Take(); err != nil {
		return s.recordError(a, where, err)
	}
	return nil
}

func (s *state) recordError(a *assembly, where int, err error) error {
	code := wire.ErrorCode(err, wire.RecordLayout)
	if code == wire.ResourceLimit {
		return halted{s.makeIssue(a, where, 1, code, wire.Stopped, wire.ErrorDetail(err), 0, 0)}
	}
	return err
}

func (s *state) reportError(a *assembly, start, size int, cause error, impact wire.Impact, clock uint32, channel uint16) error {
	code := wire.ErrorCode(cause, wire.RecordLayout)
	if code == wire.ResourceLimit {
		return s.recordError(a, start, cause)
	}
	return s.report(a, start, size, code, impact, wire.ErrorDetail(cause), clock, channel)
}

func (s *state) report(a *assembly, start, size int, code wire.Code, impact wire.Impact, detail string, clock uint32, channel uint16) error {
	return s.issues.Emit(s.makeIssue(a, start, size, code, impact, detail, clock, channel))
}

func (s *state) makeIssue(a *assembly, start, size int, code wire.Code, impact wire.Impact, detail string, clock uint32, channel uint16) wire.Issue {
	pos := a.layout.Position(start, size)
	issue := wire.Issue{
		Code: code, Detail: detail, Impact: impact, Range: pos.First(),
		Stream: a.stream, Record: a.record, Clock: clock, Channel: channel,
	}
	if len(pos.Parts) > 0 {
		issue.Block = pos.Parts[0].Block
		issue.Location = &pos
	}
	return issue
}
