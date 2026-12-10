package timeline

import "capsulebraid/wire"

type localBudget struct {
	limit  int
	active int
}

type Scope struct {
	parent     *Scope
	root       map[uint32]Binding
	generation uint64
	budget     *localBudget
	origin     int64

	local      map[uint32]edit
	blockOuter bool
	closed     bool

	// calib, when set on the root scope, supplies committed atomic
	// calibration-group bindings after the legacy per-clock root misses.
	calib       *CalibrationBook
	calibStream uint32
}

// SetCalibration attaches the stream's calibration-group book to this scope
// (typically the root scope of a data record). It returns the scope for
// convenient chaining.
func (s *Scope) SetCalibration(book *CalibrationBook, stream uint32) *Scope {
	s.calib = book
	s.calibStream = stream
	return s
}

func (s *Scope) Enter(origin int64) (*Scope, error) {
	if s.closed {
		return nil, wire.FormatError(wire.ClockInvalid, "clock scope has closed")
	}
	return &Scope{
		parent:     s,
		generation: s.generation,
		budget:     s.budget,
		origin:     origin,
	}, nil
}

func (s *Scope) Close() {
	if s.closed {
		return
	}
	s.budget.active -= len(s.local)
	s.local = nil
	s.closed = true
}

func (s *Scope) Define(a wire.Anchor, at wire.Origin) error {
	if err := a.Validate(); err != nil {
		return err
	}
	return s.store(a.ID, edit{binding: Binding{
		Anchor: a, At: at, Generation: s.generation,
	}})
}

func (s *Scope) Block(id uint32) error {
	if s.closed {
		return wire.FormatError(wire.ClockInvalid, "clock scope has closed")
	}
	if id == 0 {
		s.blockOuter = true
		s.budget.active -= len(s.local)
		clear(s.local)
		return nil
	}
	return s.store(id, edit{invalid: true})
}

func (s *Scope) store(id uint32, value edit) error {
	if s.closed {
		return wire.FormatError(wire.ClockInvalid, "clock scope has closed")
	}
	if _, exists := s.local[id]; !exists {
		if s.budget.active >= s.budget.limit {
			return wire.FormatError(wire.ResourceLimit, "local clock budget exhausted")
		}
		s.budget.active++
	}
	if s.local == nil {
		s.local = make(map[uint32]edit)
	}
	s.local[id] = value
	return nil
}

func (s *Scope) Resolve(id uint32, tick int64) (Stamp, error) {
	for cursor := s; cursor != nil; cursor = cursor.parent {
		if cursor.closed {
			return Stamp{}, wire.FormatError(wire.ClockMissing, "clock scope has closed")
		}
		if edit, ok := cursor.local[id]; ok {
			if edit.invalid {
				break
			}
			return edit.binding.Stamp(tick)
		}
		if cursor.blockOuter {
			break
		}
		if cursor.parent == nil {
			if binding, ok := cursor.root[id]; ok {
				return binding.Stamp(tick)
			}
			if cursor.calib != nil {
				stamp, _, found, err := cursor.calib.Resolve(cursor.calibStream, id, tick)
				if err != nil {
					return Stamp{}, err
				}
				if found {
					return stamp, nil
				}
			}
			break
		}
		translated, ok := wire.AddInt64(tick, cursor.origin)
		if !ok {
			return Stamp{}, wire.FormatError(wire.ClockOverflow, "group tick origin exceeds signed ticks")
		}
		tick = translated
	}
	return Stamp{}, wire.FormatError(wire.ClockMissing, "no trusted clock binding in this scope")
}
