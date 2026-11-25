package timeline

import (
	"fmt"

	"capsulebraid/wire"
)

type Stats struct {
	ControlRecords uint64 `json:"control_records"`
	StaleBatches   uint64 `json:"stale_batches"`
	Invalidations  uint64 `json:"invalidations"`
	Replacements   uint64 `json:"replacements"`
	Active         int    `json:"active"`
	Peak           int    `json:"peak"`
}

type Book struct {
	streams map[uint32]root
	limit   int
	next    uint64
	stats   Stats
}

type root struct {
	generation uint64
	clocks     map[uint32]Binding
}

func NewBook(limit int) *Book {
	return &Book{
		streams: make(map[uint32]root),
		limit:   limit,
	}
}

func (b *Book) Stats() Stats {
	return b.stats
}

func (b *Book) Scope(stream uint32, localLimit int) *Scope {
	r := b.streams[stream]
	return &Scope{
		root:       r.clocks,
		generation: r.generation,
		budget:     &localBudget{limit: localLimit},
	}
}

func (b *Book) Reset(stream uint32) {
	r, ok := b.streams[stream]
	if !ok {
		return
	}
	b.next++
	b.stats.Active -= len(r.clocks)
	b.stats.Invalidations += uint64(len(r.clocks))
	b.streams[stream] = root{generation: b.next}
}

func (b *Book) ResetAll() {
	b.next++
	b.stats.Invalidations += uint64(b.stats.Active)
	b.stats.Active = 0
	for stream := range b.streams {
		b.streams[stream] = root{generation: b.next}
	}
}

type edit struct {
	binding Binding
	invalid bool
}

type Update struct {
	book     *Book
	stream   uint32
	base     uint64
	changes  map[uint32]edit
	reset    bool
	finished bool
}

func (b *Book) Begin(stream uint32) *Update {
	return &Update{
		book:    b,
		stream:  stream,
		base:    b.streams[stream].generation,
		changes: make(map[uint32]edit),
	}
}

func (u *Update) Set(a wire.Anchor, at wire.Origin) error {
	if u.finished {
		return fmt.Errorf("clock update already closed")
	}
	if err := a.Validate(); err != nil {
		return err
	}
	return u.add(a.ID, edit{binding: Binding{Anchor: a, At: at}})
}

func (u *Update) Invalidate(id uint32) error {
	if u.finished {
		return fmt.Errorf("clock update already closed")
	}
	if id == 0 {
		u.reset = true
		clear(u.changes)
		return nil
	}
	return u.add(id, edit{invalid: true})
}

func (u *Update) add(id uint32, change edit) error {
	if _, exists := u.changes[id]; !exists && len(u.changes) >= u.book.limit {
		return wire.FormatError(wire.ResourceLimit, "too many clock edits in one record")
	}
	u.changes[id] = change
	return nil
}

func (u *Update) Commit() error {
	if u.finished {
		return fmt.Errorf("clock update already closed")
	}
	u.finished = true
	b := u.book
	old := b.streams[u.stream]
	if old.generation != u.base {
		b.stats.StaleBatches++
		return fmt.Errorf("clock state changed while update was open")
	}
	size := u.measure(old)
	if b.stats.Active-len(old.clocks)+size > b.limit {
		return wire.FormatError(wire.ResourceLimit, "persistent clock budget exhausted")
	}
	clocks := u.apply(old, size)
	b.next++
	b.streams[u.stream] = root{generation: b.next, clocks: clocks}
	b.stats.Active += size - len(old.clocks)
	b.stats.Peak = max(b.stats.Active, b.stats.Peak)
	b.stats.ControlRecords++
	return nil
}

func (u *Update) measure(old root) int {
	size := len(old.clocks)
	if u.reset {
		size = 0
	}
	for id, change := range u.changes {
		_, exists := old.clocks[id]
		exists = exists && !u.reset
		if change.invalid && exists {
			size--
		}
		if !change.invalid && !exists {
			size++
		}
	}
	return size
}

func (u *Update) apply(old root, size int) map[uint32]Binding {
	b := u.book
	out := make(map[uint32]Binding, size)
	if u.reset {
		b.stats.Invalidations += uint64(len(old.clocks))
	} else {
		for id, binding := range old.clocks {
			out[id] = binding
		}
	}
	for id, change := range u.changes {
		_, exists := out[id]
		if change.invalid {
			if exists {
				b.stats.Invalidations++
			}
			delete(out, id)
			continue
		}
		if exists {
			b.stats.Replacements++
		}
		change.binding.Generation = b.next + 1
		out[id] = change.binding
	}
	return out
}
