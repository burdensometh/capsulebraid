package wire

import (
	"fmt"
	"math"
	"sort"
)

type Range struct {
	Start int64 `json:"start"`
	Size  int64 `json:"size"`
}

func (r Range) Valid() bool {
	return r.Start >= 0 && r.Size >= 0 && r.Size <= math.MaxInt64-r.Start
}

func (r Range) End() int64 {
	return r.Start + r.Size
}

func (r Range) Contains(child Range) bool {
	return r.Valid() && child.Valid() && r.Start <= child.Start && child.End() <= r.End()
}

type Part struct {
	Block    uint32 `json:"block"`
	Logical  int    `json:"logical"`
	Physical Range  `json:"physical"`
}

type Location struct {
	Logical int    `json:"logical"`
	Size    int    `json:"size"`
	Parts   []Part `json:"parts"`
}

type Layout struct {
	parts []Part
	bytes int
}

func (l *Layout) Append(p Part) error {
	if p.Block == 0 || p.Logical != l.bytes || !p.Physical.Valid() ||
		p.Physical.Size == 0 || p.Physical.Size > int64(MaxRecord-l.bytes) {
		return fmt.Errorf("invalid layout segment")
	}
	if n := len(l.parts); n > 0 {
		prev := l.parts[n-1]
		if p.Physical.Start < prev.Physical.End() || p.Block < prev.Block {
			return fmt.Errorf("nonmonotonic layout segment")
		}
	}
	l.parts = append(l.parts, p)
	l.bytes += int(p.Physical.Size)
	return nil
}

func (l *Layout) Size() int {
	return l.bytes
}

func (l *Layout) Position(start, size int) Location {
	location := Location{Logical: start, Size: size}
	if start < 0 || size <= 0 || start > l.bytes || size > l.bytes-start {
		return location
	}
	end := start + size
	p := sort.Search(len(l.parts), func(i int) bool {
		return l.parts[i].Logical+int(l.parts[i].Physical.Size) > start
	})
	for _, part := range l.parts[p:] {
		if part.Logical >= end {
			break
		}
		lo := max(start, part.Logical)
		hi := min(end, part.Logical+int(part.Physical.Size))
		location.Parts = append(location.Parts, Part{
			Block:   part.Block,
			Logical: lo,
			Physical: Range{
				Start: part.Physical.Start + int64(lo-part.Logical),
				Size:  int64(hi - lo),
			},
		})
	}
	return location
}

func (loc Location) First() Range {
	if len(loc.Parts) == 0 {
		return Range{}
	}
	return loc.Parts[0].Physical
}

func (loc Location) Verify(fileSize int64) error {
	if loc.Logical < 0 || loc.Logical > MaxRecord || loc.Size < 1 || loc.Size > MaxRecord-loc.Logical {
		return fmt.Errorf("invalid logical interval")
	}
	next := loc.Logical
	var end int64
	var block uint32
	for _, p := range loc.Parts {
		if p.Logical != next || p.Block == 0 || p.Block < block ||
			!p.Physical.Valid() || p.Physical.Start < end || p.Physical.Start < FileHeaderSize ||
			p.Physical.Size <= 0 || p.Physical.Size > int64(loc.Logical+loc.Size-next) ||
			p.Physical.End() > fileSize {
			return fmt.Errorf("invalid physical interval")
		}
		next += int(p.Physical.Size)
		end = p.Physical.End()
		block = p.Block
	}
	if next != loc.Logical+loc.Size {
		return fmt.Errorf("incomplete physical coverage")
	}
	return nil
}
