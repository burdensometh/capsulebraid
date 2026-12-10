package wire

import "fmt"

type Limits struct {
	InputBytes    int64
	ResyncBytes   int64
	Blocks        int
	Fragments     int
	RecordBytes   int
	ActiveRecords int
	ActiveBytes   int64
	Streams       int
	Clocks        int
	Depth         int
	Items         int
	Samples       int
	Issues        int
	// ExpandedBytes bounds the decompressed size of one compressed group.
	ExpandedBytes int
}

func DefaultLimits() Limits {
	return Limits{
		InputBytes:    512 << 20,
		ResyncBytes:   8 << 20,
		Blocks:        1 << 18,
		Fragments:     1 << 20,
		RecordBytes:   MaxRecord,
		ActiveRecords: 128,
		ActiveBytes:   64 << 20,
		Streams:       1024,
		Clocks:        4096,
		Depth:         24,
		Items:         1 << 20,
		Samples:       1 << 18,
		Issues:        1024,
		ExpandedBytes: 16 << 20,
	}
}

func (l Limits) Validate() error {
	if l.InputBytes < FileHeaderSize || l.InputBytes > 1<<40 {
		return fmt.Errorf("input bytes outside [48, 1 TiB]")
	}
	if l.ResyncBytes < 0 || l.ResyncBytes > l.InputBytes {
		return fmt.Errorf("invalid resynchronization budget")
	}
	if l.RecordBytes < ItemHeaderSize || l.RecordBytes > MaxRecord {
		return fmt.Errorf("invalid record byte budget")
	}
	if l.ActiveBytes < int64(l.RecordBytes) || l.ActiveBytes > 1<<30 {
		return fmt.Errorf("active byte budget must cover one maximum record and stay within 1 GiB")
	}
	if l.Depth < 1 || l.Depth > 128 {
		return fmt.Errorf("invalid nesting depth")
	}
	if l.ExpandedBytes < ItemHeaderSize || l.ExpandedBytes > MaxRecord {
		return fmt.Errorf("invalid compressed expansion budget")
	}
	for _, limit := range []struct {
		name    string
		value   int
		maximum int
	}{
		{"blocks", l.Blocks, 1 << 24},
		{"fragments", l.Fragments, 1 << 24},
		{"active records", l.ActiveRecords, 1 << 16},
		{"streams", l.Streams, 1 << 16},
		{"clocks", l.Clocks, 1 << 20},
		{"items", l.Items, 1 << 24},
		{"samples", l.Samples, 1 << 24},
		{"issues", l.Issues, 1 << 20},
	} {
		if limit.value < 1 || limit.value > limit.maximum {
			return fmt.Errorf("invalid %s budget", limit.name)
		}
	}
	return nil
}

type IssueSink struct {
	Max     int
	Count   int
	Omitted int
	Deliver func(Issue) error
}

func (s *IssueSink) Emit(issue Issue) error {
	if s.Count >= s.Max && issue.Impact != Stopped {
		s.Omitted++
		return nil
	}
	s.Count++
	if s.Deliver == nil {
		return nil
	}
	return s.Deliver(issue)
}

type Counter struct {
	name  string
	limit int
	used  int
}

func NewCounter(name string, limit int) Counter {
	return Counter{name: name, limit: limit}
}

func (c *Counter) Take() error {
	if c.used >= c.limit {
		return FormatError(ResourceLimit, c.name+" budget exhausted")
	}
	c.used++
	return nil
}

func (c Counter) Used() int {
	return c.used
}
