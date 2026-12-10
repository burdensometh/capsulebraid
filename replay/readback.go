package replay

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math"

	"capsulebraid/wire"
)

func (s *Source) CheckReading(ctx context.Context, r wire.Reading) error {
	if r.PayloadBytes < 1 || r.PayloadBytes > wire.MaxPayload ||
		r.Item.Size != r.PayloadBytes+wire.ItemHeaderSize+16 ||
		r.Payload.Logical != r.Item.Logical+wire.ItemHeaderSize+16 ||
		r.Payload.Size != r.PayloadBytes {
		return fmt.Errorf("inconsistent reading interval")
	}
	body, err := s.ReadLocation(ctx, r.Item, wire.MaxPayload+wire.ItemHeaderSize+16)
	if err != nil {
		return err
	}
	item, err := wire.ReadItem(body, 0)
	if err != nil {
		return fmt.Errorf("read back sample: %w", err)
	}
	if item.Kind != wire.Sample || item.Length() != len(body) {
		return fmt.Errorf("physical item does not encode a single sample")
	}
	v, err := wire.ParseValue(item.Body)
	if err != nil {
		return fmt.Errorf("read back sample value: %w", err)
	}
	if v.Tick != r.Tick || v.Clock != r.Clock || v.Channel != r.Channel ||
		v.Encoding != r.Encoding || v.Quality != r.Quality {
		return fmt.Errorf("physical sample header does not match reading")
	}
	if err := checkSubset(r.Item, r.Payload); err != nil {
		return err
	}
	b, err := s.ReadLocation(ctx, r.Payload, wire.MaxPayload)
	if err != nil {
		return err
	}
	if !bytes.Equal(b, v.Raw) {
		return fmt.Errorf("physical payload does not match physical sample")
	}
	switch v.Encoding {
	case wire.Signed:
		if r.Signed != nil && *r.Signed == v.SignedValue() {
			return nil
		}
	case wire.Float:
		if r.Float != nil && math.Float64bits(*r.Float) == math.Float64bits(v.FloatValue()) {
			return nil
		}
	case wire.Bytes:
		if r.RawHex == hex.EncodeToString(v.Raw) {
			return nil
		}
	}
	return fmt.Errorf("physical payload does not match reading value")
}

// CheckOutage reads the note item back from its recorded position and confirms
// that its bytes still encode exactly the delivered interval and text. A note
// whose fragment was damaged is already absent from the delivered set; this
// recheck guards against byte drift between the decode and the readback.
func (s *Source) CheckOutage(ctx context.Context, o wire.OutageEvent) error {
	body, err := s.ReadLocation(ctx, o.Position, wire.OutagePrefix+wire.MaxLabel+wire.ItemHeaderSize)
	if err != nil {
		return err
	}
	item, err := wire.ReadItem(body, 0)
	if err != nil {
		return fmt.Errorf("read back outage note: %w", err)
	}
	if item.Kind != wire.OutageNote || item.Length() != len(body) {
		return fmt.Errorf("physical item does not encode a single outage note")
	}
	n, err := wire.ParseOutage(item.Body)
	if err != nil {
		return fmt.Errorf("read back outage note value: %w", err)
	}
	if n.Channel != o.Channel || n.FromNS != o.FromNS || n.UntilNS != o.UntilNS || n.Text != o.Text {
		return fmt.Errorf("physical outage note does not match its delivered interval")
	}
	return nil
}

func checkSubset(item, payload wire.Location) error {
	p := 0
	for _, whole := range item.Parts {
		end := whole.Logical + int(whole.Physical.Size)
		if end <= payload.Logical {
			continue
		}
		start := max(whole.Logical, payload.Logical)
		expected := wire.Part{
			Block:   whole.Block,
			Logical: start,
			Physical: wire.Range{
				Start: whole.Physical.Start + int64(start-whole.Logical),
				Size:  int64(end - start),
			},
		}
		if p == len(payload.Parts) || payload.Parts[p] != expected {
			return fmt.Errorf("physical payload interval is not the suffix of its sample")
		}
		p++
	}
	if p != len(payload.Parts) {
		return fmt.Errorf("physical payload interval exceeds its sample")
	}
	return nil
}
