package replay

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"

	"capsulebraid/timeline"
	"capsulebraid/wire"
)

func (s *Source) CheckReading(ctx context.Context, r wire.Reading) error {
	if r.Batch != nil {
		return s.checkBatch(ctx, r)
	}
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

// checkBatch proves a batched reading against the physical batch item without
// assuming anything beyond the bytes it cites. It rereads the base anchor and
// the member's own value from disk, recomputes the tick run from the recorded
// deltas up to this member, and confirms that the derivation is inside the
// declared step range. A member reported as confirmed must be inside range;
// a member reported as unconfirmed must actually be reached through an
// out-of-range delta, so a corrupt claim cannot launder an unconfirmed tick.
func (s *Source) checkBatch(ctx context.Context, r wire.Reading) error {
	b := r.Batch
	if b == nil || b.Index < 0 || b.Index >= b.Members || b.Members < 1 {
		return fmt.Errorf("inconsistent batch origin")
	}
	if r.PayloadBytes < 1 || r.PayloadBytes > wire.MaxPayload {
		return fmt.Errorf("inconsistent batch payload width")
	}
	itemBody, err := s.ReadLocation(ctx, r.Item, wire.MaxRecord)
	if err != nil {
		return err
	}
	item, err := wire.ReadItem(itemBody, 0)
	if err != nil {
		return fmt.Errorf("read back batch: %w", err)
	}
	if item.Kind != wire.BatchRun || item.Length() != len(itemBody) {
		return fmt.Errorf("physical item does not encode a single batch")
	}
	// The reading cites only the prefix it depends on; that prefix must be
	// exactly the leading bytes of the physical batch item.
	prefixBody, err := s.ReadLocation(ctx, b.Item, wire.MaxRecord)
	if err != nil {
		return err
	}
	if len(itemBody) < len(prefixBody) || !bytes.Equal(prefixBody, itemBody[:len(prefixBody)]) {
		return fmt.Errorf("batch prefix is not the leading bytes of its item")
	}
	prefix, index, err := wire.ParseBatchPrefix(prefixBody[wire.ItemHeaderSize:])
	if err != nil {
		return fmt.Errorf("read back batch prefix: %w", err)
	}
	if index != b.Index || len(prefix.Values) != b.Index+1 {
		return fmt.Errorf("batch prefix does not reach member %d", b.Index)
	}
	if prefix.Declared() != b.Members || prefix.Channel != r.Channel ||
		prefix.Enc != r.Encoding || prefix.Quality != r.Quality || prefix.ID != r.Clock {
		return fmt.Errorf("physical batch header does not match reading")
	}
	tick, derived := prefix.Anchor.Tick, true
	for i := 0; i < b.Index; i++ {
		next, ok := wire.AddInt64(tick, prefix.Deltas[i])
		if !ok {
			return fmt.Errorf("batch tick run overflows before member %d", b.Index)
		}
		tick = next
		if !prefix.DeltaValid(prefix.Deltas[i]) {
			derived = false
		}
	}
	if tick != r.Tick {
		return fmt.Errorf("batch member tick disagrees with the derived run")
	}
	if derived != b.Confirmed {
		return fmt.Errorf("batch member confirmation disagrees with the recorded deltas")
	}
	if !derived {
		return fmt.Errorf("physical batch member is not independently confirmed")
	}
	stamp, err := (timeline.Binding{Anchor: prefix.Anchor}).Stamp(tick)
	if err != nil {
		return err
	}
	if stamp.NS != r.NS || stamp.Uncertainty != r.Uncertainty || r.AnchorTick != tick {
		return fmt.Errorf("batch member time disagrees with its single-point base")
	}
	if len(prefix.Values[b.Index]) != r.PayloadBytes {
		return fmt.Errorf("batch member width disagrees with reading")
	}
	return s.checkValueBytes(r, prefix.Values[b.Index])
}

func (s *Source) checkValueBytes(r wire.Reading, raw []byte) error {
	if r.Encoding != wire.Bytes && len(raw) != 8 {
		return fmt.Errorf("physical batch value has the wrong width")
	}
	switch r.Encoding {
	case wire.Signed:
		if r.Signed != nil && *r.Signed == int64(binary.LittleEndian.Uint64(raw)) {
			return nil
		}
	case wire.Float:
		if r.Float != nil && math.Float64bits(*r.Float) == binary.LittleEndian.Uint64(raw) {
			return nil
		}
	case wire.Bytes:
		if r.RawHex == hex.EncodeToString(raw) {
			return nil
		}
	}
	return fmt.Errorf("physical batch value does not match reading value")
}
