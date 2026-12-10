package replay

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math"

	"capsulebraid/compact"
	"capsulebraid/wire"
)

func (s *Source) CheckReading(ctx context.Context, r wire.Reading) error {
	if r.Compressed != nil {
		return s.checkCompressedReading(ctx, r)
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
	return compareValue(r, v, b)
}

// checkCompressedReading re-derives a reading that only exists inside a
// decompressed group: it rereads the original compressed bytes, enforces the
// same expansion allowance as decode, and proves the expanded item matches
// every field of the reading.
func (s *Source) checkCompressedReading(ctx context.Context, r wire.Reading) error {
	info := r.Compressed
	if info == nil || info.Group.Size <= 0 || info.Payload.Size <= 0 ||
		info.ExpandedBytes <= r.Item.Logical {
		return fmt.Errorf("inconsistent compressed reading interval")
	}
	if info.Algorithm != wire.ZlibAlgorithm ||
		info.ExpandedBytes > s.capture.Limits().ExpandedBytes {
		return fmt.Errorf("compressed reading exceeds its declared allowance")
	}
	if r.Item.Logical < 0 || r.Item.Size != r.PayloadBytes+wire.ItemHeaderSize+16 ||
		r.Payload.Logical != r.Item.Logical+wire.ItemHeaderSize+16 ||
		r.Payload.Size != r.PayloadBytes || len(r.Item.Parts) != 0 || len(r.Payload.Parts) != 0 {
		return fmt.Errorf("compressed reading locations must be expanded offsets")
	}
	if err := info.Group.Verify(s.info.Size()); err != nil {
		return err
	}
	if err := info.Payload.Verify(s.info.Size()); err != nil {
		return err
	}
	groupBytes, err := s.ReadLocation(ctx, info.Group, wire.MaxRecord)
	if err != nil {
		return err
	}
	groupItem, err := wire.ReadItem(groupBytes, 0)
	if err != nil {
		return fmt.Errorf("read back compressed group: %w", err)
	}
	if groupItem.Kind != wire.Compressed || groupItem.Length() != len(groupBytes) {
		return fmt.Errorf("physical item does not encode the compressed group")
	}
	header, compressed, err := wire.ParseCompressed(groupItem.Body)
	if err != nil {
		return err
	}
	expanded, err := compact.Decode(compressed, s.capture.Limits().ExpandedBytes)
	if err != nil {
		return err
	}
	if len(expanded) != info.ExpandedBytes || len(expanded) != int(header.Expanded) {
		return fmt.Errorf("compressed expansion length disagrees with reading")
	}
	if r.Item.Logical < 0 || r.Payload.Logical < 0 ||
		r.Payload.Logical+r.PayloadBytes > len(expanded) {
		return fmt.Errorf("expanded reading offset lies outside its group")
	}
	item, err := wire.ReadItem(expanded, r.Item.Logical)
	if err != nil {
		return fmt.Errorf("read back expanded sample: %w", err)
	}
	if item.Kind != wire.Sample || item.Length() != r.Item.Size ||
		item.BodyStart()+16 != r.Payload.Logical {
		return fmt.Errorf("expanded item does not match the reading interval")
	}
	v, err := wire.ParseValue(item.Body)
	if err != nil {
		return fmt.Errorf("read back expanded value: %w", err)
	}
	if v.Tick != r.Tick || v.Clock != r.Clock || v.Channel != r.Channel ||
		v.Encoding != r.Encoding || v.Quality != r.Quality {
		return fmt.Errorf("expanded sample header does not match reading")
	}
	if !bytes.Equal(v.Raw, expanded[r.Payload.Logical:r.Payload.Logical+r.PayloadBytes]) {
		return fmt.Errorf("expanded payload interval does not match its sample")
	}
	return compareValue(r, v, v.Raw)
}

func compareValue(r wire.Reading, v wire.Value, b []byte) error {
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
