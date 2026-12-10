package compact

import (
	"bytes"
	"testing"

	"capsulebraid/wire"
)

func TestDecodeBombsAreBoundedByBudget(t *testing.T) {
	// A highly compressible payload decompresses to many times its size.
	expanded := make([]byte, 4<<20)
	for i := range expanded {
		expanded[i] = byte(i % 7)
	}
	src, err := Encode(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if len(src) >= len(expanded)/50 {
		t.Fatalf("test fixture is not compressible enough: %d -> %d", len(expanded), len(src))
	}
	for _, budget := range []int{64, 1024, 1 << 20} {
		got, err := Decode(src, budget)
		if wire.ErrorCode(err, "") != wire.CompressedQuota {
			t.Fatalf("budget %d: expected quota, got len=%d err=%v", budget, len(got), err)
		}
		if len(got) > budget {
			t.Fatalf("budget %d breached: returned %d bytes", budget, len(got))
		}
	}
}

func TestDecodeRejectsTrailingAndGarbage(t *testing.T) {
	expanded := []byte("waveform-waveform-waveform")
	src, err := Encode(expanded)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]byte{
		"trailing":  append(bytes.Clone(src), 1, 2, 3, 4),
		"garbage":   bytes.Repeat([]byte{0xff}, 64),
		"truncated": src[:len(src)/2],
		"empty":     {},
	}
	for name, in := range cases {
		if _, err := Decode(in, 1<<20); wire.ErrorCode(err, "") != wire.CompressedCorrupt {
			t.Fatalf("%s: expected corrupt, got %v", name, err)
		}
	}
}

func TestDecodeZeroBudgetIsQuota(t *testing.T) {
	src, err := Encode([]byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(src, 0); wire.ErrorCode(err, "") != wire.CompressedQuota {
		t.Fatalf("zero budget must be a quota failure, got %v", err)
	}
}
