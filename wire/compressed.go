package wire

// Compressed groups carry an explicitly bounded payload. The prefix names the
// algorithm, the declared expanded length and the compressed payload length;
// ParseCompressed rejects any header whose lengths disagree with the verified
// item boundary, so a damaged group can never spill into its neighbours.
const (
	Compressed       ItemKind = 7
	ZlibAlgorithm    uint8    = 1
	CompressedPrefix          = 9
)

// CompressedHeader is the fixed prefix of a compressed group item body.
type CompressedHeader struct {
	Algorithm  uint8  `json:"algorithm"`
	Expanded   uint32 `json:"expanded_bytes"`
	Compressed uint32 `json:"compressed_bytes"`
}

// Encode prefixes the compressed payload and validates every boundary field.
func (h CompressedHeader) Encode(payload []byte) ([]byte, error) {
	if h.Algorithm != ZlibAlgorithm {
		return nil, FormatError(CompressedCorrupt, "unsupported compression algorithm")
	}
	if h.Expanded == 0 || len(payload) == 0 || h.Compressed != uint32(len(payload)) {
		return nil, FormatError(CompressedCorrupt, "invalid compressed group length fields")
	}
	if len(payload) > MaxRecord-ItemHeaderSize-CompressedPrefix {
		return nil, FormatError(CompressedCorrupt, "compressed group exceeds record bounds")
	}
	b := make([]byte, CompressedPrefix+len(payload))
	b[0] = h.Algorithm
	le.PutUint32(b[1:], h.Expanded)
	le.PutUint32(b[5:], h.Compressed)
	copy(b[CompressedPrefix:], payload)
	return b, nil
}

// ParseCompressed validates the prefix against the verified item body and
// returns the compressed payload. Structural problems always carry
// CompressedCorrupt; expansion budgets are enforced by the decoder.
func ParseCompressed(b []byte) (CompressedHeader, []byte, error) {
	var h CompressedHeader
	if len(b) <= CompressedPrefix {
		return h, nil, FormatError(CompressedCorrupt, "compressed group is missing its payload")
	}
	h = CompressedHeader{
		Algorithm:  b[0],
		Expanded:   le.Uint32(b[1:]),
		Compressed: le.Uint32(b[5:]),
	}
	if h.Algorithm != ZlibAlgorithm {
		return h, nil, FormatError(CompressedCorrupt, "unsupported compression algorithm")
	}
	if h.Expanded == 0 || int(h.Compressed) != len(b)-CompressedPrefix {
		return h, nil, FormatError(CompressedCorrupt,
			"compressed group length fields disagree with the item boundary")
	}
	if h.Expanded > MaxRecord || h.Compressed > MaxRecord {
		return h, nil, FormatError(CompressedCorrupt, "compressed group exceeds record bounds")
	}
	return h, b[CompressedPrefix:], nil
}
