package wire

import "bytes"

// MirrorMarker occupies the first four bytes of the block header's eight
// reserved bytes (offsets 20..23). A block carrying this marker is an explicit
// mirror copy; the two copies of one logical block share the block sequence
// number and are distinguished by MirrorInfo.Copy. Old volumes write the whole
// reserved region as zero and their repeated sequence numbers stay ordinary
// duplicate blocks.
var MirrorMarker = [4]byte{'M', 'R', 'R', '1'}

const (
	// MirrorCopyPrimary is the first physical copy written for a mirrored block.
	MirrorCopyPrimary uint8 = 0
	// MirrorCopySecondary is the second physical copy written for a mirrored block.
	MirrorCopySecondary uint8 = 1
)

// MirrorInfo is the mirror descriptor stored in a block header's reserved area.
// The mirror group is the block's own sequence number: both copies of the same
// logical block carry identical Sequence values.
type MirrorInfo struct {
	Copy uint8 `json:"copy"`
}

func (m MirrorInfo) Valid() bool {
	return m.Copy == MirrorCopyPrimary || m.Copy == MirrorCopySecondary
}

// Encode writes the descriptor into reserved bytes b[20:28].
func (m MirrorInfo) Encode(b []byte) {
	copy(b[20:24], MirrorMarker[:])
	b[24] = m.Copy
	b[25] = 0
	le.PutUint16(b[26:28], 0)
}

// ParseMirror reads a descriptor from reserved bytes b[20:28]. The returned
// boolean reports whether the bytes carry the mirror marker.
func ParseMirror(b []byte) (MirrorInfo, bool) {
	if len(b) < BlockHeaderSize || !bytes.Equal(b[20:24], MirrorMarker[:]) {
		return MirrorInfo{}, false
	}
	m := MirrorInfo{Copy: b[24]}
	return m, true
}

// MirrorCopy describes one physical member of a reconciled mirror pair.
type MirrorCopy struct {
	Copy       uint8  `json:"copy"`
	Block      uint32 `json:"block"`
	Physical   Range  `json:"physical"`
	Payload    Range  `json:"payload"`
	ChecksumOK bool   `json:"checksum_ok"`
}

// MirrorReport is attached to issues (and survey reports) for a reconciled
// mirror group. Chosen is nil when neither copy could be selected or the pair
// diverged; Conflict is true when both copies passed their checksum but their
// payloads were not byte-identical.
type MirrorReport struct {
	Group    uint32       `json:"group"`
	Outcome  string       `json:"outcome"`
	Chosen   *uint8       `json:"chosen,omitempty"`
	Conflict bool         `json:"conflict"`
	Copies   []MirrorCopy `json:"copies"`
}

// Mirror outcomes reported by the physical reconciler.
const (
	MirrorOutcomeEqual      = "equal"      // both copies valid and identical
	MirrorOutcomeRecovered  = "recovered"  // exactly one copy passed its checksum
	MirrorOutcomeConflict   = "conflict"   // both valid but divergent
	MirrorOutcomeSingle     = "single"     // only one marked copy was present
	MirrorOutcomeUnverified = "unverified" // neither copy passed the block checksum
)
