package wire

import (
	"math"
	"unicode"
	"unicode/utf8"
)

type ItemKind uint8

const (
	Declare  ItemKind = 1
	Clock    ItemKind = 2
	Sideband ItemKind = 3
	Sample   ItemKind = 4
	Group    ItemKind = 5
	Marker   ItemKind = 6
	BatchRun ItemKind = 7
)

const OptionalItem = 1

type Item struct {
	Kind  ItemKind
	Flags uint8
	Start int
	Body  []byte
}

func (i Item) BodyStart() int {
	return i.Start + ItemHeaderSize
}

func (i Item) Length() int {
	return ItemHeaderSize + len(i.Body)
}

func ReadItem(b []byte, position int) (Item, error) {
	var item Item
	if position < 0 || position > len(b) || len(b)-position < ItemHeaderSize {
		return item, FormatError(ItemTruncated, "incomplete item header")
	}
	h := b[position:]
	size := le.Uint32(h[4:])
	if uint64(size) > uint64(len(h)-ItemHeaderSize) {
		return item, FormatError(ItemTruncated, "item exceeds parent boundary")
	}
	item = Item{
		Kind: ItemKind(h[0]), Flags: h[1], Start: position,
		Body: h[ItemHeaderSize : ItemHeaderSize+int(size)],
	}
	if item.Kind == 0 || h[1] & ^uint8(OptionalItem) != 0 || le.Uint16(h[2:]) != 0 {
		return item, FormatError(ItemHeaderInvalid, "invalid item type, flags or reserved data")
	}
	return item, nil
}

func AppendItem(dst []byte, kind ItemKind, flags uint8, body []byte) ([]byte, error) {
	if kind == 0 || flags & ^uint8(OptionalItem) != 0 {
		return dst, FormatError(ItemHeaderInvalid, "invalid item type or flags")
	}
	if len(body) > MaxRecord-ItemHeaderSize || len(dst) > MaxRecord-ItemHeaderSize-len(body) {
		return dst, FormatError(RecordLimit, "item exceeds maximum record size")
	}
	var b [ItemHeaderSize]byte
	b[0], b[1] = byte(kind), flags
	le.PutUint32(b[4:], uint32(len(body)))
	dst = append(dst, b[:]...)
	return append(dst, body...), nil
}

func validLabel(s string) bool {
	if len(s) == 0 || len(s) > MaxLabel || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

type Declaration struct {
	Device   uint64 `json:"device"`
	Channels uint16 `json:"channels"`
	Label    string `json:"label"`
}

func (d Declaration) Encode() ([]byte, error) {
	if d.Device == 0 || d.Channels == 0 || !validLabel(d.Label) {
		return nil, FormatError(DeclarationInvalid, "invalid device identity, channel count or label")
	}
	b := make([]byte, 12+len(d.Label))
	le.PutUint64(b, d.Device)
	le.PutUint16(b[8:], d.Channels)
	le.PutUint16(b[10:], uint16(len(d.Label)))
	copy(b[12:], d.Label)
	return b, nil
}

func ParseDeclaration(b []byte) (Declaration, error) {
	var d Declaration
	if len(b) < 12 || int(le.Uint16(b[10:])) != len(b)-12 {
		return d, FormatError(DeclarationInvalid, "invalid device declaration width")
	}
	d = Declaration{Device: le.Uint64(b), Channels: le.Uint16(b[8:]), Label: string(b[12:])}
	if d.Device == 0 || d.Channels == 0 || !validLabel(d.Label) {
		return d, FormatError(DeclarationInvalid, "invalid device identity, channel count or label")
	}
	return d, nil
}

type Anchor struct {
	ID          uint32 `json:"id"`
	Tick        int64  `json:"tick"`
	NS          int64  `json:"ns"`
	Numerator   uint32 `json:"numerator"`
	Denominator uint32 `json:"denominator"`
	Uncertainty uint32 `json:"uncertainty_ns,omitempty"`
}

func (a Anchor) Validate() error {
	if a.ID == 0 || a.Numerator == 0 || a.Denominator == 0 {
		return FormatError(ClockInvalid, "missing clock identity or nonpositive rate")
	}
	return nil
}

func (a Anchor) Encode() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 32)
	le.PutUint32(b, a.ID)
	le.PutUint64(b[4:], uint64(a.Tick))
	le.PutUint64(b[12:], uint64(a.NS))
	le.PutUint32(b[20:], a.Numerator)
	le.PutUint32(b[24:], a.Denominator)
	le.PutUint32(b[28:], a.Uncertainty)
	return b, nil
}

func ParseAnchor(b []byte) (Anchor, error) {
	var a Anchor
	if len(b) >= 4 {
		a.ID = le.Uint32(b)
	}
	if len(b) != 32 {
		return a, FormatError(ClockInvalid, "invalid clock item width")
	}
	a.Tick = int64(le.Uint64(b[4:]))
	a.NS = int64(le.Uint64(b[12:]))
	a.Numerator = le.Uint32(b[20:])
	a.Denominator = le.Uint32(b[24:])
	a.Uncertainty = le.Uint32(b[28:])
	return a, a.Validate()
}

// A batch records a counter's run of adjacent ticks as one item. The base
// anchor fixes the first member; each following member is reached by one
// recorded delta. A delta outside (0, max_step] leaves the member it reaches
// and every member derived after it unconfirmed, while members already
// reached stay independently attestable. A later batch with a fresh base
// starts a new run.
const (
	BatchHeaderBytes = 52
	BatchDeltaBytes  = 8
	MaxBatchDeltas   = 1<<20 - 1
	MaxBatchMembers  = MaxBatchDeltas + 1
)

type Batch struct {
	Anchor
	Channel uint16   `json:"channel"`
	Enc     Encoding `json:"encoding"`
	Quality uint8    `json:"quality"`
	MaxStep int64    `json:"max_step"`
	// Values holds one raw member value each; Deltas holds one step between
	// consecutive members, so len(Deltas) == len(Values)-1. Count is the
	// member count declared by the batch header, which a parsed prefix may
	// not yet cover.
	Values [][]byte `json:"-"`
	Deltas []int64  `json:"-"`
	Count  int      `json:"-"`
}

func (b Batch) Members() int {
	return len(b.Values)
}

// Declared reports the member count carried by the batch header, which is
// complete even when only a prefix has been parsed.
func (b Batch) Declared() int {
	return b.Count
}

func (b Batch) ValueBytes() int {
	if len(b.Values) == 0 {
		return 0
	}
	return len(b.Values[0])
}

func BatchPrefixBytes(index, valueBytes int) int {
	return ItemHeaderSize + BatchHeaderBytes + index*(valueBytes+BatchDeltaBytes) + valueBytes
}

// BatchMemberBytes reports the physical span each member occupies: its own
// value followed by the delta that reaches the next member (present for every
// member but the last).
func BatchMemberBytes(index, members, valueBytes int) int {
	size := valueBytes
	if index < members-1 {
		size += BatchDeltaBytes
	}
	return size
}

func BatchBodyBytes(valueBytes, members int) int {
	size := BatchHeaderBytes + members*valueBytes
	if members > 1 {
		size += (members - 1) * BatchDeltaBytes
	}
	return size
}

func (b Batch) DeltaValid(delta int64) bool {
	return delta > 0 && delta <= b.MaxStep
}

func (b Batch) Validate() error {
	if err := b.Anchor.Validate(); err != nil {
		return err
	}
	if b.Channel == 0 || !b.Enc.Valid() || b.Quality > 3 {
		return FormatError(BatchInvalid, "invalid batch channel, encoding or quality")
	}
	if b.MaxStep <= 0 {
		return FormatError(BatchInvalid, "batch step range must be positive")
	}
	if len(b.Values) == 0 || len(b.Values) > MaxBatchMembers {
		return FormatError(BatchInvalid, "batch member count outside supported range")
	}
	if BatchBodyBytes(len(b.Values[0]), len(b.Values)) > MaxRecord {
		return FormatError(BatchInvalid, "batch body exceeds the maximum record")
	}
	if len(b.Deltas) != len(b.Values)-1 {
		return FormatError(BatchInvalid, "batch delta count disagrees with member count")
	}
	width := len(b.Values[0])
	if width == 0 || width > MaxPayload {
		return FormatError(BatchInvalid, "invalid batch value width")
	}
	if b.Enc != Bytes && width != 8 {
		return FormatError(BatchInvalid, "numeric batch values must be eight bytes")
	}
	tick := b.Anchor.Tick
	for i, raw := range b.Values {
		if len(raw) != width {
			return FormatError(BatchInvalid, "batch value widths are inconsistent")
		}
		v := Value{Channel: b.Channel, Encoding: b.Enc, Quality: b.Quality, Clock: b.ID, Tick: tick, Raw: raw}
		if err := v.Validate(); err != nil {
			return err
		}
		if i < len(b.Deltas) {
			next, ok := AddInt64(tick, b.Deltas[i])
			if !ok {
				return FormatError(BatchInvalid, "batch tick run exceeds signed ticks")
			}
			tick = next
		}
	}
	return nil
}

func (b Batch) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	width := b.ValueBytes()
	buf := make([]byte, BatchBodyBytes(width, len(b.Values)))
	le.PutUint32(buf, b.ID)
	le.PutUint16(buf[4:], b.Channel)
	buf[6] = byte(b.Enc)
	buf[7] = b.Quality
	le.PutUint32(buf[8:], uint32(width))
	le.PutUint64(buf[12:], uint64(b.MaxStep))
	le.PutUint64(buf[20:], uint64(b.Tick))
	le.PutUint64(buf[28:], uint64(b.NS))
	le.PutUint32(buf[36:], b.Numerator)
	le.PutUint32(buf[40:], b.Denominator)
	le.PutUint32(buf[44:], b.Uncertainty)
	le.PutUint32(buf[48:], uint32(len(b.Values)))
	at := BatchHeaderBytes
	for i, raw := range b.Values {
		copy(buf[at:], raw)
		at += width
		if i < len(b.Deltas) {
			le.PutUint64(buf[at:], uint64(b.Deltas[i]))
			at += BatchDeltaBytes
		}
	}
	return buf, nil
}

func parseBatchHead(body []byte) (Batch, int, int, error) {
	var b Batch
	if len(body) < BatchHeaderBytes {
		return b, 0, 0, FormatError(BatchInvalid, "incomplete batch header")
	}
	b.ID = le.Uint32(body)
	b.Channel = le.Uint16(body[4:])
	b.Enc = Encoding(body[6])
	b.Quality = body[7]
	width := int(le.Uint32(body[8:]))
	b.MaxStep = int64(le.Uint64(body[12:]))
	b.Tick = int64(le.Uint64(body[20:]))
	b.NS = int64(le.Uint64(body[28:]))
	b.Numerator = le.Uint32(body[36:])
	b.Denominator = le.Uint32(body[40:])
	b.Uncertainty = le.Uint32(body[44:])
	members := int(le.Uint32(body[48:]))
	b.Count = members
	if err := b.Anchor.Validate(); err != nil {
		return b, 0, 0, err
	}
	if b.Channel == 0 || !b.Enc.Valid() || b.Quality > 3 || b.MaxStep <= 0 {
		return b, 0, 0, FormatError(BatchInvalid, "invalid batch channel, encoding, quality or step range")
	}
	if members == 0 || members > MaxBatchMembers {
		return b, 0, 0, FormatError(BatchInvalid, "batch member count outside supported range")
	}
	if width == 0 || width > MaxPayload || b.Enc != Bytes && width != 8 {
		return b, 0, 0, FormatError(BatchInvalid, "invalid batch value width")
	}
	return b, width, members, nil
}

// ParseBatchBase decodes just the fixed batch header, which carries the base
// anchor and the declared member count. Callers use it to prove a reading's
// base interval without reading the whole item.
func ParseBatchBase(body []byte) (Batch, error) {
	b, _, _, err := parseBatchHead(body)
	return b, err
}

// ParseBatch decodes a complete batch body. It keeps an out-of-range delta as
// recorded so the decoder can isolate which members remain independently
// attributable.
func ParseBatch(body []byte) (Batch, error) {
	b, width, members, err := parseBatchHead(body)
	if err != nil {
		return b, err
	}
	if BatchBodyBytes(width, members) != len(body) {
		return b, FormatError(BatchInvalid, "batch body width disagrees with its member count")
	}
	b.Values = make([][]byte, members)
	b.Deltas = make([]int64, 0, members-1)
	at := BatchHeaderBytes
	for i := 0; i < members; i++ {
		b.Values[i] = body[at : at+width]
		at += width
		if i < members-1 {
			b.Deltas = append(b.Deltas, int64(le.Uint64(body[at:])))
			at += BatchDeltaBytes
		}
	}
	return b, nil
}

// ParseBatchPrefix decodes a prefix that ends exactly on a member boundary.
// It returns the zero-based member index that the prefix reaches, so a reader
// can cite the exact per-member physical interval inside one item.
func ParseBatchPrefix(body []byte) (Batch, int, error) {
	b, width, members, err := parseBatchHead(body)
	if err != nil {
		return b, 0, err
	}
	stride := width + BatchDeltaBytes
	after := len(body) - BatchHeaderBytes
	if after < width || (after-width)%stride != 0 {
		return b, 0, FormatError(BatchInvalid, "batch prefix does not end on a member boundary")
	}
	index := (after - width) / stride
	if index >= members {
		return b, 0, FormatError(BatchInvalid, "batch prefix exceeds its declared member count")
	}
	b.Values = make([][]byte, 0, index+1)
	b.Deltas = make([]int64, 0, index)
	at := BatchHeaderBytes
	for i := 0; i <= index; i++ {
		b.Values = append(b.Values, body[at:at+width])
		at += width
		if i < index {
			b.Deltas = append(b.Deltas, int64(le.Uint64(body[at:])))
			at += BatchDeltaBytes
		}
	}
	return b, index, nil
}

type Encoding uint8

const (
	Signed Encoding = 1
	Float  Encoding = 2
	Bytes  Encoding = 3
)

func (e Encoding) Valid() bool {
	return e >= Signed && e <= Bytes
}

type Band struct {
	Channel  uint16   `json:"channel"`
	Encoding Encoding `json:"encoding"`
	Revision uint32   `json:"revision"`
	Unit     string   `json:"unit"`
}

func (b Band) Validate() error {
	if b.Channel == 0 || !b.Encoding.Valid() || b.Revision == 0 || !validLabel(b.Unit) {
		return FormatError(BandInvalid, "invalid sideband channel, encoding, revision or unit")
	}
	return nil
}

func (b Band) Encode() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	data := make([]byte, 8+len(b.Unit))
	le.PutUint16(data, b.Channel)
	data[2] = byte(b.Encoding)
	le.PutUint32(data[4:], b.Revision)
	copy(data[8:], b.Unit)
	return data, nil
}

func ParseBand(data []byte) (Band, error) {
	var b Band
	if len(data) >= 2 {
		b.Channel = le.Uint16(data)
	}
	if len(data) < 8 || len(data) > 8+MaxLabel || data[3] != 0 {
		return b, FormatError(BandInvalid, "invalid sideband width or reserved data")
	}
	b.Encoding = Encoding(data[2])
	b.Revision = le.Uint32(data[4:])
	b.Unit = string(data[8:])
	return b, b.Validate()
}

type Value struct {
	Channel  uint16
	Encoding Encoding
	Quality  uint8
	Clock    uint32
	Tick     int64
	Raw      []byte
}

func (v Value) Validate() error {
	if v.Channel == 0 || v.Clock == 0 || !v.Encoding.Valid() || v.Quality > 3 {
		return FormatError(SampleInvalid, "invalid sample channel, encoding, quality or clock")
	}
	if len(v.Raw) == 0 || len(v.Raw) > MaxPayload {
		return FormatError(SampleInvalid, "invalid sample payload width")
	}
	if v.Encoding == Bytes {
		return nil
	}
	if len(v.Raw) != 8 {
		return FormatError(SampleInvalid, "numeric sample width must be eight")
	}
	if v.Encoding == Float {
		number := math.Float64frombits(le.Uint64(v.Raw))
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return FormatError(SampleInvalid, "non-finite sample value")
		}
	}
	return nil
}

func (v Value) Encode() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, 16+len(v.Raw))
	le.PutUint16(b, v.Channel)
	b[2], b[3] = byte(v.Encoding), v.Quality
	le.PutUint32(b[4:], v.Clock)
	le.PutUint64(b[8:], uint64(v.Tick))
	copy(b[16:], v.Raw)
	return b, nil
}

func ParseValue(b []byte) (Value, error) {
	var v Value
	if len(b) < 16 {
		return v, FormatError(SampleInvalid, "incomplete sample prefix")
	}
	v.Channel = le.Uint16(b)
	v.Encoding = Encoding(b[2])
	v.Quality = b[3]
	v.Clock = le.Uint32(b[4:])
	v.Tick = int64(le.Uint64(b[8:]))
	v.Raw = b[16:]
	return v, v.Validate()
}

func EncodeSigned(x int64) []byte {
	data := make([]byte, 8)
	le.PutUint64(data, uint64(x))
	return data
}

func EncodeFloat(x float64) []byte {
	data := make([]byte, 8)
	le.PutUint64(data, math.Float64bits(x))
	return data
}

func (v Value) SignedValue() int64 {
	return int64(le.Uint64(v.Raw))
}

func (v Value) FloatValue() float64 {
	return math.Float64frombits(le.Uint64(v.Raw))
}

const GroupPrefix = 12

type GroupHeader struct {
	ID     uint32 `json:"id"`
	Origin int64  `json:"origin,omitempty"`
}

func (g GroupHeader) Encode(children []byte) ([]byte, error) {
	if g.ID == 0 || len(children) == 0 || len(children) > MaxRecord-GroupPrefix {
		return nil, FormatError(GroupInvalid, "invalid group identity or size")
	}
	b := make([]byte, GroupPrefix+len(children))
	le.PutUint32(b, g.ID)
	le.PutUint64(b[4:], uint64(g.Origin))
	copy(b[GroupPrefix:], children)
	return b, nil
}

func ParseGroup(b []byte) (GroupHeader, error) {
	if len(b) <= GroupPrefix || le.Uint32(b) == 0 {
		return GroupHeader{}, FormatError(GroupInvalid, "invalid group prefix or empty group")
	}
	return GroupHeader{ID: le.Uint32(b), Origin: int64(le.Uint64(b[4:]))}, nil
}

func MarkerText(b []byte) (string, error) {
	if len(b) <= MaxLabel && validLabel(string(b)) {
		return string(b), nil
	}
	return "", FormatError(MarkerInvalid, "invalid marker text")
}
