package wire

import (
	"math"
	"unicode"
	"unicode/utf8"
)

type ItemKind uint8

const (
	Declare    ItemKind = 1
	Clock      ItemKind = 2
	Sideband   ItemKind = 3
	Sample     ItemKind = 4
	Group      ItemKind = 5
	Marker     ItemKind = 6
	OutageNote ItemKind = 7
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

// OutagePrefix is the fixed width of an outage note before its optional text.
// The note is one bounded item, so its cost does not depend on how long the
// channel stayed silent or how many samples would have been taken.
const OutagePrefix = 20

// Outage records that a channel was not sampled over a normalized interval.
// The interval is half-open [FromNS, UntilNS). Times are normalized nanoseconds
// so the note stands as independent evidence, unaffected by later clock edits
// or missing samples.
type Outage struct {
	Channel uint16 `json:"channel"`
	FromNS  int64  `json:"from_ns"`
	UntilNS int64  `json:"until_ns"`
	Text    string `json:"text,omitempty"`
}

func (o Outage) Validate() error {
	if o.Channel == 0 {
		return FormatError(OutageInvalid, "outage note needs a channel")
	}
	if o.FromNS >= o.UntilNS {
		return FormatError(OutageInvalid, "outage interval must be nonempty and increasing")
	}
	if o.Text != "" && !validLabel(o.Text) {
		return FormatError(OutageInvalid, "invalid outage note text")
	}
	return nil
}

func (o Outage) Encode() ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	b := make([]byte, OutagePrefix+len(o.Text))
	le.PutUint16(b, o.Channel)
	le.PutUint64(b[4:], uint64(o.FromNS))
	le.PutUint64(b[12:], uint64(o.UntilNS))
	copy(b[OutagePrefix:], o.Text)
	return b, nil
}

func ParseOutage(b []byte) (Outage, error) {
	var o Outage
	if len(b) >= 2 {
		o.Channel = le.Uint16(b)
	}
	if len(b) < OutagePrefix || len(b) > OutagePrefix+MaxLabel || le.Uint16(b[2:]) != 0 {
		return o, FormatError(OutageInvalid, "invalid outage note width or reserved data")
	}
	o.FromNS = int64(le.Uint64(b[4:]))
	o.UntilNS = int64(le.Uint64(b[12:]))
	o.Text = string(b[OutagePrefix:])
	return o, o.Validate()
}
