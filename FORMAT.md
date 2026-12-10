# Container v1

Lengths are byte counts and intervals are half-open. Multibyte integers use little endian. Signed integers use two's complement. CRC fields use CRC-32C (Castagnoli). Block sequence numbers start at one. Stream identifiers and record identifiers are nonzero, and record IDs increase within each stream. Fragment ordinals and record-relative offsets start at zero.

## File header (48 bytes)

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 8 | CAPBRAID |
| 8 | 2 | Version |
| 10 | 2 | Header bytes |
| 12 | 4 | Physical payload capacity, 64 bytes through 4 MiB |
| 16 | 16 | Nonzero source ID |
| 32 | 8 | Creation time in signed epoch nanoseconds |
| 40 | 4 | CRC of bytes 0–39 |
| 44 | 4 | Reserved zero |

## Block header (32 bytes)

The byte fields are magic CBLK (offset 0), block sequence (4), payload bytes (8), fragment count (12), payload CRC (16), eight reserved zero bytes (20), and header CRC over bytes 0–27 (28). The declared payload follows immediately. The next block follows its predecessor's actual payload. A block CRC failure triggers per-fragment verification. A corrupt or impossible block header triggers bounded scanning for the next complete credible block. Sequence gaps and unowned byte gaps invalidate open records and trusted roots.

## Fragment header (40 bytes)

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 2 | Magic 0xb4c1 |
| 2 | 1 | Record kind, 1 catalog, 2 control, 3 data |
| 3 | 1 | Flags, bit 0 first, bit 1 last |
| 4 | 4 | Stream |
| 8 | 8 | Record |
| 16 | 4 | Fragment ordinal |
| 20 | 4 | Total logical record bytes |
| 24 | 4 | Logical offset |
| 28 | 4 | Fragment payload bytes |
| 32 | 4 | Fragment payload CRC |
| 36 | 4 | Fragment header CRC over bytes 0–35 |

A fragment stays inside one physical block. The trusted payload starts 40 bytes after the fragment header. A fragment with a valid header and failed payload CRC discards the named logical record. If it names a control record, that stream also loses its old root clock mappings until trusted anchors arrive. A fragment whose header cannot be trusted leaves the rest of the block unowned. The decoder preserves previously completed records.

## Logical items

A logical record is a bounded sequence of items. The eight-byte item prefix carries type at 0, flags at 1, two reserved zero bytes at 2, and unsigned body length at 4. The optional flag is bit 0. Unknown optional items are skipped only inside the verified parent boundary.

| Type | Body |
| --- | --- |
| 1 declaration | Device u64, channel count u16, label bytes u16, then UTF-8 label |
| 2 clock | ID u32, reference tick i64, reference ns i64, numerator u32, denominator u32, uncertainty ns u32 |
| 3 sideband | Channel u16, encoding u8, reserved zero u8, revision u32, then UTF-8 unit |
| 4 sample | Channel u16, encoding u8, quality u8, clock ID u32, tick i64, then value |
| 5 group | Group ID u32, origin in parent ticks i64, then child items |
| 6 marker | UTF-8 text |
| 7 batch | Clock ID u32, channel u16, encoding u8, quality u8, value bytes u32, max step i64, base tick i64, base ns i64, numerator u32, denominator u32, uncertainty ns u32, member count u32, then per member a value followed by the i64 delta to the next member when one follows |

A batch is a rebasable run of adjacent-tick samples under one clock identity. The fixed header is 52 bytes: clock ID, channel, encoding, quality, value width, maximum step, base tick, base nanoseconds, numerator, denominator, uncertainty, and member count, followed by `member count` values of the declared width and `member count - 1` signed deltas. The first value sits at the base tick. Each following member's tick is the previous tick plus its delta. Each member resolves its own normalized time against the base anchor by the same rule as a single sample, so a confirmed member is exactly as accurate as a single-point reading.

A delta that is not positive or exceeds the declared maximum step leaves the member it reaches and every later member of that batch unconfirmed: those members are not delivered as readings, and an issue of code `batch_step` marks their exact value interval. Members reached before the bad delta stay confirmed and independently verifiable. A later batch carries a fresh base, so a reliable start resumes immediately without inheriting the earlier run. A batch needs no control-record clock binding; its base anchor is self-contained.

A catalog is a single declaration and binds a device to the stream. A control record updates persistent clock bindings for that stream. A complete malformed control item with a known clock ID invalidates that clock. Data scopes can define local clocks. A clock lookup moves to the parent only when no local override applies, adding the child's parent origin during that move. Applied normalized time is anchor nanoseconds plus the tick delta multiplied by the numerator and divided by the denominator, truncating toward zero before adding the anchor. Group-local clocks and bands expire at the group boundary. Sidebands are required in the sample's own scope. Within that scope, replacement sideband revisions advance. Encodings are i64 (1), finite IEEE 754 binary64 (2), and opaque bytes (3). Sample quality ranges from 0 through 3.

Physical locations refer to one or more block payload intervals. Their per-part logical offsets use the containing record's coordinate system. Replaying a range requires decoding the earlier catalog and clock controls as well.
