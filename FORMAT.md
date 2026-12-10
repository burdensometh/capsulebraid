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
| 2 | 1 | Record kind, 1 catalog, 2 control, 3 data, 4 outage |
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
| 7 outage note | Channel u16, two reserved zero bytes, from-ns i64, until-ns i64, then optional UTF-8 text |

A catalog is a single declaration and binds a device to the stream. A control record updates persistent clock bindings for that stream. A complete malformed control item with a known clock ID invalidates that clock. Data scopes can define local clocks. A clock lookup moves to the parent only when no local override applies, adding the child's parent origin during that move. Applied normalized time is anchor nanoseconds plus the tick delta multiplied by the numerator and divided by the denominator, truncating toward zero before adding the anchor. Group-local clocks and bands expire at the group boundary. Sidebands are required in the sample's own scope. Within that scope, replacement sideband revisions advance. Encodings are i64 (1), finite IEEE 754 binary64 (2), and opaque bytes (3). Sample quality ranges from 0 through 3.

## Outage note records

A record whose kind is 4 (outage) carries exactly one outage-note item and nothing else. The note is independent evidence that a channel was not sampled over a normalized half-open interval `[from-ns, until-ns)`. Its times are normalized nanoseconds, so the note stays valid no matter how many samples the channel would have produced or how long it stayed silent: one bounded item records the whole outage, and its stored size depends only on the optional text. The channel must not exceed the stream's declared channel count. A note needs neither a clock nor a sideband, so it is delivered even when the stream has no usable clock bindings.

Because the note has its own record, its fragment is named by its fragment header. If the note's payload fails its checksum, the reader reports a fragment checksum issue at the note's original block, stream, record and byte range with impact `outage_lost`, and the note is not counted as a confirmed outage. Samples and other channels in their own records are unaffected. A reader that discards an outage record for any reason (physical gap, truncation, sequence break) likewise classifies the loss as `outage_lost`.

Physical locations refer to one or more block payload intervals. Their per-part logical offsets use the containing record's coordinate system. Replaying a range requires decoding the earlier catalog and clock controls as well.
