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

The byte fields are magic CBLK (offset 0), block sequence (4), payload bytes (8), fragment count (12), payload CRC (16), an eight-byte reserved region (20), and header CRC over bytes 0–27 (28). The declared payload follows immediately. The next block follows its predecessor's actual payload. A block CRC failure triggers per-fragment verification. A corrupt or impossible block header triggers bounded scanning for the next complete credible block. Sequence gaps and unowned byte gaps invalidate open records and trusted roots.

The reserved region is zero in ordinary volumes. A mirror-enabled capture marks a block as one copy of an explicit mirror pair with the following descriptor at offsets 20–27: bytes 20–23 hold the marker `MRR1` (`0x4d 0x52 0x52 0x31`), byte 24 is the copy index (0 for the first written copy, 1 for the second), byte 25 is reserved zero, and bytes 26–27 are reserved zero. Both copies of one logical block carry the same block sequence number, the same declared payload length and fragment count, and the same payload CRC; their payload bytes are identical when the capture is written. The block header CRC covers the descriptor. A header whose reserved bytes are neither the mirror marker nor all zero is invalid.

## Mirror blocks

A capture requested with the manifest `mirror` field (or the `pack -mirror` flag) writes every logical block twice, back to back, as the marked pair described above. Mirror reconciliation is local to a pair and never changes the sequence stream seen by later blocks:

- A marked copy whose block payload CRC fails is damaged; the block checksum issue names its payload range and the copy is not used when its mate is trusted.
- When exactly one copy passes its block checksum, that unique trusted copy supplies the block's fragments, whether it is the first or the second physical copy. The delivered locations point into the copy actually used.
- When both copies pass their block checksum and their payloads are byte-identical, the pair is delivered once, from the first arriving copy.
- When both copies pass their block checksum but their payloads differ, the pair is a mirror conflict: one `mirror_conflict` issue is emitted with impact `record`, anchoring the first copy's physical range and carrying both physical ranges in `mirror.copies` and `location.parts`. Neither copy's fragments are delivered, so records that depend on that block are rejected (a cross-block record loses a fragment and is reported incomplete; a record contained in the block is absent). Blocks after the pair keep their sequence and remain readable.
- Marking is required for mirror treatment. An unmarked block that repeats a sequence number (for example a duplicate appended to an old volume) follows the legacy repeat rule: a `block_sequence` issue, the whole duplicate skipped as a gap, and no deduplication or conflict reporting.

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

A catalog is a single declaration and binds a device to the stream. A control record updates persistent clock bindings for that stream. A complete malformed control item with a known clock ID invalidates that clock. Data scopes can define local clocks. A clock lookup moves to the parent only when no local override applies, adding the child's parent origin during that move. Applied normalized time is anchor nanoseconds plus the tick delta multiplied by the numerator and divided by the denominator, truncating toward zero before adding the anchor. Group-local clocks and bands expire at the group boundary. Sidebands are required in the sample's own scope. Within that scope, replacement sideband revisions advance. Encodings are i64 (1), finite IEEE 754 binary64 (2), and opaque bytes (3). Sample quality ranges from 0 through 3.

Physical locations refer to one or more block payload intervals. Their per-part logical offsets use the containing record's coordinate system. Replaying a range requires decoding the earlier catalog and clock controls as well.
