# On-disk format versions

Phase 0 store files are versioned. There is **no migration** of older images,
journals, or authority logs: a mismatched version is rejected and recovery
fails closed.

## Current versions

| File | Version signal | Current value | Where it lives |
|---|---|---|---|
| Checkpoint image (`gen-N.bin`) | little-endian `u32` after magic `CCPU` | **4** | `IMAGE_VERSION` in `cryptocpu/src/kernel.rs` |
| Journal (`JOURNAL.log`) | 4-byte magic | **`JRN1`** | `JOURNAL_MAGIC` in `cryptocpu/src/ser.rs` |
| Authority log (`auth.log`) | 4-byte magic | **`AUT1`** | `AUTH_MAGIC` in `cryptocpu/src/ser.rs` |

Image version 4 stores `auth_seq` (the last authority-log record reflected in
the image). Process records include the receive range.

An image whose version is not exactly `IMAGE_VERSION` returns
`CheckpointCorrupt("bad version")`. A journal or authority log whose magic is
not the expected four bytes returns `UnknownJournalFormat` (a torn proper
prefix of the magic is treated as an ignored tail, not a format mismatch).

## Rule for future format changes

1. **Bump the version** (`IMAGE_VERSION`, or a new journal/auth magic such as
   `JRN2` / `AUT2`).
2. **Add a migration, or refuse loudly.** Phase 0 refuses older versions with
   no conversion. A later phase that keeps old stores must either decode them
   into the new shape or reject them with an explicit error — never silently
   reinterpret bytes.
3. **Add a test with a checked-in old-version fixture** that asserts the chosen
   policy (migrate successfully, or refuse with the expected error). Keep a
   current-version fixture so an accidental codec change without a bump fails
   CI (`current_image_v4_fixture_round_trips` and
   `cryptocpu/testdata/image-v4.bin`).
