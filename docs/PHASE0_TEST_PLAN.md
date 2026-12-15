# CryptoCPU Phase 0 Test Plan

Status: **met.** The Phase 0 exit criteria are met, and the owner signed off on 2026-12-14: property-based tests of invariants 1–5, crash-injection tests at every modelable write boundary with recovery to a consistent checkpoint, and the written threat model in `THREAT_MODEL.md`.

What remains, and is accepted: write boundaries are 21 of 24 covered (`PHASE0_WRITE_BOUNDARIES.md`). Rows 2 and 6 are fsync windows this process cannot model. Row 11 is a crash between the retention unlink loops; it can leave an extra file and does not change the committed checkpoint. Threats are 18 enforced, 3 partly enforced (T3, T10, T20), and 4 not enforced (T9, T15, T22, T25). Invariants are 6 enforced and 4 partly enforced (I3, I7, I8, I9). Open issue 3 is accepted: destroying a process's slot node makes later operations return `WrongType` rather than `StaleKey`, and those operations fail closed.

Invariant IDs I1–I10 and threat IDs T1–T25 refer to `THREAT_MODEL.md`. Sections 1–5 below are the original plan. The checklist in §6 is the outcome.

---

## 1. Current state

- Workspace: `cryptocpu` (library, no dependencies, `#![forbid(unsafe_code)]`) and `cryptocpu-host` (demo binary).
- `cargo build` and `cargo test` pass: 5 unit tests in `kernel.rs`/`ser.rs`, 11 integration tests in `cryptocpu/tests/invariants.rs`. All are example-based. **No property-based tests. No `proptest` dependency.**
- Crash injection: `FaultPoint::{BeforeSnapshotRename, BeforeCommitRename}` only. Tested: crash before commit rename; torn journal tail (3 garbage bytes appended).

---

## 2. Prerequisites (small code changes the tests need)

| # | Change | Why |
|---|---|---|
| R1 | Add `proptest` as a **dev-dependency** of `cryptocpu` | Property tests. Test-only, keeps the core dependency-free. |
| R2 | Add fault points for the remaining write boundaries: `AfterSnapshotWrite` (torn partial), `AfterSnapshotRename`, `AfterCommitWrite` (torn `COMMIT.partial`), `AfterCommitRename`; and journal append points `JournalMidWrite`, `AfterJournalWrite` (before fsync) | "At every write boundary" (§6.4 of the threat model lists 8 checkpoint boundaries + 3 journal boundaries). Alternative with no production change: simulate torn states by truncating/overwriting files after the call (C2). Prefer the alternative if we want zero changes to `store.rs`. |
| R3 | `#[cfg(test)]` or `pub(crate)` inspection helpers: list of all keys in all slots (for the shadow-model oracle), bank `remaining`, forwarder `enabled` | Lets properties check internal state without exposing keys publicly. Keep them crate-private via unit tests in `kernel.rs`, or add a `test-support` feature. |
| R4 | Decide T11 (revocation durability), T5 (deposit clobber), T13 (quota leak), T18 (fallback), T19/T20 (journal) | Tests for these will **fail today**. Write them as `#[ignore = "known gap Txx"]` or as expected-failure until decided, so the suite stays green but the gap is visible. |

---

## 3. Property-based tests (`proptest`)

Shared approach: generate a **random sequence of operations** (an `Op` enum mirroring the public API: create page/node/bank/meter/journal/forwarder/process/sealer pair, copy/move/clear, fetch/store, read/write page, seal/unseal, disable forwarder, destroy, call/send/reply, checkpoint/recover) over a small world (2–4 domains, slots 0..15, small quotas). Apply each op to the real `Kernel` and to a simple **shadow model** (plain maps of objects → keys, rights, enabled flags, quotas). Compare after every op. Errors are fine; panics are failures.

| ID | Property | Invariant | Touches |
|---|---|---|---|
| **P1** | Every key present in any slot/forwarder/seal after a random op sequence corresponds to a key the model says was minted or derived by a kernel op. No op creates a key from an OID or data. | I1 | `kernel.rs` ops, `key.rs` |
| **P2** | For every derivation (copy, weaken, fetch through node, deposit via call/send, forwarder resolution, unseal), the derived key's rights rank ≤ source's, and `sensory` never clears. Amplification happens only in `unseal` with the matching unsealer. | I2 | `key.rs::weaken/as_sensory`, `fetch_key`, `deposit`, `effective`, `unseal` |
| **P3** | Any op whose authorizing slot is empty, wrong type, sensory (for mutating ops), stale, or a disabled forwarder returns an error and leaves state unchanged (compare encoded image before/after). | I3 | all public ops |
| **P4** | `reachable_from(d)` equals a brute-force reference walk in the model (follow node slots; enabled forwarders; seals only if matching unsealer reachable). `holders_of(x)` equals the set of live containers holding a live key to `x`. | I4 | `walk_authority`, `holders_of` |
| **P5** | After `destroy` of an object (directly or via its bank), every key to it fails on every op with `StaleKey` (or documented error), and no later allocation returns its OID. | I5 | `destroy_oid`, `lookup`, `alloc_oid` |
| **P6** | After `disable_forwarder` (or destroying the forwarder object), every copy of that forwarder key, wherever stored (domain slots, nodes, nested forwarders), fails on **every** operation path: read, write, fetch, store, create, invoke, journal, seal, unseal, destroy. The forwarder's target stays usable to holders of a direct key. | I6 | `effective`, `disable_forwarder` |
| **P7** | Space-bank accounting: for every bank, `remaining + cost of live allocations + reserved child-bank quotas == initial quota` (model-checked). Failed operations do not change any bank's `remaining`. **Expected to fail today on invalid `dest_slot` (T13).** | I7 | `mint`, `debit`, `credit`, `destroy_oid`, `create_space_bank` |
| **P8** | `decode_image(encode_image(k)) == k` (objects, keys, counters, journal entries). Random single-byte flips or truncations of the image return `CheckpointCorrupt`, never panic. | I8 | `encode_image`, `decode_image`, `ser.rs` |
| **P9** | Random sequence of notes/intents/completions: `open_intents` = intents with no matching done; after checkpoint + more records + recover, journal contents equal the model; each record appears once. | I9 | `append_journal`, `replay_record`, `open_intents` |
| **P10** | Random call/send/reply/move sequences with nested calls: at most one successful `reply` per call; resume keys never duplicated by copy/store/seal/forward/pass; `move_key` preserves one-shot. | I10 | `begin_call`, `reply`, `move_key`, `deposit` |

Suggested proptest config: `ProptestConfig { cases: 256, .. }` for CI speed; sequences of up to ~60 ops. Use `prop_oneof!` over the `Op` enum with small index ranges (slots 0..6, 2–3 domains) to keep shrinking readable.

---

## 4. Crash-injection recovery tests

Oracle for all crash tests: a **model of durable state**. Record the state at the last successful `checkpoint` (encoded image bytes) and the list of journal records appended and synced since. After the simulated crash and `Kernel::recover`, the recovered kernel must equal: last committed checkpoint + complete journal records after it. Compare via re-encoding (`encode_image`) and via key-graph checks (`reachable_from` for every domain, bank quotas, forwarder enabled flags).

| ID | Test | Invariant | How |
|---|---|---|---|
| **C1** | Crash at each checkpoint write boundary | I8 | Loop over all fault points (R2). For each: checkpoint gen N, mutate, start gen N+1, inject, recover. Expect gen N if crash before `COMMIT` rename; gen N+1 if after. |
| **C2** | Torn writes at random byte offsets (no production change needed) | I8 | After a crash point, truncate `gen-N.partial`, `gen-N.bin`, `COMMIT.partial`, or `COMMIT` to a random length, or flip random bytes. Recover must return the previous good checkpoint or a clean `CheckpointCorrupt`, never a mixed state or panic. |
| **C3** | Newest committed image corrupt | I8 / T18 | Corrupt `gen-N.bin` that `COMMIT` names, keep `gen-(N-1).bin`. **Expected today: recovery error, no fallback.** Decide whether to implement fallback. |
| **C4** | Key graph identical after recovery | I1, I2, I4, I8 | Random op sequence, checkpoint, more ops, crash at random boundary, recover. Compare `reachable_from` for all domains and all slot labels against the checkpoint model. |
| **C5** | Destroyed objects stay destroyed | I5 | Destroy after checkpoint vs before checkpoint. Before: stays destroyed. After: **resurrected** by recovery (expected, same root cause as T11). Record as documented behavior. |
| **C6** | Revocation then crash | I6 / T11 | Checkpoint, `disable_forwarder`, crash, recover. **Expected today: forwarder enabled again** (probe confirmed). Keep as known-gap test until journaled revocation is decided. |
| **C7** | Quotas and meters after recovery | I7 | Compare bank `remaining` and meter `remaining` to checkpoint model. |
| **C8** | Torn journal tail at every offset | I9 | Append several records, then truncate `JOURNAL.log` at every byte offset within the last frame. Recover must contain all earlier complete records and none of the torn one. |
| **C9** | Corruption in the middle of the journal | I9 / T20 | Flip a byte in a non-final frame. **Expected today: later valid records silently dropped.** Desired: explicit error or reported truncation. |
| **C10** | Journal object created after last checkpoint | I9 / T19 | Checkpoint, create journal, append note/intent, crash, recover. **Expected today: record dropped.** |
| **C11** | Intent/completion pairs across checkpoint | I9 | Intent before checkpoint, completion after (and reverse). `open_intents` after recovery matches model. |
| **C12** | Checkpoint during open call | I8 | Already covered by unit test `checkpoint_is_refused_mid_call`; add to crash suite as a guard. |

Crash simulation is in-process (fault points + file truncation). It does **not** test real power loss, disk write reordering, or filesystem bugs (assumption A2).

---

## 5. One-run scope (tonight)

Minimum set that satisfies the two exit criteria honestly:

1. R1: add `proptest` dev-dependency.
2. Op generator + shadow model (the bulk of the work).
3. P1–P6, P8, P9, P10. P7 written with the T13 case marked known-gap.
4. C1 (existing two fault points + file-truncation simulation for the rest), C2, C4, C8.
5. C3, C6, C9, C10 as `#[ignore]` known-gap tests pointing at T18, T11, T20, T19.

Stretch: R2 explicit fault points, C5, C7, C11.

Deliverable: one PR with tests only (plus the dev-dependency), no behavior changes, unless a gap fix is approved separately.

---

## 6. Exit checklist for the test criteria

- [x] Property tests exist for invariants 1–5 (P1–P5), run in `cargo test`.
- [x] Crash-injection tests cover every modelable write boundary. 21 of 24 are covered. Rows 2 and 6 are fsync windows this process cannot model. Row 11 is the crash between the retention unlink loops; it can leave an extra file and does not change the committed checkpoint.
- [x] Recovery oracle checks key-graph equality, not just page bytes (C4).
- [x] Known gaps are listed in `THREAT_MODEL.md` and in the status above. They are accepted limits, not ignored tests. Open issue 3 fails closed and has no dedicated test.
- [x] No `unsafe` added; core crate still has no runtime dependencies.
