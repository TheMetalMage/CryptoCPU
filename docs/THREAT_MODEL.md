# CryptoCPU Threat Model (Phase 0 draft)

Status: **draft for review.** Grounded in the design draft (`README.md`) and the Phase 0 code on `main` (`cryptocpu` and `cryptocpu-host` crates, merged in PR #2). Nothing here is a verification result.

Phase 0 exit criterion covered by this document: *"a written threat model that states exactly what a user-space prototype does and does not enforce."*

---

## 1. Scope

**In scope: the Phase 0 user-space prototype.**

- `cryptocpu`: a single-threaded Rust library that runs inside a host process. `#![forbid(unsafe_code)]`. It implements objects (page, node, process, space bank, meter, forwarder, sealer/unsealer, seal, journal, tombstone), kernel-protected keys in 16-slot nodes, weaken-only copy, sense downgrade, forwarders, space-bank quotas and reclamation, meters, one-shot resume keys, full-image generation checkpoints with an atomic commit rename, a framed append-only journal with intent records, and a key-graph walk (`reachable_from`, `holders_of`).
- `cryptocpu-host`: a demo binary that runs the scripted scenario in `scenario.rs`.
- The persistent store is a directory: `gen-N.bin` (full image), `gen-N.partial`, `COMMIT` (magic, generation, CRC-32 of the image), `COMMIT.partial`, `JOURNAL.log` (framed records).

**Not in Phase 0 (design only):** per-page copy-on-write, a machine-independent IR, Wasm guests, device/network/model gateways, hardware isolation, retained-checkpoint rollback (§4.5), an invocation log, distributed capabilities.

Later phases (seL4, CHERI) change the trusted base. This document does not cover them beyond listing them as out of scope (§8).

---

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| **Keys** `(OID, alloc, kind, sensory)` | Node slots, forwarder targets, seal inners | The only source of authority. Forgery or amplification breaks everything. |
| **Key graph / authority structure** | All nodes, forwarders, seals | Must be identical after recovery to what it was at the checkpoint (§4.4). |
| **Object contents** | Page bytes, journal entries | Integrity and confidentiality of agent memory and data. |
| **Allocation counts, OID counter** | Object headers, `next_oid` | Prevent stale keys from aliasing new objects. |
| **Space-bank quotas, meter allowances** | Bank/meter objects | Bound resource use by an untrusted subsystem. |
| **Revocation state** | `Forwarder.enabled`, tombstones | A cut-off agent must stay cut off, including across recovery. |
| **Committed checkpoint** | `COMMIT` + `gen-N.bin` | The recovery root. |
| **Journal** | `JOURNAL.log` | Must-commit records and intent records newer than the checkpoint. |
| **Sealer/unsealer brands** | Brand objects | The only sanctioned amplification path. |

---

## 3. Trusted base and trust boundaries

```
  [ guest program: host-registered Rust fn ]  --calls-->  [ Kernel API ]  --writes-->  [ Store files ]  -->  [ host OS / filesystem ]
         ^                                                    ^
         |  actor: Oid chosen by caller                       |  host chooses actor too
  [ host process (cryptocpu-host) ]  --------------------------+
```

**Trusted in Phase 0:**

- The `cryptocpu` crate itself (the capability and store logic), the Rust compiler and standard library.
- **The host process.** Every `Kernel` method takes an `actor: Oid`. Nothing stops the caller from passing another domain's OID. The crate docs and README say this explicitly: *"the host is trusted not to impersonate one."*
- **Guest programs are host-registered Rust functions** (`Program = fn(&mut Kernel, Oid, u64, &[u8]) -> Result<()>`). They receive `&mut Kernel`, the invoking start key's badge, and the message, and can call any public method with any `actor`. So in Phase 0 guest code is **not confined by the library**; it is trusted to be memory-safe and to act only as its own domain.
- The host OS, filesystem, and storage device for durability ordering (fsync, atomic rename).

**Boundary that Phase 0 actually tests:** the *key-checked API*. Given an honest `actor`, can that domain do anything its keys do not permit? That is what the invariant tests check. It is a test of the **design's rules**, not of isolation.

**Assumption A1.** A real confinement boundary (Wasm imports mapping to key invocation, Phase 1) is what would make guest code unable to name another `actor`. Until then, "agent" in this document means "a domain whose operations go through the key-checked API with its own `actor`".

---

## 4. Adversary models

| ID | Adversary | Capability in Phase 0 | Notes |
|---|---|---|---|
| **A-DOM** | Malicious or compromised domain (agent) acting through the key-checked API | Issues any kernel operation with its own `actor` and any slot indices, messages, and passed-key lists | Primary adversary for invariants I1–I8. |
| **A-DEP** | Confused deputy | A client invokes a service that holds more authority than the client, trying to get the service to use it on the client's behalf | Includes slot-deposit clobbering (T5). |
| **A-BUG** | Buggy domain or buggy library code | Wrong slot numbers, out-of-bounds offsets, double destroy, quota edge cases | Must produce `Error`, never a panic or corrupted authority. |
| **A-CRASH** | Crash / power loss | Stops the process at any write boundary in checkpoint or journal | Modeled by `FaultPoint` and by truncating/corrupting files after the fact. |
| **A-STORE** | Storage corruption or tampering | Bit flips, torn writes, replaced files in the store directory | Phase 0 uses CRC-32, which detects accidental corruption but is **not** tamper-proof. See §8. |
| **A-HOST** | Malicious host / host OS | Reads all memory, chooses `actor`, edits store files, replaces programs | **Trusted in Phase 0.** Out of scope as an adversary. |

---

## 5. Security invariants

I1–I5 are the kernel invariants from design §3.3. I6–I10 are added here because the design relies on them (§3.4, §4.2–4.4, §5.1) and Phase 0 code implements them.

| ID | Invariant | Source |
|---|---|---|
| **I1 No forgery** | Keys exist only in kernel-managed slots (node slots, forwarder target, seal inner). No API turns data or an OID into a key. | §3.3 (1) |
| **I2 Authority monotonicity** | A key derived by copy, weaken, fetch, or passing in a call never carries more rights than its source. Amplification only via a sealer/unsealer pair the holder legitimately has. | §3.3 (2), §3.5 |
| **I3 Only keys give access** | Every page, node, invocation, allocation, journal, and destroy operation is authorized by a key in the actor's slots (after forwarder resolution). No identity, path, or global name. | §3.3 (3) |
| **I4 Reachability enumerable** | `reachable_from` and `holders_of` compute the key graph, including forwarders (only if enabled) and seals (only if the matching unsealer is reachable). | §3.3 (4) |
| **I5 Stale keys fail** | Allocation counts are checked on key use; OIDs are never reused. | §3.3 (5) |
| **I6 Revocation is effective** | Disabling or destroying a forwarder makes every copy of that forwarder key fail (`Revoked` / `StaleKey`), on every operation path. Destroying a space bank makes every key to its allocations stale. | §3.4, §5.1 |
| **I7 Resource accounting** | Allocation never exceeds a bank's quota; destroying objects and banks refunds exactly what was charged; meters bound the calling domain's invocations. | §3.1, §9.2 |
| **I8 Crash consistency** | After a crash at any write boundary, recovery yields the newest fully committed checkpoint plus complete journal records after it, with an identical key graph. A partial or corrupt newest image never replaces an older good one. | §4.2, §4.4, §5.2 |
| **I9 Journal exactly-once replay** | Journal records newer than the checkpoint are replayed once, in order; a torn tail is dropped without losing earlier complete records. | §4.3 |
| **I10 Resume keys are one-shot** | A resume key cannot be copied, stored, sealed, forwarded, or passed, and replies at most once per call. | §3.2 |

---

## 6. Threats and mitigations

Status legend: **Mitigated** = code enforces it and an existing test shows it on at least one path. **Partial** = enforced on some paths or only by convention. **Gap** = observed not enforced in the current code (checked by a throwaway probe in a scratch copy, not in the repo).

### 6.1 Capability kernel (`kernel.rs`, `key.rs`)

| ID | Threat | Mitigation / status |
|---|---|---|
| T1 | Forge a key from an OID or bytes | `Key` is `pub(crate)`; public API takes slot indices only; `SlotView` is descriptive. **Mitigated** structurally (I1). |
| T2 | Strengthen a weakened key (`Sense` → `ReadOnly` → `RW`) | `DataRights::weaken_to` rejects rank increase; sense flag is sticky through `as_sensory` and forwarder resolution. **Mitigated** on copy; needs property test across all derivation paths (fetch, pass, seal/unseal). |
| T3 | Use a read-only node to obtain writable keys inside it | By design, only **sense** is transitive. A plain RO node key yields the stored keys at full strength. Not a bug, but a granting hazard: hand out **sense** node keys across trust boundaries. **Partial** (convention). |
| T4 | Use a revoked forwarder | `effective()` checks `enabled` and follows up to 32 hops, else `Revoked`. **Partial:** covered for page reads; must be checked on every op that resolves a forwarder (write, fetch, store, allocate, invoke, journal, seal/unseal, destroy). Probe: disabled forwarder-to-bank correctly refused `create_page` and `create_space_bank`. |
| T5 | **Confused deputy via slot deposit.** A client could plant keys in the callee's slots, including slot 0, and one invocation could occupy the resume slot or the inbox so later callers failed. | **Fixed.** Slot 0 is resume-only and is written only by `call`. If that call ends without a reply, the kernel removes the resume key when slot 0 still holds this call's key, and a nested call does not remove a different caller's resume. Passed keys land only in the callee's receive range (`recv_start`, `recv_len`), which defaults to length 0. More keys than `recv_len` is `Bounds`. An occupied slot in the range is `SlotOccupied`. After the program returns, the kernel clears only the slots this invocation delivered into (`recv_start` through `recv_start + passed`), and only when that slot still holds the key delivered at that index. A later slot that already holds an identical key is left alone. The callee keeps a delivered key by moving it out of its delivery slot during the call. **Residual risk:** a private key the callee itself stores inside the receive range still makes delivery return `SlotOccupied` until the callee moves it. A client cannot cause that by sending. Tests: `unanswered_call_does_not_block_the_next_caller`, `nested_call_does_not_drop_the_outer_resume_key`, `inbox_drops_a_key_the_service_does_not_move`, `service_keeps_a_received_key_it_moves`, `inbox_clear_leaves_an_identical_key_in_a_later_slot`. |
| T6 | Replay or reuse a resume key | Resume keys are `NotCopyable` for copy/store/seal/forward/pass; `move_key` is allowed (still one copy); nonce + `consumed` flag. **Mitigated** for copy paths; property test should include `move_key`. |
| T7 | Stale key aliases a new object | Tombstone bumps `alloc`; OIDs monotonic. **Mitigated** (I5). Note `slots_of` does not check the slot-node's allocation count; if a process's slot node is destroyed, operations return `WrongType{node}` instead of `StaleKey`. Probe confirmed. Error-code inconsistency, fail-closed. |
| T8 | Badge spoofing / client confusion | Start keys carry a badge, but the original `Program` type was `(kernel, me, message)` and **the callee never received the badge**. **Fixed.** `Program` is `fn(&mut Kernel, Oid, u64, &[u8]) -> Result<()>`, and the `u64` is the badge on the start key used for that `call` or `send`. Regression test `t8_invocation_delivers_start_key_badge`. |

### 6.2 Revocation

| ID | Threat | Mitigation / status |
|---|---|---|
| T9 | Holder of a raw key can't be revoked | Design: library policy, wrap by default (§5.1). **Partial**, not kernel-enforced. |
| T10 | Grantee disables the forwarder it was given (denial to sibling grantees) | Any holder of the forwarder key can call `disable_forwarder`. Per-client forwarders (composition, §3.4) limit blast radius. **Partial** (policy). |
| T11 | **Revocation undone by crash recovery.** | **Fixed for `disable_forwarder` and `destroy`.** Each call appends a CRC-framed record to `auth.log` and syncs it before changing memory. If the append fails, the call returns the error and memory is unchanged. The checkpoint image stores `auth_seq`, the last record it already reflects, and a successful commit drops log records at or below that sequence. Recovery replays records with a greater sequence. Replay is idempotent. A record whose object is not in the image and does not appear during replay is listed in `unresolved_authority` and is not dropped silently. A torn or zero-filled tail sets `auth_ignored_tail`. Mid-log corruption is `JournalCorrupt` unless `recover_lossy`, which sets `auth_dropped`. **Still checkpoint-only:** creating an object, copying a key, and every grant. Those appear after recovery only if a checkpoint committed them. A call that returns `Ok` is not later lost. A call that returns an error is not treated as acknowledged; if its bytes still reached the log, recovery applies that record rather than reusing its sequence. Tests: `c6_revocation_is_undone_by_recovery`, `disable_survives_recovery_and_leaves_direct_access`, `destroy_bank_survives_recovery`, `destroy_of_a_widely_copied_key_survives_recovery`, `authority_append_faults_do_not_acknowledge_a_lost_revocation`, `acknowledged_revocation_survives_recovery`. |

### 6.3 Space banks and meters

| ID | Threat | Mitigation / status |
|---|---|---|
| T12 | Exhaust storage | Child banks reserve `OBJECT_COST + quota` from parent; allocations debit cost. **Mitigated** for successful paths. |
| T13 | **Quota leak on failed create.** `create_page`/`create_node`/... mint (and debit) before validating `dest_slot`; `create_space_bank` debits before `set_slot`. | Probe: `create_page(root, bank, 99)` → `Bounds`, then a 0-quota sub-bank from that bank → `QuotaExhausted`. The 4096-byte page cost stayed debited with an orphan object. **Fixed.** Destination slot indices are validated before any debit. `create_process` and `create_sealer_pair` also require the full cost up front, so a failed create does not change `remaining`. Regression test `t13_invalid_dest_slot_does_not_charge_quota`. |
| T14 | Destroyed meter lets a process run unbounded | Probe: destroying an agent's meter makes its invocations fail with `StaleKey` (fail-closed). **Mitigated**, but surprising; document it. |
| T15 | Meter only counts invocations | `charge_meter` decrements once per `call`/`send` by the caller. It does not bound CPU within a guest function. Phase 0 limitation. |

### 6.4 Persistence: checkpoints (`store.rs`, image codec) and journal

Write boundaries in `Store::commit_image`: (1) write `gen-N.partial`, (2) fsync file, (3) rename to `gen-N.bin`, (4) fsync dir, (5) write `COMMIT.partial`, (6) fsync file, (7) rename to `COMMIT`, (8) fsync dir. Journal append: write, fsync file, fsync dir. `FaultPoint` covers `BeforeSnapshotRename`, `TruncateGeneration` (the generation file is left short of its full length), `BeforeCommitRename`, `AfterCommitRename` (the commit record is renamed and the directory is not yet synced), `RetentionFails` (retention errors after the commit directory sync), and the authority-log boundaries `BeforeAuthWrite`, `BeforeAuthFsync`, and `AfterAuthFsync`. **Assumption A2:** rename within one directory is atomic and a directory fsync makes the rename durable on the target filesystem.

| ID | Threat | Mitigation / status |
|---|---|---|
| T16 | Crash before commit rename | Old `COMMIT` still names old generation. Existing test `crash_before_commit_rename_keeps_the_previous_generation`. **Mitigated** for that boundary only. |
| T17 | Torn `gen-N.partial`, torn `COMMIT.partial`, torn journal tail | A journal frame that runs past EOF, or a zero-filled suffix, is a torn tail. Recovery applies the earlier records and sets `RecoveryReport.ignored_tail` to the skipped length. Image files still use a trailing CRC-32. |
| T18 | **Newest committed image corrupt → recovery fails instead of falling back** | **Fixed.** `read_committed` tries the generation named by `COMMIT`, then every `gen-N.bin` in descending N. The first image whose header, CRC, and decode all succeed is used. `RecoveryReport` names that generation and every newer file that was refused. If none succeed, `NoRecoverableCheckpoint` names each file and why. A successful commit keeps the newest 3 images and does not delete the generation `COMMIT` names; a failed commit deletes nothing. Generation numbers come from `next_generation`, which advances before the attempt, so a retry does not rewrite the file `COMMIT` already names. Voluntary rollback to a still-valid older generation is not implemented. Tests: `c3_corrupt_newest_image_has_no_fallback`, `truncated_newest_image_falls_back_to_a_complete_generation`, `corrupt_commit_still_finds_the_newest_valid_image`, `failed_commit_does_not_reuse_a_generation`, `retention_keeps_n_images_and_the_committed_generation`, `recovery_after_a_random_write_boundary_names_the_generation`. |
| T19 | **Journal object created after the last checkpoint** | **Fixed.** `journal_note`, `journal_intent`, and `journal_complete` return `NotYetDurable` until that journal object is in a committed checkpoint: create it, checkpoint, then append. Nothing is written on that error. A record that is already in an older log, and whose object is absent from the image recovery chose, is listed in `RecoveryReport.orphan_records` and is not applied. Each orphan record carries the sequence number, the journal object id, and `payload_len`. The payload bytes are not in the report and cannot be recovered from it. Test: `c10_journal_created_after_checkpoint_drops_records`. |
| T20 | **Corruption in the middle of the journal drops later valid records** | **Fixed.** Each frame starts with the marker `0xFF 0xFE`. The length, payload, and CRC are byte-stuffed (`0xFF` becomes `0xFF 0x00`), and the CRC covers the unstuffed length and payload, so a marker cannot occur inside a payload. `JOURNAL.log` starts with `JRN1`; any other prefix is `UnknownJournalFormat`. A frame that runs past EOF, or a tail of only zero bytes, is a torn tail: recovery succeeds and `ignored_tail` is the skipped length. A complete frame whose CRC fails is `JournalCorrupt`, including when it is the last frame. A bad frame followed by a later marker that starts a valid frame is the same error. `recover_lossy` keeps the valid prefix and sets `dropped_journal`. A report with both `dropped_journal == None` and `ignored_tail == 0` applied every byte. **Not covered:** CRC-32 is not tamper evidence (T22). A crash that zero-fills the unread tail of a frame whose length bytes were already written can look like a finished frame with a bad CRC, and then recovery returns `JournalCorrupt` instead of `ignored_tail`. Tests: `c9_mid_journal_corruption_drops_later_records`, `torn_tail_ignores_an_embedded_old_frame`, `flipped_last_frame_payload_is_corrupt`, `zero_filled_journal_tail_is_reported`, `torn_journal_frame_is_not_mid_log_corruption`. |
| T21 | Checkpoint during a call | `ensure_quiescent` refuses if any process has an open call (`Busy`). **Mitigated** (unit test). |
| T22 | Malicious edit of store files | CRC-32 is recomputable by an attacker; a forged image with a valid CRC loads, and could contain forged keys. Checksums detect accidental corruption. They are not tamper evidence. Host/storage is trusted in Phase 0. **Out of scope**, must be stated. |
| T23 | Checkpoint refused leaves stale `.partial` files | Retention runs only after `COMMIT` and its directory sync have succeeded. It deletes older generation files and stray `*.partial` files. If a delete or the retention directory sync fails, `checkpoint` still returns the new generation and `Store::take_retention_warning` holds the error. A failure of the directory sync that follows the `COMMIT` rename is still an error, and the next attempt uses a higher generation number. A failed commit does not delete files. |

### 6.5 Audit (`reachable_from`, `holders_of`)

| ID | Threat | Mitigation / status |
|---|---|---|
| T24 | Audit misses a path | Walk follows node slots, enabled forwarders, and seals whose unsealer is reachable; cycle-safe with visited sets. Unsealer reachability is a fixpoint loop. Needs property test vs. a brute-force reference (I4). |
| T25 | Audit over-reports through sense keys | The walk tracks objects, not rights, so a sense-only path counts as reachable. Conservative for "who can reach X"; document it. |

---

## 7. Summary of observed gaps (for decision)

1. **T5** Invocation deposit overwrites callee slots 0..n. Fixed (§6.1): the receive range is an inbox, and cleanup removes only the keys left in the slots this invocation delivered into. An identical key the callee already holds in a later range slot stays. An unanswered call does not leave its resume key behind. Residual risk is a private key the callee stores in a slot the next delivery needs.
2. **T8** Badge is not delivered to the callee.
3. **T13** Failed create with an invalid destination slot leaks bank quota.

T5, T8, T11, T13, T18, T19, and T20 are fixed in code (regression tests in §11). Creating authority is still durable only when a checkpoint commits it. CRC-32 (T22) detects accidental corruption and is not tamper evidence.

---

## 8. Out of scope for Phase 0

- Isolation from the host process or host OS; malicious host; guest Rust code calling the kernel as another `actor`.
- Hardware attacks, side channels, covert channels (§9.2 lists covert channels as an open question).
- Cryptographic integrity of the store (CRC-32 only), encryption at rest.
- Wasm / machine-interface validation (Phase 1).
- Gateways to the network, devices, or model APIs (Phase 1). External side effects and idempotency tokens are represented only as intent records.
- Distributed capabilities, retained-checkpoint rollback, selective rollback.
- Formal verification (Phase 2).

---

## 9. Invariant → test mapping

Details and sizing are in `PHASE0_TEST_PLAN.md`.

| Invariant | Property-based tests | Crash-injection tests | Existing example tests |
|---|---|---|---|
| I1 No forgery | P1 random op sequences: every key in any slot was produced by a kernel op (shadow model) | C4 recovered key graph equals model | none direct |
| I2 Monotonicity | P2 rights never increase along copy/weaken/fetch/pass/forwarder chains | C4 | `rights_only_shrink_and_sense_is_transitive` |
| I3 Only keys | P3 ops on empty/wrong-type/sensory slots always fail; actor with no key to X cannot reach X | — | demo scenario |
| I4 Enumerable | P4 `reachable_from` equals brute-force reference; disabled forwarders excluded | C4 | `forwarder_disable_removes_authority_but_not_the_stored_target` |
| I5 Stale keys | P5 after destroy, all keys minted before fail on every op; OIDs never reused | C5 destroyed stays destroyed after recovery | `destroyed_keys_go_stale_and_oids_are_not_reused` |
| I6 Revocation | P6 disable/destroy forwarder ⇒ every copy fails on every op path; bank destroy ⇒ children stale | C6 disable/destroy then crash keeps the revocation (T11) | `forwarder_disable_...`, `space_bank_destruction_reclaims_allocations` |
| I7 Accounting | P7 quota never negative/exceeded; allocate+destroy returns quota; failed ops don't leak (T13) | C7 quotas identical after recovery | `tiny_bank_cannot_allocate_a_page`, `meter_bounds_the_calling_domain` |
| I8 Crash consistency | P8 encode/decode roundtrip; random byte corruption of image ⇒ error, never panic | C1 every write boundary; C2 torn files at random offsets; C3 corrupt newest image falls back (T18) | `crash_before_commit_rename_...`, `snapshot_roundtrip_...` |
| I9 Journal replay | P9 random note/intent/done sequences: `open_intents` correct; replay once | C8 torn tail at every offset; C9 mid-log corruption is `JournalCorrupt` (T20); C10 a journal must be checkpointed before use (T19) | `torn_journal_tail_does_not_drop_the_previous_record` |
| I10 Resume one-shot | P10 random call/reply/move sequences: at most one successful reply per call | C11 recovery with no open call (checkpoint refused mid-call) | `resume_copy_cannot_reply_twice` |

---

## 10. Assumptions

- **A1** Guest confinement needs a boundary outside this library (Phase 1 Wasm). Phase 0 trusts guests and host.
- **A2** POSIX same-directory rename is atomic; `sync_all` on file and directory gives durability.
- **A3** Single-threaded execution; no concurrent writers to the store directory.
- **A4** "Every write boundary" means the boundaries listed in §6.4, not every byte, unless byte-offset tearing is added (test plan C2).

---

## 11. Known Phase 0 limits

T5, T8, T11, T13, T18, T19, and T20 are fixed in this tree. No Phase 0 limit is currently ignored. Creating objects and granting keys are still durable only at a checkpoint. CRC-32 remains a checksum, not tamper evidence (T22).

| ID | Limit | Ignored test |
|---|---|---|
| T5 | Fixed: the receive range is an inbox. Cleanup clears only the slots this invocation delivered into, and only when each still holds that delivered key, so an identical key in a later range slot is kept. An unanswered call does not leave its resume key in slot 0. Residual risk is a private key the callee stores in a slot the next delivery needs. | `unanswered_call_does_not_block_the_next_caller`, `nested_call_does_not_drop_the_outer_resume_key`, `inbox_drops_a_key_the_service_does_not_move`, `service_keeps_a_received_key_it_moves`, `inbox_clear_leaves_an_identical_key_in_a_later_slot` |
| T8 | Fixed: the start-key badge is an argument of `Program` | `t8_invocation_delivers_start_key_badge` (not ignored; regression) |
| T13 | Fixed: invalid destination slots are rejected before quota is charged | `t13_invalid_dest_slot_does_not_charge_quota` (not ignored; regression) |
| T11 | Fixed: `disable_forwarder` and `destroy` are durable once they return `Ok`, via `auth.log`. Creating authority is still durable only at a checkpoint. A torn authority tail is `auth_ignored_tail`. Mid-log damage is `JournalCorrupt` unless `recover_lossy`. | `c6_revocation_is_undone_by_recovery`, `disable_survives_recovery_and_leaves_direct_access`, `destroy_bank_survives_recovery`, `acknowledged_revocation_survives_recovery` |
| T18 | Fixed: recovery falls back to the newest older image whose header, CRC, and decode succeed, and reports every newer file it refused. A failed commit does not reuse a generation number or delete files. | `c3_corrupt_newest_image_has_no_fallback` (not ignored; regression) |
| T19 | Fixed: a journal append before that object is in a checkpoint returns `NotYetDurable`. An orphan record already in an older log is listed on the recovery report. | `c10_journal_created_after_checkpoint_drops_records` (not ignored; regression) |
| T20 | Fixed: stuffed frames make a later marker real evidence of corruption. A torn or zero-filled tail is reported as `ignored_tail`. A finished frame with a bad CRC, including the last frame, is `JournalCorrupt`. CRC-32 is still not tamper evidence, and a zero-filled partial frame can look like a bad CRC. | `c9_mid_journal_corruption_drops_later_records`, `torn_tail_ignores_an_embedded_old_frame`, `flipped_last_frame_payload_is_corrupt`, `zero_filled_journal_tail_is_reported` |

### T11 — Revocation is durable when the call returns

`disable_forwarder` and `destroy` append to `auth.log` and sync that record before they change memory. A call that returns `Ok` is still in force after recovery, including when the kernel is dropped without another checkpoint. A call that returns an error does not change memory. If that attempt still left a complete frame on disk, recovery applies it and does not reuse its sequence number. The checkpoint records `auth_seq` and then drops log records it already reflects.

What is durable immediately: those two operations, after `Ok`. What is only reported: a torn or zero-filled authority tail (`auth_ignored_tail`), and a record whose object is absent from the image (`unresolved_authority`). What is still not covered: CRC-32 is not tamper evidence (T22), and creating or copying authority is durable only when a later checkpoint commits. A zero-extended partial authority frame can look like a bad CRC, the same residual as T20.

### T18 — Fallback when a newer image does not verify

Recovery uses the generation named by `COMMIT` when that image's header, CRC, and decode succeed. Otherwise it tries older `gen-N.bin` files, newest first, and reports each newer file it refused. What remains: CRC-32 is not tamper evidence (T22), and there is no operator call that rolls back to an older image while the newest one still verifies.

### T19 — A journal has to be checkpointed before it is used

`journal_note`, `journal_intent`, and `journal_complete` return `NotYetDurable` when the journal object is not in a committed checkpoint. Create the journal, checkpoint, then append. A record already stored in an older log, whose object is missing from the image recovery loaded, is listed in `orphan_records` with its payload length and is not applied. The payload bytes are not kept on the report.

### T20 — Mid-journal corruption is an error

Frames are marker-prefixed and byte-stuffed, so a payload cannot contain a frame start. A torn tail or an all-zero suffix is not an error; `ignored_tail` records how many bytes were skipped. A complete frame with a bad CRC is `JournalCorrupt` even when nothing follows it. `recover_lossy` keeps the prefix and names that range. What recovery detects is an unfinished tail, a zero tail, a bad CRC, and a bad frame with a later valid marker. What it only reports, without failing `recover`, is `ignored_tail`. What it still does not cover: CRC-32 is not tamper evidence (T22), and a zero-extended partial frame whose length was already durable can be classified as a bad CRC instead of a torn tail.
