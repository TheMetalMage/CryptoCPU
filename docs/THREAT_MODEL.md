# CryptoCPU Threat Model (Phase 0)

Status: **signed off by the owner on 2026-12-14.** Grounded in the design draft (`README.md`) and the Phase 0 code in this tree (`cryptocpu` and `cryptocpu-host`). This is a review document. It is not a formal verification.

The Phase 0 exit criteria are met: property-based tests of invariants 1–5, crash-injection tests at every modelable write boundary, and this threat model. The owner reviewed them and signed off on 2026-12-14.

What remains, and is accepted: write boundaries are 21 of 24 covered ([`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md)). Rows 2 and 6 are fsync windows this process cannot model. Row 11 is a crash between the retention unlink loops; it can leave an extra file and does not change the committed checkpoint. Threats are 18 enforced, 3 partly enforced (T3, T10, T20), and 4 not enforced (T9, T15, T22, T25). Invariants are 6 enforced and 4 partly enforced (I3, I7, I8, I9). Open issue 3 is accepted: destroying a process's slot node makes later operations return `WrongType` rather than `StaleKey`, and those operations fail closed.

Phase 0 exit criterion covered by this document: *"a written threat model that states exactly what a user-space prototype does and does not enforce."*

Status words used below:

- **Enforced** — the Phase 0 library stops this. A test name or a code path shows it.
- **Partly enforced** — stopped on some paths, or only by a convention the library does not require.
- **Not enforced** — the prototype does not stop this.

---

## 1. Scope

**In scope: the Phase 0 user-space prototype.**

- `cryptocpu`: a single-threaded Rust library that runs inside a host process. `#![forbid(unsafe_code)]`. It implements objects (page, node, process, space bank, meter, forwarder, sealer/unsealer, seal, journal, tombstone), kernel-protected keys in 16-slot nodes, weaken-only copy, sense downgrade, forwarders, space-bank quotas and reclamation, meters that count invocations, one-shot resume keys, full-image generation checkpoints with an atomic commit rename, a framed append-only journal with intent records, a framed authority log for `disable_forwarder` and `destroy`, and a key-graph walk (`reachable_from`, `holders_of`).
- `cryptocpu-host`: a demo binary that runs the scripted scenario in `scenario.rs`. It adds no extra enforcement.
- The persistent store is a directory: `gen-N.bin` (full image), `gen-N.partial`, `COMMIT` (magic, generation, CRC-32 of the image), `COMMIT.partial`, `JOURNAL.log` (framed records, magic `JRN1`), `auth.log` (framed authority records, magic `AUT1`). On-disk version numbers and the no-migration rule are in [`FORMAT.md`](FORMAT.md).

**Not in Phase 0 (design only):** per-page copy-on-write, a machine-independent IR, Wasm guests, device/network/model gateways, hardware isolation, retained-checkpoint rollback (§4.5), an invocation log, distributed capabilities.

Later phases (seL4, CHERI) change the trusted base. This document does not cover them beyond listing them as out of scope (§8).

Durable write boundaries are audited in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). This document cites that audit. It does not restate the 24 rows.

---

## 2. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| **Keys** `(OID, alloc, kind, sensory)` | Node slots, forwarder targets, seal inners | The only source of authority. Forgery or amplification breaks everything. |
| **Key graph / authority structure** | All nodes, forwarders, seals | Must match the checkpoint plus every complete journal and authority record recovery applies. |
| **Object contents** | Page bytes, journal entries | Integrity and confidentiality of agent memory and data. |
| **Allocation counts, OID counter** | Object headers, `next_oid` | Prevent stale keys from aliasing new objects. |
| **Space-bank quotas, meter allowances** | Bank/meter objects | Bound resource use by an untrusted subsystem. |
| **Revocation state** | `Forwarder.enabled`, tombstones, `auth.log` | A cut-off agent must stay cut off, including across recovery. |
| **Committed checkpoint** | `COMMIT` + `gen-N.bin` | The recovery root. Image version 4 stores `auth_seq`. |
| **Journal** | `JOURNAL.log` | Must-commit records and intent records newer than the checkpoint. |
| **Authority log** | `auth.log` | `disable_forwarder` and `destroy` records newer than `auth_seq`. |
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
- **The host process.** Every `Kernel` method takes an `actor: Oid`. Nothing stops the caller from passing another domain's OID. The crate docs say this: the host is trusted not to impersonate one.
- **Guest programs are host-registered Rust functions** (`Program = fn(&mut Kernel, Oid, u64, &[u8]) -> Result<()>`). They receive `&mut Kernel`, the invoking start key's badge, and the message, and can call any public method with any `actor`. In Phase 0 guest code is not confined by the library. It is trusted to be memory-safe and to act only as its own domain.
- The host OS, filesystem, and storage device for durability ordering (`fsync`, atomic rename). A program id is stored in the image. The function pointer is not. After recovery the host registers programs again.

**Boundary that Phase 0 actually tests:** the key-checked API. Given an honest `actor`, can that domain do anything its keys do not permit? The invariant tests check that. They test the design's rules. They do not test isolation from the host.

**Assumption A1.** A real confinement boundary (Wasm imports mapping to key invocation, Phase 1) is what would make guest code unable to name another `actor`. Until then, "agent" in this document means a domain whose operations go through the key-checked API with its own `actor`.

---

## 4. Adversary models

| ID | Adversary | Capability in Phase 0 | Notes |
|---|---|---|---|
| **A-DOM** | Malicious or compromised domain (agent) acting through the key-checked API | Issues any kernel operation with its own `actor` and any slot indices, messages, and passed-key lists | Primary adversary for invariants I1–I8. |
| **A-DEP** | Confused deputy | A client invokes a service that holds more authority than the client, trying to get the service to use it on the client's behalf | Includes slot-deposit clobbering (T5). |
| **A-BUG** | Buggy domain or buggy library code | Wrong slot numbers, out-of-bounds offsets, double destroy, quota edge cases | Must produce `Error`, never a panic or corrupted authority. |
| **A-CRASH** | Crash / power loss | Stops the process at a write boundary in the checkpoint, journal, authority log, or retention | Modeled by `FaultPoint` and by truncating or corrupting files after the fact. The in-process fault model cannot drop bytes that `write_all` already made visible. See [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). |
| **A-STORE** | Storage corruption or tampering | Bit flips, torn writes, replaced files in the store directory | Phase 0 uses CRC-32. That detects accidental corruption. It is not tamper-proof (T22). |
| **A-HOST** | Malicious host / host OS | Reads all memory, chooses `actor`, edits store files, replaces programs | **Trusted in Phase 0.** Out of scope as an adversary. |

---

## 5. Security invariants

I1–I5 are the kernel invariants from design §3.3. I6–I10 are added here because the design relies on them (§3.4, §4.2–4.4, §5.1) and Phase 0 code implements them.

| ID | Invariant | Phase 0 | Evidence |
|---|---|---|---|
| **I1 No forgery** | Keys exist only in kernel-managed slots (node slots, forwarder target, seal inner). No API turns data or an OID into a key. | **Enforced** | `Key` is `pub(crate)`. Public API takes slot indices. `SlotView` is descriptive. `p1_minted_keys_match_reference_model`. |
| **I2 Authority monotonicity** | A key derived by copy, weaken, fetch, or passing in a call never carries more rights than its source. Amplification only via a sealer/unsealer pair the holder legitimately has. | **Enforced** | `DataRights::weaken_to`, `Key::as_sensory`, `unseal`. `p2_derived_rights_never_increase`. A plain read-only node key still yields stored keys at full strength (T3). That does not raise the stored key's own rights. |
| **I3 Only keys give access** | Every page, node, invocation, allocation, journal, and destroy operation is authorized by a key in the named actor's slots (after forwarder resolution). | **Partly enforced** | For the `actor` the caller passes, `slot_key` and `effective` check a key. `p3_unauthorized_ops_leave_state_unchanged`, `p3_bad_authority_does_not_change_the_image`. The library does not check that the caller is that actor (§3, A1). |
| **I4 Reachability enumerable** | `reachable_from` and `holders_of` compute the key graph, including forwarders (only if enabled) and seals (only if the matching unsealer is reachable). | **Enforced** | `walk_authority`, `holders_of`. `p4_reachable_and_holders_match_reference_walk`. The walk follows objects, not rights (T25). |
| **I5 Stale keys fail** | Allocation counts are checked on key use; OIDs are never reused. | **Enforced** | `lookup` compares `alloc`. `alloc_oid` increments `next_oid`. `p5_destroyed_keys_stay_stale_and_oids_are_not_reused`, `destroyed_keys_go_stale_and_oids_are_not_reused`. Destroying the slot node itself reports `WrongType` rather than `StaleKey` (open issue 3). The operation still fails. |
| **I6 Revocation is effective** | Disabling or destroying a forwarder makes every copy of that forwarder key fail (`Revoked` / `StaleKey`), on every operation path that resolves it. Destroying a space bank makes every key to its allocations stale. Both survive recovery once the call has returned `Ok`. | **Enforced** | `effective` follows at most 32 hops and rejects a disabled forwarder. `p6_disabled_forwarder_fails_on_every_path`. Durability: `auth.log` replay, `c6_revocation_is_undone_by_recovery`, `destroy_bank_survives_recovery`. `disable_forwarder` and `destroy` do not follow a forwarder; they act on the key in the slot. |
| **I7 Resource accounting** | Allocation never exceeds a bank's quota; destroying objects and banks refunds what was charged; meters bound the calling domain's invocations. | **Partly enforced** | Quota: `tiny_bank_cannot_allocate_a_page`, `t13_invalid_dest_slot_does_not_charge_quota`, `space_bank_destruction_reclaims_allocations`. A `call` or `send` spends a meter unit only after the start key resolves (`authority_rejection_does_not_spend_the_meter`). An authorized attempt still costs one unit when delivery or the program fails (`authorized_call_that_fails_later_spends_the_meter`, `meter_bounds_the_calling_domain`). Meters do not bound CPU inside the guest function (T15). There is no P7 property test in the tree. |
| **I8 Crash consistency** | After a crash, recovery yields the newest fully committed checkpoint, plus complete journal records and complete authority records after it. A partial or corrupt newest image does not replace an older good one. | **Partly enforced** | Fallback: `c3_corrupt_newest_image_has_no_fallback`, `truncated_newest_image_falls_back_to_a_complete_generation`, `c4_recovered_key_graph_matches_checkpoint`. A torn `JRN1` header is an ignored tail (`torn_journal_header_recovers_the_checkpoint`), same as a torn `AUT1` header. Write boundaries: 21 of 24 rows in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md) are covered. Rows 2, 6, and 11 are known gaps (§6.4). A zero-extended partial frame can be reported as `JournalCorrupt` (T20). CRC-32 is not tamper evidence (T22). |
| **I9 Journal exactly-once replay** | Journal records newer than the checkpoint are replayed once, in order. A torn tail is dropped and earlier complete records stay. | **Partly enforced** | `p9_journal_replay_matches_reference`, `c8_torn_journal_tail_keeps_earlier_records`, `c9_mid_journal_corruption_drops_later_records`. A journal object must already be in a checkpoint (`NotYetDurable`, T19). The zero-fill residual in T20 classifies one torn shape as corruption. |
| **I10 Resume keys are one-shot** | A resume key cannot be copied, stored, sealed, forwarded, or passed, and replies at most once per call. | **Enforced** | `copy_key`, `store_key`, `seal`, `create_forwarder`, `collect_pass`, and `fetch_key` return `NotCopyable`. A sense node key does not fetch a resume either. `move_key` keeps a single copy. `reply` sets `consumed`. `fetch_key_does_not_copy_a_resume_key`, `p10_resume_keys_are_one_shot` (including a fetch), `resume_copy_cannot_reply_twice`. |

---

## 6. Threats and mitigations

### 6.1 Capability kernel (`kernel.rs`, `key.rs`)

| ID | Threat | Phase 0 |
|---|---|---|
| T1 | Forge a key from an OID or bytes | **Enforced.** `Key` is `pub(crate)`. Public methods take slot indices. `SlotView` cannot be turned back into a key. `p1_minted_keys_match_reference_model`. |
| T2 | Strengthen a weakened key (`Sense` → `ReadOnly` → `ReadWrite`) | **Enforced.** `DataRights::weaken_to` rejects a rank increase. The sense flag sticks through `as_sensory` and through `effective`. `p2_derived_rights_never_increase` asserts rank and the sensory bit on copy, fetch, and deposit. `rights_only_shrink_and_sense_is_transitive`. Unseal is the amplification path and returns the sealed key. |
| T3 | Use a read-only node to obtain writable keys inside it | **Partly enforced** (convention). Only sense is transitive. `fetch_key` downgrades when the node rights are `Sense`. A plain read-only node key returns the stored key at the strength it was stored with. Hand out sense node keys across a trust boundary. The kernel does not require that. |
| T4 | Use a revoked forwarder | **Enforced.** `effective` checks `enabled` and follows up to 32 hops, otherwise `Revoked`. `p6_disabled_forwarder_fails_on_every_path` covers read, write, nested resolution, fetch, store, allocate, journal, seal, unseal, call, and `create_process`. `send` uses the same `invoke` path. `disable_forwarder` and `destroy` act on the key in the slot and do not follow a forwarder. |
| T5 | Confused deputy via slot deposit. A client plants keys in the callee's slots, including slot 0, or one invocation occupies the resume slot or the inbox so later callers fail. | **Enforced.** Slot 0 is resume-only and is written only by `call`. If that call ends without a reply, the kernel removes the resume key when slot 0 still holds this call's key. A nested call does not remove a different caller's resume. Passed keys land only in the callee's receive range (`recv_start`, `recv_len`), which defaults to length 0. More keys than `recv_len` is `Bounds`. An occupied slot in the range is `SlotOccupied`. After the program returns, the kernel clears only the slots this invocation delivered into, and only when that slot still holds the key delivered at that index. A later slot that already holds an identical key is left alone. The callee keeps a delivered key by moving it during the call. A private key the callee itself stores inside the receive range makes the next delivery `SlotOccupied` until the callee moves it. A client cannot cause that by sending. Tests: `unanswered_call_does_not_block_the_next_caller`, `nested_call_does_not_drop_the_outer_resume_key`, `inbox_drops_a_key_the_service_does_not_move`, `service_keeps_a_received_key_it_moves`, `inbox_clear_leaves_an_identical_key_in_a_later_slot`. |
| T6 | Replay or reuse a resume key | **Enforced.** Copy, store, fetch, seal, forward, and pass return `NotCopyable`, including a fetch through a sense node key. `move_key` is one copy. `reply` checks the nonce and the `consumed` flag. `fetch_key_does_not_copy_a_resume_key`. `p10_resume_keys_are_one_shot` includes move and fetch. |
| T7 | Stale key aliases a new object | **Enforced.** A tombstone bumps `alloc`. OIDs are monotonic. `p5_destroyed_keys_stay_stale_and_oids_are_not_reused`. `slots_of` does not check the slot node's allocation count. If that node is destroyed, later operations return `WrongType { expected: "node" }` (open issue 3). They do not succeed, and the OID is not reused. |
| T8 | Badge spoofing / client confusion | **Enforced.** `Program` receives the badge on the start key used for that `call` or `send`. `t8_invocation_delivers_start_key_badge`. |

### 6.2 Revocation

| ID | Threat | Phase 0 |
|---|---|---|
| T9 | Holder of a raw key cannot be revoked | **Not enforced.** Design policy is to wrap by default (§5.1). Phase 0 has no library that inserts that wrapper. A key handed out directly stays usable until the object is destroyed. |
| T10 | Grantee disables the forwarder it was given (denial to sibling grantees) | **Partly enforced.** Any non-sensory holder of the forwarder key can call `disable_forwarder`. Per-client forwarders (composition, §3.4) limit the blast radius when the grantor builds them. The kernel does not require a separate forwarder per client. |
| T11 | Revocation undone by crash recovery | **Enforced** for `disable_forwarder` and `destroy`. Each call appends a CRC-framed record to `auth.log` and syncs it before changing memory. If the append fails, the call returns the error and memory is unchanged. The checkpoint image stores `auth_seq`. A successful commit drops log records at or below that sequence. Recovery replays records with a greater sequence. Replay is idempotent. A record whose object is absent from the image and does not appear during replay is listed in `unresolved_authority`. A torn or zero-filled tail sets `auth_ignored_tail`. A torn or zero-padded `AUT1` header is the same outcome: `scan_auth` reports `auth_ignored_tail` equal to the file length and recovery uses the checkpoint (`torn_auth_header_recovers_the_checkpoint`). A full four-byte magic other than `AUT1` is still `UnknownJournalFormat`. Mid-log corruption is `JournalCorrupt` unless `recover_lossy`, which sets `auth_dropped`. **Still durable only at commit:** creating an object, copying a key, and every grant. Those appear after recovery only when a checkpoint committed them. A call that returns `Ok` is kept. A call that returns an error is not treated as acknowledged; if its bytes still reached the log, recovery applies that record and does not reuse its sequence. A zero-extended partial authority frame can look like a bad CRC, the same residual as T20. Tests: `c6_revocation_is_undone_by_recovery`, `disable_survives_recovery_and_leaves_direct_access`, `destroy_bank_survives_recovery`, `destroy_of_a_widely_copied_key_survives_recovery`, `authority_append_faults_do_not_acknowledge_a_lost_revocation`, `acknowledged_revocation_survives_recovery`, `auth_magic_without_a_frame_does_not_revoke`, `auth_rewrite_crash_keeps_the_checkpointed_revocation`, `successful_auth_rewrite_keeps_revocation_in_the_image`, `torn_auth_header_recovers_the_checkpoint`. |

### 6.3 Space banks and meters

| ID | Threat | Phase 0 |
|---|---|---|
| T12 | Exhaust storage | **Enforced** on the success path. Child banks reserve `OBJECT_COST + quota` from the parent. Allocations debit cost before the object is installed. `tiny_bank_cannot_allocate_a_page`, `create_space_bank`. |
| T13 | Quota leak on a failed create | **Enforced.** Destination slot indices are validated before any debit. `create_process` and `create_sealer_pair` require the full cost up front, and a failed install refunds the minted objects. `t13_invalid_dest_slot_does_not_charge_quota`. |
| T14 | Destroyed meter lets a process run unbounded | **Enforced**, fail-closed. `charge_meter` returns `StaleKey` when the meter object is a tombstone. There is no dedicated test for this path. |
| T15 | Meter only counts invocations | **Not enforced** as a CPU bound. `charge_meter` decrements once per authorized `call` or `send`. A rejection before the start key resolves costs nothing. After that key resolves, the attempt costs one unit even when delivery fails or the program returns an error. It does not bound CPU inside a guest function. `authority_rejection_does_not_spend_the_meter`, `authorized_call_that_fails_later_spends_the_meter`, `meter_bounds_the_calling_domain`. |

### 6.4 Persistence

Checkpoint, journal, authority-log, and retention crashes are the 24 boundaries in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). Counts there: 24 boundaries, 21 covered, 3 known gaps.

The three gaps, summarized here so this document stands alone:

- **Row 2.** `fsync` of `gen-N.partial` before the rename. No fault sits between `write_all` and `sync_all`. This process cannot drop unsynced bytes.
- **Row 6.** `fsync` of `COMMIT.partial`. Same limit. `COMMIT` is not renamed yet.
- **Row 11.** A crash between the generation-file unlink loop and the partial-file unlink loop in `Store::retain`. `COMMIT` is already synced. Recovery can be left with an extra partial or an extra old generation. The committed generation is not unlinked.

**Assumption A2.** Rename within one directory is atomic, and a directory fsync makes the rename durable on the target filesystem.

| ID | Threat | Phase 0 |
|---|---|---|
| T16 | Crash before the commit rename | **Enforced.** The old `COMMIT` still names the old generation. `crash_before_commit_rename_keeps_the_previous_generation`, `c1_crash_at_each_checkpoint_write_boundary`, `crash_after_snapshot_rename_keeps_the_previous_commit`. The other checkpoint boundaries are the rows in the write-boundary audit, not this single point. |
| T17 | Torn `gen-N.partial`, torn `COMMIT.partial`, torn journal tail | **Enforced.** A journal frame that runs past EOF, or a zero-filled suffix, is a torn tail. Recovery applies the earlier records and sets `RecoveryReport.ignored_tail`. `c8_torn_journal_tail_keeps_earlier_records`, `zero_filled_journal_tail_is_reported`, `c2_torn_checkpoint_files_do_not_yield_a_mixed_state`. Image files use a trailing CRC-32. |
| T18 | Newest committed image corrupt, and recovery fails instead of falling back | **Enforced.** `read_committed` tries the generation named by `COMMIT`, then every `gen-N.bin` in descending order. The first image whose header, CRC, and decode all succeed is used. `RecoveryReport` names that generation and every newer file that was refused. If none succeed, `NoRecoverableCheckpoint` names each file and why. A successful commit keeps the newest 3 images and does not delete the generation `COMMIT` names. A failed commit deletes nothing. `next_generation` advances before the attempt, so a retry does not rewrite the file `COMMIT` already names. There is no operator call that rolls back to an older image while the newest one still verifies. Tests: `c3_corrupt_newest_image_has_no_fallback`, `truncated_newest_image_falls_back_to_a_complete_generation`, `corrupt_commit_still_finds_the_newest_valid_image`, `failed_commit_does_not_reuse_a_generation`, `retention_keeps_n_images_and_the_committed_generation`, `recovery_after_a_random_write_boundary_names_the_generation`. |
| T19 | Journal object created after the last checkpoint | **Enforced.** `journal_note`, `journal_intent`, and `journal_complete` return `NotYetDurable` until that journal object is in a committed checkpoint. Nothing is written on that error. A record already in an older log, whose object is absent from the image recovery chose, is listed in `orphan_records` with its sequence, journal object id, and `payload_len`. The payload bytes are not in the report. `c10_journal_created_after_checkpoint_drops_records`. |
| T20 | Corruption in the middle of the journal drops later valid records | **Partly enforced.** Each frame starts with `0xFF 0xFE`. Length, payload, and CRC are byte-stuffed (`0xFF` becomes `0xFF 0x00`). The CRC covers the unstuffed length and payload. `JOURNAL.log` starts with `JRN1`. A frame that runs past EOF, or a tail of only zero bytes, is a torn tail: recovery succeeds and `ignored_tail` is the skipped length. A complete frame whose CRC fails is `JournalCorrupt`, including the last frame. A bad frame followed by a later valid marker is the same error. `recover_lossy` keeps the valid prefix and sets `dropped_journal`. **Residual:** a crash that zero-fills the unread tail of a frame whose length bytes were already written can look like a finished frame with a bad CRC, so recovery returns `JournalCorrupt` instead of `ignored_tail`. A proper prefix of `JRN1`, or that prefix plus zeros, is a torn header: recovery uses the checkpoint and sets `ignored_tail` to the file length. A full four-byte magic other than `JRN1` is still `UnknownJournalFormat`. CRC-32 is not tamper evidence (T22). Tests: `torn_journal_header_recovers_the_checkpoint`, `c9_mid_journal_corruption_drops_later_records`, `torn_tail_ignores_an_embedded_old_frame`, `flipped_last_frame_payload_is_corrupt`, `zero_filled_journal_tail_is_reported`, `torn_journal_frame_is_not_mid_log_corruption`, `journal_magic_without_a_frame_recovers_no_notes`. |
| T21 | Checkpoint during a call | **Enforced.** `ensure_quiescent` returns `Busy` if any process has an open call. `checkpoint_is_refused_mid_call`. |
| T22 | Malicious edit of store files | **Not enforced.** CRC-32 is recomputable. A forged image with a valid CRC loads, and can contain forged keys. Checksums detect accidental corruption. They are not tamper evidence. The host and the storage device are trusted in Phase 0. |
| T23 | A refused checkpoint leaves stale `.partial` files, or a retention error undoes a commit | **Enforced** for the commit itself. Retention runs only after `COMMIT` and its directory sync have succeeded. It deletes older generation files and stray `*.partial` files. If a delete or the retention directory sync fails, `checkpoint` still returns the new generation and `Store::take_retention_warning` holds the error. A failure of the directory sync that follows the `COMMIT` rename is still an error, and the next attempt uses a higher generation number. A failed commit does not delete files. Tests: `retention_failure_does_not_fail_the_checkpoint`, `retention_dir_sync_crash_keeps_the_new_commit`. Row 11 of the write-boundary audit can leave an extra file after a crash inside retention. That does not roll the commit back. |

### 6.5 Audit (`reachable_from`, `holders_of`)

| ID | Threat | Phase 0 |
|---|---|---|
| T24 | Audit misses a path | **Enforced** against the reference walk. `walk_authority` follows node slots, enabled forwarders, and seals whose unsealer is reachable. Cycles use visited sets. Unsealer reachability is a fixpoint. `p4_reachable_and_holders_match_reference_walk`. |
| T25 | Audit over-reports through sense keys | **Not enforced** (intentional). The walk tracks objects, not rights. A sense-only path counts as reachable. That is conservative for "who can name this object." It does not say the holder can write. |

---

## 7. What Phase 0 enforces

Threats T1–T25:

| | Count | IDs |
|---|---|---|
| Enforced | 18 | T1, T2, T4, T5, T6, T7, T8, T11, T12, T13, T14, T16, T17, T18, T19, T21, T23, T24 |
| Partly enforced | 3 | T3, T10, T20 |
| Not enforced | 4 | T9, T15, T22, T25 |

Invariants I1–I10:

| | Count | IDs |
|---|---|---|
| Enforced | 6 | I1, I2, I4, I5, I6, I10 |
| Partly enforced | 4 | I3, I7, I8, I9 |
| Not enforced | 0 | — |

Standing limits, also stated on the rows above: the host OS and guest Rust code are in the trusted base; CRC-32 is not tamper evidence; write-boundary rows 2, 6, and 11 are known gaps; object creation and key copies are durable only when a checkpoint commits them.

Open issue 3 is a known, accepted limit: a destroyed slot node reports `WrongType` rather than `StaleKey`, and the operation fails closed. Issues 1, 2, and 4 are fixed. See §12.

---

## 8. Out of scope for Phase 0

- Isolation from the host process or host OS; malicious host; guest Rust code calling the kernel as another `actor`.
- Hardware attacks, side channels, covert channels (design §9.2 lists covert channels as an open question).
- Cryptographic integrity of the store (CRC-32 only), encryption at rest.
- Wasm / machine-interface validation (Phase 1).
- Gateways to the network, devices, or model APIs (Phase 1). External side effects and idempotency tokens are represented only as intent records.
- Distributed capabilities, retained-checkpoint rollback, selective rollback.
- Formal verification (Phase 2).
- A CPU bound inside a guest function (T15). Meters count invocations only.

---

## 9. Invariant → test mapping

`PHASE0_TEST_PLAN.md` is the original plan. It still describes an earlier tree. The tests below are the ones in this tree. Property tests use `proptest` (32 cases in the checked-in config).

| Invariant | What runs now |
|---|---|
| I1 No forgery | `p1_minted_keys_match_reference_model`. Crash: `c4_recovered_key_graph_matches_checkpoint`. |
| I2 Monotonicity | `p2_derived_rights_never_increase`. Example: `rights_only_shrink_and_sense_is_transitive`. |
| I3 Only keys | `p3_unauthorized_ops_leave_state_unchanged`, `p3_bad_authority_does_not_change_the_image`. Actor identity is the host's job (§3). |
| I4 Enumerable | `p4_reachable_and_holders_match_reference_walk`. Example: `forwarder_disable_removes_authority_but_not_the_stored_target`. |
| I5 Stale keys | `p5_destroyed_keys_stay_stale_and_oids_are_not_reused`, `p5_random_destroys_match_reference`. Example: `destroyed_keys_go_stale_and_oids_are_not_reused`. |
| I6 Revocation | `p6_disabled_forwarder_fails_on_every_path`. Crash: `c6_revocation_is_undone_by_recovery` and the authority-log tests in T11. |
| I7 Accounting | Examples: `tiny_bank_cannot_allocate_a_page`, `t13_invalid_dest_slot_does_not_charge_quota`, `meter_bounds_the_calling_domain`, `space_bank_destruction_reclaims_allocations`. No P7 property test. No crash test that compares quotas after recovery. |
| I8 Crash consistency | `p8_image_roundtrip_and_single_byte_corruption`, `c1_crash_at_each_checkpoint_write_boundary`, `c2_torn_checkpoint_files_do_not_yield_a_mixed_state`, `c3_corrupt_newest_image_has_no_fallback`, `c4_recovered_key_graph_matches_checkpoint`. The write-boundary rows are in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). |
| I9 Journal replay | `p9_journal_replay_matches_reference`, `c8_torn_journal_tail_keeps_earlier_records`, `c9_mid_journal_corruption_drops_later_records`, `c10_journal_created_after_checkpoint_drops_records`. Example: `torn_journal_tail_does_not_drop_the_previous_record`. |
| I10 Resume one-shot | `p10_resume_keys_are_one_shot` (copy, store, seal, forward, pass, move, and fetch), `fetch_key_does_not_copy_a_resume_key`, `resume_copy_cannot_reply_twice`. Checkpoint during a call: `checkpoint_is_refused_mid_call`. |

There is no committed test named C5, C7, or C11. C6, C9, and C10 are ordinary tests now. They are not ignored.

---

## 10. Assumptions

- **A1** Guest confinement needs a boundary outside this library (Phase 1 Wasm). Phase 0 trusts guests and the host.
- **A2** POSIX same-directory rename is atomic. `sync_all` on the file and the directory gives durability.
- **A3** Single-threaded execution. No concurrent writers to the store directory.
- **A4** "Every write boundary" means the 24 rows in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). Twenty-one are covered by a fault or a file tear. Rows 2, 6, and 11 are known gaps. Byte-level tearing of an image is `TruncateGeneration` and `c2_torn_checkpoint_files_do_not_yield_a_mixed_state`. A fault that returns before `sync_all` still leaves the written bytes visible to a later read in this process.

---

## 11. Known Phase 0 limits

These are the limits that remain. The regressions named on each old gap are ordinary tests now.

| Limit | What the prototype does |
|---|---|
| Trusted base | The host OS, the Rust standard library, this crate, and guest functions that hold `&mut Kernel` are trusted. Guest code can pass any `actor`. |
| Checksums | CRC-32 detects accidental damage (T22). An attacker who can edit the store can recompute it. |
| Write-boundary gaps | Rows 2, 6, and 11 in [`PHASE0_WRITE_BOUNDARIES.md`](PHASE0_WRITE_BOUNDARIES.md). See §6.4. |
| Creation and copies | `disable_forwarder` and `destroy` are durable when they return `Ok`. Creating an object, copying a key, and every other grant are durable only when a later checkpoint commits them. |
| Torn versus corrupt frames | A zero-extended partial journal or authority frame whose length bytes were already written can be `JournalCorrupt` instead of an ignored tail (T20, T11). |
| Torn log header | A proper prefix of `JRN1` or `AUT1`, or that prefix followed only by zeros, recovers from the checkpoint and sets `ignored_tail` or `auth_ignored_tail`. A full four-byte magic that is wrong for that file is `UnknownJournalFormat`. |
| Meters | One unit per authorized `call` or `send`. A rejection before the start key resolves costs nothing. A later failure still costs one unit. No CPU bound inside the guest (T15). Destroying the meter fails the process closed (T14). |
| Raw keys | A key that was not wrapped in a forwarder cannot be revoked without destroying the object (T9). |
| Sense versus read-only | Sense is transitive. Read-only is not (T3). The authority walk does not track rights (T25). |
| Rollback | Recovery falls back when a newer image fails its check. There is no call that selects an older image while the newest one still verifies. |
| Programs after recovery | The image keeps the program id. The host registers the function again. |
| Resume inbox | A key the callee stores in its own receive range makes the next delivery `SlotOccupied` until the callee moves it (T5). |
| Journal before checkpoint | Append returns `NotYetDurable` until that journal object is in a committed image (T19). |

### T11 — Revocation is durable when the call returns

`disable_forwarder` and `destroy` append to `auth.log` and sync that record before they change memory. A call that returns `Ok` is still in force after recovery, including when the kernel is dropped without another checkpoint. The checkpoint records `auth_seq` and then drops log records it already reflects.

A torn or zero-filled authority tail, and a torn or zero-padded `AUT1` header, set `auth_ignored_tail`. The checkpoint's revocation stays. A record whose object is absent from the image is `unresolved_authority`. Creating or copying authority waits for a checkpoint. CRC-32 is not tamper evidence (T22). A zero-extended partial authority frame can look like a bad CRC.

### T18 — Fallback when a newer image does not verify

Recovery uses the generation named by `COMMIT` when that image's header, CRC, and decode succeed. Otherwise it tries older `gen-N.bin` files, newest first, and reports each newer file it refused. CRC-32 is not tamper evidence (T22). There is no operator rollback while the newest image still verifies.

### T19 — A journal has to be checkpointed before it is used

`journal_note`, `journal_intent`, and `journal_complete` return `NotYetDurable` when the journal object is not in a committed checkpoint. A record already stored in an older log, whose object is missing from the image recovery loaded, is listed in `orphan_records` with its payload length and is not applied.

### T20 — Mid-journal corruption is an error

Frames are marker-prefixed and byte-stuffed, so a payload cannot contain a frame start. A torn tail, an all-zero suffix, or a torn `JRN1` header sets `ignored_tail` and recovery succeeds. A complete frame with a bad CRC is `JournalCorrupt` even when nothing follows it. `recover_lossy` keeps the prefix and names that range. CRC-32 is not tamper evidence (T22). A zero-extended partial frame whose length was already durable can be classified as a bad CRC. A full four-byte magic other than `JRN1` is `UnknownJournalFormat`.

---

## 12. Open issues

Issue 3 is accepted and unfixed. It fails closed. It does not mint a key the caller did not already hold. Issues 1, 2, and 4 are fixed.

1. **Fixed.** `fetch_key` returns `NotCopyable` for a resume key and leaves the destination slot empty. That includes a fetch through a sense node key. `move_key` still moves the one copy. `fetch_key_does_not_copy_a_resume_key`. `p10_resume_keys_are_one_shot` includes a fetch.

2. **Fixed.** `invoke` resolves the start key before `charge_meter`. An empty slot, a revoked forwarder, a wrong type, or a sensory key costs nothing. Once the key resolves, the attempt costs one unit, including a receive-range `Bounds` and a program that returns an error. `authority_rejection_does_not_spend_the_meter`, `authorized_call_that_fails_later_spends_the_meter`.

3. **Accepted.** A destroyed slot node reports `WrongType`, not `StaleKey`. `slots_of` returns the process's slot-node OID without an allocation check. `node_slot` maps a tombstone to `WrongType { expected: "node" }`. Operations on that process fail. The OID is not reused, and the keys do not alias a new object (I5). `destroyed_slot_node_reports_wrong_type_not_stale_key`.

4. **Fixed.** `scan_journal` treats a proper prefix of `JRN1`, or that prefix followed only by zeros, as an ignored tail. Recovery loads the checkpoint. A full four-byte magic other than `JRN1` is still `UnknownJournalFormat`. `torn_journal_header_is_ignored_and_a_full_wrong_magic_is_not`, `torn_journal_header_recovers_the_checkpoint`.
