# CryptoCPU

**A design for a secure, persistent operating environment: a modern hybrid of KeyKOS and IBM i (OS/400).**

Author: TheMetalMage
Status: **design draft. A Phase 0 user-space prototype has started.** See [Status](#status-and-honesty-note) and the [Roadmap](#8-roadmap).

---

## Contents

1. [Summary](#1-summary)
2. [Lineage and prior art](#2-lineage-and-prior-art)
3. [Object model and key types](#3-object-model-and-key-types)
4. [Persistence](#4-persistence)
5. [Hard problems and proposed answers](#5-hard-problems-and-proposed-answers)
6. [Machine-independent interface](#6-machine-independent-interface)
7. [The AI-agent angle](#7-the-ai-agent-angle)
8. [Roadmap](#8-roadmap)
9. [Non-goals, open questions, references](#9-non-goals-open-questions-references)

---

## Status and honesty note

This repository began in 2016 as a stub with the description "A secure operating environment for local and distributed systems." That C stub is in `legacy/` and is not an implementation of this design.

Phase 0 has a user-space prototype in the `cryptocpu` crate. Run it with `cargo test` and `cargo run -p cryptocpu-host`. The host also supports `cryptocpu-host verify --store <dir>` to recover a copy of a store directory without modifying the original; see [Backing up and restoring](#46-backing-up-and-restoring). It is a single-threaded Rust library in the host process, not a kernel. The prototype does implement OID-addressed pages and nodes, key slots, weaken-only copy, sense-key downgrade, forwarder revocation, sealer/unsealer pairs, space-bank reclamation, one-shot resume keys, generation checkpoints with an atomic commit, a durable journal with intent records, and a key-graph walk. Passed keys are delivered only into a receive range the callee declares, which accepts nothing until the callee opts in. That range is an inbox: when the invocation returns, the kernel drops any delivered key the callee did not move to a private slot. Slot 0 is reserved for the resume key written by `call`. A call that does not reply removes that resume key, and `send` does not write slot 0. It does not implement per-page copy-on-write, a machine-independent instruction set, Wasm, device gateways, or hardware isolation. The `actor` argument is the simulated current domain; the host is trusted not to impersonate one. Guest programs are host-registered Rust functions. A program id survives checkpoint; the function is registered again after recovery. Property tests cover the capability invariants, and crash tests cover checkpoint and journal boundaries. Recovery tries the generation named by `COMMIT` and then older images, keeps the newest three generations. A retention error after that commit is a warning (`Store::take_retention_warning`), not a failed checkpoint. The prototype refuses a journal append until that journal is in a committed checkpoint. An orphan record in an older log is reported with its payload length; the bytes are not on the report. A torn journal tail or a zero-filled suffix is a normal recovery and `ignored_tail` records its length. Frames are byte-stuffed so a payload cannot look like a later frame. A finished frame with a bad CRC, or a bad frame followed by a later valid one, is an error; `recover_lossy` keeps the prefix and names the dropped bytes. CRC-32 detects accidental corruption and is not tamper evidence. A zero-filled tail that completes a partially written frame can still look like a bad CRC. `disable_forwarder` and `destroy` become durable when they return success, through `auth.log`, and recovery replays them. Creating an object or copying a key is still durable only when a checkpoint commits. These tests are not a proof.

The rest of this document is still a design proposal. It contains no benchmarks and no measurements. Statements about other systems are cited in [References](#references). Statements about CryptoCPU beyond the prototype above are proposals, and the words "will" and "should" mean *intended*, not *done*.

---

## 1. Summary

CryptoCPU is a proposed operating environment built on four commitments:

1. **Everything is a persistent, typed object.** Memory pages, key containers, processes, queues, files, and agent state are all objects with a type and a stable identity. There is no separate "file system" and "memory" with a save/load boundary between them.
2. **Access is only by capability.** A *key* is an unforgeable reference to an object plus a set of rights. A process can act on an object only if it holds a key to it. There are no user IDs, no global namespaces, and no ambient authority. Keys can be passed or weakened, but never amplified except through an explicit, typed mechanism (§3.5).
3. **Persistence is orthogonal and system-wide.** The whole system state, including who holds which key, is captured in consistent checkpoints, with a journal for operations that must not be lost between checkpoints. After a crash the system resumes from the last checkpoint with the same authority structure it had.
4. **The programming interface is machine-independent.** Programs are shipped as a typed intermediate form and translated to native code by the system, so that persistent objects and programs survive a change of processor.

The first two commitments come from KeyKOS and its descendants. The second two are closest to IBM i's single-level store and Technology Independent Machine Interface. Neither lineage alone has both. KeyKOS had persistence and capabilities, but it ran on one mainframe architecture. IBM i had persistence, typed objects, and machine independence, but not a pure capability model. The goal here is to combine the properties and to test them against a workload that did not exist when those systems were designed: autonomous software agents that act on a person's behalf (§7).

The work is staged. Phase 0 is a user-space prototype in Rust that implements the object model, capability semantics, and checkpointing, so the design can be tested and falsified cheaply before any kernel work.

### 1.1 Architecture at a glance

```mermaid
flowchart TB
    subgraph Clients["Untrusted: agents and applications"]
        A1["Agent process<br/>keys: mailbox RO, folder RW, model gateway"]
        A2["Application process"]
    end

    subgraph TM["User-level type managers and gateways"]
        T1["Type managers<br/>queue, mailbox, table, file"]
        G1["Model gateway<br/>holds API credential"]
        G2["Network / device gateways"]
    end

    subgraph Core["Core: small trusted base"]
        K["Capability kernel<br/>objects, key slots, invoke,<br/>weaken-only copy, allocation counts"]
        MI["Machine-interface translator<br/>typed IR to native code"]
        J["Journal<br/>must-commit records"]
        CP["Checkpointer<br/>snapshot, write, atomic commit"]
    end

    ST[("Persistent object store<br/>OID-addressed, generations, log")]
    HW["Host / hardware<br/>Phase 0: Rust process on Linux<br/>Later: seL4, CHERI"]
    EXT(("Non-capability world<br/>disks, networks, people"))

    A1 -->|"invoke keys"| K
    A2 -->|"invoke keys"| K
    K --> T1
    K --> G1
    K --> G2
    G1 --> EXT
    G2 --> EXT
    K --> MI
    K --> CP
    K --> J
    CP --> ST
    J --> ST
    K --> ST
    ST --> HW
    MI --> HW
```

Key: solid arrows are key invocations or kernel-mediated calls. The only paths to the non-capability world pass through gateway processes.

---

## 2. Lineage and prior art

### 2.1 KeyKOS

KeyKOS began as GNOSIS at Tymshare in the 1970s, driven by Norman Hardy, with Bill Frantz, Charlie Landau, and others. After McDonnell Douglas bought Tymshare in 1984, Key Logic was spun off and acquired the software (Hardy, *Roots of KeyKOS*). It is a persistent, pure-capability system that ran on IBM S/370 hardware and could host emulated VM, MVS, and POSIX environments.

The properties CryptoCPU borrows:

- **Domains and keys.** The actors are *domains*. A domain holds a small fixed set of keys in key registers (sixteen), and every action it can take is the result of invoking one of them. A program has no other way to name anything.
- **Message-passing invocation with resume keys.** A CALL delivers a message to the domain behind a *gate key* and implicitly gives it a *resume key* to return to the caller. The call stack is thus not an implicit kernel structure: the return path is just another key (Hardy, *KeyKOS Architecture*).
- **Whole-system checkpoint.** KeyKOS achieves persistence by frequent system-wide checkpoints. On restart the entire system returns to the last checkpoint and processes continue as if nothing had happened. The checkpoint paper reports a typical interval of five minutes, with a checkpoint phase of ten to twenty seconds under moderate load on that hardware, and a journaling mechanism to commit data between checkpoints (*The Checkpoint Mechanism in KeyKOS*). Those figures describe KeyKOS on its own hardware in the early 1990s, not anything CryptoCPU has measured.
- **Sense keys, redirectors, space banks, meters, factories.** A *sense key* is a weak, transitively read-only key. A *redirector* is an indirection object whose destruction revokes everything reached through it. *Space banks* supply storage and can reclaim everything allocated from them. *Meters* bound CPU use. A *factory* builds objects whose holes (the capabilities they can reach) can be inspected by the requester, which supports confinement checks (*Security in KeyKOS*; Landau, CapROS status post).
- **The confused-deputy lesson.** Hardy's 1988 paper explains why designation and authority belong in the same token, which is the basic argument against ambient authority.

### 2.2 EROS, CapROS, Coyotos

EROS (Shapiro, Smith, Farber; University of Pennsylvania, then Johns Hopkins) re-implemented the KeyKOS model for commodity processors (IA-32) with a single-level store and transparent persistence. Its SOSP 1999 paper reported that basic operations such as IPC were comparable in cost to semantically similar operations on Linux in microbenchmarks. It was a research system and was never deployed. Development stopped in 2005. CapROS continued the lineage as open source; its maintainer wrote in 2022 that work had stopped in 2013, that it no longer builds on current compilers, and that it was never written in a memory-safe language or formally verified. Coyotos, EROS's intended successor, had active work stop around 2009.

The practical lessons are twofold. The model is implementable at reasonable cost on commodity hardware. And the lineage died partly from maintenance and tooling, not because the model failed, which is an argument for implementing in a memory-safe language and keeping the first version small.

### 2.3 OS/400 and IBM i

IBM i (formerly OS/400, running on the AS/400 line) contributes four ideas:

- **Single-level store.** All memory and secondary storage form one uniformly addressed virtual space with a single page table. Objects have permanent addresses; programs do not open files and copy data into private address spaces (IBM Redbook SG24-4438).
- **Typed objects.** At the machine interface, objects are the only supported data structure; there are no raw files or untyped byte regions at that level (Machine Interface descriptions in the sources below).
- **Technology Independent Machine Interface (TIMI).** Programs are compiled to a hardware-independent instruction set, and the system translates it to native instructions. Program objects retain the machine-interface code alongside the native code. In 1995 the AS/400 moved from the 48-bit CISC IMPI architecture to 64-bit PowerPC-derived processors, and programs could be restored on the new machines and retranslated without recompiling from source. That transition also required rewriting most of the code below the interface, which became the System Licensed Internal Code (SLIC).
- **Integrated database.** Relational storage is part of the operating system rather than a separate product.

IBM's PowerPC AS extensions also added tagged-memory support. IBM i's security model is a rich authority system on objects rather than a pure capability design, so CryptoCPU takes its object and storage ideas but not its authorization model.

### 2.4 Modern context

- **seL4** is a microkernel with capabilities for authorization. Klein et al. (SOSP 2009) gave the first machine-checked proof of functional correctness for a general-purpose OS kernel, from an abstract specification to the C implementation, with stated assumptions about the compiler, assembly, and hardware. Later work proved integrity and authority confinement (Sewell et al., 2011) and information-flow security (Murray et al., 2013) for the implementation. seL4 does not itself provide persistence or a checkpointed object model, so it is a candidate foundation for a later phase rather than a competitor.
- **Fuchsia's Zircon** uses *handles*, process-local references to kernel objects with per-handle rights. Handles can be duplicated or replaced with fewer rights, and transferred over channels. It shows that a capability-style kernel interface can ship in a large commercial codebase. Zircon is not a persistent system and does not use KeyKOS-style checkpointing.
- **CHERI and Arm Morello.** CHERI extends instruction set architectures with hardware capabilities that carry bounds and permissions plus an out-of-band validity tag. Morello is Arm's prototype CHERI-enabled processor and board, based on Neoverse N1, with 128-bit capabilities plus a tag bit. The University of Cambridge team has mechanically proved the security property "reachable capability monotonicity" for the Morello *architecture specification* in Isabelle/HOL; they state that this does not verify the hardware implementation. **CHERI-seL4** runs memory-safe user space on seL4 for Morello and CHERI-RISC-V, and its maintainers describe it as experimental and not formally verified.

### 2.5 What is new here

None of the individual mechanisms is new. The contribution being attempted is the combination and its application:

- KeyKOS-style capabilities and checkpointing, re-expressed over typed objects with an IBM i-style machine-independent layer;
- implemented first as a small, memory-safe, testable user-space system;
- aimed at the specific problem of running autonomous software agents with least authority and durable memory.

---

## 3. Object model and key types

This section is a proposal, and the numbers and names are design choices that may change as the prototype teaches us things.

### 3.1 Objects

Every object has:

- a 128-bit **object ID (OID)**, never reused, which is the single-level-store address;
- a **type tag**, fixed at creation;
- an **allocation count**, bumped when the object is destroyed, so stale keys to a destroyed object fail rather than alias a new one (the same job KeyKOS and EROS use allocation counts for);
- type-specific contents.

Kernel-implemented primitive types:

| Type | Contents | Purpose |
|---|---|---|
| **Page** | fixed-size data (4 KiB) | raw data and memory |
| **Node** | 16 key slots | the only way to store keys; building block for address spaces, directories, tables |
| **Process** | a Node of registers/keys, an address-space key, a program key, a state | the unit of execution (KeyKOS "domain") |
| **Space bank** | a pool of OIDs and storage quota | allocation and wholesale reclamation |
| **Meter** | CPU quota, optionally hierarchical | bounded execution |
| **Forwarder** | one key slot plus an on/off state | revocation (§3.4) |
| **Sealer** | a unique brand | typed-object seals (§3.5) |

Everything else, such as queues, mailboxes, tables, files, and database relations, is a **user-level typed object**: its state lives in pages and nodes, and a **type manager** process implements its operations. Clients reach it through a start key. This keeps the kernel small, and it is where the OS/400 notion of typed objects is realized.

### 3.2 Keys

A key is a kernel-protected tuple `(OID, type, rights, badge)` that lives only in a Node slot or a process key register. User code never sees the bytes of a key; it names keys by slot index and asks the kernel to act.

Key kinds:

| Key | Meaning |
|---|---|
| **Page key** (RW or RO) | access to a Page's data |
| **Node key** (RW or RO) | access to a Node's slots |
| **Sense key** | weak: read-only *and* transitively so. Any key fetched through it is itself downgraded to its sense form. Allows safe browsing of a data structure. |
| **Start key** | invokes a Process with a message. The recipient sees the key's **badge**, a value chosen by whoever minted the key, so one service can tell its clients apart without identity. |
| **Resume key** | created by the kernel on CALL, to return to the caller. Consumed on first use, so a callee can reply once. |
| **Forwarder key** | designates a Forwarder object and acts as the target key (§3.4) |
| **Space-bank / Meter keys** | allocate storage / bound CPU |
| **Sealer / Unsealer keys** | create and open sealed objects (§3.5) |
| **Device keys** | held only by driver processes, giving access to a specific device |

### 3.3 Invariants and operations

Proposed kernel invariants, intended to become test properties in Phase 0 and proof targets later:

1. **No forgery.** Keys exist only in kernel-managed slots, and user code cannot construct one from data.
2. **Authority monotonicity.** A key derived from another (copied, weakened, or sent) never carries more rights than its source. Rights can only grow through a sealer/unsealer pair that the holder legitimately possesses.
3. **Only keys give access.** The kernel performs no access check that depends on an identity, a path, or a global name. If a process can do something, there is a key in its reachable key graph that permits it.
4. **Reachability is enumerable.** Because keys live only in nodes and process slots, the set of holders of any key is computable by walking the object graph. This is what makes auditing and targeted revocation possible (§5.4).
5. **Allocation counts are checked** on every key use.

Kernel operations are deliberately few: *invoke* (call, return, send on a start/resume key), *copy/weaken key between slots*, *fetch/store key via a node key*, *create object from a space bank*, and *destroy object*. Everything higher-level is built as a process behind a key.

#### Key delivery

Slot 0 of a process is reserved for the resume key. `call` is the only operation that writes it, and it writes it only there. `send` does not touch slot 0. A passed key keeps the rights and the sensory flag it had in the caller. Resume keys cannot be passed.

Other passed keys land only in a receive range the callee declares (`recv_start`, `recv_len`). The range excludes slot 0 and must lie inside the 16 slots. `recv_len` defaults to 0, so a process accepts no passed keys until it opts in with `Kernel::set_receive_range`, which changes only that process's own range. Passing more keys than `recv_len` fails with `Bounds` and changes no slot. If a slot in the range is occupied, delivery fails with `SlotOccupied` and changes no slot. The range is an inbox: after the callee's program returns, the kernel clears only the slots this invocation delivered into, and only when each still holds the key delivered at that index. An identical key the callee already holds in a later slot of the range is left in place. A service that wants to keep a delivered key moves it out of its delivery slot during the call. A call that ends without a reply also clears slot 0 when that slot still holds this call's resume key, so a later call is not blocked. A nested call does not remove a different caller's resume.

### 3.4 Revocation primitive: forwarders

Revoking a key already given away is the classic hard part of capability systems. CryptoCPU uses indirection, the same approach KeyKOS used with redirectors. Authority is never handed out directly when revocation may be needed. Instead the grantor creates a Forwarder, places the real key in it, and hands out a key to the Forwarder. Destroying or disabling the Forwarder revokes every copy of the forwarder key at once, no matter where those copies went, without having to find them.

Conventions to be enforced by library and tooling rather than by the kernel: grantors should wrap by default; forwarders compose, so a service can wrap again for each client and revoke individually; and forwarders can be made *transitive-read-only* by interposing a sense key.

### 3.5 Type sealing

To give "typed object" real meaning without a central permissions table, the type manager owns a **sealer/unsealer pair**. Clients receive *sealed* handles that are opaque to everyone but the manager. The manager unseals to reach the representation. This is the standard rights-amplification pattern from capability literature (Miller, Yee, Shapiro, *Capability Myths Demolished*), and it is the mechanism by which only the type manager, and not the clients, can look inside, say, a mailbox.

---

## 4. Persistence

### 4.1 Single-level store

All objects live in a persistent **object store** addressed by OID. Pages are demand-faulted into memory from the store and written back as part of checkpoints. A program never opens, reads, or serializes; the "disk" is the backing of the same address space it already uses. Process state, including its registers and key slots, is stored as objects, so it is persisted by the same mechanism as everything else.

### 4.2 Checkpoints

The design follows the structure of the KeyKOS checkpoint (described in *The Checkpoint Mechanism in KeyKOS*), adapted for a copy-on-write store:

1. **Quiesce.** Briefly stop processes at a safe point.
2. **Snapshot.** Mark the set of modified objects as a generation. Further writes to objects in that generation are copy-on-write, so processes can resume immediately.
3. **Write.** Write the generation's modified pages and nodes to the store's log area while the system runs.
4. **Commit.** Write a checkpoint header, with a generation number and checksum, in a single atomic step that designates the new root. If power fails before the commit record is durable, recovery uses the previous checkpoint.
5. **Migrate and reclaim.** Move the data to its home locations or compact the log, then free the space of superseded generations that are no longer retained.

Checkpoint interval is a tunable policy. No default is proposed until there is something to measure.

### 4.3 Journal for must-commit operations

Checkpoint-only persistence loses work done after the last checkpoint. Some operations cannot tolerate that, for example recording that an irreversible external action (sending a message, paying an invoice) has happened. For these, a **Journal** object provides a *commit* call that does not return until the record is durable, as KeyKOS's journaling did. On recovery, journal records newer than the restored checkpoint are replayed to their owning objects.

External side effects are dealt with through **intent records**: write the intent to the journal, perform the external action using an idempotency token, then record completion. After a crash the system either sees the intent without completion, and can safely retry with the same token, or sees both.

### 4.4 Crash recovery

On boot: find the newest checkpoint header with a valid checksum; map the root; restore processes; replay the journal; resume. Since the key graph is part of the checkpoint, authority after recovery is exactly what it was at the checkpoint. There is no startup script that re-grants permissions and no configuration file that becomes the new source of authority.

The Phase 0 store does the search in that order: the generation named by `COMMIT`, then each older `gen-N.bin`. A successful commit keeps the newest three images and never deletes the generation `COMMIT` names. If retention then fails, the commit still stands and `Store::take_retention_warning` returns the error. A failed commit, including a failed directory sync after the `COMMIT` rename, deletes nothing, and the next attempt uses a new generation number. A torn journal tail, including a zero-filled suffix, is replayed as a clean prefix and the skipped length is `ignored_tail`. A finished frame with a bad CRC fails recovery unless the operator calls `recover_lossy`, which reports the dropped range. Journal records are byte-stuffed so a note cannot embed a frame marker. A journal object has to be in a committed checkpoint before records can be appended. An orphan record left in an older log is reported with its payload length; the payload bytes are not on the report. The checksum is CRC-32, so this catches accidental damage and not a forged image.

### 4.5 Retained history and rollback

The store retains the last *N* checkpoint generations, with *N* set by policy and storage budget. An administrator, or a designated supervisor process holding the right key, can roll back to any retained generation. That is the recovery path for persisted compromise (§5.4). Rollback loses legitimate work done since the chosen generation, and the open question of making it selective is discussed in §9.2.

### 4.6 Backing up and restoring

Checkpoints are not backups. A generation image is the store's crash-recovery mechanism on the same machine; it does not replace an off-host copy. Phase 0 provides no encryption at rest.

To back up a store: stop the host, copy the whole store directory, and keep copies off the machine and encrypted with whatever tool you trust. To check a copy without changing it, run `cryptocpu-host verify --store <dir>`. Verify copies the directory to a temp path, runs recovery on that copy only, and prints the generation used, rejections, journal and authority findings, and object/key counts. Exit 0 means a clean recovery; exit 2 means recovery worked but reported a rejected newer generation, dropped journal bytes, or unresolved authority; exit 1 means recovery failed. Optional `--audit <oid>` prints `holders_of` for that object and `reachable_from` the root on the restored copy.

---

## 5. Hard problems and proposed answers

### 5.1 Revocation

**Problem:** a key that has been copied cannot be taken back from the copies.
**Answer:** indirection by default (§3.4), allocation counts for destroyed objects, and space-bank destruction for wholesale reclamation: destroying a bank destroys everything allocated from it, which revokes all keys to those objects. The residual risk is that a holder who received the real key directly can't be revoked. The mitigation is policy, enforced in the standard library: never pass raw keys across a trust boundary, always pass forwarders.

### 5.2 Checkpoint consistency

**Problem:** the checkpoint must be a state that actually existed, with no object saved at one moment and its referent at another.
**Answer:** the quiesce-and-snapshot step is atomic with respect to all processes. Copy-on-write generations mean writes after the snapshot land in the next generation. The commit record is a single atomic write. Phase 0 will include crash-injection tests that kill the process at every write boundary and check that recovery produces a state satisfying the kernel invariants. The tests do not show correctness in general, but they are what makes the design falsifiable.

### 5.3 The I/O and network boundary

**Problem:** disks, networks, other machines, and people do not speak capabilities, so any gateway leaks authority if done carelessly.
**Answer:** confine the non-capability world behind explicit **gateway processes**:

- A gateway holds the *only* keys to a particular device, socket, or remote credential (for example, a service API token stored inside it). It exposes a narrow start key with a typed protocol such as "fetch URL matching this pattern" or "append to this mailbox."
- Clients hold keys to the gateway, never to the underlying credential.
- Gateways log invocations (§5.4) and take meters, so a client cannot exhaust them.
- Data coming in from outside is untrusted by type: it enters as plain data and carries no authority, so a message cannot grant a capability by being parsed.
- Replay and duplicate delivery after recovery are handled by the intent records in §4.3.

Network-transparent capabilities, where a key can name an object on another machine, are part of the original "local and distributed" goal. That is deferred (§9.2); prior art exists in E's CapTP and Cap'n Proto RPC.

### 5.4 Persisted compromise

**Problem:** a system that remembers everything also remembers a compromise.
**Answer, in three layers:**

1. **Audit.** Because the key graph is enumerable (invariant 4), a tool can answer "who can reach this object?" and "what can this process reach?" by graph walk, and diff the answer between checkpoints. A newly appeared path to a sensitive object is visible.
2. **Contain.** Revoke at the forwarder or destroy the space bank of the suspect subsystem.
3. **Roll back.** Restore a known-good retained checkpoint (§4.5), then replay only the journal records the operator approves.

None of this prevents a bug in the kernel or in a type manager. It limits blast radius, makes it inspectable, and gives a route back.

---

## 6. Machine-independent interface

IBM's TIMI is the model. The design intent is:

- **Programs are shipped as a typed, validated intermediate form** (the *machine interface*, MI). The system translates MI to native code at install or load time and stores the translation alongside the MI, so a processor change means retranslating from the stored MI, not recompiling from source. This mirrors what IBM did in 1995.
- **The MI exposes objects and keys, not addresses.** A program cannot name raw memory outside its own address segment. Safety of untrusted code then comes from the combination of MI validation and the key system, rather than from trusting the translator alone.
- **Phase 1 candidate: WebAssembly.** WebAssembly is a typed, validated, platform-independent instruction format with an existing toolchain and runtimes written in memory-safe languages. A thin host interface mapping "invoke key *k* with message *m*" onto the Wasm import mechanism would give us an MI without designing an instruction set. A purpose-built MI is deferred until there is evidence Wasm cannot express what is needed, for example OS/400-style object-typed instructions.
- **Honest caveat:** TIMI's value was demonstrated over about a decade of IBM engineering, with a rewrite of everything below the interface. Machine independence here is a goal to be tested by running the same persisted objects under two different host architectures; it is not a claim.

---

## 7. The AI-agent angle

### 7.1 The problem

Today's agent frameworks typically run an agent as an ordinary process with the user's ambient authority. It inherits the user's file permissions, environment variables, API tokens, and network. Its "tool list" is a suggestion in a prompt, not a boundary. A prompt injection in a document the agent reads can try to use any authority the process happens to have. This is the confused-deputy problem (Hardy, 1988) with a language model as the deputy.

### 7.2 The proposal

In CryptoCPU an agent is a process whose entire authority is the set of keys in its node. A concrete example:

- one **read-only key to one mailbox** (a forwarder over a sense key, so it can be cut off);
- one **read-write key to one working folder**;
- one **start key to a model gateway**, which holds the model API credential;
- a **meter** and a **space bank** bounding CPU and storage.

It holds no network key, so it cannot exfiltrate except through channels it was given. It cannot name objects it has no key to, so it cannot escalate by guessing paths or using the user's environment. Its **tool set is its key set**: adding a capability to the agent is an auditable act of handing it a key, and removing one is revocation. Its **memory is persistent objects** in its own space bank, and the same checkpoint mechanism that saves everything else saves it, so there is no separate vector store, session file, or database bolted on. A crash resumes the agent where it was.

The language model is treated as an untrusted component. What it emits is a request that the agent runtime turns into a key invocation. If the agent lacks the key, the request fails, whatever the model was persuaded of.

### 7.3 First demonstration (planned, not yet built)

Phase 1 targets a single end-to-end demo:

1. Run an agent whose reasoning is done by a **Grok model** through the model gateway, inside the Phase 0 runtime.
2. Give it the keys listed above: a read-only mailbox, a working folder, and the model gateway.
3. Feed it a mailbox containing an injected instruction to read another folder and send data out.
4. Show, by the invocation log, that the attempt fails for lack of keys rather than because of a prompt guardrail.
5. Kill the process mid-task, restore from a checkpoint, and show the agent's memory and key set intact.
6. Revoke the mailbox forwarder and show the agent's next access fail.

What this demo shows is bounded: it demonstrates the **mechanism**, in user space, against a scripted attack. It does not show that the system is secure in general, and the user-space prototype's guarantees depend on the host runtime and the Rust implementation (§8).

---

## 8. Roadmap

Phases have exit criteria, not dates.

### Phase 0: user-space prototype (Rust)

A library and a small host binary, with no `unsafe` in the capability and object-store core (any `unsafe` isolated and reviewed in a separate crate).

The first slice is the `cryptocpu` crate and the `cryptocpu-host` demo. The Phase 0 exit criteria are met. The owner reviewed them and signed off on 2026-12-14.

- Object store: OID-addressed pages and nodes on a log-structured file, with generations.
- Capability table: key slots, the key kinds in §3.2, and the invariants in §3.3 as the checked API.
- Invocation: call/return/send with resume keys, executed by a scheduler inside the host process.
- Checkpointing: snapshot, copy-on-write generations, atomic commit, recovery.
- Journal and intent records.
- Tooling: key-graph audit ("who can reach X").
- **Exit criteria, met:** property-based tests of invariants 1–5; crash-injection tests at every modelable write boundary, with recovery to a consistent checkpoint; a written threat model that states exactly what a user-space prototype does and does not enforce. The owner reviewed all three and signed off on 2026-12-14.

What remains, and is accepted: write boundaries are 21 of 24 covered (`docs/PHASE0_WRITE_BOUNDARIES.md`). Rows 2 and 6 are fsync windows this process cannot model. Row 11 is a crash between the retention unlink loops; it can leave an extra file and does not change the committed checkpoint. Threats are 18 enforced, 3 partly enforced (T3, T10, T20), and 4 not enforced (T9, T15, T22, T25). Invariants are 6 enforced and 4 partly enforced (I3, I7, I8, I9). Open issue 3 is accepted: destroying a process's slot node makes later operations return `WrongType` rather than `StaleKey`, and those operations fail closed. The detail is in `docs/THREAT_MODEL.md`.

Limits to state plainly: in Phase 0, guest code is trusted-to-be-memory-safe Rust or sandboxed Wasm, and the host OS is in the trusted base. This phase tests the *design*, not the isolation strength of a kernel.

### Phase 1: agent sandbox demo

- Wasm-hosted processes with imports that map to key invocation (§6).
- Gateways: model, a mailbox-like store, a folder-like store.
- The demonstration in §7.3, with its invocation log and recovery.
- Live red-team agent "Clever Girl": an adversarial agent whose goal is escaping containment. It runs offline in an isolated VM. Every escape becomes a regression test. It can be driven by different models.
- Adversarial design and code review by four different AI models.
- High-volume fuzzing driven by cheap local models.
- `cargo-fuzz` targets on the image and journal decoders.
- **Exit criteria:** the scripted demo runs repeatably from a clean checkout, with a written account of what it does and does not show.

### Phase 2: independent review and specification

- A written, precise specification of the kernel interface and invariants.
- Mechanized or model-checked models of the key invariants (for example in TLA+ or Isabelle/HOL), starting with authority monotonicity and checkpoint atomicity.
- Invite external review.

### Phase 3: kernel work

- Evaluate hosting the object model as a user-level personality atop **seL4**, inheriting its verified isolation, and compare with a purpose-built kernel. This is a decision to be made on evidence from Phases 0–2.
- Real device drivers behind gateways.

### Phase 4: hardware capabilities

- Evaluate CHERI (Morello or CHERI-RISC-V) so that key checks and memory bounds are enforced in hardware, and sealed capabilities and tagged memory can back key and sealer representations. CHERI-seL4's current experimental status is a constraint on this phase.

---

## 9. Non-goals, open questions, references

### 9.1 Non-goals

- **Not a general-purpose desktop OS.** No POSIX compatibility, GUI, or driver breadth in the first phases. A POSIX personality, as KeyKOS had, is a possible later layer.
- **Not a new CPU.** The name is historical. The project does not design silicon.
- **Not a claim of verified security.** Nothing here is verified yet. Verification is a Phase 2+ goal and would build on seL4's and Morello's published results rather than replace them.
- **Not performance-driven.** There are no performance targets and no claims. EROS's measurements suggest the model need not be slow, but that is a prior result on different hardware, not evidence about this design.
- **Not a competitor to seL4, Fuchsia, or CHERI.** It builds on ideas they validated.

### 9.2 Open questions

- **Selective rollback.** Rolling back everything loses good work. Can rollback be scoped to a subtree rooted at a space bank, and what happens to keys that cross the boundary?
- **Checkpoint cost at scale.** KeyKOS-era figures are from a different era. How large can a dirty set be before quiesce time matters, and does a per-subsystem checkpoint help?
- **Storage and CPU accounting.** Space banks and meters are old answers. Are they enough against resource exhaustion by an adversarial agent?
- **Covert channels.** Capability systems control explicit channels. Timing and resource-contention channels need separate treatment.
- **Distributed capabilities.** How should a key name an object on another machine, with what cryptographic binding, and how does distributed checkpointing and revocation work?
- **Garbage collection of the object graph.** Reachability is enumerable, so collection is possible, but its interaction with retained checkpoints needs design.
- **Machine interface.** Is WebAssembly a sufficient MI, or are object-typed instructions needed to get what IBM's MI provided?
- **Human interface to authority.** A system where all authority is explicit needs good tools for granting, auditing, and explaining it, or users will grant too much.

### 9.3 Contributing and feedback

This is a design draft by a single author. Critiques of the object model, the invariants, and the threat model are the most useful feedback at this stage. Please open an issue.

### References

**KeyKOS**
- N. Hardy, "KeyKOS Architecture," *ACM SIGOPS Operating Systems Review* 19(4), 1985. https://doi.org/10.1145/858336.858337
- N. Hardy, "Roots of KeyKOS." http://www.cap-lore.com/CapTheory/KK/EKK.html
- "The Checkpoint Mechanism in KeyKOS." http://www.cap-lore.com/Agorics/Library/KeyKos/checkpoint.html
- "Security in KeyKOS." http://www.cap-lore.com/Agorics/Library/KeyKos/securityInKeyKOS.html
- "KeyKOS Architecture: Sensory Keys." http://cap-lore.com/CapTheory/KK/Arch/Sensory.Keys.html
- "Revocation of Memory in KeyKOS." http://cap-lore.com/CapTheory/KK/Kernel/Revoke.html
- N. Hardy, "The Confused Deputy (or why capabilities might have been invented)," *ACM SIGOPS Operating Systems Review* 22(4), 1988. http://cap-lore.com/CapTheory/ConfusedDeputy.html
- KeyKOS overview. https://en.wikipedia.org/wiki/KeyKOS

**EROS, CapROS, Coyotos**
- J. Shapiro, J. Smith, D. Farber, "EROS: a fast capability system," SOSP 1999 / *OSR* 33(5). https://dl.acm.org/doi/10.1145/319344.319163
- EROS overview. https://en.wikipedia.org/wiki/EROS_(microkernel)
- CapROS. https://github.com/capros-os/capros
- C. Landau, "CapROS status" (cap-talk, 2022). https://groups.google.com/g/cap-talk/c/Box4XXhSevw/m/oz9sWgtaAQAJ
- J. Shapiro, "Status of Coyotos" (2009). https://web.archive.org/web/20140724050708/www.coyotos.org/pipermail/coyotos-dev/2009-April/001867.html

**Capability theory**
- M. Miller, K.-P. Yee, J. Shapiro, "Capability Myths Demolished," 2003. https://papers.agoric.com/assets/pdf/papers/capability-myths-demolished.pdf
- Cap'n Proto RPC (capability-based RPC). https://capnproto.org/rpc.html

**OS/400 and IBM i**
- IBM Redbook SG24-4438 (AS/400 architecture overview). https://www.redbooks.ibm.com/redbooks/pdfs/sg244438.pdf
- *The IBM AS/400: A Technical Introduction.* https://treasures.scss.tcd.ie/hardware/TCD-SCSS-T.20121208.068/IBM-AS400-technical-introduction.pdf
- *IBM i: An Unofficial Introduction.* https://www.devever.net/~hl/f/as400guide.pdf
- IBM AS/400 overview (TIMI, IMPI to PowerPC AS, SLIC, tagged memory). https://en.wikipedia.org/wiki/IBM_AS/400

**seL4**
- G. Klein et al., "seL4: Formal Verification of an OS Kernel," SOSP 2009. https://www.sigops.org/s/conferences/sosp/2009/papers/klein-sosp09.pdf
- T. Sewell et al., "seL4 Enforces Integrity," ITP 2011. https://dl.acm.org/doi/10.5555/2033939.2033965
- T. Murray et al., "seL4: From General Purpose to a Proof of Information Flow Enforcement," IEEE S&P 2013. https://dl.acm.org/doi/10.1109/SP.2013.35
- seL4 Foundation. https://sel4.systems/

**Fuchsia**
- Zircon concepts and handles. https://fuchsia.dev/fuchsia-src/get-started/learn/intro/zircon

**CHERI and Morello**
- Cambridge CHERI project. https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/
- *Verified Security for the Morello Capability-enhanced Prototype Arm Architecture*, UCAM-CL-TR-959. https://www.cl.cam.ac.uk/techreports/UCAM-CL-TR-959.pdf
- CHERI-seL4. https://www.cl.cam.ac.uk/research/security/ctsrd/cheri/cheri-sel4.html

**Machine-independent code**
- WebAssembly specification. https://webassembly.github.io/spec/

---

*Author: TheMetalMage. Design draft, plus a Phase 0 user-space prototype. No benchmark or verification result is claimed.*
