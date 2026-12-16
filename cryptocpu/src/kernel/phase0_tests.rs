// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

//! Phase 0 property, crash, and regression tests.
//!
//! The reference model applies the same operations as [`Kernel`] and the two
//! states are compared after every step. Crash tests mutate store files in
//! place. Ignored tests demonstrate accepted Phase 0 limits.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;

use crate::error::{Error, Result};
use crate::key::{DataRights, Key, KeyKind, KeyLabel, Weaken};
use crate::object::{Header, Object, OBJECT_COST, PAGE_COST, SLOT_COUNT};
use crate::oid::Oid;
use crate::store::{FaultPoint, Store, RETAINED_GENERATIONS};

use super::{AuthReplay, AuthorityAction, Kernel, NewProcess, Program};

const QUOTA: u64 = 1_000_000;

fn in_memory_config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn io_config() -> ProptestConfig {
    // Each case fsyncs a checkpoint or a journal, so the count is smaller than
    // the in-memory properties.
    ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn adaptive(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    match kernel.describe_slot(me, 0)? {
        Some(view) if view.label == KeyLabel::Resume => kernel.reply(me, 0, message),
        _ => Ok(()),
    }
}

fn echo_reply(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    kernel.reply(me, 0, message)
}

fn reply_badge(kernel: &mut Kernel, me: Oid, badge: u64, _message: &[u8]) -> Result<()> {
    kernel.reply(me, 0, &badge.to_le_bytes())
}

fn store_badge(kernel: &mut Kernel, me: Oid, badge: u64, _message: &[u8]) -> Result<()> {
    kernel.write_page(me, 0, 0, &badge.to_le_bytes())
}

fn resume_driver(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    let op = message.first().copied().unwrap_or(0);
    match op {
        1 => {
            kernel.reply(me, 0, b"once")?;
            assert_eq!(kernel.reply(me, 0, b"twice").unwrap_err(), Error::EmptySlot);
            Ok(())
        }
        2 => {
            assert_eq!(
                kernel.copy_key(me, 0, 1, Weaken::None).unwrap_err(),
                Error::NotCopyable
            );
            kernel.reply(me, 0, b"once")
        }
        3 => {
            assert_eq!(
                kernel.store_key(me, 2, 0, 0).unwrap_err(),
                Error::NotCopyable
            );
            kernel.reply(me, 0, b"once")
        }
        4 => {
            assert_eq!(kernel.seal(me, 4, 0, 3, 5).unwrap_err(), Error::NotCopyable);
            kernel.reply(me, 0, b"once")
        }
        5 => {
            assert_eq!(
                kernel.create_forwarder(me, 3, 0, 5).unwrap_err(),
                Error::NotCopyable
            );
            kernel.reply(me, 0, b"once")
        }
        6 => {
            assert_eq!(
                kernel.call(me, 6, b"x", &[0]).unwrap_err(),
                Error::NotCopyable
            );
            kernel.reply(me, 0, b"once")
        }
        7 => {
            kernel.move_key(me, 0, 1)?;
            kernel.reply(me, 1, b"moved")?;
            assert_eq!(kernel.reply(me, 1, b"again").unwrap_err(), Error::EmptySlot);
            Ok(())
        }
        8 => {
            assert_eq!(
                kernel.fetch_key(me, 7, 0, 5).unwrap_err(),
                Error::NotCopyable
            );
            assert!(kernel.describe_slot(me, 5)?.is_none());
            kernel.reply(me, 0, b"once")
        }
        _ => kernel.reply(me, 0, b"once"),
    }
}

struct TmpDir(PathBuf);

impl TmpDir {
    fn new(label: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "cryptocpu-{label}-{}-{nanos}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        Self(path)
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn proc_spec(
    program: u32,
    badge: u64,
    meter_slot: Option<usize>,
    start_slot: usize,
    slots_slot: usize,
) -> NewProcess {
    NewProcess {
        program,
        badge,
        meter_slot,
        start_slot,
        slots_slot,
        recv_start: 1,
        recv_len: 0,
    }
}

fn with_range(mut spec: NewProcess, start: u8, len: u8) -> NewProcess {
    spec.recv_start = start;
    spec.recv_len = len;
    spec
}

fn range_ok(start: u8, len: u8) -> bool {
    let start = usize::from(start);
    let end = start + usize::from(len);
    start != 0 && start < SLOT_COUNT && end <= SLOT_COUNT
}

fn image_of(kernel: &Kernel) -> Vec<u8> {
    kernel.encode_image(kernel.committed_generation).unwrap()
}

fn assert_unchanged(kernel: &mut Kernel, body: impl FnOnce(&mut Kernel) -> Result<()>) {
    let before = image_of(kernel);
    assert!(body(kernel).is_err());
    assert_eq!(image_of(kernel), before);
}

// --- reference model -------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MKind {
    Page(DataRights),
    Node(DataRights),
    Start { badge: u64 },
    Resume { nonce: u64 },
    Forwarder,
    SpaceBank,
    Meter,
    Sealer,
    Unsealer,
    Seal,
    Journal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MKey {
    oid: u128,
    alloc: u64,
    kind: MKind,
    sensory: bool,
}

impl MKey {
    fn fresh(oid: u128, kind: MKind) -> Self {
        Self {
            oid,
            alloc: 1,
            kind,
            sensory: false,
        }
    }

    fn as_sensory(mut self) -> Self {
        self.sensory = true;
        match &mut self.kind {
            MKind::Page(rights) | MKind::Node(rights) => *rights = DataRights::Sense,
            _ => {}
        }
        self
    }

    fn weaken(self, how: Weaken) -> core::result::Result<Self, ()> {
        let target = match how {
            Weaken::None => return Ok(self),
            Weaken::ReadOnly => DataRights::ReadOnly,
            Weaken::Sense => DataRights::Sense,
        };
        match self.kind {
            MKind::Page(rights) => {
                let rights = rights.weaken_to(target).map_err(|_| ())?;
                Ok(Self {
                    kind: MKind::Page(rights),
                    ..self
                })
            }
            MKind::Node(rights) => {
                let rights = rights.weaken_to(target).map_err(|_| ())?;
                Ok(Self {
                    kind: MKind::Node(rights),
                    ..self
                })
            }
            _ => Err(()),
        }
    }
}

fn from_key(key: &Key) -> MKey {
    let kind = match key.kind {
        KeyKind::Page(rights) => MKind::Page(rights),
        KeyKind::Node(rights) => MKind::Node(rights),
        KeyKind::Start { badge } => MKind::Start { badge },
        KeyKind::Resume { nonce } => MKind::Resume { nonce },
        KeyKind::Forwarder => MKind::Forwarder,
        KeyKind::SpaceBank => MKind::SpaceBank,
        KeyKind::Meter => MKind::Meter,
        KeyKind::Sealer => MKind::Sealer,
        KeyKind::Unsealer => MKind::Unsealer,
        KeyKind::Seal => MKind::Seal,
        KeyKind::Journal => MKind::Journal,
    };
    MKey {
        oid: key.oid.raw(),
        alloc: key.alloc,
        kind,
        sensory: key.sensory,
    }
}

fn assert_monotone(src: &MKey, dst: &MKey) {
    assert_eq!(src.oid, dst.oid, "derivation changed oid");
    assert_eq!(src.alloc, dst.alloc, "derivation changed alloc");
    if src.sensory {
        assert!(dst.sensory, "sensory cleared: {src:?} -> {dst:?}");
    }
    match (&src.kind, &dst.kind) {
        (MKind::Page(a), MKind::Page(b)) | (MKind::Node(a), MKind::Node(b)) => {
            assert!(b.rank() <= a.rank(), "rights grew: {src:?} -> {dst:?}");
        }
        (a, b) => assert_eq!(a, b, "kind changed: {src:?} -> {dst:?}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Meta {
    alloc: u64,
    bank: Option<u128>,
    cost: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Body {
    Page,
    Node(Box<[Option<MKey>; SLOT_COUNT]>),
    Process {
        slots: u128,
        program: u32,
        meter: Option<u128>,
        next_resume: u64,
        recv_start: u8,
        recv_len: u8,
        in_call: bool,
    },
    Bank {
        remaining: u64,
        parent: Option<u128>,
        allocated: Vec<u128>,
    },
    Meter {
        remaining: u64,
    },
    Forwarder {
        enabled: bool,
        target: Option<MKey>,
    },
    Sealer {
        brand: u64,
    },
    Unsealer {
        brand: u64,
    },
    Seal {
        brand: u64,
        inner: MKey,
    },
    Journal,
    Tombstone,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Obj {
    meta: Meta,
    body: Body,
}

fn blank_slots() -> [Option<MKey>; SLOT_COUNT] {
    [None; SLOT_COUNT]
}

#[derive(Clone, Debug)]
struct Model {
    objects: BTreeMap<u128, Obj>,
    next_oid: u128,
    next_brand: u64,
    root: u128,
    domains: Vec<u128>,
    journal_seq: u64,
    committed_generation: u64,
}

#[derive(Clone, Debug)]
enum Op {
    CreatePage {
        actor: u8,
        bank: u8,
        dest: u8,
    },
    CreateNode {
        actor: u8,
        bank: u8,
        dest: u8,
    },
    CreateMeter {
        actor: u8,
        bank: u8,
        allowance: u8,
        dest: u8,
    },
    CreateJournal {
        actor: u8,
        bank: u8,
        dest: u8,
    },
    CreateForwarder {
        actor: u8,
        bank: u8,
        target: u8,
        dest: u8,
    },
    CreateBank {
        actor: u8,
        parent: u8,
        quota: u16,
        dest: u8,
    },
    CreateProcess {
        actor: u8,
        bank: u8,
        badge: u16,
        meter: Option<u8>,
        start: u8,
        slots: u8,
        recv_start: u8,
        recv_len: u8,
    },
    CreateSealers {
        actor: u8,
        bank: u8,
        sealer: u8,
        unsealer: u8,
    },
    Seal {
        actor: u8,
        sealer: u8,
        src: u8,
        bank: u8,
        dest: u8,
    },
    Unseal {
        actor: u8,
        unsealer: u8,
        seal: u8,
        dest: u8,
    },
    Copy {
        actor: u8,
        from: u8,
        to: u8,
        weaken: u8,
    },
    Move {
        actor: u8,
        from: u8,
        to: u8,
    },
    Clear {
        actor: u8,
        slot: u8,
    },
    Fetch {
        actor: u8,
        node: u8,
        index: u8,
        dest: u8,
    },
    Store {
        actor: u8,
        node: u8,
        index: u8,
        src: u8,
    },
    Read {
        actor: u8,
        slot: u8,
    },
    Write {
        actor: u8,
        slot: u8,
        byte: u8,
    },
    Disable {
        actor: u8,
        slot: u8,
    },
    Destroy {
        actor: u8,
        slot: u8,
    },
    Call {
        actor: u8,
        slot: u8,
        pass: Vec<u8>,
    },
    Send {
        actor: u8,
        slot: u8,
        pass: Vec<u8>,
    },
}

impl Op {
    fn actor(&self) -> u8 {
        match self {
            Op::CreatePage { actor, .. }
            | Op::CreateNode { actor, .. }
            | Op::CreateMeter { actor, .. }
            | Op::CreateJournal { actor, .. }
            | Op::CreateForwarder { actor, .. }
            | Op::CreateBank { actor, .. }
            | Op::CreateProcess { actor, .. }
            | Op::CreateSealers { actor, .. }
            | Op::Seal { actor, .. }
            | Op::Unseal { actor, .. }
            | Op::Copy { actor, .. }
            | Op::Move { actor, .. }
            | Op::Clear { actor, .. }
            | Op::Fetch { actor, .. }
            | Op::Store { actor, .. }
            | Op::Read { actor, .. }
            | Op::Write { actor, .. }
            | Op::Disable { actor, .. }
            | Op::Destroy { actor, .. }
            | Op::Call { actor, .. }
            | Op::Send { actor, .. } => *actor,
        }
    }
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let slot = 0u8..18;
    let actor = 0u8..4;
    let pages = prop_oneof![
        (actor.clone(), slot.clone(), slot.clone())
            .prop_map(|(actor, bank, dest)| { Op::CreatePage { actor, bank, dest } }),
        (actor.clone(), slot.clone(), slot.clone())
            .prop_map(|(actor, bank, dest)| { Op::CreateNode { actor, bank, dest } }),
        (actor.clone(), slot.clone(), 0u8..4, slot.clone()).prop_map(
            |(actor, bank, allowance, dest)| Op::CreateMeter {
                actor,
                bank,
                allowance,
                dest,
            },
        ),
        (actor.clone(), slot.clone(), slot.clone())
            .prop_map(|(actor, bank, dest)| { Op::CreateJournal { actor, bank, dest } }),
        (actor.clone(), slot.clone(), slot.clone(), slot.clone()).prop_map(
            |(actor, bank, target, dest)| Op::CreateForwarder {
                actor,
                bank,
                target,
                dest,
            },
        ),
        (actor.clone(), slot.clone(), 0u16..8192, slot.clone()).prop_map(
            |(actor, parent, quota, dest)| Op::CreateBank {
                actor,
                parent,
                quota,
                dest,
            },
        ),
    ];
    let meter = prop_oneof![Just(None), slot.clone().prop_map(Some)];
    let rest = prop_oneof![
        (
            actor.clone(),
            slot.clone(),
            0u16..1000,
            meter,
            slot.clone(),
            slot.clone()
        )
            .prop_map(|(actor, bank, badge, meter, start, slots)| {
                Op::CreateProcess {
                    actor,
                    bank,
                    badge,
                    meter,
                    start,
                    slots,
                    recv_start: 1,
                    recv_len: 0,
                }
            }),
        (actor.clone(), slot.clone(), slot.clone(), slot.clone()).prop_map(
            |(actor, bank, sealer, unsealer)| Op::CreateSealers {
                actor,
                bank,
                sealer,
                unsealer,
            },
        ),
        (
            actor.clone(),
            slot.clone(),
            slot.clone(),
            slot.clone(),
            slot.clone()
        )
            .prop_map(|(actor, sealer, src, bank, dest)| Op::Seal {
                actor,
                sealer,
                src,
                bank,
                dest,
            }),
        (actor.clone(), slot.clone(), slot.clone(), slot.clone()).prop_map(
            |(actor, unsealer, seal, dest)| Op::Unseal {
                actor,
                unsealer,
                seal,
                dest,
            },
        ),
        (actor.clone(), slot.clone(), slot.clone(), 0u8..3).prop_map(
            |(actor, from, to, weaken)| {
                Op::Copy {
                    actor,
                    from,
                    to,
                    weaken,
                }
            }
        ),
        (actor.clone(), slot.clone(), slot.clone()).prop_map(|(actor, from, to)| Op::Move {
            actor,
            from,
            to,
        }),
        (actor.clone(), slot.clone()).prop_map(|(actor, slot)| Op::Clear { actor, slot }),
        (actor.clone(), slot.clone(), slot.clone(), slot.clone()).prop_map(
            |(actor, node, index, dest)| Op::Fetch {
                actor,
                node,
                index,
                dest,
            },
        ),
        (actor.clone(), slot.clone(), slot.clone(), slot.clone()).prop_map(
            |(actor, node, index, src)| Op::Store {
                actor,
                node,
                index,
                src,
            },
        ),
    ];
    let tail = prop_oneof![
        (actor.clone(), slot.clone()).prop_map(|(actor, slot)| Op::Read { actor, slot }),
        (actor.clone(), slot.clone(), any::<u8>()).prop_map(|(actor, slot, byte)| Op::Write {
            actor,
            slot,
            byte,
        }),
        (actor.clone(), slot.clone()).prop_map(|(actor, slot)| Op::Disable { actor, slot }),
        (actor.clone(), slot.clone()).prop_map(|(actor, slot)| Op::Destroy { actor, slot }),
        (
            actor.clone(),
            slot.clone(),
            prop::collection::vec(slot.clone(), 0..4)
        )
            .prop_map(|(actor, slot, pass)| Op::Call { actor, slot, pass }),
        (actor, slot, prop::collection::vec(0u8..18, 0..4))
            .prop_map(|(actor, slot, pass)| Op::Send { actor, slot, pass }),
    ];
    prop_oneof![pages, rest, tail]
}

impl Model {
    fn boot(quota: u64) -> Self {
        let bank = 1u128;
        let slots = 2u128;
        let root = 3u128;
        let mut node_slots = blank_slots();
        node_slots[0] = Some(MKey::fresh(bank, MKind::SpaceBank));
        let mut objects = BTreeMap::new();
        objects.insert(
            bank,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: None,
                    cost: 0,
                },
                body: Body::Bank {
                    remaining: quota,
                    parent: None,
                    allocated: Vec::new(),
                },
            },
        );
        objects.insert(
            slots,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: None,
                    cost: 0,
                },
                body: Body::Node(Box::new(node_slots)),
            },
        );
        objects.insert(
            root,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: None,
                    cost: 0,
                },
                body: Body::Process {
                    slots,
                    program: 0,
                    meter: None,
                    next_resume: 1,
                    recv_start: 1,
                    recv_len: 0,
                    in_call: false,
                },
            },
        );
        Self {
            objects,
            next_oid: 4,
            next_brand: 1,
            root,
            domains: vec![root],
            journal_seq: 0,
            committed_generation: 0,
        }
    }

    fn actor_raw(&self, index: u8) -> u128 {
        self.domains[index as usize % self.domains.len()]
    }

    fn apply(&mut self, op: &Op) -> core::result::Result<(), ()> {
        let mut next = self.clone();
        let result = next.dispatch(op);
        *self = next;
        result
    }

    fn dispatch(&mut self, op: &Op) -> core::result::Result<(), ()> {
        match op {
            Op::CreatePage { actor, bank, dest } => self.op_create_page(*actor, *bank, *dest),
            Op::CreateNode { actor, bank, dest } => self.op_mint_object(
                *actor,
                *bank,
                *dest,
                OBJECT_COST,
                Body::Node(Box::new(blank_slots())),
                |oid| MKey::fresh(oid, MKind::Node(DataRights::ReadWrite)),
            ),
            Op::CreateMeter {
                actor,
                bank,
                allowance,
                dest,
            } => self.op_mint_object(
                *actor,
                *bank,
                *dest,
                OBJECT_COST,
                Body::Meter {
                    remaining: u64::from(*allowance),
                },
                |oid| MKey::fresh(oid, MKind::Meter),
            ),
            Op::CreateJournal { actor, bank, dest } => {
                self.op_mint_object(*actor, *bank, *dest, OBJECT_COST, Body::Journal, |oid| {
                    MKey::fresh(oid, MKind::Journal)
                })
            }
            Op::CreateForwarder {
                actor,
                bank,
                target,
                dest,
            } => self.op_create_forwarder(*actor, *bank, *target, *dest),
            Op::CreateBank {
                actor,
                parent,
                quota,
                dest,
            } => self.op_create_bank(*actor, *parent, u64::from(*quota), *dest),
            Op::CreateProcess {
                actor,
                bank,
                badge,
                meter,
                start,
                slots,
                recv_start,
                recv_len,
            } => self.op_create_process(
                *actor,
                *bank,
                u64::from(*badge),
                *meter,
                (*start, *slots),
                (*recv_start, *recv_len),
            ),
            Op::CreateSealers {
                actor,
                bank,
                sealer,
                unsealer,
            } => self.op_create_sealers(*actor, *bank, *sealer, *unsealer),
            Op::Seal {
                actor,
                sealer,
                src,
                bank,
                dest,
            } => self.op_seal(*actor, *sealer, *src, *bank, *dest),
            Op::Unseal {
                actor,
                unsealer,
                seal,
                dest,
            } => self.op_unseal(*actor, *unsealer, *seal, *dest),
            Op::Copy {
                actor,
                from,
                to,
                weaken,
            } => self.op_copy(*actor, *from, *to, *weaken),
            Op::Move { actor, from, to } => self.op_move(*actor, *from, *to),
            Op::Clear { actor, slot } => self.op_clear(*actor, *slot),
            Op::Fetch {
                actor,
                node,
                index,
                dest,
            } => self.op_fetch(*actor, *node, *index, *dest),
            Op::Store {
                actor,
                node,
                index,
                src,
            } => self.op_store(*actor, *node, *index, *src),
            Op::Read { actor, slot } => self.op_read(*actor, *slot),
            Op::Write { actor, slot, .. } => self.op_write(*actor, *slot),
            Op::Disable { actor, slot } => self.op_disable(*actor, *slot),
            Op::Destroy { actor, slot } => self.op_destroy(*actor, *slot),
            Op::Call { actor, slot, pass } => self.op_invoke(*actor, *slot, pass, true),
            Op::Send { actor, slot, pass } => self.op_invoke(*actor, *slot, pass, false),
        }
    }

    fn idx(&self, slot: u8) -> core::result::Result<usize, ()> {
        let slot = slot as usize;
        if slot < SLOT_COUNT {
            Ok(slot)
        } else {
            Err(())
        }
    }

    fn slots_of(&self, actor: u8) -> core::result::Result<u128, ()> {
        match self.objects.get(&self.actor_raw(actor)) {
            Some(Obj {
                body: Body::Process { slots, .. },
                ..
            }) => Ok(*slots),
            _ => Err(()),
        }
    }

    fn node_get(&self, node: u128, index: usize) -> core::result::Result<Option<MKey>, ()> {
        match self.objects.get(&node) {
            Some(Obj {
                body: Body::Node(slots),
                ..
            }) => Ok(slots[index]),
            _ => Err(()),
        }
    }

    fn slot_at(&self, actor: u8, slot: u8) -> core::result::Result<Option<MKey>, ()> {
        let index = self.idx(slot)?;
        let slots = self.slots_of(actor)?;
        self.node_get(slots, index)
    }

    fn slot_key(&self, actor: u8, slot: u8) -> core::result::Result<MKey, ()> {
        self.slot_at(actor, slot)?.ok_or(())
    }

    fn set_slot(&mut self, actor: u8, slot: u8, key: Option<MKey>) -> core::result::Result<(), ()> {
        let index = self.idx(slot)?;
        let slots = self.slots_of(actor)?;
        match self.objects.get_mut(&slots) {
            Some(Obj {
                body: Body::Node(slots),
                ..
            }) => {
                slots[index] = key;
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn set_slot_oid(
        &mut self,
        process: u128,
        slot: usize,
        key: Option<MKey>,
    ) -> core::result::Result<(), ()> {
        let slots = match self.objects.get(&process) {
            Some(Obj {
                body: Body::Process { slots, .. },
                ..
            }) => *slots,
            _ => return Err(()),
        };
        match self.objects.get_mut(&slots) {
            Some(Obj {
                body: Body::Node(slots),
                ..
            }) => {
                slots[slot] = key;
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn lookup(&self, key: &MKey) -> core::result::Result<&Obj, ()> {
        match self.objects.get(&key.oid) {
            Some(obj) if matches!(obj.body, Body::Tombstone) => Err(()),
            Some(obj) if obj.meta.alloc != key.alloc => Err(()),
            Some(obj) => Ok(obj),
            None => Err(()),
        }
    }

    fn resolve(&self, mut key: MKey) -> core::result::Result<MKey, ()> {
        let mut sensory = key.sensory;
        for _ in 0..32 {
            if !matches!(key.kind, MKind::Forwarder) {
                break;
            }
            let target = match self.lookup(&key)?.body {
                Body::Forwarder {
                    enabled: true,
                    target: Some(target),
                } => target,
                Body::Forwarder { .. } => return Err(()),
                _ => return Err(()),
            };
            sensory = sensory || target.sensory;
            key = target;
        }
        if matches!(key.kind, MKind::Forwarder) {
            return Err(());
        }
        if sensory {
            key = key.as_sensory();
        }
        self.lookup(&key)?;
        Ok(key)
    }

    fn bank_key(&self, actor: u8, slot: u8) -> core::result::Result<MKey, ()> {
        let key = self.resolve(self.slot_key(actor, slot)?)?;
        if key.sensory || !matches!(key.kind, MKind::SpaceBank) {
            return Err(());
        }
        self.lookup(&key)?;
        Ok(key)
    }

    fn debit(&mut self, bank: u128, cost: u64) -> core::result::Result<(), ()> {
        match self.objects.get_mut(&bank) {
            Some(Obj {
                body: Body::Bank { remaining, .. },
                ..
            }) => {
                if *remaining < cost {
                    return Err(());
                }
                *remaining -= cost;
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn credit(&mut self, bank: u128, amount: u64) {
        if let Some(Obj {
            body: Body::Bank { remaining, .. },
            ..
        }) = self.objects.get_mut(&bank)
        {
            *remaining = remaining.saturating_add(amount);
        }
    }

    fn unlink(&mut self, bank: u128, child: u128) {
        if let Some(Obj {
            body: Body::Bank { allocated, .. },
            ..
        }) = self.objects.get_mut(&bank)
        {
            allocated.retain(|oid| *oid != child);
        }
    }

    fn register(&mut self, bank: u128, child: u128) {
        if let Some(Obj {
            body: Body::Bank { allocated, .. },
            ..
        }) = self.objects.get_mut(&bank)
        {
            allocated.push(child);
        }
    }

    fn alloc(&mut self) -> u128 {
        let oid = self.next_oid;
        self.next_oid += 1;
        oid
    }

    fn destroy_oid(&mut self, oid: u128) -> core::result::Result<(), ()> {
        let is_bank = match self.objects.get(&oid) {
            None => return Err(()),
            Some(Obj {
                body: Body::Tombstone,
                ..
            }) => return Ok(()),
            Some(Obj {
                body: Body::Bank { .. },
                ..
            }) => true,
            Some(_) => false,
        };
        if is_bank {
            let children = match self.objects.get(&oid) {
                Some(Obj {
                    body: Body::Bank { allocated, .. },
                    ..
                }) => allocated.clone(),
                _ => Vec::new(),
            };
            for child in children {
                if child != oid {
                    self.destroy_oid(child)?;
                }
            }
        }
        let (parent, refund, alloc) = match self.objects.get(&oid) {
            Some(Obj {
                body: Body::Tombstone,
                ..
            }) => return Ok(()),
            Some(Obj {
                meta,
                body: Body::Bank {
                    remaining, parent, ..
                },
            }) => (*parent, remaining.saturating_add(meta.cost), meta.alloc),
            Some(obj) => (obj.meta.bank, obj.meta.cost, obj.meta.alloc),
            None => return Err(()),
        };
        if let Some(parent) = parent {
            self.credit(parent, refund);
            self.unlink(parent, oid);
        }
        self.objects.insert(
            oid,
            Obj {
                meta: Meta {
                    alloc: alloc.saturating_add(1),
                    bank: None,
                    cost: 0,
                },
                body: Body::Tombstone,
            },
        );
        Ok(())
    }

    fn op_create_page(&mut self, actor: u8, bank: u8, dest: u8) -> core::result::Result<(), ()> {
        self.op_mint_object(actor, bank, dest, PAGE_COST, Body::Page, |oid| {
            MKey::fresh(oid, MKind::Page(DataRights::ReadWrite))
        })
    }

    fn op_mint_object(
        &mut self,
        actor: u8,
        bank_slot: u8,
        dest: u8,
        cost: u64,
        body: Body,
        key_of: impl FnOnce(u128) -> MKey,
    ) -> core::result::Result<(), ()> {
        self.idx(dest)?;
        let bank = self.bank_key(actor, bank_slot)?;
        self.debit(bank.oid, cost)?;
        let oid = self.alloc();
        self.objects.insert(
            oid,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost,
                },
                body,
            },
        );
        self.register(bank.oid, oid);
        if self.set_slot(actor, dest, Some(key_of(oid))).is_err() {
            let _ = self.destroy_oid(oid);
            return Err(());
        }
        Ok(())
    }

    fn op_create_forwarder(
        &mut self,
        actor: u8,
        bank_slot: u8,
        target_slot: u8,
        dest: u8,
    ) -> core::result::Result<(), ()> {
        self.idx(dest)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let target = self.slot_key(actor, target_slot)?;
        if matches!(target.kind, MKind::Resume { .. }) {
            return Err(());
        }
        self.debit(bank.oid, OBJECT_COST)?;
        let oid = self.alloc();
        self.objects.insert(
            oid,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Forwarder {
                    enabled: true,
                    target: Some(target),
                },
            },
        );
        self.register(bank.oid, oid);
        if self
            .set_slot(actor, dest, Some(MKey::fresh(oid, MKind::Forwarder)))
            .is_err()
        {
            let _ = self.destroy_oid(oid);
            return Err(());
        }
        Ok(())
    }

    fn op_create_bank(
        &mut self,
        actor: u8,
        parent_slot: u8,
        quota: u64,
        dest: u8,
    ) -> core::result::Result<(), ()> {
        self.idx(dest)?;
        let parent = self.bank_key(actor, parent_slot)?;
        let reserve = OBJECT_COST.saturating_add(quota);
        self.debit(parent.oid, reserve)?;
        let oid = self.alloc();
        self.objects.insert(
            oid,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(parent.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Bank {
                    remaining: quota,
                    parent: Some(parent.oid),
                    allocated: Vec::new(),
                },
            },
        );
        self.register(parent.oid, oid);
        if self
            .set_slot(actor, dest, Some(MKey::fresh(oid, MKind::SpaceBank)))
            .is_err()
        {
            let _ = self.destroy_oid(oid);
            return Err(());
        }
        Ok(())
    }

    fn funds(&self, bank: u128, cost: u64) -> core::result::Result<(), ()> {
        match self.objects.get(&bank) {
            Some(Obj {
                body: Body::Bank { remaining, .. },
                ..
            }) if *remaining >= cost => Ok(()),
            Some(Obj {
                body: Body::Bank { .. },
                ..
            }) => Err(()),
            _ => Err(()),
        }
    }

    fn op_create_process(
        &mut self,
        actor: u8,
        bank_slot: u8,
        badge: u64,
        meter_slot: Option<u8>,
        place: (u8, u8),
        recv: (u8, u8),
    ) -> core::result::Result<(), ()> {
        let (start, slots_slot) = place;
        let (recv_start, recv_len) = recv;
        if !range_ok(recv_start, recv_len) {
            return Err(());
        }
        self.idx(start)?;
        self.idx(slots_slot)?;
        if let Some(slot) = meter_slot {
            self.idx(slot)?;
        }
        if start == slots_slot {
            return Err(());
        }
        let bank = self.bank_key(actor, bank_slot)?;
        let meter = match meter_slot {
            None => None,
            Some(slot) => {
                let key = self.resolve(self.slot_key(actor, slot)?)?;
                if key.sensory || !matches!(key.kind, MKind::Meter) {
                    return Err(());
                }
                self.lookup(&key)?;
                Some(key.oid)
            }
        };
        self.funds(bank.oid, OBJECT_COST.saturating_mul(2))?;
        self.debit(bank.oid, OBJECT_COST)?;
        let slots = self.alloc();
        self.objects.insert(
            slots,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Node(Box::new(blank_slots())),
            },
        );
        self.register(bank.oid, slots);
        self.debit(bank.oid, OBJECT_COST)?;
        let proc = self.alloc();
        self.objects.insert(
            proc,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Process {
                    slots,
                    program: 1,
                    meter,
                    next_resume: 1,
                    recv_start,
                    recv_len,
                    in_call: false,
                },
            },
        );
        self.register(bank.oid, proc);
        self.set_slot(
            actor,
            start,
            Some(MKey::fresh(proc, MKind::Start { badge })),
        )?;
        self.set_slot(
            actor,
            slots_slot,
            Some(MKey::fresh(slots, MKind::Node(DataRights::ReadWrite))),
        )?;
        self.domains.push(proc);
        Ok(())
    }

    fn op_create_sealers(
        &mut self,
        actor: u8,
        bank_slot: u8,
        sealer_slot: u8,
        unsealer_slot: u8,
    ) -> core::result::Result<(), ()> {
        self.idx(sealer_slot)?;
        self.idx(unsealer_slot)?;
        if sealer_slot == unsealer_slot {
            return Err(());
        }
        let bank = self.bank_key(actor, bank_slot)?;
        self.funds(bank.oid, OBJECT_COST.saturating_mul(2))?;
        let brand = self.next_brand;
        self.next_brand += 1;
        self.debit(bank.oid, OBJECT_COST)?;
        let sealer = self.alloc();
        self.objects.insert(
            sealer,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Sealer { brand },
            },
        );
        self.register(bank.oid, sealer);
        self.debit(bank.oid, OBJECT_COST)?;
        let unsealer = self.alloc();
        self.objects.insert(
            unsealer,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Unsealer { brand },
            },
        );
        self.register(bank.oid, unsealer);
        self.set_slot(actor, sealer_slot, Some(MKey::fresh(sealer, MKind::Sealer)))?;
        self.set_slot(
            actor,
            unsealer_slot,
            Some(MKey::fresh(unsealer, MKind::Unsealer)),
        )?;
        Ok(())
    }

    fn op_seal(
        &mut self,
        actor: u8,
        sealer_slot: u8,
        src_slot: u8,
        bank_slot: u8,
        dest: u8,
    ) -> core::result::Result<(), ()> {
        self.idx(dest)?;
        let sealer = self.resolve(self.slot_key(actor, sealer_slot)?)?;
        if sealer.sensory {
            return Err(());
        }
        let brand = match self.lookup(&sealer)?.body {
            Body::Sealer { brand } => brand,
            _ => return Err(()),
        };
        let inner = self.slot_key(actor, src_slot)?;
        if matches!(inner.kind, MKind::Resume { .. }) {
            return Err(());
        }
        let bank = self.bank_key(actor, bank_slot)?;
        self.debit(bank.oid, OBJECT_COST)?;
        let oid = self.alloc();
        self.objects.insert(
            oid,
            Obj {
                meta: Meta {
                    alloc: 1,
                    bank: Some(bank.oid),
                    cost: OBJECT_COST,
                },
                body: Body::Seal { brand, inner },
            },
        );
        self.register(bank.oid, oid);
        if self
            .set_slot(actor, dest, Some(MKey::fresh(oid, MKind::Seal)))
            .is_err()
        {
            let _ = self.destroy_oid(oid);
            return Err(());
        }
        Ok(())
    }

    fn op_unseal(
        &mut self,
        actor: u8,
        unsealer_slot: u8,
        seal_slot: u8,
        dest: u8,
    ) -> core::result::Result<(), ()> {
        let unsealer = self.resolve(self.slot_key(actor, unsealer_slot)?)?;
        if unsealer.sensory {
            return Err(());
        }
        let brand = match self.lookup(&unsealer)?.body {
            Body::Unsealer { brand } => brand,
            _ => return Err(()),
        };
        let sealed = self.resolve(self.slot_key(actor, seal_slot)?)?;
        if !matches!(sealed.kind, MKind::Seal) {
            return Err(());
        }
        let inner = match self.lookup(&sealed)?.body {
            Body::Seal {
                brand: sealed_brand,
                inner,
            } if sealed_brand == brand => inner,
            Body::Seal { .. } => return Err(()),
            _ => return Err(()),
        };
        self.set_slot(actor, dest, Some(inner))?;
        Ok(())
    }

    fn op_copy(&mut self, actor: u8, from: u8, to: u8, weaken: u8) -> core::result::Result<(), ()> {
        let key = self.slot_key(actor, from)?;
        if matches!(key.kind, MKind::Resume { .. }) {
            return Err(());
        }
        let how = match weaken {
            0 => Weaken::None,
            1 => Weaken::ReadOnly,
            _ => Weaken::Sense,
        };
        let derived = key.weaken(how)?;
        assert_monotone(&key, &derived);
        self.set_slot(actor, to, Some(derived))?;
        Ok(())
    }

    fn op_move(&mut self, actor: u8, from: u8, to: u8) -> core::result::Result<(), ()> {
        let key = self.slot_key(actor, from)?;
        self.set_slot(actor, to, Some(key))?;
        if from != to {
            self.set_slot(actor, from, None)?;
        }
        Ok(())
    }

    fn op_clear(&mut self, actor: u8, slot: u8) -> core::result::Result<(), ()> {
        let _ = self.slots_of(actor)?;
        self.set_slot(actor, slot, None)
    }

    fn op_fetch(
        &mut self,
        actor: u8,
        node_slot: u8,
        index: u8,
        dest: u8,
    ) -> core::result::Result<(), ()> {
        let node_key = self.resolve(self.slot_key(actor, node_slot)?)?;
        let rights = match node_key.kind {
            MKind::Node(rights) => rights,
            _ => return Err(()),
        };
        let index = self.idx(index)?;
        let stored = {
            let obj = self.lookup(&node_key)?;
            let Body::Node(slots) = &obj.body else {
                return Err(());
            };
            slots[index].ok_or(())?
        };
        if matches!(stored.kind, MKind::Resume { .. }) {
            return Err(());
        }
        let derived = if rights == DataRights::Sense {
            stored.as_sensory()
        } else {
            stored
        };
        assert_monotone(&stored, &derived);
        self.set_slot(actor, dest, Some(derived))?;
        Ok(())
    }

    fn op_store(
        &mut self,
        actor: u8,
        node_slot: u8,
        index: u8,
        src_slot: u8,
    ) -> core::result::Result<(), ()> {
        let node_key = self.resolve(self.slot_key(actor, node_slot)?)?;
        match node_key.kind {
            MKind::Node(DataRights::ReadWrite) if !node_key.sensory => {}
            MKind::Node(_) => return Err(()),
            _ => return Err(()),
        }
        let src = self.slot_key(actor, src_slot)?;
        if matches!(src.kind, MKind::Resume { .. }) {
            return Err(());
        }
        let index = self.idx(index)?;
        self.lookup(&node_key)?;
        match self.objects.get_mut(&node_key.oid) {
            Some(Obj {
                meta,
                body: Body::Node(slots),
            }) if meta.alloc == node_key.alloc => {
                slots[index] = Some(src);
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn op_read(&self, actor: u8, slot: u8) -> core::result::Result<(), ()> {
        let key = self.resolve(self.slot_key(actor, slot)?)?;
        if matches!(key.kind, MKind::Page(_)) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn op_write(&self, actor: u8, slot: u8) -> core::result::Result<(), ()> {
        let key = self.resolve(self.slot_key(actor, slot)?)?;
        match key.kind {
            MKind::Page(DataRights::ReadWrite) if !key.sensory => Ok(()),
            _ => Err(()),
        }
    }

    fn op_disable(&mut self, actor: u8, slot: u8) -> core::result::Result<(), ()> {
        let key = self.slot_key(actor, slot)?;
        if key.sensory || !matches!(key.kind, MKind::Forwarder) {
            return Err(());
        }
        match self.objects.get_mut(&key.oid) {
            Some(Obj {
                meta,
                body: Body::Forwarder { enabled, .. },
            }) if meta.alloc == key.alloc => {
                *enabled = false;
                Ok(())
            }
            _ => Err(()),
        }
    }

    fn op_destroy(&mut self, actor: u8, slot: u8) -> core::result::Result<(), ()> {
        let key = self.slot_key(actor, slot)?;
        if key.sensory {
            return Err(());
        }
        self.lookup(&key)?;
        match key.kind {
            MKind::Page(DataRights::ReadWrite) | MKind::Node(DataRights::ReadWrite) => {}
            MKind::Forwarder
            | MKind::SpaceBank
            | MKind::Meter
            | MKind::Sealer
            | MKind::Unsealer
            | MKind::Seal
            | MKind::Journal => {}
            _ => return Err(()),
        }
        self.destroy_oid(key.oid)
    }

    fn charge_meter(&mut self, actor: u8) -> core::result::Result<(), ()> {
        let oid = self.actor_raw(actor);
        let meter = match self.objects.get(&oid) {
            Some(Obj {
                body: Body::Process { meter, .. },
                ..
            }) => *meter,
            _ => return Err(()),
        };
        let Some(meter) = meter else {
            return Ok(());
        };
        match self.objects.get_mut(&meter) {
            Some(Obj {
                body: Body::Meter { remaining },
                ..
            }) => {
                if *remaining == 0 {
                    return Err(());
                }
                *remaining -= 1;
                Ok(())
            }
            Some(Obj {
                body: Body::Tombstone,
                ..
            }) => Err(()),
            _ => Err(()),
        }
    }

    fn collect_pass(&self, actor: u8, pass: &[u8]) -> core::result::Result<Vec<MKey>, ()> {
        if pass.len() > SLOT_COUNT {
            return Err(());
        }
        let mut keys = Vec::with_capacity(pass.len());
        for slot in pass {
            let key = self.slot_key(actor, *slot)?;
            if matches!(key.kind, MKind::Resume { .. }) {
                return Err(());
            }
            keys.push(key);
        }
        Ok(keys)
    }

    fn deposit_would_fail(
        &self,
        callee: u128,
        wants_resume: bool,
        passed: &[MKey],
    ) -> core::result::Result<(u128, u8), ()> {
        let (slots, recv_start, recv_len) = match self.objects.get(&callee) {
            Some(Obj {
                body:
                    Body::Process {
                        slots,
                        recv_start,
                        recv_len,
                        ..
                    },
                ..
            }) => (*slots, *recv_start, *recv_len),
            _ => return Err(()),
        };
        if passed.len() > usize::from(recv_len) {
            return Err(());
        }
        if wants_resume && self.node_get(slots, 0)?.is_some() {
            return Err(());
        }
        let base = usize::from(recv_start);
        for offset in 0..passed.len() {
            if self.node_get(slots, base + offset)?.is_some() {
                return Err(());
            }
        }
        Ok((slots, recv_start))
    }

    fn deposit(
        &mut self,
        callee: u128,
        resume: Option<MKey>,
        passed: &[MKey],
    ) -> core::result::Result<(), ()> {
        let (_slots, recv_start) = self.deposit_would_fail(callee, resume.is_some(), passed)?;
        let base = usize::from(recv_start);
        if let Some(resume) = resume {
            self.set_slot_oid(callee, 0, Some(resume))?;
        }
        for (offset, key) in passed.iter().enumerate() {
            assert_monotone(key, key);
            self.set_slot_oid(callee, base + offset, Some(*key))?;
        }
        Ok(())
    }

    fn begin_call(&mut self, actor: u8) -> core::result::Result<(u64, u64), ()> {
        let oid = self.actor_raw(actor);
        match self.objects.get_mut(&oid) {
            Some(Obj {
                meta,
                body:
                    Body::Process {
                        next_resume,
                        in_call,
                        ..
                    },
            }) => {
                if *in_call {
                    return Err(());
                }
                let nonce = *next_resume;
                *next_resume = next_resume.wrapping_add(1);
                *in_call = true;
                Ok((nonce, meta.alloc))
            }
            _ => Err(()),
        }
    }

    fn end_call(&mut self, actor: u8) {
        let oid = self.actor_raw(actor);
        if let Some(Obj {
            body: Body::Process { in_call, .. },
            ..
        }) = self.objects.get_mut(&oid)
        {
            *in_call = false;
        }
    }

    fn op_invoke(
        &mut self,
        actor: u8,
        slot: u8,
        pass: &[u8],
        wants_reply: bool,
    ) -> core::result::Result<(), ()> {
        let key = match self.resolve(match self.slot_key(actor, slot) {
            Ok(key) => key,
            Err(()) => return Err(()),
        }) {
            Ok(key) => key,
            Err(()) => return Err(()),
        };
        if key.sensory {
            return Err(());
        }
        let MKind::Start { .. } = key.kind else {
            return Err(());
        };
        let program = match self.lookup(&key)?.body {
            Body::Process { program, .. } => program,
            _ => return Err(()),
        };
        self.charge_meter(actor)?;
        let passed = match self.collect_pass(actor, pass) {
            Ok(keys) => keys,
            Err(()) => return Err(()),
        };
        if self
            .deposit_would_fail(key.oid, wants_reply, &passed)
            .is_err()
        {
            return Err(());
        }
        let resume = if wants_reply {
            match self.begin_call(actor) {
                Ok((nonce, alloc)) => Some(MKey {
                    oid: self.actor_raw(actor),
                    alloc,
                    kind: MKind::Resume { nonce },
                    sensory: false,
                }),
                Err(()) => return Err(()),
            }
        } else {
            None
        };
        if self.deposit(key.oid, resume, &passed).is_err() {
            if wants_reply {
                self.end_call(actor);
            }
            return Err(());
        }
        if program > 1 {
            if wants_reply {
                self.end_call(actor);
                let _ = self.set_slot_oid(key.oid, 0, None);
            }
            self.clear_model_inbox(key.oid, &passed);
            return Err(());
        }
        if wants_reply {
            // The adaptive program replies, which clears the resume slot.
            self.set_slot_oid(key.oid, 0, None)?;
            self.end_call(actor);
        }
        self.clear_model_inbox(key.oid, &passed);
        Ok(())
    }

    fn clear_model_inbox(&mut self, callee: u128, delivered: &[MKey]) {
        let (slots, start) = match self.objects.get(&callee) {
            Some(Obj {
                body: Body::Process {
                    slots, recv_start, ..
                },
                ..
            }) => (*slots, usize::from(*recv_start)),
            _ => return,
        };
        for (offset, expected) in delivered.iter().enumerate() {
            let index = start + offset;
            let Ok(Some(key)) = self.node_get(slots, index) else {
                continue;
            };
            if key == *expected {
                let _ = self.set_slot_oid(callee, index, None);
            }
        }
    }

    fn assert_matches(&self, kernel: &Kernel) {
        assert_eq!(self.next_oid, kernel.next_oid, "next_oid");
        assert_eq!(self.next_brand, kernel.next_brand, "next_brand");
        assert_eq!(self.root, kernel.root.raw(), "root");
        assert_eq!(self.journal_seq, kernel.journal_seq, "journal_seq");
        assert_eq!(
            self.committed_generation, kernel.committed_generation,
            "generation"
        );
        assert_eq!(
            self.objects.len(),
            kernel.objects.len(),
            "object count model {:?} kernel {:?}",
            self.objects.keys().collect::<Vec<_>>(),
            kernel
                .objects
                .keys()
                .map(|oid| oid.raw())
                .collect::<Vec<_>>()
        );
        for (oid, object) in &kernel.objects {
            let raw = oid.raw();
            let Some(model_obj) = self.objects.get(&raw) else {
                panic!("kernel object {raw:#x} missing from model");
            };
            assert_obj(raw, object, model_obj);
            assert!(raw < kernel.next_oid, "oid {raw:#x} reused or unordered");
        }
        for &raw in &self.domains {
            let actor = Oid(raw);
            if let Ok(got) = kernel.reachable_from(actor) {
                let got: BTreeSet<u128> = got.into_iter().map(|oid| oid.raw()).collect();
                let expect = reference_reachable(kernel, actor).expect("reference walk");
                assert_eq!(got, expect, "reachable_from {raw:#x}");
            }
        }
        for oid in kernel.objects.keys() {
            let got: BTreeSet<u128> = kernel
                .holders_of(*oid)
                .into_iter()
                .map(|id| id.raw())
                .collect();
            assert_eq!(got, reference_holders(kernel, *oid), "holders_of {oid}");
        }
    }
}

fn assert_header(oid: u128, header: &Header, meta: &Meta) {
    assert_eq!(header.alloc, meta.alloc, "alloc {oid:#x}");
    assert_eq!(
        header.bank.map(|bank| bank.raw()),
        meta.bank,
        "bank {oid:#x}"
    );
    assert_eq!(header.cost, meta.cost, "cost {oid:#x}");
}

fn assert_obj(oid: u128, object: &Object, model: &Obj) {
    match (object, &model.body) {
        (Object::Page(page), Body::Page) => assert_header(oid, &page.header, &model.meta),
        (Object::Node(node), Body::Node(slots)) => {
            assert_header(oid, &node.header, &model.meta);
            for (index, (kernel_slot, model_slot)) in
                node.slots.iter().zip(slots.iter()).enumerate()
            {
                assert_eq!(
                    kernel_slot.as_ref().map(from_key),
                    *model_slot,
                    "node {oid:#x} slot {index}"
                );
            }
        }
        (
            Object::Process(proc),
            Body::Process {
                slots,
                program,
                meter,
                next_resume,
                recv_start,
                recv_len,
                in_call,
            },
        ) => {
            assert_header(oid, &proc.header, &model.meta);
            assert_eq!(proc.slots.raw(), *slots, "process slots {oid:#x}");
            assert_eq!(proc.program, *program, "program {oid:#x}");
            assert_eq!(
                proc.meter.map(|meter| meter.raw()),
                *meter,
                "meter {oid:#x}"
            );
            assert_eq!(proc.next_resume, *next_resume, "resume counter {oid:#x}");
            assert_eq!(proc.recv_start, *recv_start, "recv_start {oid:#x}");
            assert_eq!(proc.recv_len, *recv_len, "recv_len {oid:#x}");
            assert_eq!(proc.call.is_some(), *in_call, "call frame {oid:#x}");
        }
        (
            Object::SpaceBank(bank),
            Body::Bank {
                remaining,
                parent,
                allocated,
            },
        ) => {
            assert_header(oid, &bank.header, &model.meta);
            assert_eq!(bank.remaining, *remaining, "remaining {oid:#x}");
            assert_eq!(
                bank.parent.map(|parent| parent.raw()),
                *parent,
                "parent {oid:#x}"
            );
            let got: Vec<u128> = bank.allocated.iter().map(|child| child.raw()).collect();
            assert_eq!(got, *allocated, "allocated {oid:#x}");
        }
        (Object::Meter(meter), Body::Meter { remaining }) => {
            assert_header(oid, &meter.header, &model.meta);
            assert_eq!(meter.remaining, *remaining, "meter remaining {oid:#x}");
        }
        (Object::Forwarder(fwd), Body::Forwarder { enabled, target }) => {
            assert_header(oid, &fwd.header, &model.meta);
            assert_eq!(fwd.enabled, *enabled, "forwarder enabled {oid:#x}");
            assert_eq!(
                fwd.target.as_ref().map(from_key),
                *target,
                "forwarder target {oid:#x}"
            );
        }
        (Object::Sealer(obj), Body::Sealer { brand }) => {
            assert_header(oid, &obj.header, &model.meta);
            assert_eq!(obj.brand, *brand, "sealer brand {oid:#x}");
        }
        (Object::Unsealer(obj), Body::Unsealer { brand }) => {
            assert_header(oid, &obj.header, &model.meta);
            assert_eq!(obj.brand, *brand, "unsealer brand {oid:#x}");
        }
        (Object::Seal(seal), Body::Seal { brand, inner }) => {
            assert_header(oid, &seal.header, &model.meta);
            assert_eq!(seal.brand, *brand, "seal brand {oid:#x}");
            assert_eq!(from_key(&seal.inner), *inner, "seal inner {oid:#x}");
        }
        (Object::Journal(journal), Body::Journal) => {
            assert_header(oid, &journal.header, &model.meta);
            assert_eq!(journal.entries.len(), 0, "journal entries {oid:#x}");
        }
        (Object::Tombstone { alloc }, Body::Tombstone) => {
            assert_eq!(*alloc, model.meta.alloc, "tombstone {oid:#x}");
        }
        (other, body) => panic!("object {oid:#x} kind mismatch: {other:?} vs {body:?}"),
    }
}

fn key_live(kernel: &Kernel, key: &Key) -> bool {
    match kernel.objects.get(&key.oid) {
        Some(Object::Tombstone { .. }) => false,
        Some(object) if object.alloc() != key.alloc => false,
        Some(_) => true,
        None => false,
    }
}

fn reference_reachable(kernel: &Kernel, actor: Oid) -> Option<BTreeSet<u128>> {
    let slots = match kernel.objects.get(&actor)? {
        Object::Process(proc) => proc.slots,
        _ => return None,
    };
    let Object::Node(node) = kernel.objects.get(&slots)? else {
        return None;
    };
    let mut stack: Vec<Key> = node.slots.iter().flatten().copied().collect();
    let mut reached = BTreeSet::new();
    let mut walked_nodes = BTreeSet::new();
    let mut walked_forwarders = BTreeSet::new();
    let mut brands = BTreeSet::new();
    let mut seals = Vec::new();
    let mut opened = BTreeSet::new();
    loop {
        while let Some(key) = stack.pop() {
            if !key_live(kernel, &key) {
                continue;
            }
            reached.insert(key.oid.raw());
            match key.kind {
                KeyKind::Node(_) => {
                    if walked_nodes.insert(key.oid.raw()) {
                        if let Some(Object::Node(node)) = kernel.objects.get(&key.oid) {
                            stack.extend(node.slots.iter().flatten().copied());
                        }
                    }
                }
                KeyKind::Forwarder => {
                    if walked_forwarders.insert(key.oid.raw()) {
                        if let Some(Object::Forwarder(fwd)) = kernel.objects.get(&key.oid) {
                            if fwd.enabled {
                                if let Some(target) = fwd.target {
                                    stack.push(target);
                                }
                            }
                        }
                    }
                }
                KeyKind::Unsealer => {
                    if let Some(Object::Unsealer(obj)) = kernel.objects.get(&key.oid) {
                        brands.insert(obj.brand);
                    }
                }
                KeyKind::Seal => {
                    if let Some(Object::Seal(seal)) = kernel.objects.get(&key.oid) {
                        seals.push((key.oid.raw(), seal.brand, seal.inner));
                    }
                }
                _ => {}
            }
        }
        let mut progressed = false;
        for (oid, brand, inner) in &seals {
            if brands.contains(brand) && opened.insert(*oid) {
                stack.push(*inner);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    Some(reached)
}

fn reference_holders(kernel: &Kernel, target: Oid) -> BTreeSet<u128> {
    let mut holders = BTreeSet::new();
    for (oid, object) in &kernel.objects {
        let holds = match object {
            Object::Node(node) => node
                .slots
                .iter()
                .flatten()
                .any(|key| key.oid == target && key_live(kernel, key)),
            Object::Forwarder(fwd) => fwd
                .target
                .is_some_and(|key| key.oid == target && key_live(kernel, &key)),
            Object::Seal(seal) => seal.inner.oid == target && key_live(kernel, &seal.inner),
            _ => false,
        };
        if holds {
            holders.insert(oid.raw());
        }
    }
    holders
}

fn harness() -> (Kernel, Model) {
    let mut kernel = Kernel::boot(QUOTA);
    kernel.register_program(0, adaptive);
    kernel.register_program(1, adaptive);
    let model = Model::boot(QUOTA);
    model.assert_matches(&kernel);
    (kernel, model)
}

fn kernel_apply(kernel: &mut Kernel, store: &mut Store, actor: Oid, op: &Op) -> Result<()> {
    match op {
        Op::CreatePage { bank, dest, .. } => kernel
            .create_page(actor, *bank as usize, *dest as usize)
            .map(|_| ()),
        Op::CreateNode { bank, dest, .. } => kernel
            .create_node(actor, *bank as usize, *dest as usize)
            .map(|_| ()),
        Op::CreateMeter {
            bank,
            allowance,
            dest,
            ..
        } => kernel
            .create_meter(actor, *bank as usize, u64::from(*allowance), *dest as usize)
            .map(|_| ()),
        Op::CreateJournal { bank, dest, .. } => kernel
            .create_journal(actor, *bank as usize, *dest as usize)
            .map(|_| ()),
        Op::CreateForwarder {
            bank, target, dest, ..
        } => kernel
            .create_forwarder(actor, *bank as usize, *target as usize, *dest as usize)
            .map(|_| ()),
        Op::CreateBank {
            parent,
            quota,
            dest,
            ..
        } => kernel
            .create_space_bank(actor, *parent as usize, u64::from(*quota), *dest as usize)
            .map(|_| ()),
        Op::CreateProcess {
            bank,
            badge,
            meter,
            start,
            slots,
            recv_start,
            recv_len,
            ..
        } => kernel
            .create_process(
                actor,
                *bank as usize,
                with_range(
                    proc_spec(
                        1,
                        u64::from(*badge),
                        meter.map(|slot| slot as usize),
                        *start as usize,
                        *slots as usize,
                    ),
                    *recv_start,
                    *recv_len,
                ),
            )
            .map(|_| ()),
        Op::CreateSealers {
            bank,
            sealer,
            unsealer,
            ..
        } => kernel.create_sealer_pair(actor, *bank as usize, *sealer as usize, *unsealer as usize),
        Op::Seal {
            sealer,
            src,
            bank,
            dest,
            ..
        } => kernel
            .seal(
                actor,
                *sealer as usize,
                *src as usize,
                *bank as usize,
                *dest as usize,
            )
            .map(|_| ()),
        Op::Unseal {
            unsealer,
            seal,
            dest,
            ..
        } => kernel.unseal(actor, *unsealer as usize, *seal as usize, *dest as usize),
        Op::Copy {
            from, to, weaken, ..
        } => {
            let how = match weaken {
                0 => Weaken::None,
                1 => Weaken::ReadOnly,
                _ => Weaken::Sense,
            };
            kernel.copy_key(actor, *from as usize, *to as usize, how)
        }
        Op::Move { from, to, .. } => kernel.move_key(actor, *from as usize, *to as usize),
        Op::Clear { slot, .. } => kernel.clear_slot(actor, *slot as usize),
        Op::Fetch {
            node, index, dest, ..
        } => kernel.fetch_key(actor, *node as usize, *index as usize, *dest as usize),
        Op::Store {
            node, index, src, ..
        } => kernel.store_key(actor, *node as usize, *index as usize, *src as usize),
        Op::Read { slot, .. } => kernel.read_page(actor, *slot as usize, 0, 1).map(|_| ()),
        Op::Write { slot, byte, .. } => kernel.write_page(actor, *slot as usize, 0, &[*byte]),
        Op::Disable { slot, .. } => kernel.disable_forwarder(actor, *slot as usize, store),
        Op::Destroy { slot, .. } => kernel.destroy(actor, *slot as usize, store),
        Op::Call { slot, pass, .. } => {
            let pass: Vec<usize> = pass.iter().map(|slot| *slot as usize).collect();
            kernel.call(actor, *slot as usize, b"m", &pass).map(|_| ())
        }
        Op::Send { slot, pass, .. } => {
            let pass: Vec<usize> = pass.iter().map(|slot| *slot as usize).collect();
            kernel.send(actor, *slot as usize, b"m", &pass)
        }
    }
}

fn run_sequence(ops: &[Op]) {
    let tmp = TmpDir::new("seq");
    let mut store = Store::open(&tmp.0).unwrap();
    let (mut kernel, mut model) = harness();
    for (index, op) in ops.iter().enumerate() {
        let actor = Oid(model.actor_raw(op.actor()));
        let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
        let model_result = model.apply(op);
        assert_eq!(
            kernel_result.is_ok(),
            model_result.is_ok(),
            "step {index} {op:?}\nkernel {kernel_result:?}"
        );
        model.assert_matches(&kernel);
    }
}

fn scripted_ops() -> Vec<(Op, bool)> {
    vec![
        (
            Op::CreatePage {
                actor: 0,
                bank: 0,
                dest: 1,
            },
            true,
        ),
        (
            Op::Call {
                actor: 0,
                slot: 1,
                pass: vec![],
            },
            false,
        ),
        (
            Op::Write {
                actor: 0,
                slot: 1,
                byte: 7,
            },
            true,
        ),
        (Op::Read { actor: 0, slot: 1 }, true),
        (
            Op::Copy {
                actor: 0,
                from: 1,
                to: 2,
                weaken: 1,
            },
            true,
        ),
        (
            Op::Copy {
                actor: 0,
                from: 1,
                to: 3,
                weaken: 2,
            },
            true,
        ),
        (
            Op::CreateNode {
                actor: 0,
                bank: 0,
                dest: 4,
            },
            true,
        ),
        (
            Op::Store {
                actor: 0,
                node: 4,
                index: 0,
                src: 1,
            },
            true,
        ),
        (
            Op::Fetch {
                actor: 0,
                node: 4,
                index: 0,
                dest: 5,
            },
            true,
        ),
        (
            Op::Copy {
                actor: 0,
                from: 4,
                to: 3,
                weaken: 2,
            },
            true,
        ),
        (
            Op::Fetch {
                actor: 0,
                node: 3,
                index: 0,
                dest: 5,
            },
            true,
        ),
        (
            Op::CreateMeter {
                actor: 0,
                bank: 0,
                allowance: 2,
                dest: 6,
            },
            true,
        ),
        (
            Op::CreateJournal {
                actor: 0,
                bank: 0,
                dest: 7,
            },
            true,
        ),
        (
            Op::CreateForwarder {
                actor: 0,
                bank: 0,
                target: 1,
                dest: 8,
            },
            true,
        ),
        (Op::Read { actor: 0, slot: 8 }, true),
        (
            Op::CreateBank {
                actor: 0,
                parent: 0,
                quota: 8000,
                dest: 9,
            },
            true,
        ),
        (
            Op::CreateProcess {
                actor: 0,
                bank: 0,
                badge: 9,
                meter: Some(6),
                start: 10,
                slots: 11,
                recv_start: 1,
                recv_len: 1,
            },
            true,
        ),
        (
            Op::CreateSealers {
                actor: 0,
                bank: 0,
                sealer: 12,
                unsealer: 13,
            },
            true,
        ),
        (
            Op::Seal {
                actor: 0,
                sealer: 12,
                src: 1,
                bank: 0,
                dest: 14,
            },
            true,
        ),
        (
            Op::Unseal {
                actor: 0,
                unsealer: 13,
                seal: 14,
                dest: 15,
            },
            true,
        ),
        (
            Op::Move {
                actor: 0,
                from: 15,
                to: 5,
            },
            true,
        ),
        (Op::Clear { actor: 0, slot: 5 }, true),
        (
            Op::Call {
                actor: 0,
                slot: 10,
                pass: vec![],
            },
            true,
        ),
        (
            Op::Send {
                actor: 0,
                slot: 10,
                pass: vec![1],
            },
            true,
        ),
        (
            Op::Copy {
                actor: 0,
                from: 1,
                to: 2,
                weaken: 0,
            },
            true,
        ),
        (Op::Disable { actor: 0, slot: 8 }, true),
        (Op::Read { actor: 0, slot: 8 }, false),
        (
            Op::CreatePage {
                actor: 0,
                bank: 0,
                dest: 20,
            },
            false,
        ),
        (Op::Destroy { actor: 0, slot: 2 }, true),
    ]
}

#[test]
fn reference_model_matches_scripted_ops() {
    let tmp = TmpDir::new("scripted");
    let mut store = Store::open(&tmp.0).unwrap();
    let (mut kernel, mut model) = harness();
    for (index, (op, expect_ok)) in scripted_ops().iter().enumerate() {
        let actor = Oid(model.actor_raw(op.actor()));
        let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
        let model_result = model.apply(op);
        assert_eq!(
            kernel_result.is_ok(),
            *expect_ok,
            "step {index} {op:?} kernel {kernel_result:?}"
        );
        assert_eq!(
            model_result.is_ok(),
            *expect_ok,
            "step {index} {op:?} model diverged"
        );
        model.assert_matches(&kernel);
    }
}

fn probe_unauthorized(kernel: &mut Kernel, store: &mut Store, actor: Oid) {
    for slot in 0..SLOT_COUNT {
        let described = kernel.describe_slot(actor, slot);
        let Some(described) = described.ok() else {
            continue;
        };
        match described {
            None => {
                assert_unchanged(kernel, |kernel| kernel.write_page(actor, slot, 0, b"x"));
                assert_unchanged(kernel, |kernel| {
                    kernel.create_page(actor, slot, 0).map(|_| ())
                });
            }
            Some(view) if view.sensory => {
                assert_unchanged(kernel, |kernel| kernel.write_page(actor, slot, 0, b"x"));
                assert_unchanged(kernel, |kernel| kernel.destroy(actor, slot, store));
            }
            _ => {}
        }
    }
    assert_unchanged(kernel, |kernel| kernel.write_page(actor, 40, 0, b"x"));
}

// --- regressions -----------------------------------------------------------

fn slot_snapshot(kernel: &Kernel, actor: Oid) -> Vec<Option<crate::key::SlotView>> {
    (0..SLOT_COUNT)
        .map(|slot| kernel.describe_slot(actor, slot).unwrap())
        .collect()
}

fn recv_of(kernel: &Kernel, actor: Oid) -> (u8, u8) {
    match kernel.objects.get(&actor) {
        Some(Object::Process(proc)) => (proc.recv_start, proc.recv_len),
        other => panic!("expected a process, got {other:?}"),
    }
}

#[test]
fn t5_call_and_send_do_not_overwrite_occupied_slots() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, adaptive);
    let service = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    kernel.write_page(root, 3, 0, b"keep").unwrap();
    kernel.store_key(root, 2, 0, 3).unwrap();
    kernel.create_page(root, 0, 4).unwrap();
    kernel.write_page(root, 4, 0, b"plant").unwrap();

    let before = slot_snapshot(&kernel, service);
    assert_eq!(kernel.send(root, 1, b"x", &[4]).unwrap_err(), Error::Bounds);
    assert_eq!(slot_snapshot(&kernel, service), before);
    assert_eq!(kernel.read_page(service, 0, 0, 4).unwrap(), b"keep");
    assert_eq!(
        kernel.call(root, 1, b"ping", &[]).unwrap_err(),
        Error::SlotOccupied
    );
    assert_eq!(kernel.read_page(service, 0, 0, 4).unwrap(), b"keep");

    kernel.clear_slot(service, 0).unwrap();
    assert_eq!(kernel.call(root, 1, b"ping", &[]).unwrap(), b"ping");
}

#[test]
fn default_receive_range_rejects_every_passed_key() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, adaptive);
    let service = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    assert_eq!(recv_of(&kernel, service), (1, 0));
    kernel.create_page(root, 0, 3).unwrap();
    let before = slot_snapshot(&kernel, service);
    assert_eq!(kernel.send(root, 1, b"x", &[3]).unwrap_err(), Error::Bounds);
    let many = vec![3usize; 16];
    assert_eq!(
        kernel.send(root, 1, b"x", &many).unwrap_err(),
        Error::Bounds
    );
    assert_eq!(slot_snapshot(&kernel, service), before);
}

#[test]
fn send_does_not_lock_out_a_later_call() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, adaptive);
    let blocked = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    assert_eq!(
        kernel.send(root, 1, b"hi", &[3]).unwrap_err(),
        Error::Bounds
    );
    assert_eq!(kernel.call(root, 1, b"pong", &[]).unwrap(), b"pong");
    assert!(kernel.describe_slot(blocked, 0).unwrap().is_none());

    let ranged = kernel
        .create_process(root, 0, with_range(proc_spec(1, 2, None, 4, 5), 1, 2))
        .unwrap();
    kernel.create_page(root, 0, 6).unwrap();
    kernel.write_page(root, 6, 0, b"from-a").unwrap();
    kernel.create_page(root, 0, 7).unwrap();
    let before = slot_snapshot(&kernel, ranged);
    kernel.send(root, 4, b"hi", &[6, 7]).unwrap();
    // The service did not move the keys, so the inbox is empty and slot 0 is untouched.
    assert!(kernel.describe_slot(ranged, 0).unwrap().is_none());
    assert!(kernel.describe_slot(ranged, 1).unwrap().is_none());
    assert!(kernel.describe_slot(ranged, 2).unwrap().is_none());
    for (slot, previous) in before.iter().enumerate().skip(3) {
        assert_eq!(
            kernel.describe_slot(ranged, slot).unwrap(),
            *previous,
            "slot {slot}"
        );
    }
    assert_eq!(kernel.call(root, 4, b"ok", &[]).unwrap(), b"ok");
}

#[test]
fn receive_range_is_exactly_two_slots() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, adaptive);
    let service = kernel
        .create_process(root, 0, with_range(proc_spec(1, 1, None, 1, 2), 8, 2))
        .unwrap();
    for slot in 3..6 {
        kernel.create_page(root, 0, slot).unwrap();
    }
    let before = slot_snapshot(&kernel, service);
    assert_eq!(
        kernel.send(root, 1, b"x", &[3, 4, 5]).unwrap_err(),
        Error::Bounds
    );
    assert_eq!(slot_snapshot(&kernel, service), before);
    kernel.send(root, 1, b"x", &[3, 4]).unwrap();
    // The program did not move the keys, so the inbox is empty again.
    for slot in 0..SLOT_COUNT {
        assert!(
            kernel.describe_slot(service, slot).unwrap().is_none(),
            "slot {slot}"
        );
    }

    let strict = kernel
        .create_process(root, 0, with_range(proc_spec(1, 3, None, 6, 7), 8, 2))
        .unwrap();
    kernel.create_page(root, 0, 10).unwrap();
    kernel.write_page(root, 10, 0, b"priv").unwrap();
    kernel.store_key(root, 7, 8, 10).unwrap();
    assert_eq!(
        kernel.send(root, 6, b"x", &[3]).unwrap_err(),
        Error::SlotOccupied
    );
    assert_eq!(kernel.read_page(strict, 8, 0, 4).unwrap(), b"priv");
}

#[test]
fn call_puts_resume_in_slot_zero_and_send_does_not() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, resume_then_consumed);
    let service = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    kernel.write_page(root, 3, 0, b"stay").unwrap();
    kernel.store_key(root, 2, 0, 3).unwrap();
    kernel.send(root, 1, b"send", &[]).unwrap();
    assert_eq!(kernel.read_page(service, 0, 0, 4).unwrap(), b"stay");
    kernel.clear_slot(service, 0).unwrap();
    assert_eq!(
        kernel.call(root, 1, b"call", &[]).unwrap_err(),
        Error::ResumeConsumed
    );
}

fn resume_then_consumed(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    if message == b"send" {
        let slot = kernel.describe_slot(me, 0)?.expect("slot 0");
        assert_ne!(slot.label, KeyLabel::Resume);
        return Ok(());
    }
    assert_eq!(
        kernel.describe_slot(me, 0)?.expect("resume").label,
        KeyLabel::Resume
    );
    let key = kernel.slot_key(me, 0)?;
    kernel.set_slot(me, 1, Some(key))?;
    kernel.reply(me, 0, b"ok")?;
    Err(kernel.reply(me, 1, b"again").unwrap_err())
}

#[test]
fn failed_invoke_leaves_the_caller_ready() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, echo_reply);
    kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    assert_eq!(
        kernel.call(root, 1, b"no", &[3]).unwrap_err(),
        Error::Bounds
    );
    assert_eq!(kernel.call(root, 1, b"yes", &[]).unwrap(), b"yes");
}

#[test]
fn checkpoint_preserves_the_receive_range() {
    let tmp = TmpDir::new("recv");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    let service = kernel
        .create_process(root, 0, with_range(proc_spec(1, 9, None, 1, 2), 8, 2))
        .unwrap();
    kernel.set_receive_range(service, 4, 3).unwrap();
    assert_eq!(recv_of(&kernel, service), (4, 3));
    kernel.checkpoint(&mut store).unwrap();
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(recv_of(&restored, service), (4, 3));

    let mut image = kernel.encode_image(1).unwrap();
    image[4..8].copy_from_slice(&1u32.to_le_bytes());
    let body_len = image.len() - 4;
    let sum = crate::ser::crc32(&image[..body_len]);
    image[body_len..].copy_from_slice(&sum.to_le_bytes());
    match Kernel::decode_image(&image) {
        Err(Error::CheckpointCorrupt("bad version")) => {}
        Err(err) => panic!("unexpected {err}"),
        Ok(_) => panic!("unknown image version was accepted"),
    }
}

proptest! {
    #![proptest_config(in_memory_config())]
    #[test]
    fn private_slot_is_unchanged_by_random_delivery(pass_len in 0usize..17, held in 1usize..5) {
        let mut kernel = Kernel::boot(QUOTA);
        let root = kernel.root();
        kernel.register_program(1, adaptive);
        let service = kernel
            .create_process(root, 0, with_range(proc_spec(1, 1, None, 6, 7), 8, 2))
            .unwrap();
        kernel.create_page(root, 0, 8).unwrap();
        kernel.write_page(root, 8, 0, b"priv").unwrap();
        kernel.store_key(root, 7, 5, 8).unwrap();
        kernel.clear_slot(root, 8).unwrap();
        for index in 0..held {
            kernel.create_page(root, 0, 1 + index).unwrap();
        }
        let before = slot_snapshot(&kernel, service);
        let pass: Vec<usize> = (0..pass_len).map(|index| 1 + (index % held)).collect();
        let result = kernel.send(root, 6, b"x", &pass);
        let after = slot_snapshot(&kernel, service);
        prop_assert_eq!(after[5], before[5]);
        if pass_len > 2 {
            prop_assert_eq!(result.unwrap_err(), Error::Bounds);
            prop_assert_eq!(after, before);
        } else {
            result.unwrap();
            for slot in 0..SLOT_COUNT {
                if (8..8 + pass_len).contains(&slot) {
                    continue;
                }
                prop_assert_eq!(after[slot], before[slot]);
            }
        }
    }
}

#[test]
fn invalid_receive_ranges_are_rejected() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    let service = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    for (start, len) in [(0, 0), (0, 1), (0, 4), (15, 2), (1, 16), (16, 0)] {
        assert_eq!(
            kernel.set_receive_range(service, start, len).unwrap_err(),
            Error::Bounds,
            "start {start} len {len}"
        );
    }
    assert_eq!(recv_of(&kernel, service), (1, 0));
    kernel.set_receive_range(service, 1, 15).unwrap();
    kernel.set_receive_range(service, 8, 2).unwrap();
    assert_eq!(recv_of(&kernel, service), (8, 2));
    assert_eq!(
        kernel
            .create_process(root, 0, with_range(proc_spec(1, 1, None, 3, 4), 0, 1))
            .unwrap_err(),
        Error::Bounds
    );
    kernel.set_receive_range(root, 2, 1).unwrap();
    assert_eq!(recv_of(&kernel, service), (8, 2));
    assert_eq!(recv_of(&kernel, root), (2, 1));
}

fn fail_before_reply(_kernel: &mut Kernel, _me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    Err(Error::NoReply)
}

fn silent_program(_kernel: &mut Kernel, _me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    Ok(())
}

fn keep_received(kernel: &mut Kernel, me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    kernel.move_key(me, 1, 5)
}

fn chain_service(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    if message == b"reenter" {
        return kernel.reply(me, 0, b"entered");
    }
    let reply = kernel.call(me, 4, b"go", &[])?;
    assert_eq!(reply, b"seen");
    kernel.reply(me, 0, b"ok")
}

fn chain_middle(kernel: &mut Kernel, me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    assert_eq!(
        kernel.call(me, 4, b"reenter", &[]).unwrap_err(),
        Error::SlotOccupied
    );
    kernel.reply(me, 0, b"seen")
}

fn second_client(kernel: &mut Kernel, me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    match kernel.call(me, 4, b"x", &[]) {
        Err(Error::SlotOccupied) => kernel.reply(me, 0, b"stuck"),
        Ok(reply) => kernel.reply(me, 0, &reply),
        Err(_) => kernel.reply(me, 0, b"again"),
    }
}

#[test]
fn unanswered_call_does_not_block_the_next_caller() {
    for (program, id) in [
        (fail_before_reply as Program, 1u32),
        (silent_program, 2),
        (silent_program, 99),
    ] {
        let mut kernel = Kernel::boot(QUOTA);
        let root = kernel.root();
        if id != 99 {
            kernel.register_program(id, program);
        }
        kernel.register_program(3, second_client);
        kernel
            .create_process(root, 0, proc_spec(id, 1, None, 1, 2))
            .unwrap();
        kernel
            .create_process(root, 0, proc_spec(3, 2, None, 3, 4))
            .unwrap();
        kernel.store_key(root, 4, 4, 1).unwrap();
        let first = kernel.call(root, 1, b"x", &[]);
        assert!(first.is_err(), "{first:?}");
        assert_ne!(first.unwrap_err(), Error::SlotOccupied);
        assert_eq!(kernel.call(root, 3, b"x", &[]).unwrap(), b"again");
    }
}

#[test]
fn nested_call_does_not_drop_the_outer_resume_key() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, chain_service);
    kernel.register_program(2, chain_middle);
    kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel
        .create_process(root, 0, proc_spec(2, 2, None, 3, 4))
        .unwrap();
    kernel.store_key(root, 2, 4, 3).unwrap();
    kernel.store_key(root, 4, 4, 1).unwrap();
    assert_eq!(kernel.call(root, 1, b"start", &[]).unwrap(), b"ok");
}

#[test]
fn inbox_drops_a_key_the_service_does_not_move() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, silent_program);
    let service = kernel
        .create_process(root, 0, with_range(proc_spec(1, 1, None, 1, 2), 1, 1))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    kernel.write_page(root, 3, 0, b"a-key").unwrap();
    kernel.create_page(root, 0, 4).unwrap();
    kernel.write_page(root, 4, 0, b"b-key").unwrap();
    kernel.send(root, 1, b"a", &[3]).unwrap();
    assert!(kernel.describe_slot(service, 1).unwrap().is_none());
    kernel.send(root, 1, b"b", &[4]).unwrap();
    assert!(kernel.describe_slot(service, 1).unwrap().is_none());
    assert_eq!(kernel.read_page(root, 4, 0, 5).unwrap(), b"b-key");
}

#[test]
fn inbox_clear_leaves_an_identical_key_in_a_later_slot() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, echo_reply);
    let recv_start = 4u8;
    let service = kernel
        .create_process(
            root,
            0,
            with_range(proc_spec(1, 1, None, 1, 2), recv_start, 2),
        )
        .unwrap();
    let page = kernel.create_page(root, 0, 3).unwrap();
    kernel.write_page(root, 3, 0, b"same-key").unwrap();
    let kept_slot = usize::from(recv_start) + 1;
    kernel.store_key(root, 2, kept_slot, 3).unwrap();
    assert_eq!(kernel.call(root, 1, b"x", &[3]).unwrap(), b"x");
    assert!(kernel
        .describe_slot(service, usize::from(recv_start))
        .unwrap()
        .is_none());
    let kept = kernel
        .describe_slot(service, kept_slot)
        .unwrap()
        .expect("service still holds P");
    assert_eq!(kept.target, page);
    assert_eq!(
        kernel.read_page(service, kept_slot, 0, 8).unwrap(),
        b"same-key"
    );
}

#[test]
fn service_keeps_a_received_key_it_moves() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, keep_received);
    let service = kernel
        .create_process(root, 0, with_range(proc_spec(1, 1, None, 1, 2), 1, 1))
        .unwrap();
    kernel.create_page(root, 0, 3).unwrap();
    kernel.write_page(root, 3, 0, b"kept!").unwrap();
    kernel.send(root, 1, b"a", &[3]).unwrap();
    assert!(kernel.describe_slot(service, 1).unwrap().is_none());
    assert_eq!(kernel.read_page(service, 5, 0, 5).unwrap(), b"kept!");
}

#[test]
fn corrupt_receive_range_is_rejected() {
    let kernel = Kernel::boot(QUOTA);
    let image = kernel.encode_image(1).unwrap();
    for (start, len) in [(0, 0), (0, 1), (16, 1), (15, 2)] {
        let bad = patch_receive_range(&image, start, len);
        let tmp = TmpDir::new("bad-range");
        let mut store = Store::open(&tmp.0).unwrap();
        store.commit_image(1, &bad).unwrap();
        // A store whose only image fails to decode reports every rejected file.
        // The previous assertion was `CheckpointCorrupt("bad receive range")`
        // from decoding that image directly.
        match Kernel::recover(&store) {
            Err(Error::NoRecoverableCheckpoint(detail))
                if detail.contains("gen-1.bin") && detail.contains("bad receive range") => {}
            Err(err) => panic!("start {start} len {len}: {err}"),
            Ok(_) => panic!("start {start} len {len} was accepted"),
        }
    }
}

fn patch_receive_range(image: &[u8], start: u8, len: u8) -> Vec<u8> {
    let mut image = image.to_vec();
    let body_len = image.len() - 4;
    let at = first_process_range_offset(&image[..body_len]);
    image[at] = start;
    image[at + 1] = len;
    let sum = crate::ser::crc32(&image[..body_len]);
    image[body_len..].copy_from_slice(&sum.to_le_bytes());
    image
}

fn first_process_range_offset(body: &[u8]) -> usize {
    let mut at = 4 + 4 + 8 + 16 + 8 + 8 + 8 + 16;
    let count = u32::from_le_bytes(body[at..at + 4].try_into().unwrap()) as usize;
    at += 4;
    for _ in 0..count {
        at += 16;
        let tag = body[at];
        at += 1;
        if tag == 3 {
            at += 8;
            let bank = body[at];
            at += 1;
            if bank == 1 {
                at += 16;
            }
            at += 8 + 16 + 4;
            let meter = body[at];
            at += 1;
            if meter == 1 {
                at += 16;
            }
            at += 8;
            return at;
        }
        skip_object_body(body, &mut at, tag);
    }
    panic!("image has no process");
}

fn skip_object_body(body: &[u8], at: &mut usize, tag: u8) {
    *at += 8;
    let bank = body[*at];
    *at += 1;
    if bank == 1 {
        *at += 16;
    }
    *at += 8;
    match tag {
        1 => *at += crate::object::PAGE_SIZE,
        2 => {
            for _ in 0..SLOT_COUNT {
                skip_key(body, at);
            }
        }
        4 => {
            *at += 8;
            let parent = body[*at];
            *at += 1;
            if parent == 1 {
                *at += 16;
            }
            let children = u32::from_le_bytes(body[*at..*at + 4].try_into().unwrap()) as usize;
            *at += 4 + children * 16;
        }
        5 => *at += 8,
        6 => {
            *at += 1;
            skip_key(body, at);
        }
        7 | 8 => *at += 8,
        9 => {
            *at += 8;
            skip_key(body, at);
        }
        10 => {
            let entries = u32::from_le_bytes(body[*at..*at + 4].try_into().unwrap()) as usize;
            *at += 4;
            for _ in 0..entries {
                *at += 1 + 8 + 8;
                let len = u32::from_le_bytes(body[*at..*at + 4].try_into().unwrap()) as usize;
                *at += 4 + len;
            }
        }
        11 => {}
        other => panic!("cannot skip object tag {other}"),
    }
}

fn skip_key(body: &[u8], at: &mut usize) {
    if body[*at] == 0 {
        *at += 1;
        return;
    }
    *at += 1 + 16 + 8 + 1;
    let kind = body[*at];
    *at += 1;
    match kind {
        1 | 2 => *at += 1,
        3 | 4 => *at += 8,
        5..=11 => {}
        other => panic!("cannot skip key kind {other}"),
    }
}

#[test]
fn t8_invocation_delivers_start_key_badge() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, reply_badge);
    kernel.register_program(2, store_badge);
    kernel
        .create_process(root, 0, proc_spec(1, 0x1111, None, 1, 2))
        .unwrap();
    assert_eq!(
        kernel.call(root, 1, b"hi", &[]).unwrap(),
        0x1111u64.to_le_bytes()
    );
    kernel
        .create_process(root, 0, proc_spec(1, 0x2222, None, 3, 4))
        .unwrap();
    assert_eq!(
        kernel.call(root, 3, b"hi", &[]).unwrap(),
        0x2222u64.to_le_bytes()
    );
    kernel
        .create_process(root, 0, proc_spec(2, 0x3333, None, 5, 6))
        .unwrap();
    kernel.create_page(root, 0, 7).unwrap();
    kernel.store_key(root, 6, 0, 7).unwrap();
    kernel.send(root, 5, b"go", &[]).unwrap();
    assert_eq!(
        kernel.read_page(root, 7, 0, 8).unwrap(),
        0x3333u64.to_le_bytes()
    );
}

#[test]
fn t13_invalid_dest_slot_does_not_charge_quota() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();

    kernel.create_space_bank(root, 0, PAGE_COST, 1).unwrap();
    assert_eq!(kernel.create_page(root, 1, 99).unwrap_err(), Error::Bounds);
    kernel.create_page(root, 1, 2).unwrap();
    assert_eq!(
        kernel.create_page(root, 1, 3).unwrap_err(),
        Error::QuotaExhausted
    );

    for (quota, create) in [
        (OBJECT_COST, CreateKind::Node),
        (OBJECT_COST, CreateKind::Meter),
        (OBJECT_COST, CreateKind::Journal),
        (OBJECT_COST, CreateKind::Forwarder),
    ] {
        let bank_slot = 4;
        kernel.clear_slot(root, bank_slot).unwrap();
        kernel.create_space_bank(root, 0, quota, bank_slot).unwrap();
        assert_eq!(
            run_create(&mut kernel, root, bank_slot, 99, create).unwrap_err(),
            Error::Bounds
        );
        run_create(&mut kernel, root, bank_slot, 5, create).unwrap();
        assert_eq!(
            run_create(&mut kernel, root, bank_slot, 6, create).unwrap_err(),
            Error::QuotaExhausted
        );
        kernel.clear_slot(root, 5).unwrap();
        kernel.clear_slot(root, 6).unwrap();
    }

    kernel.create_space_bank(root, 0, OBJECT_COST, 4).unwrap();
    assert_eq!(
        kernel.create_space_bank(root, 4, 0, 99).unwrap_err(),
        Error::Bounds
    );
    kernel.create_space_bank(root, 4, 0, 5).unwrap();
    assert_eq!(
        kernel.create_space_bank(root, 4, 0, 6).unwrap_err(),
        Error::QuotaExhausted
    );

    kernel
        .create_space_bank(root, 0, OBJECT_COST * 2, 7)
        .unwrap();
    assert_eq!(
        kernel
            .create_process(root, 7, proc_spec(0, 1, None, 8, 99))
            .unwrap_err(),
        Error::Bounds
    );
    assert!(kernel.describe_slot(root, 8).unwrap().is_none());
    kernel
        .create_process(root, 7, proc_spec(0, 1, None, 8, 9))
        .unwrap();
    assert_eq!(
        kernel
            .create_process(root, 7, proc_spec(0, 1, None, 10, 11))
            .unwrap_err(),
        Error::QuotaExhausted
    );

    kernel
        .create_space_bank(root, 0, OBJECT_COST * 3, 12)
        .unwrap();
    assert_eq!(
        kernel.create_sealer_pair(root, 12, 13, 99).unwrap_err(),
        Error::Bounds
    );
    kernel.create_sealer_pair(root, 12, 13, 14).unwrap();
    kernel.create_page(root, 0, 15).unwrap();
    assert_eq!(
        kernel.seal(root, 13, 15, 12, 99).unwrap_err(),
        Error::Bounds
    );
    kernel.seal(root, 13, 15, 12, 11).unwrap();
}

#[derive(Clone, Copy)]
enum CreateKind {
    Node,
    Meter,
    Journal,
    Forwarder,
}

fn run_create(
    kernel: &mut Kernel,
    root: Oid,
    bank: usize,
    dest: usize,
    kind: CreateKind,
) -> Result<()> {
    match kind {
        CreateKind::Node => kernel.create_node(root, bank, dest).map(|_| ()),
        CreateKind::Meter => kernel.create_meter(root, bank, 1, dest).map(|_| ()),
        CreateKind::Journal => kernel.create_journal(root, bank, dest).map(|_| ()),
        CreateKind::Forwarder => kernel.create_forwarder(root, bank, 2, dest).map(|_| ()),
    }
}

// --- property tests --------------------------------------------------------

#[test]
fn p1_minted_keys_match_reference_model_boot() {
    let _ = harness();
}

proptest! {
    #![proptest_config(in_memory_config())]
    #[test]
    fn p1_minted_keys_match_reference_model(ops in prop::collection::vec(op_strategy(), 0..40)) {
        run_sequence(&ops);
    }

    #[test]
    fn p2_derived_rights_never_increase(ops in prop::collection::vec(op_strategy(), 0..40)) {
        // Copy, fetch, and deposit assert rank and the sensory bit inside the model.
        run_sequence(&ops);
    }

    #[test]
    fn p3_unauthorized_ops_leave_state_unchanged(ops in prop::collection::vec(op_strategy(), 0..24)) {
        let tmp = TmpDir::new("p3");
        let mut store = Store::open(&tmp.0).unwrap();
        let (mut kernel, mut model) = harness();
        for op in &ops {
            let actor = Oid(model.actor_raw(op.actor()));
            let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
            let model_result = model.apply(op);
            assert_eq!(kernel_result.is_ok(), model_result.is_ok(), "{op:?} {kernel_result:?}");
            model.assert_matches(&kernel);
        }
        let root = kernel.root();
        if kernel.reachable_from(root).is_ok() {
            probe_unauthorized(&mut kernel, &mut store, root);
        }
    }

    #[test]
    fn p4_reachable_and_holders_match_reference_walk(ops in prop::collection::vec(op_strategy(), 0..40)) {
        // assert_matches compares reachable_from and holders_of with the reference walk.
        run_sequence(&ops);
    }

    #[test]
    fn p5_random_destroys_match_reference(ops in prop::collection::vec(op_strategy(), 0..40)) {
        let tmp = TmpDir::new("p5");
        let mut store = Store::open(&tmp.0).unwrap();
        let (mut kernel, mut model) = harness();
        for op in &ops {
            let actor = Oid(model.actor_raw(op.actor()));
            let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
            let model_result = model.apply(op);
            assert_eq!(kernel_result.is_ok(), model_result.is_ok(), "{op:?} {kernel_result:?}");
            model.assert_matches(&kernel);
            if kernel_result.is_ok() {
                if let Op::Destroy { .. } = op {
                    // A later allocation must not reuse an oid still recorded as a tombstone.
                    for oid in kernel.objects.keys() {
                        assert!(oid.raw() < kernel.next_oid);
                    }
                }
            }
        }
    }
}

#[test]
fn p3_bad_authority_does_not_change_the_image() {
    let tmp = TmpDir::new("p3-bad");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    kernel.write_page(root, 1, 0, b"abc").unwrap();
    kernel.create_node(root, 0, 2).unwrap();
    kernel.store_key(root, 2, 0, 1).unwrap();
    kernel.copy_key(root, 1, 3, Weaken::Sense).unwrap();
    kernel.copy_key(root, 2, 4, Weaken::Sense).unwrap();
    kernel.create_forwarder(root, 0, 1, 5).unwrap();
    kernel.create_space_bank(root, 0, 100_000, 6).unwrap();
    kernel.copy_key(root, 6, 7, Weaken::None).unwrap();
    kernel.fetch_key(root, 4, 0, 8).unwrap();

    assert_unchanged(&mut kernel, |kernel| kernel.write_page(root, 9, 0, b"x"));
    assert_unchanged(&mut kernel, |kernel| kernel.write_page(root, 0, 0, b"x"));
    assert_unchanged(&mut kernel, |kernel| kernel.write_page(root, 3, 0, b"x"));
    assert_unchanged(&mut kernel, |kernel| kernel.store_key(root, 4, 1, 1));
    assert_unchanged(&mut kernel, |kernel| kernel.destroy(root, 3, &mut store));
    assert_unchanged(&mut kernel, |kernel| {
        kernel.create_page(root, 8, 10).map(|_| ())
    });

    kernel.destroy(root, 1, &mut store).unwrap();
    assert_unchanged(&mut kernel, |kernel| {
        kernel.read_page(root, 5, 0, 1).map(|_| ())
    });
    assert_unchanged(&mut kernel, |kernel| kernel.write_page(root, 5, 0, b"x"));

    kernel.create_page(root, 0, 1).unwrap();
    kernel.create_forwarder(root, 0, 1, 5).unwrap();
    kernel.disable_forwarder(root, 5, &mut store).unwrap();
    assert_unchanged(&mut kernel, |kernel| {
        kernel.read_page(root, 5, 0, 1).map(|_| ())
    });
    assert_unchanged(&mut kernel, |kernel| kernel.write_page(root, 5, 0, b"x"));
    kernel.write_page(root, 1, 0, b"z").unwrap();
    assert_eq!(kernel.read_page(root, 5, 0, 1).unwrap_err(), Error::Revoked);
}

#[test]
fn p5_destroyed_keys_stay_stale_and_oids_are_not_reused() {
    let tmp = TmpDir::new("p5-stale");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    let first = kernel.create_page(root, 0, 1).unwrap();
    kernel.copy_key(root, 1, 2, Weaken::None).unwrap();
    kernel.copy_key(root, 1, 3, Weaken::ReadOnly).unwrap();
    kernel.create_node(root, 0, 4).unwrap();
    kernel.store_key(root, 4, 0, 1).unwrap();
    kernel.destroy(root, 1, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(root, 2, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    assert_eq!(
        kernel.write_page(root, 2, 0, b"x").unwrap_err(),
        Error::StaleKey
    );
    assert_eq!(
        kernel.read_page(root, 3, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    // Fetch copies the stored key without using it. The copy is still stale.
    kernel.fetch_key(root, 4, 0, 5).unwrap();
    assert_eq!(
        kernel.read_page(root, 5, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    let second = kernel.create_page(root, 0, 5).unwrap();
    assert_ne!(first, second);

    kernel.create_space_bank(root, 0, 20_000, 6).unwrap();
    let child = kernel.create_page(root, 6, 7).unwrap();
    kernel.copy_key(root, 7, 8, Weaken::None).unwrap();
    kernel.destroy(root, 6, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(root, 8, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    let third = kernel.create_page(root, 0, 7).unwrap();
    assert_ne!(child, third);
    assert_ne!(second, third);
}

#[test]
fn p6_disabled_forwarder_fails_on_every_path() {
    let tmp = TmpDir::new("p6");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, echo_reply);
    kernel.create_page(root, 0, 1).unwrap();
    kernel.write_page(root, 1, 0, b"p").unwrap();
    kernel.create_node(root, 0, 2).unwrap();
    kernel.store_key(root, 2, 0, 1).unwrap();
    kernel.create_space_bank(root, 0, 100_000, 3).unwrap();
    kernel.create_meter(root, 0, 4, 4).unwrap();
    kernel.create_journal(root, 0, 5).unwrap();
    kernel.create_sealer_pair(root, 0, 6, 7).unwrap();
    kernel.seal(root, 6, 1, 0, 8).unwrap();
    kernel
        .create_process(root, 0, proc_spec(1, 4, None, 9, 10))
        .unwrap();
    let agent = kernel
        .create_process(root, 0, proc_spec(1, 5, None, 13, 14))
        .unwrap();

    let park = |kernel: &mut Kernel, target: usize, index: usize| {
        kernel.create_forwarder(root, 0, target, 11).unwrap();
        kernel.store_key(root, 2, index, 11).unwrap();
        kernel.clear_slot(root, 11).unwrap();
    };
    park(&mut kernel, 1, 1);
    park(&mut kernel, 2, 2);
    park(&mut kernel, 3, 3);
    park(&mut kernel, 4, 4);
    park(&mut kernel, 5, 5);
    park(&mut kernel, 6, 6);
    park(&mut kernel, 7, 7);
    park(&mut kernel, 8, 8);
    park(&mut kernel, 9, 9);
    kernel.fetch_key(root, 2, 1, 11).unwrap();
    kernel.create_forwarder(root, 0, 11, 12).unwrap();
    kernel.store_key(root, 2, 10, 12).unwrap();
    kernel.clear_slot(root, 11).unwrap();
    kernel.clear_slot(root, 12).unwrap();

    let give = |kernel: &mut Kernel, index: usize, dest: usize| {
        kernel.fetch_key(root, 2, index, 15).unwrap();
        kernel.store_key(root, 14, dest, 15).unwrap();
        kernel.clear_slot(root, 15).unwrap();
    };
    give(&mut kernel, 1, 0);
    give(&mut kernel, 10, 1);
    give(&mut kernel, 2, 2);
    give(&mut kernel, 3, 3);
    give(&mut kernel, 5, 4);
    give(&mut kernel, 6, 5);
    give(&mut kernel, 7, 6);
    give(&mut kernel, 9, 8);
    kernel.fetch_key(root, 2, 1, 15).unwrap();
    kernel.store_key(root, 14, 9, 1).unwrap();
    kernel.clear_slot(root, 15).unwrap();

    assert_eq!(kernel.read_page(agent, 0, 0, 1).unwrap(), b"p");
    kernel.fetch_key(root, 2, 1, 15).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(agent, 0, 0, 1).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(
        kernel.write_page(agent, 0, 0, b"z").unwrap_err(),
        Error::Revoked
    );
    assert_eq!(
        kernel.read_page(agent, 1, 0, 1).unwrap_err(),
        Error::Revoked
    );
    kernel.fetch_key(root, 2, 1, 12).unwrap();
    assert_eq!(
        kernel.read_page(root, 12, 0, 1).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(kernel.read_page(agent, 9, 0, 1).unwrap(), b"p");
    assert_eq!(kernel.read_page(root, 1, 0, 1).unwrap(), b"p");

    kernel.fetch_key(root, 2, 2, 15).unwrap();
    kernel.fetch_key(root, 15, 0, 12).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(
        kernel.fetch_key(agent, 2, 0, 3).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(
        kernel.store_key(agent, 2, 1, 9).unwrap_err(),
        Error::Revoked
    );
    kernel.store_key(root, 2, 11, 1).unwrap();

    kernel.fetch_key(root, 2, 3, 15).unwrap();
    kernel.create_page(root, 15, 12).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(kernel.create_page(agent, 3, 4).unwrap_err(), Error::Revoked);
    kernel.create_page(root, 3, 12).unwrap();

    kernel.fetch_key(root, 2, 5, 15).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.journal_note(root, 15, b"ok", &mut store).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(
        kernel
            .journal_note(agent, 4, b"no", &mut store)
            .unwrap_err(),
        Error::Revoked
    );
    kernel.journal_note(root, 5, b"ok2", &mut store).unwrap();

    kernel.fetch_key(root, 2, 6, 15).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(kernel.seal(agent, 5, 9, 3, 4).unwrap_err(), Error::Revoked);
    kernel.clear_slot(root, 12).unwrap();
    kernel.seal(root, 6, 1, 0, 12).unwrap();

    kernel.fetch_key(root, 2, 7, 15).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(kernel.unseal(agent, 6, 9, 4).unwrap_err(), Error::Revoked);
    kernel.unseal(root, 7, 8, 11).unwrap();

    kernel.fetch_key(root, 2, 8, 15).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(kernel.unseal(root, 7, 15, 12).unwrap_err(), Error::Revoked);

    kernel.fetch_key(root, 2, 9, 15).unwrap();
    assert_eq!(kernel.call(root, 15, b"z", &[]).unwrap(), b"z");
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(
        kernel.call(agent, 8, b"z", &[]).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(kernel.call(root, 9, b"z", &[]).unwrap(), b"z");

    kernel.fetch_key(root, 2, 4, 15).unwrap();
    kernel.disable_forwarder(root, 15, &mut store).unwrap();
    assert_eq!(
        kernel
            .create_process(root, 0, proc_spec(1, 1, Some(15), 11, 12))
            .unwrap_err(),
        Error::Revoked
    );

    kernel.fetch_key(root, 2, 1, 12).unwrap();
    kernel.destroy(root, 12, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(agent, 0, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    assert_eq!(kernel.read_page(root, 1, 0, 1).unwrap(), b"p");
}

#[test]
fn p8_image_roundtrip_populated_kernel() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    kernel.write_page(root, 1, 0, b"round").unwrap();
    kernel.create_node(root, 0, 2).unwrap();
    kernel.store_key(root, 2, 0, 1).unwrap();
    kernel.create_meter(root, 0, 3, 3).unwrap();
    kernel.create_journal(root, 0, 4).unwrap();
    kernel.create_forwarder(root, 0, 1, 5).unwrap();
    kernel.create_space_bank(root, 0, 1000, 6).unwrap();
    kernel.create_sealer_pair(root, 0, 7, 8).unwrap();
    kernel.seal(root, 7, 1, 0, 9).unwrap();
    kernel
        .create_process(root, 0, proc_spec(1, 11, Some(3), 10, 11))
        .unwrap();
    let image = kernel.encode_image(9).unwrap();
    let restored = Kernel::decode_image(&image).unwrap();
    assert_eq!(restored.encode_image(9).unwrap(), image);
}

proptest! {
    #![proptest_config(in_memory_config())]
    #[test]
    fn p8_image_roundtrip_and_single_byte_corruption(index in 0usize..4_000_000, salt in any::<u8>()) {
        let mut kernel = Kernel::boot(QUOTA);
        let root = kernel.root();
        kernel.create_page(root, 0, 1).unwrap();
        kernel.write_page(root, 1, 4, &[salt]).unwrap();
        kernel.create_node(root, 0, 2).unwrap();
        kernel.store_key(root, 2, 0, 1).unwrap();
        let image = kernel.encode_image(2).unwrap();
        let restored = Kernel::decode_image(&image).unwrap();
        prop_assert_eq!(restored.encode_image(2).unwrap(), image.clone());

        let mut flipped = image.clone();
        let at = index % flipped.len();
        flipped[at] ^= salt | 1;
        match Kernel::decode_image(&flipped) {
            Err(Error::CheckpointCorrupt(_)) => {}
            Err(err) => panic!("unexpected decode error {err}"),
            Ok(_) => panic!("single-byte corruption decoded"),
        }

        let end = index % image.len();
        if end < image.len() {
            match Kernel::decode_image(&image[..end]) {
                Err(Error::CheckpointCorrupt(_)) => {}
                Err(err) => panic!("unexpected truncation error {err}"),
                Ok(_) => panic!("truncated image decoded"),
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Jop {
    Note(u8),
    Intent(u8),
    Done(u8),
}

fn jop_strategy() -> impl Strategy<Value = Jop> {
    prop_oneof![
        any::<u8>().prop_map(Jop::Note),
        any::<u8>().prop_map(Jop::Intent),
        any::<u8>().prop_map(Jop::Done),
    ]
}

fn journal_reference(entries: &[(u8, u64)]) -> (Vec<Vec<u8>>, Vec<u64>) {
    let mut notes = Vec::new();
    let mut opened = Vec::new();
    let mut done = BTreeSet::new();
    for (kind, token) in entries {
        match kind {
            1 => notes.push(vec![*token as u8]),
            2 => opened.push(*token),
            _ => {
                done.insert(*token);
            }
        }
    }
    opened.retain(|token| !done.contains(token));
    (notes, opened)
}

fn apply_journal(
    kernel: &mut Kernel,
    root: Oid,
    store: &mut Store,
    op: &Jop,
    log: &mut Vec<(u8, u64)>,
) {
    match op {
        Jop::Note(byte) => {
            kernel.journal_note(root, 1, &[*byte], store).unwrap();
            log.push((1, u64::from(*byte)));
        }
        Jop::Intent(token) => {
            kernel
                .journal_intent(root, 1, u64::from(*token), &[*token], store)
                .unwrap();
            log.push((2, u64::from(*token)));
        }
        Jop::Done(token) => {
            kernel
                .journal_complete(root, 1, u64::from(*token), store)
                .unwrap();
            log.push((3, u64::from(*token)));
        }
    }
}

fn assert_journal(kernel: &Kernel, root: Oid, log: &[(u8, u64)]) {
    let (notes, open) = journal_reference(log);
    assert_eq!(kernel.journal_notes(root, 1).unwrap(), notes);
    assert_eq!(kernel.open_intents(root, 1).unwrap(), open);
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn p9_journal_replay_matches_reference(
        first in prop::collection::vec(jop_strategy(), 0..12),
        second in prop::collection::vec(jop_strategy(), 0..12),
    ) {
        let tmp = TmpDir::new("p9");
        let mut store = Store::open(&tmp.0).unwrap();
        let mut kernel = Kernel::boot(QUOTA);
        let root = kernel.root();
        kernel.create_journal(root, 0, 1).unwrap();
        kernel.checkpoint(&mut store).unwrap();
        let mut log = Vec::new();
        for op in &first {
            apply_journal(&mut kernel, root, &mut store, op, &mut log);
        }
        assert_journal(&kernel, root, &log);
        kernel.checkpoint(&mut store).unwrap();
        for op in &second {
            apply_journal(&mut kernel, root, &mut store, op, &mut log);
        }
        assert_journal(&kernel, root, &log);
        let restored = Kernel::recover(&store).unwrap();
        assert_journal(&restored, root, &log);
    }

    #[test]
    fn p10_resume_keys_are_one_shot(actions in prop::collection::vec(0u8..9, 1..20)) {
        let mut kernel = Kernel::boot(QUOTA);
        let root = kernel.root();
        kernel.register_program(1, resume_driver);
        kernel.register_program(2, echo_reply);
        kernel
            .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
            .unwrap();
        kernel.create_node(root, 0, 3).unwrap();
        kernel.create_space_bank(root, 0, 50_000, 4).unwrap();
        kernel.create_sealer_pair(root, 0, 5, 6).unwrap();
        kernel
            .create_process(root, 0, proc_spec(2, 2, None, 7, 8))
            .unwrap();
        kernel.store_key(root, 2, 2, 3).unwrap();
        kernel.store_key(root, 2, 3, 4).unwrap();
        kernel.store_key(root, 2, 4, 5).unwrap();
        kernel.store_key(root, 2, 6, 7).unwrap();
        kernel.store_key(root, 2, 7, 2).unwrap();
        for action in actions {
            let reply = kernel.call(root, 1, &[action], &[]).unwrap();
            let expect: &[u8] = if action == 7 { b"moved" } else { b"once" };
            prop_assert_eq!(reply, expect);
            prop_assert!(kernel.reply(root, 0, b"x").is_err());
            if action == 2 {
                prop_assert!(kernel.describe_slot(kernel.root(), 1).is_ok());
                let driver_slots = 2;
                prop_assert!(kernel.describe_slot(root, driver_slots).is_ok());
            }
        }
    }
}

// --- crash injection -------------------------------------------------------

fn mark(kernel: &mut Kernel, root: Oid, bytes: &[u8]) {
    kernel.write_page(root, 1, 0, bytes).unwrap();
}

fn guest_fails(_kernel: &mut Kernel, _me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    Err(Error::InsufficientRights)
}

fn fetch_resume_program(kernel: &mut Kernel, me: Oid, _badge: u64, _message: &[u8]) -> Result<()> {
    assert_eq!(
        kernel.fetch_key(me, 2, 0, 3).unwrap_err(),
        Error::NotCopyable
    );
    assert!(kernel.describe_slot(me, 3)?.is_none());
    assert_eq!(
        kernel.fetch_key(me, 4, 0, 3).unwrap_err(),
        Error::NotCopyable
    );
    assert!(kernel.describe_slot(me, 3)?.is_none());
    kernel.reply(me, 0, b"ok")
}

#[test]
fn fetch_key_does_not_copy_a_resume_key() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, fetch_resume_program);
    kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    kernel.copy_key(root, 2, 8, Weaken::Sense).unwrap();
    kernel.store_key(root, 2, 2, 2).unwrap();
    kernel.store_key(root, 2, 4, 8).unwrap();
    assert_eq!(kernel.call(root, 1, b"", &[]).unwrap(), b"ok");
    assert_eq!(
        kernel.reply(root, 0, b"x").unwrap_err(),
        Error::WrongType { expected: "resume" }
    );
}

#[test]
fn authority_rejection_does_not_spend_the_meter() {
    let tmp = TmpDir::new("meter-free");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, echo_reply);
    kernel.create_meter(root, 0, 1, 4).unwrap();
    let agent = kernel
        .create_process(root, 0, proc_spec(1, 1, Some(4), 1, 2))
        .unwrap();
    kernel
        .create_process(root, 0, proc_spec(1, 2, None, 5, 6))
        .unwrap();
    kernel.store_key(root, 2, 3, 5).unwrap();
    kernel.create_page(root, 0, 7).unwrap();
    kernel.store_key(root, 2, 8, 7).unwrap();
    kernel.create_forwarder(root, 0, 5, 9).unwrap();
    kernel.store_key(root, 2, 9, 9).unwrap();
    kernel.disable_forwarder(root, 9, &mut store).unwrap();

    assert_eq!(
        kernel.call(agent, 0, b"a", &[]).unwrap_err(),
        Error::EmptySlot
    );
    assert_eq!(
        kernel.send(agent, 0, b"a", &[]).unwrap_err(),
        Error::EmptySlot
    );
    assert_eq!(
        kernel.call(agent, 8, b"a", &[]).unwrap_err(),
        Error::WrongType { expected: "start" }
    );
    assert_eq!(
        kernel.call(agent, 9, b"a", &[]).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(kernel.call(agent, 3, b"a", &[]).unwrap(), b"a");
    assert_eq!(
        kernel.call(agent, 3, b"b", &[]).unwrap_err(),
        Error::MeterExhausted
    );
}

#[test]
fn authorized_call_that_fails_later_spends_the_meter() {
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, guest_fails);
    kernel.create_meter(root, 0, 2, 4).unwrap();
    let agent = kernel
        .create_process(root, 0, proc_spec(1, 1, Some(4), 1, 2))
        .unwrap();
    kernel
        .create_process(root, 0, proc_spec(1, 2, None, 5, 6))
        .unwrap();
    kernel.store_key(root, 2, 3, 5).unwrap();
    kernel.create_page(root, 0, 7).unwrap();
    kernel.store_key(root, 2, 8, 7).unwrap();

    assert_eq!(
        kernel.send(agent, 3, b"a", &[8]).unwrap_err(),
        Error::Bounds
    );
    assert_eq!(
        kernel.call(agent, 3, b"b", &[]).unwrap_err(),
        Error::InsufficientRights
    );
    assert_eq!(
        kernel.call(agent, 3, b"c", &[]).unwrap_err(),
        Error::MeterExhausted
    );
}

/// Open issue 3: destroying a process's slot node fails closed as `WrongType`,
/// not `StaleKey`. The OID is not reused, so the held key cannot alias a new object.
#[test]
fn destroyed_slot_node_reports_wrong_type_not_stale_key() {
    let tmp = TmpDir::new("destroyed-slot-node");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.register_program(1, echo_reply);
    let agent = kernel
        .create_process(root, 0, proc_spec(1, 1, None, 1, 2))
        .unwrap();
    let slots = kernel.describe_slot(root, 2).unwrap().unwrap().target;
    kernel.copy_key(root, 2, 3, Weaken::None).unwrap();
    kernel.destroy(root, 2, &mut store).unwrap();

    assert_eq!(
        kernel.describe_slot(agent, 0).unwrap_err(),
        Error::WrongType { expected: "node" }
    );
    assert_eq!(
        kernel.copy_key(agent, 0, 1, Weaken::None).unwrap_err(),
        Error::WrongType { expected: "node" }
    );
    assert_eq!(
        kernel.create_page(agent, 0, 1).unwrap_err(),
        Error::WrongType { expected: "node" }
    );
    assert_eq!(
        kernel.clear_slot(agent, 0).unwrap_err(),
        Error::WrongType { expected: "node" }
    );
    assert_eq!(
        kernel.call(root, 1, b"", &[]).unwrap_err(),
        Error::WrongType { expected: "node" }
    );

    let page = kernel.create_page(root, 0, 4).unwrap();
    let node = kernel.create_node(root, 0, 5).unwrap();
    assert_ne!(slots, page);
    assert_ne!(slots, node);
    assert_ne!(slots, agent);
    assert_eq!(
        kernel.describe_slot(agent, 0).unwrap_err(),
        Error::WrongType { expected: "node" }
    );
    assert_eq!(
        kernel.fetch_key(root, 3, 0, 6).unwrap_err(),
        Error::StaleKey
    );
}

#[test]
fn torn_journal_header_recovers_the_checkpoint() {
    let (tmp, store, _kernel, root) = checkpoint_pair("torn-jrn");
    let path = tmp.0.join("JOURNAL.log");
    let header = crate::ser::JOURNAL_MAGIC;
    for n in 0..header.len() {
        fs::write(&path, &header[..n]).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(
            restored.read_page(root, 1, 0, 2).unwrap(),
            b"v1",
            "prefix length {n}"
        );
        let expect_tail = if n == 0 { 0 } else { n as u64 };
        assert_eq!(report.ignored_tail, expect_tail, "prefix length {n}");
        assert!(report.dropped_journal.is_none(), "prefix length {n}");
    }
    fs::write(&path, b"JR\0\0").unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    assert_eq!(report.ignored_tail, 4);
    fs::write(&path, b"XXXX").unwrap();
    match Kernel::recover(&store) {
        Err(Error::UnknownJournalFormat) => {}
        Err(err) => panic!("foreign magic: {err}"),
        Ok(_) => panic!("a full wrong magic was accepted"),
    }
}

fn checkpoint_pair(label: &str) -> (TmpDir, Store, Kernel, Oid) {
    let tmp = TmpDir::new(label);
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    mark(&mut kernel, root, b"v1");
    kernel.checkpoint(&mut store).unwrap();
    (tmp, store, kernel, root)
}

#[test]
fn c1_crash_at_each_checkpoint_write_boundary() {
    // Before the snapshot rename: partial may exist, COMMIT still names v1.
    {
        let (_tmp, mut store, mut kernel, root) = checkpoint_pair("c1-snap");
        mark(&mut kernel, root, b"v2");
        store.inject_fault(FaultPoint::BeforeSnapshotRename);
        assert_eq!(
            kernel.checkpoint(&mut store).unwrap_err(),
            Error::FaultInjected
        );
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    }
    // Torn snapshot partial, still before any commit update.
    {
        let (tmp, mut store, mut kernel, root) = checkpoint_pair("c1-torn-partial");
        mark(&mut kernel, root, b"v2");
        store.inject_fault(FaultPoint::BeforeSnapshotRename);
        assert_eq!(
            kernel.checkpoint(&mut store).unwrap_err(),
            Error::FaultInjected
        );
        let partial = tmp.0.join("gen-2.partial");
        let bytes = fs::read(&partial).unwrap();
        fs::write(&partial, &bytes[..bytes.len() / 2]).unwrap();
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    }
    // Snapshot file published, commit record not yet written.
    {
        let (tmp, mut store, mut kernel, root) = checkpoint_pair("c1-after-snap-rename");
        mark(&mut kernel, root, b"v2");
        store.inject_fault(FaultPoint::BeforeSnapshotRename);
        assert_eq!(
            kernel.checkpoint(&mut store).unwrap_err(),
            Error::FaultInjected
        );
        fs::rename(tmp.0.join("gen-2.partial"), tmp.0.join("gen-2.bin")).unwrap();
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
        assert!(tmp.0.join("gen-2.bin").is_file());
    }
    // Commit partial written, COMMIT not renamed. Torn partial still recovers v1.
    {
        let (tmp, mut store, mut kernel, root) = checkpoint_pair("c1-commit-partial");
        mark(&mut kernel, root, b"v2");
        store.inject_fault(FaultPoint::BeforeCommitRename);
        assert_eq!(
            kernel.checkpoint(&mut store).unwrap_err(),
            Error::FaultInjected
        );
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
        let partial = tmp.0.join("COMMIT.partial");
        let bytes = fs::read(&partial).unwrap();
        fs::write(&partial, &bytes[..4]).unwrap();
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    }
    // After the commit rename the new generation is durable.
    {
        let (_tmp, mut store, mut kernel, root) = checkpoint_pair("c1-committed");
        mark(&mut kernel, root, b"v2");
        assert_eq!(kernel.checkpoint(&mut store).unwrap(), 2);
        let restored = Kernel::recover(&store).unwrap();
        assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v2");
        assert_eq!(restored.committed_generation(), 2);
    }
}

#[test]
fn crash_after_snapshot_rename_keeps_the_previous_commit() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("after-snap");
    mark(&mut kernel, root, b"v2");
    store.inject_fault(FaultPoint::AfterSnapshotRename);
    assert_eq!(
        kernel.checkpoint(&mut store).unwrap_err(),
        Error::FaultInjected
    );
    assert!(tmp.0.join("gen-2.bin").is_file());
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    assert_eq!(restored.committed_generation(), 1);
}

#[test]
fn journal_append_faults_match_the_bytes_on_disk() {
    for fault in [
        FaultPoint::BeforeJournalWrite,
        FaultPoint::BeforeJournalFsync,
        FaultPoint::AfterJournalFsync,
    ] {
        let (_tmp, mut store, mut kernel, root) = journal_ready("journal-fault");
        kernel.journal_note(root, 1, b"kept", &mut store).unwrap();
        store.inject_fault(fault);
        assert_eq!(
            kernel
                .journal_note(root, 1, b"next", &mut store)
                .unwrap_err(),
            Error::FaultInjected
        );
        assert_eq!(
            kernel.journal_notes(root, 1).unwrap(),
            vec![b"kept".to_vec()]
        );
        let scan = crate::ser::scan_journal(&store.read_journal().unwrap()).unwrap();
        let restored = Kernel::recover(&store).unwrap();
        let notes = restored.journal_notes(root, 1).unwrap();
        if scan.frames.len() >= 2 {
            assert_eq!(notes, vec![b"kept".to_vec(), b"next".to_vec()]);
        } else {
            assert_eq!(notes, vec![b"kept".to_vec()]);
        }
    }
}

#[test]
fn journal_magic_without_a_frame_recovers_no_notes() {
    let (_tmp, mut store, mut kernel, root) = journal_ready("journal-magic");
    store.inject_fault(FaultPoint::AfterJournalMagic);
    assert_eq!(
        kernel
            .journal_note(root, 1, b"nope", &mut store)
            .unwrap_err(),
        Error::FaultInjected
    );
    assert!(kernel.journal_notes(root, 1).unwrap().is_empty());
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert!(restored.journal_notes(root, 1).unwrap().is_empty());
    assert!(report.dropped_journal.is_none());
    assert_eq!(report.ignored_tail, 0);
}

#[test]
fn auth_magic_without_a_frame_does_not_revoke() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("auth-magic");
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    store.inject_fault(FaultPoint::AfterAuthMagic);
    assert_eq!(
        kernel.disable_forwarder(root, 2, &mut store).unwrap_err(),
        Error::FaultInjected
    );
    assert_eq!(kernel.read_page(root, 2, 0, 2).unwrap(), b"v1");
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(restored.read_page(root, 2, 0, 2).unwrap(), b"v1");
}

#[test]
fn auth_rewrite_crash_keeps_the_checkpointed_revocation() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("auth-rewrite");
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.disable_forwarder(root, 2, &mut store).unwrap();
    store.inject_fault(FaultPoint::DuringAuthRewrite);
    let generation = kernel.checkpoint(&mut store).unwrap();
    let warning = store.take_retention_warning().expect("rewrite warning");
    assert!(warning.contains("injected"), "{warning}");
    assert!(store.read_auth().unwrap().is_empty());
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(restored.committed_generation(), generation);
    assert_eq!(
        restored.read_page(root, 2, 0, 2).unwrap_err(),
        Error::Revoked
    );
}

#[test]
fn successful_auth_rewrite_keeps_revocation_in_the_image() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("auth-kept");
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.disable_forwarder(root, 2, &mut store).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    assert!(store.take_retention_warning().is_none());
    let scan = crate::ser::scan_auth(&store.read_auth().unwrap()).unwrap();
    assert!(scan.frames.is_empty());
    assert!(scan.dropped.is_none());
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(
        restored.read_page(root, 2, 0, 2).unwrap_err(),
        Error::Revoked
    );
}

#[test]
fn torn_auth_header_recovers_the_checkpoint() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("torn-auth");
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.disable_forwarder(root, 2, &mut store).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    let path = tmp.0.join("auth.log");
    let header = crate::ser::AUTH_MAGIC;
    for n in 0..header.len() {
        fs::write(&path, &header[..n]).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(
            restored.read_page(root, 2, 0, 2).unwrap_err(),
            Error::Revoked,
            "prefix length {n}"
        );
        let expect_tail = if n == 0 { 0 } else { n as u64 };
        assert_eq!(report.auth_ignored_tail, expect_tail, "prefix length {n}");
        assert!(report.auth_dropped.is_none(), "prefix length {n}");
    }
    fs::write(&path, b"AU\0\0").unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(
        restored.read_page(root, 2, 0, 2).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(report.auth_ignored_tail, 4);
    for at in 1..header.len() {
        let (_tmp, mut store, mut kernel, root) = checkpoint_pair("torn-auth-fault");
        kernel.create_forwarder(root, 0, 1, 2).unwrap();
        kernel.checkpoint(&mut store).unwrap();
        kernel.disable_forwarder(root, 2, &mut store).unwrap();
        store.inject_fault(FaultPoint::TornAuthHeader { at });
        let generation = kernel.checkpoint(&mut store).unwrap();
        assert!(store.take_retention_warning().is_some());
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(restored.committed_generation(), generation);
        assert_eq!(
            restored.read_page(root, 2, 0, 2).unwrap_err(),
            Error::Revoked
        );
        assert_eq!(report.auth_ignored_tail, at as u64);
    }
    fs::write(&path, b"XXXX").unwrap();
    match Kernel::recover(&store) {
        Err(Error::UnknownJournalFormat) => {}
        Err(err) => panic!("foreign magic: {err}"),
        Ok(_) => panic!("a full wrong magic was accepted"),
    }
}

#[test]
fn retention_dir_sync_crash_keeps_the_new_commit() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("retain-sync");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    mark(&mut kernel, root, b"v3");
    kernel.checkpoint(&mut store).unwrap();
    mark(&mut kernel, root, b"v4");
    store.inject_fault(FaultPoint::BeforeRetentionDirSync);
    let generation = kernel.checkpoint(&mut store).unwrap();
    assert!(store.take_retention_warning().is_some());
    assert!(tmp.0.join(format!("gen-{generation}.bin")).is_file());
    assert!(!tmp.0.join("gen-1.bin").is_file());
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(restored.committed_generation(), generation);
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v4");
}

#[test]
fn retention_crash_between_unlink_loops_keeps_the_committed_checkpoint() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("retain-between");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    mark(&mut kernel, root, b"v3");
    kernel.checkpoint(&mut store).unwrap();
    mark(&mut kernel, root, b"v4");
    kernel.checkpoint(&mut store).unwrap();
    let older = fs::read(tmp.0.join("gen-2.bin")).unwrap();
    fs::write(tmp.0.join("stray.partial"), b"leftover").unwrap();

    mark(&mut kernel, root, b"v5");
    store.inject_fault(FaultPoint::BetweenRetentionUnlinkLoops);
    let generation = kernel.checkpoint(&mut store).unwrap();
    assert!(store.take_retention_warning().is_some());
    assert_eq!(commit_generation(&tmp.0), generation);
    assert!(tmp.0.join("stray.partial").is_file());
    assert!(!tmp.0.join("gen-1.bin").is_file());

    // Extra older and newer orphan images that must not beat COMMIT.
    fs::write(tmp.0.join("gen-1.bin"), &older).unwrap();
    let orphan = generation + 10;
    fs::write(tmp.0.join(format!("gen-{orphan}.bin")), &older).unwrap();

    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(restored.committed_generation(), generation);
    assert_eq!(report.generation, generation);
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v5");
    assert!(report.newer_rejected.is_empty());
    assert!(tmp.0.join("gen-1.bin").is_file());
    assert!(tmp.0.join(format!("gen-{orphan}.bin")).is_file());
}

fn saved_images(dir: &Path) -> (Vec<u8>, Vec<u8>) {
    (
        fs::read(dir.join("gen-1.bin")).unwrap(),
        fs::read(dir.join("gen-2.bin")).unwrap(),
    )
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn c2_torn_checkpoint_files_do_not_yield_a_mixed_state(
        kind in 0u8..6,
        at in 0usize..8_000_000,
        salt in any::<u8>(),
    ) {
        let (tmp, mut store, mut kernel, root) = checkpoint_pair("c2");
        mark(&mut kernel, root, b"v2");
        kernel.checkpoint(&mut store).unwrap();
        let (v1, v2) = saved_images(&tmp.0);
        match kind {
            0 => {
                let path = tmp.0.join("gen-2.bin");
                let bytes = fs::read(&path).unwrap();
                let end = at % (bytes.len() + 1);
                fs::write(&path, &bytes[..end]).unwrap();
            }
            1 => {
                let path = tmp.0.join("gen-2.bin");
                let mut bytes = fs::read(&path).unwrap();
                let index = at % bytes.len();
                bytes[index] ^= salt | 1;
                fs::write(&path, bytes).unwrap();
            }
            2 => {
                let path = tmp.0.join("COMMIT");
                let bytes = fs::read(&path).unwrap();
                let end = at % (bytes.len() + 1);
                fs::write(&path, &bytes[..end]).unwrap();
            }
            3 => {
                let path = tmp.0.join("COMMIT");
                let mut bytes = fs::read(&path).unwrap();
                let index = at % bytes.len();
                bytes[index] ^= salt | 1;
                fs::write(&path, bytes).unwrap();
            }
            4 => {
                fs::write(tmp.0.join("gen-3.partial"), [salt; 17]).unwrap();
            }
            _ => {
                let path = tmp.0.join("gen-1.bin");
                let mut bytes = fs::read(&path).unwrap();
                let index = at % bytes.len();
                bytes[index] ^= salt | 1;
                fs::write(&path, bytes).unwrap();
            }
        }
        match Kernel::recover(&store) {
            Ok(restored) => {
                let got = restored.encode_image(restored.committed_generation()).unwrap();
                prop_assert!(got == v1 || got == v2, "recovered a state that is neither checkpoint");
                let _ = root;
            }
            Err(Error::CheckpointCorrupt(_)) => {}
            Err(err) => panic!("unexpected recovery error {err:?}"),
        }
    }
}

/// T18: a corrupt newest image falls back to the previous generation.
/// The old assertion expected `CheckpointCorrupt` and no fallback.
#[test]
fn c3_corrupt_newest_image_has_no_fallback() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("c3");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    assert!(tmp.0.join("gen-1.bin").is_file());
    let path = tmp.0.join("gen-2.bin");
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    assert_eq!(report.generation, 1);
    assert!(
        report
            .newer_rejected
            .iter()
            .any(|file| file.name == "gen-2.bin"),
        "{:?}",
        report.newer_rejected
    );
    assert!(report.dropped_journal.is_none());
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GraphSnap {
    domains: Vec<u128>,
    slots: Vec<Result<Vec<Option<crate::key::SlotView>>>>,
    reachable: Vec<Result<Vec<u128>>>,
}

fn graph_snap(kernel: &Kernel, domains: &[u128]) -> GraphSnap {
    let mut slots = Vec::new();
    let mut reachable = Vec::new();
    for &raw in domains {
        let actor = Oid(raw);
        slots.push(
            (0..SLOT_COUNT)
                .map(|slot| kernel.describe_slot(actor, slot))
                .collect(),
        );
        reachable.push(
            kernel
                .reachable_from(actor)
                .map(|ids| ids.into_iter().map(|oid| oid.raw()).collect()),
        );
    }
    GraphSnap {
        domains: domains.to_vec(),
        slots,
        reachable,
    }
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn c4_recovered_key_graph_matches_checkpoint(
        ops1 in prop::collection::vec(op_strategy(), 0..20),
        ops2 in prop::collection::vec(op_strategy(), 0..12),
        mode in 0u8..3,
    ) {
        let tmp = TmpDir::new("c4");
        let mut store = Store::open(&tmp.0).unwrap();
        let (mut kernel, mut model) = harness();
        for op in &ops1 {
            let actor = Oid(model.actor_raw(op.actor()));
            let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
            let model_result = model.apply(op);
            prop_assert_eq!(kernel_result.is_ok(), model_result.is_ok());
            model.assert_matches(&kernel);
        }
        kernel.checkpoint(&mut store).unwrap();
        let domains = model.domains.clone();
        let checkpoint_image = kernel.encode_image(kernel.committed_generation()).unwrap();
        for op in &ops2 {
            let actor = Oid(model.actor_raw(op.actor()));
            let kernel_result = kernel_apply(&mut kernel, &mut store, actor, op);
            let model_result = model.apply(op);
            prop_assert_eq!(kernel_result.is_ok(), model_result.is_ok());
        }
        match mode {
            0 => {}
            1 => {
                store.inject_fault(FaultPoint::BeforeCommitRename);
                prop_assert_eq!(kernel.checkpoint(&mut store).unwrap_err(), Error::FaultInjected);
            }
            _ => {
                store.inject_fault(FaultPoint::BeforeSnapshotRename);
                prop_assert_eq!(kernel.checkpoint(&mut store).unwrap_err(), Error::FaultInjected);
            }
        }
        let restored = Kernel::recover(&store).unwrap();
        let expected = kernel_with_authority(&checkpoint_image, &store);
        prop_assert_eq!(
            graph_snap(&restored, &domains),
            graph_snap(&expected, &domains)
        );
    }
}

/// Checkpoint bytes plus authority records that landed after that checkpoint.
fn kernel_with_authority(image: &[u8], store: &Store) -> Kernel {
    let mut kernel = Kernel::decode_image(image).unwrap();
    let bytes = store.read_auth().unwrap();
    let scan = crate::ser::scan_auth(&bytes).unwrap();
    let mut pending = Vec::new();
    for (_, payload) in scan.frames {
        match kernel.replay_authority(&payload).unwrap() {
            AuthReplay::Pending(record) => pending.push(record),
            AuthReplay::Done => {}
        }
    }
    for record in pending {
        if let AuthReplay::Pending(record) =
            kernel.replay_authority_record(record.seq, record.action, record.oid)
        {
            if record.seq > kernel.auth_seq {
                kernel.auth_seq = record.seq;
            }
        }
    }
    kernel
}

/// Revocation survives recovery. The previous assertion expected the forwarder
/// to work again, which was the T11 gap.
#[test]
fn c6_revocation_is_undone_by_recovery() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("c6");
    let _ = tmp;
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.disable_forwarder(root, 2, &mut store).unwrap();
    assert_eq!(kernel.read_page(root, 2, 0, 2).unwrap_err(), Error::Revoked);
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(
        restored.read_page(root, 2, 0, 2).unwrap_err(),
        Error::Revoked
    );
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
}

#[test]
fn disable_survives_recovery_and_leaves_direct_access() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("revoke-live");
    kernel.create_forwarder(root, 0, 1, 2).unwrap();
    let agent = kernel
        .create_process(root, 0, proc_spec(0, 1, None, 3, 4))
        .unwrap();
    kernel.store_key(root, 4, 0, 2).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    let page = kernel.describe_slot(root, 1).unwrap().unwrap().target;
    kernel.disable_forwarder(root, 2, &mut store).unwrap();
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(
        restored.read_page(root, 2, 0, 2).unwrap_err(),
        Error::Revoked
    );
    assert!(!restored.reachable_from(agent).unwrap().contains(&page));
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    let again = Kernel::recover(&store).unwrap();
    assert_eq!(again.read_page(root, 2, 0, 2).unwrap_err(), Error::Revoked);
    assert_eq!(again.read_page(root, 1, 0, 2).unwrap(), b"v1");
    assert!(!again.reachable_from(agent).unwrap().contains(&page));
}

#[test]
fn destroy_bank_survives_recovery() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("bank-die");
    kernel.create_space_bank(root, 0, 50_000, 2).unwrap();
    kernel.create_page(root, 2, 3).unwrap();
    kernel.copy_key(root, 3, 4, Weaken::None).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.destroy(root, 2, &mut store).unwrap();
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(
        restored.read_page(root, 4, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    let again = Kernel::recover(&store).unwrap();
    assert_eq!(again.read_page(root, 4, 0, 1).unwrap_err(), Error::StaleKey);
}

#[test]
fn destroy_of_a_widely_copied_key_survives_recovery() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("copies");
    kernel.copy_key(root, 1, 2, Weaken::None).unwrap();
    kernel.copy_key(root, 1, 3, Weaken::ReadOnly).unwrap();
    kernel.copy_key(root, 1, 4, Weaken::Sense).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.destroy(root, 1, &mut store).unwrap();
    let restored = Kernel::recover(&store).unwrap();
    for slot in 2..5 {
        assert_eq!(
            restored.read_page(root, slot, 0, 2).unwrap_err(),
            Error::StaleKey,
            "slot {slot}"
        );
    }
}

#[test]
fn authority_append_faults_do_not_acknowledge_a_lost_revocation() {
    for fault in [
        FaultPoint::BeforeAuthWrite,
        FaultPoint::BeforeAuthFsync,
        FaultPoint::AfterAuthFsync,
    ] {
        let (_tmp, mut store, mut kernel, root) = checkpoint_pair("auth-fault");
        kernel.create_forwarder(root, 0, 1, 2).unwrap();
        kernel.checkpoint(&mut store).unwrap();
        store.inject_fault(fault);
        assert_eq!(
            kernel.disable_forwarder(root, 2, &mut store).unwrap_err(),
            Error::FaultInjected
        );
        assert_eq!(kernel.read_page(root, 2, 0, 2).unwrap(), b"v1");
        let bytes = store.read_auth().unwrap();
        let scan = crate::ser::scan_auth(&bytes).unwrap();
        let restored = Kernel::recover(&store).unwrap();
        if scan.frames.is_empty() {
            assert_eq!(restored.read_page(root, 2, 0, 2).unwrap(), b"v1");
        } else {
            assert_eq!(
                restored.read_page(root, 2, 0, 2).unwrap_err(),
                Error::Revoked
            );
        }
    }
}

#[test]
fn authority_record_for_a_missing_object_is_reported() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("missing-auth");
    kernel.create_page(root, 0, 2).unwrap();
    let page = kernel.describe_slot(root, 2).unwrap().unwrap().target;
    kernel.destroy(root, 2, &mut store).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert!(restored.describe_slot(root, 2).unwrap().is_none());
    assert!(
        report
            .unresolved_authority
            .iter()
            .any(|record| record.oid == page && record.action == AuthorityAction::Destroy),
        "{:?}",
        report.unresolved_authority
    );
}

fn frame_starts(bytes: &[u8]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at + 1 < bytes.len() {
        if bytes[at] == 0xFF && bytes[at + 1] == 0xFE {
            starts.push(at);
            at += 2;
        } else {
            at += 1;
        }
    }
    starts
}

#[test]
fn c8_torn_journal_tail_keeps_earlier_records() {
    let tmp = TmpDir::new("c8");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_journal(root, 0, 1).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.journal_note(root, 1, b"one", &mut store).unwrap();
    kernel.journal_note(root, 1, b"two", &mut store).unwrap();
    kernel.journal_note(root, 1, b"three", &mut store).unwrap();
    let bytes = fs::read(tmp.0.join("JOURNAL.log")).unwrap();
    let starts = frame_starts(&bytes);
    assert_eq!(starts.len(), 3, "expected three complete frames");
    let last = *starts.last().unwrap();
    // A torn final frame stays recoverable. `ignored_tail` is the new part of
    // the report: the byte length of that unfinished suffix, which used to be
    // invisible on a successful `recover`.
    for at in last..bytes.len() {
        fs::write(tmp.0.join("JOURNAL.log"), &bytes[..at]).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(
            restored.journal_notes(root, 1).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()],
            "truncate at {at}"
        );
        assert!(report.dropped_journal.is_none(), "truncate at {at}");
        assert_eq!(report.ignored_tail, (at - last) as u64, "truncate at {at}");
    }
    fs::write(tmp.0.join("JOURNAL.log"), &bytes).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(report.ignored_tail, 0);
    assert_eq!(
        restored.journal_notes(root, 1).unwrap(),
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
}

/// T20: a bad frame followed by a later valid frame is `JournalCorrupt`.
/// The old assertion treated that as a successful recovery with a short log.
#[test]
fn c9_mid_journal_corruption_drops_later_records() {
    let tmp = TmpDir::new("c9");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_journal(root, 0, 1).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.journal_note(root, 1, b"first", &mut store).unwrap();
    kernel.journal_note(root, 1, b"second", &mut store).unwrap();
    kernel.journal_note(root, 1, b"third", &mut store).unwrap();
    let path = tmp.0.join("JOURNAL.log");
    let bytes = fs::read(&path).unwrap();
    let starts = frame_starts(&bytes);
    assert_eq!(starts.len(), 3);
    for (frame, prefix) in [(0, 0), (1, 1)] {
        let from = starts[frame];
        let to = starts.get(frame + 1).copied().unwrap_or(bytes.len());
        for index in from..to {
            let mut flipped = bytes.clone();
            flipped[index] ^= 0xff;
            fs::write(&path, &flipped).unwrap();
            match Kernel::recover(&store) {
                Err(Error::JournalCorrupt { offset }) => {
                    assert_eq!(offset, from as u64, "flip at {index}");
                }
                Err(err) => panic!("flip at {index}: {err}"),
                Ok(_) => panic!("flip at {index} recovered as a clean log"),
            }
            let (restored, report) = Kernel::recover_lossy(&store).unwrap();
            let dropped = report
                .dropped_journal
                .expect("lossy recovery must name the drop");
            assert_eq!(dropped.start, from as u64);
            assert_eq!(dropped.end, flipped.len() as u64);
            assert_eq!(restored.journal_notes(root, 1).unwrap().len(), prefix);
        }
    }
    fs::write(&path, &bytes).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert!(report.dropped_journal.is_none());
    assert_eq!(report.ignored_tail, 0);
    assert_eq!(restored.journal_notes(root, 1).unwrap().len(), 3);
}

fn old_style_frame(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend_from_slice(payload);
    let sum = crate::ser::crc32(&body);
    body.extend_from_slice(&sum.to_le_bytes());
    body
}

fn journal_ready(label: &str) -> (TmpDir, Store, Kernel, Oid) {
    let tmp = TmpDir::new(label);
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.create_journal(root, 0, 1).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    (tmp, store, kernel, root)
}

#[test]
fn torn_tail_ignores_an_embedded_old_frame() {
    let (tmp, mut store, mut kernel, root) = journal_ready("embedded");
    kernel.journal_note(root, 1, b"one", &mut store).unwrap();
    kernel.journal_note(root, 1, b"two", &mut store).unwrap();
    let mut payload = old_style_frame(b"hidden");
    payload.extend_from_slice(&[0xFF, 0xFE, 0x11, 0x22, 0x33, 0x44]);
    kernel.journal_note(root, 1, &payload, &mut store).unwrap();
    let path = tmp.0.join("JOURNAL.log");
    let bytes = fs::read(&path).unwrap();
    let starts = frame_starts(&bytes);
    assert_eq!(starts.len(), 3);
    let last = starts[2];
    for at in last..bytes.len() {
        fs::write(&path, &bytes[..at]).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(
            restored.journal_notes(root, 1).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()],
            "tear at {at}"
        );
        assert!(report.dropped_journal.is_none(), "tear at {at}");
        assert_eq!(report.ignored_tail, (at - last) as u64, "tear at {at}");
    }
}

#[test]
fn journal_payloads_with_markers_round_trip() {
    let (_tmp, mut store, mut kernel, root) = journal_ready("stuff");
    let long = vec![0xFFu8; 64];
    let payloads = [
        vec![0xFF],
        vec![0xFF, 0xFE],
        long.clone(),
        b"\xff\xfe\xff\xff\xfe".to_vec(),
    ];
    for payload in &payloads {
        kernel.journal_note(root, 1, payload, &mut store).unwrap();
    }
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(report.ignored_tail, 0);
    assert!(report.dropped_journal.is_none());
    assert_eq!(restored.journal_notes(root, 1).unwrap(), payloads);
}

#[test]
fn flipped_last_frame_payload_is_corrupt() {
    let (tmp, mut store, mut kernel, root) = journal_ready("bad-crc");
    kernel.journal_note(root, 1, b"one", &mut store).unwrap();
    kernel.journal_note(root, 1, b"two", &mut store).unwrap();
    kernel
        .journal_note(root, 1, b"payload-byte", &mut store)
        .unwrap();
    let path = tmp.0.join("JOURNAL.log");
    let bytes = fs::read(&path).unwrap();
    let last = *frame_starts(&bytes).last().unwrap();
    let mut flipped = bytes.clone();
    flipped[last + 2 + 4] ^= 0xff;
    fs::write(&path, &flipped).unwrap();
    match Kernel::recover(&store) {
        Err(Error::JournalCorrupt { offset }) => assert_eq!(offset, last as u64),
        Err(err) => panic!("{err}"),
        Ok(_) => panic!("a bad CRC on the last frame was dropped silently"),
    }
    let (restored, report) = Kernel::recover_lossy(&store).unwrap();
    let dropped = report
        .dropped_journal
        .expect("lossy report names the range");
    assert_eq!(dropped.start, last as u64);
    assert_eq!(dropped.end, flipped.len() as u64);
    assert_eq!(report.ignored_tail, 0);
    assert_eq!(
        restored.journal_notes(root, 1).unwrap(),
        vec![b"one".to_vec(), b"two".to_vec()]
    );
}

#[test]
fn zero_filled_journal_tail_is_reported() {
    let (tmp, mut store, mut kernel, root) = journal_ready("zeros");
    kernel.journal_note(root, 1, b"one", &mut store).unwrap();
    kernel.journal_note(root, 1, b"two", &mut store).unwrap();
    let path = tmp.0.join("JOURNAL.log");
    let bytes = fs::read(&path).unwrap();
    for n in 1..=64 {
        let mut padded = bytes.clone();
        padded.extend(std::iter::repeat_n(0, n));
        fs::write(&path, &padded).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        assert_eq!(
            restored.journal_notes(root, 1).unwrap(),
            vec![b"one".to_vec(), b"two".to_vec()]
        );
        assert!(report.dropped_journal.is_none());
        assert_eq!(report.ignored_tail, n as u64);
    }
}

fn hostile_journal_payload() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..36),
        prop::collection::vec(Just(0xFFu8), 1..20),
        any::<[u8; 4]>().prop_map(|bytes| {
            let mut payload = old_style_frame(&bytes);
            payload.extend_from_slice(&[0xFF, 0xFE, 0xFF, 0x00, 0xFF]);
            payload
        }),
    ]
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn torn_journal_frame_is_not_mid_log_corruption(payload in hostile_journal_payload()) {
        let (tmp, mut store, mut kernel, root) = journal_ready("prop-tear");
        kernel.journal_note(root, 1, b"one", &mut store).unwrap();
        kernel.journal_note(root, 1, b"two", &mut store).unwrap();
        kernel.journal_note(root, 1, &payload, &mut store).unwrap();
        let path = tmp.0.join("JOURNAL.log");
        let bytes = fs::read(&path).unwrap();
        let last = *frame_starts(&bytes).last().unwrap();
        for at in last..bytes.len() {
            fs::write(&path, &bytes[..at]).unwrap();
            match Kernel::recover_with_report(&store) {
                Ok((restored, report)) => {
                    prop_assert!(report.dropped_journal.is_none());
                    prop_assert_eq!(
                        restored.journal_notes(root, 1).unwrap(),
                        vec![b"one".to_vec(), b"two".to_vec()]
                    );
                }
                Err(err) => prop_assert!(false, "tear at {at}: {err}"),
            }
        }
    }
}

/// T19: appending to a journal that is not in a checkpoint fails closed.
/// The old assertion recovered successfully and dropped the note.
#[test]
fn c10_journal_created_after_checkpoint_drops_records() {
    let tmp = TmpDir::new("c10");
    let mut store = Store::open(&tmp.0).unwrap();
    let mut kernel = Kernel::boot(QUOTA);
    let root = kernel.root();
    kernel.checkpoint(&mut store).unwrap();
    kernel.create_journal(root, 0, 1).unwrap();
    assert_eq!(
        kernel
            .journal_note(root, 1, b"late", &mut store)
            .unwrap_err(),
        Error::NotYetDurable
    );
    assert!(!tmp.0.join("JOURNAL.log").exists());
    assert!(kernel.describe_slot(root, 1).unwrap().is_some());

    kernel.checkpoint(&mut store).unwrap();
    kernel.journal_note(root, 1, b"kept", &mut store).unwrap();
    let path = tmp.0.join("gen-2.bin");
    let mut bytes = fs::read(&path).unwrap();
    bytes[20] ^= 0xff;
    fs::write(&path, bytes).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert!(restored.describe_slot(root, 1).unwrap().is_none());
    assert_eq!(report.orphan_records.len(), 1);
    assert!(report.orphan_records[0].seq >= 1);
    assert_eq!(report.orphan_records[0].payload_len, 4);
}

#[test]
fn truncated_newest_image_falls_back_to_a_complete_generation() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("trunc-gen");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    let (v1, v2) = saved_images(&tmp.0);
    let path = tmp.0.join("gen-2.bin");
    let bytes = fs::read(&path).unwrap();
    let mut offsets: Vec<usize> = (0..24).map(|step| bytes.len() * step / 24).collect();
    offsets.push(bytes.len());
    offsets.sort_unstable();
    offsets.dedup();
    assert!(offsets.len() >= 20, "{}", offsets.len());
    for offset in offsets {
        fs::write(&path, &bytes[..offset]).unwrap();
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        let got = restored
            .encode_image(restored.committed_generation())
            .unwrap();
        if offset == bytes.len() {
            assert_eq!(got, v2, "full file");
            assert!(report.newer_rejected.is_empty());
        } else {
            assert_eq!(got, v1, "truncate at {offset}");
            assert_eq!(report.generation, 1);
            assert!(report
                .newer_rejected
                .iter()
                .any(|file| file.name == "gen-2.bin"));
        }
        let _ = root;
    }
}

#[test]
fn corrupt_commit_still_finds_the_newest_valid_image() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("bad-commit");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    fs::write(tmp.0.join("COMMIT"), b"not a commit record").unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v2");
    assert_eq!(report.generation, 2);
    assert!(report
        .newer_rejected
        .iter()
        .any(|file| file.name == "COMMIT"));
}

#[test]
fn failed_commit_does_not_reuse_a_generation() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("monotonic");
    let first = kernel.committed_generation();
    mark(&mut kernel, root, b"v2");
    let attempted = kernel.next_generation();
    store.inject_fault(FaultPoint::AfterCommitRename);
    assert_eq!(
        kernel.checkpoint(&mut store).unwrap_err(),
        Error::FaultInjected
    );
    let (visible, _) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(visible.read_page(root, 1, 0, 2).unwrap(), b"v2");
    assert_eq!(visible.committed_generation(), attempted);
    mark(&mut kernel, root, b"v3");
    let third = kernel.checkpoint(&mut store).unwrap();
    let seen = [first, attempted, third];
    assert!(seen.windows(2).all(|pair| pair[0] < pair[1]), "{seen:?}");
    let newest = tmp.0.join(format!("gen-{third}.bin"));
    let mut bytes = fs::read(&newest).unwrap();
    bytes[20] ^= 0xff;
    fs::write(&newest, bytes).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v2");
    assert_eq!(report.generation, attempted);
    assert!(tmp.0.join(format!("gen-{attempted}.bin")).is_file());
}

#[test]
fn retention_keeps_n_images_and_the_committed_generation() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("retain");
    for step in 0..5 {
        mark(&mut kernel, root, &[b'a' + step]);
        kernel.checkpoint(&mut store).unwrap();
    }
    let bins = generation_bins(&tmp.0);
    assert_eq!(bins.len(), RETAINED_GENERATIONS);
    let committed = commit_generation(&tmp.0);
    assert!(bins.contains(&committed));
    assert!(tmp.0.join(format!("gen-{committed}.bin")).is_file());
    assert!(partials(&tmp.0).is_empty());

    let before = generation_bins(&tmp.0);
    store.inject_fault(FaultPoint::BeforeCommitRename);
    mark(&mut kernel, root, b"nope");
    assert_eq!(
        kernel.checkpoint(&mut store).unwrap_err(),
        Error::FaultInjected
    );
    let after = generation_bins(&tmp.0);
    assert!(before.iter().all(|generation| after.contains(generation)));
    assert_eq!(commit_generation(&tmp.0), committed);
    assert!(tmp.0.join(format!("gen-{committed}.bin")).is_file());
    assert!(!partials(&tmp.0).is_empty());
}

#[test]
fn retention_failure_does_not_fail_the_checkpoint() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("retain-warn");
    kernel.create_journal(root, 0, 2).unwrap();
    store.inject_fault(FaultPoint::RetentionFails);
    let generation = kernel.checkpoint(&mut store).unwrap();
    assert_eq!(kernel.committed_generation(), generation);
    let warning = store.take_retention_warning().expect("retention warning");
    assert!(warning.contains("injected"), "{warning}");
    assert!(store.take_retention_warning().is_none());
    kernel.journal_note(root, 2, b"kept", &mut store).unwrap();
    let (restored, report) = Kernel::recover_with_report(&store).unwrap();
    assert_eq!(report.generation, generation);
    assert_eq!(
        restored.journal_notes(root, 2).unwrap(),
        vec![b"kept".to_vec()]
    );
    let _ = tmp;
}

#[test]
fn directory_sync_failure_after_commit_rename_uses_a_new_generation() {
    let (_tmp, mut store, mut kernel, root) = checkpoint_pair("sync-fail");
    mark(&mut kernel, root, b"v2");
    let attempted = kernel.next_generation();
    store.inject_fault(FaultPoint::AfterCommitRename);
    assert_eq!(
        kernel.checkpoint(&mut store).unwrap_err(),
        Error::FaultInjected
    );
    assert_eq!(kernel.committed_generation(), 1);
    let next = kernel.checkpoint(&mut store).unwrap();
    assert!(next > attempted, "attempted {attempted}, next {next}");
    assert_eq!(kernel.committed_generation(), next);
}

#[test]
fn no_valid_image_names_each_rejected_file() {
    let (tmp, mut store, mut kernel, root) = checkpoint_pair("none-valid");
    mark(&mut kernel, root, b"v2");
    kernel.checkpoint(&mut store).unwrap();
    for name in ["gen-1.bin", "gen-2.bin"] {
        let path = tmp.0.join(name);
        let mut bytes = fs::read(&path).unwrap();
        bytes[20] ^= 0xff;
        fs::write(&path, bytes).unwrap();
    }
    fs::write(tmp.0.join("COMMIT"), b"xxxx").unwrap();
    let detail = match Kernel::recover(&store) {
        Err(Error::NoRecoverableCheckpoint(detail)) => detail,
        Err(err) => panic!("{err}"),
        Ok(_) => panic!("a store with no valid image recovered"),
    };
    assert!(detail.contains("COMMIT"), "{detail}");
    assert!(detail.contains("gen-1.bin"), "{detail}");
    assert!(detail.contains("gen-2.bin"), "{detail}");
}

fn generation_bins(dir: &Path) -> Vec<u64> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        let Some(rest) = name.strip_prefix("gen-") else {
            continue;
        };
        let Some(number) = rest.strip_suffix(".bin") else {
            continue;
        };
        found.push(number.parse().unwrap());
    }
    found.sort_unstable();
    found
}

fn partials(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".partial") {
            found.push(name.into_owned());
        }
    }
    found
}

fn commit_generation(dir: &Path) -> u64 {
    let commit = fs::read(dir.join("COMMIT")).unwrap();
    u64::from_le_bytes(commit[4..12].try_into().unwrap())
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn recovery_after_a_random_write_boundary_names_the_generation(
        ops in prop::collection::vec(op_strategy(), 0..12),
        more in prop::collection::vec(op_strategy(), 0..8),
        boundary in 0u8..4,
        at in 0usize..8_000,
    ) {
        let tmp = TmpDir::new("boundary");
        let mut store = Store::open(&tmp.0).unwrap();
        let (mut kernel, model) = harness();
        for op in &ops {
            let actor = Oid(model.actor_raw(op.actor()));
            let _ = kernel_apply(&mut kernel, &mut store, actor, op);
        }
        prop_assume!(kernel.checkpoint(&mut store).is_ok());
        let saved_generation = kernel.committed_generation();
        let saved = kernel.encode_image(saved_generation).unwrap();
        for op in &more {
            let actor = Oid(model.actor_raw(op.actor()));
            let _ = kernel_apply(&mut kernel, &mut store, actor, op);
        }
        let attempted = kernel.next_generation();
        let attempted_image = kernel.encode_image(attempted).unwrap();
        match boundary {
            0 => store.inject_fault(FaultPoint::BeforeSnapshotRename),
            1 => store.inject_fault(FaultPoint::TruncateGeneration { at }),
            2 => store.inject_fault(FaultPoint::BeforeCommitRename),
            _ => store.inject_fault(FaultPoint::AfterCommitRename),
        }
        let crashed = kernel.checkpoint(&mut store);
        if crashed == Err(Error::Busy) {
            let (restored, report) = Kernel::recover_with_report(&store).unwrap();
            let got = restored.encode_image(restored.committed_generation()).unwrap();
            prop_assert_eq!(got, kernel_with_authority(&saved, &store).encode_image(saved_generation).unwrap());
            prop_assert_eq!(report.generation, saved_generation);
            prop_assert!(report.dropped_journal.is_none());
            return Ok(());
        }
        prop_assert_eq!(crashed, Err(Error::FaultInjected));
        let (restored, report) = Kernel::recover_with_report(&store).unwrap();
        let got = restored.encode_image(restored.committed_generation()).unwrap();
        if boundary == 3 {
            prop_assert_eq!(got, attempted_image);
            prop_assert_eq!(report.generation, attempted);
        } else {
            prop_assert_eq!(
                got,
                kernel_with_authority(&saved, &store)
                    .encode_image(saved_generation)
                    .unwrap()
            );
            prop_assert_eq!(report.generation, saved_generation);
        }
        prop_assert!(report.dropped_journal.is_none());
        prop_assert!(report.newer_rejected.is_empty());
    }
}

proptest! {
    #![proptest_config(io_config())]
    #[test]
    fn acknowledged_revocation_survives_recovery(
        steps in prop::collection::vec((0u8..3, 0u8..4), 1..8),
    ) {
        let (_tmp, mut store, mut kernel, root) = checkpoint_pair("ack-revoke");
        kernel.create_forwarder(root, 0, 1, 2).unwrap();
        kernel.copy_key(root, 1, 4, Weaken::None).unwrap();
        kernel.create_space_bank(root, 0, 50_000, 3).unwrap();
        kernel.create_page(root, 3, 5).unwrap();
        kernel.checkpoint(&mut store).unwrap();
        let mut disabled = false;
        let mut page_destroyed = false;
        let mut bank_destroyed = false;
        for (op, fault) in steps {
            match fault {
                1 => store.inject_fault(FaultPoint::BeforeAuthWrite),
                2 => store.inject_fault(FaultPoint::BeforeAuthFsync),
                3 => store.inject_fault(FaultPoint::AfterAuthFsync),
                _ => {}
            }
            let result = match op {
                0 => kernel.disable_forwarder(root, 2, &mut store),
                1 => kernel.destroy(root, 1, &mut store),
                _ => kernel.destroy(root, 3, &mut store),
            };
            if fault == 0 {
                if result.is_ok() {
                    match op {
                        0 => disabled = true,
                        1 => page_destroyed = true,
                        _ => bank_destroyed = true,
                    }
                }
            } else {
                prop_assert!(result.is_err());
            }
        }
        let restored = Kernel::recover(&store).unwrap();
        if disabled {
            prop_assert_eq!(
                restored.read_page(root, 2, 0, 2).unwrap_err(),
                Error::Revoked
            );
        }
        if page_destroyed {
            prop_assert_eq!(
                restored.read_page(root, 4, 0, 1).unwrap_err(),
                Error::StaleKey
            );
        }
        if bank_destroyed {
            prop_assert_eq!(
                restored.read_page(root, 5, 0, 1).unwrap_err(),
                Error::StaleKey
            );
        }
        let _ = root;
    }
}

/// Checked-in boot image at `IMAGE_VERSION` 4. An accidental codec change that
/// does not bump the version fails this round-trip in CI. See `docs/FORMAT.md`.
#[test]
fn current_image_v4_fixture_round_trips() {
    const FIXTURE: &[u8] = include_bytes!("../../testdata/image-v4.bin");
    assert_eq!(&FIXTURE[0..4], b"CCPU");
    assert_eq!(
        u32::from_le_bytes(FIXTURE[4..8].try_into().expect("version")),
        4,
        "fixture must advertise image version 4"
    );
    let restored = Kernel::decode_image(FIXTURE).expect("current image fixture must decode");
    assert_eq!(restored.committed_generation(), 1);
    assert_eq!(
        restored.encode_image(1).expect("re-encode"),
        FIXTURE,
        "boot image fixture must round-trip; bump IMAGE_VERSION and refresh \
         cryptocpu/testdata/image-v4.bin if the format changed on purpose"
    );
}
