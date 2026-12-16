// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::key::{DataRights, Key, KeyKind, SlotView, Weaken};
use crate::object::{
    BrandObject, CallFrame, Forwarder, Header, Journal, JournalEntry, Meter, Node, Object, Page,
    Process, Seal, SpaceBank, OBJECT_COST, PAGE_COST, PAGE_SIZE, SLOT_COUNT,
};
use crate::oid::Oid;
use crate::ser::{self, Reader, Writer};
use crate::store::{RejectedFile, Store};

/// Guest program. Phase 0 programs are host functions, not a machine-independent
/// instruction set. The `Oid` is the simulated current domain. The `u64` is the
/// badge on the start key that invoked the program.
pub type Program = fn(&mut Kernel, Oid, u64, &[u8]) -> Result<()>;

/// Arguments for [`Kernel::create_process`], aside from the calling domain and bank.
#[derive(Clone, Copy, Debug)]
pub struct NewProcess {
    pub program: u32,
    pub badge: u64,
    pub meter_slot: Option<usize>,
    pub start_slot: usize,
    pub slots_slot: usize,
    /// First slot that may receive passed keys. Must not be 0.
    pub recv_start: u8,
    /// How many passed keys this process accepts. Zero accepts none.
    pub recv_len: u8,
}

/// Bytes of the journal that recovery did not apply because a frame was corrupt
/// and a later frame was still valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DroppedBytes {
    pub start: u64,
    pub end: u64,
}

/// A journal record whose object was not in the restored checkpoint.
///
/// `payload_len` is how many payload bytes were dropped. Those bytes are not
/// stored in the report and cannot be recovered from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanRecord {
    pub seq: u64,
    pub journal: Oid,
    pub payload_len: u64,
}

/// What an authority-log record asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityAction {
    DisableForwarder,
    Destroy,
}

/// An authority record whose object was not in the restored image and did not
/// appear while the log was replayed. The record is not applied and is not dropped
/// silently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedAuthority {
    pub seq: u64,
    pub oid: Oid,
    pub action: AuthorityAction,
}

/// What recovery used, and what it refused.
///
/// `dropped_journal` is set for a lossy recovery or, when `recover` is used,
/// the same range is returned as [`Error::JournalCorrupt`].
///
/// `ignored_tail` is the number of journal bytes skipped as a torn header, a
/// torn tail, or a zero-filled suffix. A report with `dropped_journal == None`
/// and `ignored_tail == 0` applied the whole journal. A tear is not an error,
/// but it is not a silent success: the length is here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub generation: u64,
    pub newer_rejected: Vec<RejectedFile>,
    /// Journal frames newly applied during this recovery (not already in the image).
    pub journal_records_applied: u64,
    pub dropped_journal: Option<DroppedBytes>,
    /// Journal bytes skipped as a torn header, a torn tail, or a zero-filled suffix.
    ///
    /// A torn header is a proper prefix of `JRN1`, or that prefix followed only
    /// by zeros. Its length is the whole file. A real `JRN1` followed by a zero
    /// tail counts only the tail.
    pub ignored_tail: u64,
    pub orphan_records: Vec<OrphanRecord>,
    /// Mid-log damage in `auth.log`. Set on a lossy recovery. `recover` returns
    /// [`Error::JournalCorrupt`] instead of a report when this is set.
    pub auth_dropped: Option<DroppedBytes>,
    /// Torn or zero-filled suffix of `auth.log`.
    pub auth_ignored_tail: u64,
    /// Authority records that named an object the restored image never contained.
    pub unresolved_authority: Vec<UnresolvedAuthority>,
}

/// Image codec version. Process records include the receive range.
/// Version 4 adds `auth_seq`, the last authority-log record reflected in the image.
const IMAGE_VERSION: u32 = 4;

const AUTH_DISABLE: u8 = 1;
const AUTH_DESTROY: u8 = 2;

const MAX_JOURNAL_PAYLOAD: usize = 64 * 1024;

/// In-memory capability kernel.
///
/// `actor` is the simulated current domain. This prototype does not stop the
/// host from naming some other domain: the host process is in the trusted base.
pub struct Kernel {
    objects: BTreeMap<Oid, Object>,
    next_oid: u128,
    next_brand: u64,
    committed_generation: u64,
    /// Next generation number to assign. Never reused, including after a
    /// checkpoint that fails once `COMMIT` has been renamed.
    next_generation: u64,
    /// Journal objects present in the last successful checkpoint.
    durable_journals: BTreeSet<Oid>,
    journal_seq: u64,
    /// Last authority-log sequence reflected in memory. Zero means none.
    auth_seq: u64,
    root: Oid,
    programs: BTreeMap<u32, Program>,
}

impl Kernel {
    /// Primordial space bank in root slot 0, with `quota` bytes left to allocate.
    pub fn boot(quota: u64) -> Self {
        let mut kernel = Self {
            objects: BTreeMap::new(),
            next_oid: 1,
            next_brand: 1,
            committed_generation: 0,
            next_generation: 1,
            durable_journals: BTreeSet::new(),
            journal_seq: 0,
            auth_seq: 0,
            root: Oid(0),
            programs: BTreeMap::new(),
        };
        let bank = kernel.alloc_oid();
        kernel.objects.insert(
            bank,
            Object::SpaceBank(SpaceBank {
                header: Header::primordial(),
                remaining: quota,
                parent: None,
                allocated: Vec::new(),
            }),
        );
        let slots = kernel.alloc_oid();
        let mut node = Node::empty(Header::primordial());
        node.slots[0] = Some(Key::bank(bank, 1));
        kernel.objects.insert(slots, Object::Node(Box::new(node)));
        let root = kernel.alloc_oid();
        kernel.objects.insert(
            root,
            Object::Process(Process {
                header: Header::primordial(),
                slots,
                program: 0,
                meter: None,
                next_resume: 1,
                recv_start: 1,
                recv_len: 0,
                call: None,
            }),
        );
        kernel.root = root;
        kernel
    }

    pub fn root(&self) -> Oid {
        self.root
    }

    pub fn committed_generation(&self) -> u64 {
        self.committed_generation
    }

    /// Generation number the next checkpoint will use.
    ///
    /// This advances before the commit is attempted, so a retry does not rewrite
    /// a file `COMMIT` already names.
    pub fn next_generation(&self) -> u64 {
        self.next_generation
    }

    pub fn register_program(&mut self, id: u32, program: Program) {
        self.programs.insert(id, program);
    }

    pub fn describe_slot(&self, actor: Oid, slot: usize) -> Result<Option<SlotView>> {
        let index = idx(slot)?;
        let slots = self.slots_of(actor)?;
        let key = self.node_slot(slots, index)?;
        Ok(key.map(|key| SlotView {
            target: key.oid,
            label: key.kind.label(),
            sensory: key.sensory,
        }))
    }

    pub fn create_page(&mut self, actor: Oid, bank_slot: usize, dest_slot: usize) -> Result<Oid> {
        idx(dest_slot)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let oid = self.mint(bank, PAGE_COST, |header| {
            Object::Page(Page {
                header,
                data: vec![0; PAGE_SIZE],
            })
        })?;
        self.install(
            actor,
            dest_slot,
            Key::page(oid, 1, DataRights::ReadWrite),
            &[oid],
        )?;
        Ok(oid)
    }

    pub fn create_node(&mut self, actor: Oid, bank_slot: usize, dest_slot: usize) -> Result<Oid> {
        idx(dest_slot)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let oid = self.mint(bank, OBJECT_COST, |header| {
            Object::Node(Box::new(Node::empty(header)))
        })?;
        self.install(
            actor,
            dest_slot,
            Key::node(oid, 1, DataRights::ReadWrite),
            &[oid],
        )?;
        Ok(oid)
    }

    pub fn create_meter(
        &mut self,
        actor: Oid,
        bank_slot: usize,
        allowance: u64,
        dest_slot: usize,
    ) -> Result<Oid> {
        idx(dest_slot)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let oid = self.mint(bank, OBJECT_COST, |header| {
            Object::Meter(Meter {
                header,
                remaining: allowance,
            })
        })?;
        self.install(actor, dest_slot, meter_key(oid), &[oid])?;
        Ok(oid)
    }

    pub fn create_journal(
        &mut self,
        actor: Oid,
        bank_slot: usize,
        dest_slot: usize,
    ) -> Result<Oid> {
        idx(dest_slot)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let oid = self.mint(bank, OBJECT_COST, |header| {
            Object::Journal(Journal {
                header,
                entries: Vec::new(),
            })
        })?;
        self.install(actor, dest_slot, journal_key(oid), &[oid])?;
        Ok(oid)
    }

    pub fn create_forwarder(
        &mut self,
        actor: Oid,
        bank_slot: usize,
        target_slot: usize,
        dest_slot: usize,
    ) -> Result<Oid> {
        idx(dest_slot)?;
        let bank = self.bank_key(actor, bank_slot)?;
        let target = self.slot_key(actor, target_slot)?;
        if matches!(target.kind, KeyKind::Resume { .. }) {
            return Err(Error::NotCopyable);
        }
        let oid = self.mint(bank, OBJECT_COST, |header| {
            Object::Forwarder(Forwarder {
                header,
                enabled: true,
                target: Some(target),
            })
        })?;
        self.install(actor, dest_slot, forwarder_key(oid), &[oid])?;
        Ok(oid)
    }

    pub fn create_space_bank(
        &mut self,
        actor: Oid,
        parent_slot: usize,
        quota: u64,
        dest_slot: usize,
    ) -> Result<Oid> {
        idx(dest_slot)?;
        let parent = self.bank_key(actor, parent_slot)?;
        let reserve = OBJECT_COST.saturating_add(quota);
        self.debit(parent.oid, reserve)?;
        let oid = self.alloc_oid();
        self.objects.insert(
            oid,
            Object::SpaceBank(SpaceBank {
                header: Header::minted(parent.oid, OBJECT_COST),
                remaining: quota,
                parent: Some(parent.oid),
                allocated: Vec::new(),
            }),
        );
        self.register_child(parent.oid, oid);
        if let Err(err) = self.set_slot(actor, dest_slot, Some(Key::bank(oid, 1))) {
            let _ = self.destroy_oid(oid);
            return Err(err);
        }
        Ok(oid)
    }

    pub fn create_process(
        &mut self,
        actor: Oid,
        bank_slot: usize,
        spec: NewProcess,
    ) -> Result<Oid> {
        check_receive_range(spec.recv_start, spec.recv_len)?;
        idx(spec.start_slot)?;
        idx(spec.slots_slot)?;
        if let Some(slot) = spec.meter_slot {
            idx(slot)?;
        }
        if spec.start_slot == spec.slots_slot {
            return Err(Error::Bounds);
        }
        let bank = self.bank_key(actor, bank_slot)?;
        let meter = match spec.meter_slot {
            None => None,
            Some(slot) => {
                let key = self.effective(self.slot_key(actor, slot)?)?;
                if key.sensory || !matches!(key.kind, KeyKind::Meter) {
                    return Err(if key.sensory {
                        Error::InsufficientRights
                    } else {
                        Error::WrongType { expected: "meter" }
                    });
                }
                let _ = self.lookup(key)?;
                Some(key.oid)
            }
        };
        self.ensure_funds(bank.oid, OBJECT_COST.saturating_mul(2))?;
        let slots = self.mint(bank, OBJECT_COST, |header| {
            Object::Node(Box::new(Node::empty(header)))
        })?;
        let proc = match self.mint(bank, OBJECT_COST, |header| {
            Object::Process(Process {
                header,
                slots,
                program: spec.program,
                meter,
                next_resume: 1,
                recv_start: spec.recv_start,
                recv_len: spec.recv_len,
                call: None,
            })
        }) {
            Ok(oid) => oid,
            Err(err) => {
                let _ = self.destroy_oid(slots);
                return Err(err);
            }
        };
        let minted = [slots, proc];
        if let Err(err) = self.set_slot(
            actor,
            spec.start_slot,
            Some(Key::start(proc, 1, spec.badge)),
        ) {
            self.refund_oids(&minted);
            return Err(err);
        }
        if let Err(err) = self.set_slot(
            actor,
            spec.slots_slot,
            Some(Key::node(slots, 1, DataRights::ReadWrite)),
        ) {
            let _ = self.set_slot(actor, spec.start_slot, None);
            self.refund_oids(&minted);
            return Err(err);
        }
        Ok(proc)
    }

    /// Sets the calling domain's receive range.
    ///
    /// Only `actor`'s own process is updated. A client cannot change another
    /// process's range; the other process's slot node does not hold these fields.
    pub fn set_receive_range(&mut self, actor: Oid, start: u8, len: u8) -> Result<()> {
        check_receive_range(start, len)?;
        match self.objects.get_mut(&actor) {
            Some(Object::Process(proc)) => {
                proc.recv_start = start;
                proc.recv_len = len;
                Ok(())
            }
            Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType {
                expected: "process",
            }),
            None => Err(Error::MissingObject),
        }
    }

    pub fn create_sealer_pair(
        &mut self,
        actor: Oid,
        bank_slot: usize,
        sealer_slot: usize,
        unsealer_slot: usize,
    ) -> Result<()> {
        idx(sealer_slot)?;
        idx(unsealer_slot)?;
        if sealer_slot == unsealer_slot {
            return Err(Error::Bounds);
        }
        let bank = self.bank_key(actor, bank_slot)?;
        self.ensure_funds(bank.oid, OBJECT_COST.saturating_mul(2))?;
        let brand = self.next_brand;
        self.next_brand += 1;
        let sealer = self.mint(bank, OBJECT_COST, |header| {
            Object::Sealer(BrandObject { header, brand })
        })?;
        let unsealer = match self.mint(bank, OBJECT_COST, |header| {
            Object::Unsealer(BrandObject { header, brand })
        }) {
            Ok(oid) => oid,
            Err(err) => {
                let _ = self.destroy_oid(sealer);
                return Err(err);
            }
        };
        let minted = [sealer, unsealer];
        if let Err(err) = self.set_slot(actor, sealer_slot, Some(sealer_key(sealer))) {
            self.refund_oids(&minted);
            return Err(err);
        }
        if let Err(err) = self.set_slot(actor, unsealer_slot, Some(unsealer_key(unsealer))) {
            let _ = self.set_slot(actor, sealer_slot, None);
            self.refund_oids(&minted);
            return Err(err);
        }
        Ok(())
    }

    pub fn seal(
        &mut self,
        actor: Oid,
        sealer_slot: usize,
        src_slot: usize,
        bank_slot: usize,
        dest_slot: usize,
    ) -> Result<Oid> {
        idx(dest_slot)?;
        let sealer = self.effective(self.slot_key(actor, sealer_slot)?)?;
        if sealer.sensory {
            return Err(Error::InsufficientRights);
        }
        let brand = match self.lookup(sealer)? {
            Object::Sealer(obj) => obj.brand,
            _ => return Err(Error::WrongType { expected: "sealer" }),
        };
        let inner = self.slot_key(actor, src_slot)?;
        if matches!(inner.kind, KeyKind::Resume { .. }) {
            return Err(Error::NotCopyable);
        }
        let bank = self.bank_key(actor, bank_slot)?;
        let oid = self.mint(bank, OBJECT_COST, |header| {
            Object::Seal(Seal {
                header,
                brand,
                inner,
            })
        })?;
        self.install(actor, dest_slot, seal_key(oid), &[oid])?;
        Ok(oid)
    }

    pub fn unseal(
        &mut self,
        actor: Oid,
        unsealer_slot: usize,
        seal_slot: usize,
        dest_slot: usize,
    ) -> Result<()> {
        let unsealer = self.effective(self.slot_key(actor, unsealer_slot)?)?;
        if unsealer.sensory {
            return Err(Error::InsufficientRights);
        }
        let brand = match self.lookup(unsealer)? {
            Object::Unsealer(obj) => obj.brand,
            _ => {
                return Err(Error::WrongType {
                    expected: "unsealer",
                })
            }
        };
        let sealed = self.effective(self.slot_key(actor, seal_slot)?)?;
        if !matches!(sealed.kind, KeyKind::Seal) {
            return Err(Error::WrongType { expected: "seal" });
        }
        let inner = match self.lookup(sealed)? {
            Object::Seal(obj) if obj.brand == brand => obj.inner,
            Object::Seal(_) => return Err(Error::SealedBrandMismatch),
            _ => return Err(Error::WrongType { expected: "seal" }),
        };
        self.set_slot(actor, dest_slot, Some(inner))
    }

    pub fn copy_key(&mut self, actor: Oid, from: usize, to: usize, weaken: Weaken) -> Result<()> {
        let key = self.slot_key(actor, from)?;
        if matches!(key.kind, KeyKind::Resume { .. }) {
            return Err(Error::NotCopyable);
        }
        let key = key.weaken(weaken)?;
        self.set_slot(actor, to, Some(key))
    }

    pub fn move_key(&mut self, actor: Oid, from: usize, to: usize) -> Result<()> {
        let key = self.slot_key(actor, from)?;
        self.set_slot(actor, to, Some(key))?;
        if from != to {
            self.set_slot(actor, from, None)?;
        }
        Ok(())
    }

    pub fn clear_slot(&mut self, actor: Oid, slot: usize) -> Result<()> {
        let _ = self.slots_of(actor)?;
        self.set_slot(actor, slot, None)
    }

    /// Copies the key in a node slot into `dest_slot`.
    ///
    /// A resume key is one-shot. Fetching it returns [`Error::NotCopyable`] and
    /// leaves `dest_slot` unchanged, including through a sense node key.
    /// [`move_key`](Self::move_key) can still move that single copy.
    pub fn fetch_key(
        &mut self,
        actor: Oid,
        node_slot: usize,
        index: usize,
        dest_slot: usize,
    ) -> Result<()> {
        let node_key = self.effective(self.slot_key(actor, node_slot)?)?;
        let rights = match node_key.kind {
            KeyKind::Node(rights) => rights,
            _ => return Err(Error::WrongType { expected: "node" }),
        };
        let index = idx(index)?;
        let inner = {
            let obj = self.lookup(node_key)?;
            let Object::Node(node) = obj else {
                return Err(Error::WrongType { expected: "node" });
            };
            let Some(inner) = node.slots[index] else {
                return Err(Error::EmptySlot);
            };
            if matches!(inner.kind, KeyKind::Resume { .. }) {
                return Err(Error::NotCopyable);
            }
            if rights == DataRights::Sense {
                inner.as_sensory()
            } else {
                inner
            }
        };
        self.set_slot(actor, dest_slot, Some(inner))
    }

    pub fn store_key(
        &mut self,
        actor: Oid,
        node_slot: usize,
        index: usize,
        src_slot: usize,
    ) -> Result<()> {
        let node_key = self.effective(self.slot_key(actor, node_slot)?)?;
        match node_key.kind {
            KeyKind::Node(DataRights::ReadWrite) if !node_key.sensory => {}
            KeyKind::Node(_) => return Err(Error::InsufficientRights),
            _ => return Err(Error::WrongType { expected: "node" }),
        }
        let src = self.slot_key(actor, src_slot)?;
        if matches!(src.kind, KeyKind::Resume { .. }) {
            return Err(Error::NotCopyable);
        }
        let index = idx(index)?;
        let _ = self.lookup(node_key)?;
        match self.objects.get_mut(&node_key.oid) {
            Some(Object::Node(node)) if node.header.alloc == node_key.alloc => {
                node.slots[index] = Some(src);
                Ok(())
            }
            Some(Object::Node(_)) | Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType { expected: "node" }),
            None => Err(Error::MissingObject),
        }
    }

    pub fn read_page(&self, actor: Oid, slot: usize, offset: usize, len: usize) -> Result<Vec<u8>> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if !matches!(key.kind, KeyKind::Page(_)) {
            return Err(Error::WrongType { expected: "page" });
        }
        let end = offset.checked_add(len).ok_or(Error::Bounds)?;
        let Object::Page(page) = self.lookup(key)? else {
            return Err(Error::WrongType { expected: "page" });
        };
        if end > page.data.len() {
            return Err(Error::Bounds);
        }
        Ok(page.data[offset..end].to_vec())
    }

    pub fn write_page(
        &mut self,
        actor: Oid,
        slot: usize,
        offset: usize,
        data: &[u8],
    ) -> Result<()> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        match key.kind {
            KeyKind::Page(DataRights::ReadWrite) if !key.sensory => {}
            KeyKind::Page(_) => return Err(Error::InsufficientRights),
            _ => return Err(Error::WrongType { expected: "page" }),
        }
        let end = offset.checked_add(data.len()).ok_or(Error::Bounds)?;
        match self.objects.get_mut(&key.oid) {
            Some(Object::Page(page)) if page.header.alloc == key.alloc => {
                if end > page.data.len() {
                    return Err(Error::Bounds);
                }
                page.data[offset..end].copy_from_slice(data);
                Ok(())
            }
            Some(Object::Page(_)) | Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType { expected: "page" }),
            None => Err(Error::MissingObject),
        }
    }

    /// Disables the forwarder in `slot`.
    ///
    /// The authority record is appended and synced before the in-memory change.
    /// If the append fails, memory is unchanged.
    pub fn disable_forwarder(&mut self, actor: Oid, slot: usize, store: &mut Store) -> Result<()> {
        let key = self.slot_key(actor, slot)?;
        if key.sensory || !matches!(key.kind, KeyKind::Forwarder) {
            return Err(if matches!(key.kind, KeyKind::Forwarder) {
                Error::InsufficientRights
            } else {
                Error::WrongType {
                    expected: "forwarder",
                }
            });
        }
        match self.objects.get(&key.oid) {
            Some(Object::Forwarder(fwd)) if fwd.header.alloc == key.alloc => {}
            Some(Object::Forwarder(_)) | Some(Object::Tombstone { .. }) => {
                return Err(Error::StaleKey)
            }
            Some(_) => {
                return Err(Error::WrongType {
                    expected: "forwarder",
                })
            }
            None => return Err(Error::MissingObject),
        }
        self.record_authority(AUTH_DISABLE, key.oid, store)?;
        match self.objects.get_mut(&key.oid) {
            Some(Object::Forwarder(fwd)) if fwd.header.alloc == key.alloc => {
                fwd.enabled = false;
                Ok(())
            }
            _ => Err(Error::StaleKey),
        }
    }

    /// Destroy the object named directly by the key in `slot`.
    ///
    /// Forwarders are not followed: destroying a forwarder key revokes that
    /// indirection, and does not destroy the target.
    /// Destroys the object named directly by the key in `slot`.
    ///
    /// Forwarders are not followed: destroying a forwarder key revokes that
    /// indirection, and does not destroy the target. The authority record is
    /// appended and synced before the in-memory change. If the append fails,
    /// memory is unchanged.
    pub fn destroy(&mut self, actor: Oid, slot: usize, store: &mut Store) -> Result<()> {
        let key = self.slot_key(actor, slot)?;
        if key.sensory {
            return Err(Error::InsufficientRights);
        }
        let _ = self.lookup(key)?;
        match key.kind {
            KeyKind::Page(DataRights::ReadWrite) | KeyKind::Node(DataRights::ReadWrite) => {}
            KeyKind::Forwarder
            | KeyKind::SpaceBank
            | KeyKind::Meter
            | KeyKind::Sealer
            | KeyKind::Unsealer
            | KeyKind::Seal
            | KeyKind::Journal => {}
            KeyKind::Page(_) | KeyKind::Node(_) => return Err(Error::InsufficientRights),
            KeyKind::Start { .. } | KeyKind::Resume { .. } => {
                return Err(Error::InsufficientRights)
            }
        }
        self.record_authority(AUTH_DESTROY, key.oid, store)?;
        self.destroy_oid(key.oid)
    }

    /// Calls the start key in `slot`.
    ///
    /// Meter allowance is spent only after that key resolves to a live,
    /// non-sensory start key. A rejection before then costs nothing. Once the
    /// key has resolved, the call costs one unit even if delivery fails, the
    /// program is missing, the caller is already in a call, or the program
    /// returns an error. [`send`](Self::send) uses the same rule.
    pub fn call(
        &mut self,
        actor: Oid,
        slot: usize,
        message: &[u8],
        pass: &[usize],
    ) -> Result<Vec<u8>> {
        self.invoke(actor, slot, message, pass, true)
    }

    pub fn send(&mut self, actor: Oid, slot: usize, message: &[u8], pass: &[usize]) -> Result<()> {
        self.invoke(actor, slot, message, pass, false).map(|_| ())
    }

    pub fn reply(&mut self, actor: Oid, resume_slot: usize, message: &[u8]) -> Result<()> {
        let key = self.slot_key(actor, resume_slot)?;
        if key.sensory {
            return Err(Error::InsufficientRights);
        }
        let KeyKind::Resume { nonce } = key.kind else {
            return Err(Error::WrongType { expected: "resume" });
        };
        {
            let caller = match self.objects.get(&key.oid) {
                Some(Object::Process(proc)) if proc.header.alloc == key.alloc => proc,
                Some(Object::Process(_)) | Some(Object::Tombstone { .. }) => {
                    return Err(Error::StaleKey)
                }
                Some(_) => {
                    return Err(Error::WrongType {
                        expected: "process",
                    })
                }
                None => return Err(Error::MissingObject),
            };
            let Some(call) = &caller.call else {
                return Err(Error::NotResumable);
            };
            if call.consumed || call.nonce != nonce {
                return Err(Error::ResumeConsumed);
            }
        }
        self.set_slot(actor, resume_slot, None)?;
        let Some(Object::Process(proc)) = self.objects.get_mut(&key.oid) else {
            return Err(Error::MissingObject);
        };
        let Some(call) = proc.call.as_mut() else {
            return Err(Error::NotResumable);
        };
        call.consumed = true;
        call.reply = Some(message.to_vec());
        Ok(())
    }

    /// Appends a note.
    ///
    /// The journal object must already be in a committed checkpoint. Create the
    /// journal, checkpoint, then append. Otherwise this returns
    /// [`Error::NotYetDurable`] and writes nothing.
    pub fn journal_note(
        &mut self,
        actor: Oid,
        slot: usize,
        payload: &[u8],
        store: &mut Store,
    ) -> Result<u64> {
        self.append_journal(actor, slot, 1, 0, payload, store)
    }

    /// Appends an intent record. See [`journal_note`](Self::journal_note) for the
    /// checkpoint requirement.
    pub fn journal_intent(
        &mut self,
        actor: Oid,
        slot: usize,
        token: u64,
        payload: &[u8],
        store: &mut Store,
    ) -> Result<u64> {
        self.append_journal(actor, slot, 2, token, payload, store)
    }

    /// Appends an intent completion. See [`journal_note`](Self::journal_note) for
    /// the checkpoint requirement.
    pub fn journal_complete(
        &mut self,
        actor: Oid,
        slot: usize,
        token: u64,
        store: &mut Store,
    ) -> Result<u64> {
        self.append_journal(actor, slot, 3, token, &[], store)
    }

    pub fn open_intents(&self, actor: Oid, slot: usize) -> Result<Vec<u64>> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if !matches!(key.kind, KeyKind::Journal) {
            return Err(Error::WrongType {
                expected: "journal",
            });
        }
        let Object::Journal(journal) = self.lookup(key)? else {
            return Err(Error::WrongType {
                expected: "journal",
            });
        };
        let mut done = BTreeSet::new();
        let mut opened = Vec::new();
        for entry in &journal.entries {
            match entry {
                JournalEntry::IntentDone { token, .. } => {
                    done.insert(*token);
                }
                JournalEntry::Intent { token, .. } => opened.push(*token),
                JournalEntry::Note { .. } => {}
            }
        }
        opened.retain(|token| !done.contains(token));
        Ok(opened)
    }

    pub fn journal_notes(&self, actor: Oid, slot: usize) -> Result<Vec<Vec<u8>>> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if !matches!(key.kind, KeyKind::Journal) {
            return Err(Error::WrongType {
                expected: "journal",
            });
        }
        let Object::Journal(journal) = self.lookup(key)? else {
            return Err(Error::WrongType {
                expected: "journal",
            });
        };
        let mut notes = Vec::new();
        for entry in &journal.entries {
            if let JournalEntry::Note { payload, .. } = entry {
                notes.push(payload.clone());
            }
        }
        Ok(notes)
    }

    pub fn checkpoint(&mut self, store: &mut Store) -> Result<u64> {
        self.ensure_quiescent()?;
        self.catch_up_authority(store)?;
        let generation = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1);
        let image = self.encode_image(generation)?;
        store.commit_image(generation, &image)?;
        self.committed_generation = generation;
        self.mark_journals_durable();
        if let Err(err) = store.retain_auth_after(self.auth_seq) {
            store.record_warning(format!("auth log truncate: {err}"));
        }
        Ok(generation)
    }

    /// Restores the newest valid checkpoint and replays a clean journal.
    ///
    /// Mid-log corruption returns [`Error::JournalCorrupt`]. Orphan records and
    /// any older image that was refused are visible from
    /// [`recover_with_report`](Self::recover_with_report). A torn journal tail
    /// is not an error.
    pub fn recover(store: &Store) -> Result<Self> {
        Ok(Self::recover_with_report(store)?.0)
    }

    /// Like [`recover`](Self::recover), and reports which generation was used.
    pub fn recover_with_report(store: &Store) -> Result<(Self, RecoveryReport)> {
        Self::recover_inner(store, false)
    }

    /// Restores the valid journal prefix after mid-log corruption.
    ///
    /// The report's `dropped_journal` names the bytes that were not applied.
    /// A clean log leaves that field empty, so a lossy result is never reported
    /// as a clean one. This is for an operator who has already decided to drop
    /// the damaged tail.
    pub fn recover_lossy(store: &Store) -> Result<(Self, RecoveryReport)> {
        Self::recover_inner(store, true)
    }

    fn recover_inner(store: &Store, lossy: bool) -> Result<(Self, RecoveryReport)> {
        let loaded = store.read_committed(validate_image)?;
        let mut kernel = Self::decode_image(&loaded.image)?;
        let disk_next = store.highest_generation()?.saturating_add(1);
        if disk_next > kernel.next_generation {
            kernel.next_generation = disk_next;
        }
        let journal = store.read_journal()?;
        let scan = ser::scan_journal(&journal)?;
        let auth = store.read_auth()?;
        let auth_scan = ser::scan_auth(&auth)?;
        let mut orphans = Vec::new();
        let mut applied = 0u64;
        for (offset, payload) in &scan.frames {
            match kernel.replay_record(payload) {
                Ok(Replay::Orphan {
                    seq,
                    journal,
                    payload_len,
                }) => {
                    orphans.push(OrphanRecord {
                        seq,
                        journal,
                        payload_len,
                    });
                }
                Ok(Replay::Applied) => applied += 1,
                Ok(Replay::Stale) => {}
                Err(_) => {
                    return finish_journal(
                        kernel,
                        &loaded,
                        applied,
                        orphans,
                        (
                            Some(DroppedBytes {
                                start: *offset as u64,
                                end: journal.len() as u64,
                            }),
                            scan.ignored_tail,
                        ),
                        (None, auth_scan.ignored_tail, Vec::new()),
                        lossy,
                    );
                }
            }
        }
        let mut unresolved = Vec::new();
        let mut pending = Vec::new();
        for (offset, payload) in &auth_scan.frames {
            match kernel.replay_authority(payload) {
                Ok(AuthReplay::Pending(record)) => pending.push((*offset, record)),
                Ok(AuthReplay::Done) => {}
                Err(_) => {
                    return finish_journal(
                        kernel,
                        &loaded,
                        applied,
                        orphans,
                        (
                            scan.dropped.map(|(start, end)| DroppedBytes {
                                start: start as u64,
                                end: end as u64,
                            }),
                            scan.ignored_tail,
                        ),
                        (
                            Some(DroppedBytes {
                                start: *offset as u64,
                                end: auth.len() as u64,
                            }),
                            auth_scan.ignored_tail,
                            unresolved,
                        ),
                        lossy,
                    );
                }
            }
        }
        for (_offset, record) in pending {
            match kernel.replay_authority_record(record.seq, record.action, record.oid) {
                AuthReplay::Pending(record) => {
                    if record.seq > kernel.auth_seq {
                        kernel.auth_seq = record.seq;
                    }
                    unresolved.push(record);
                }
                AuthReplay::Done => {}
            }
        }
        let dropped = scan.dropped.map(|(start, end)| DroppedBytes {
            start: start as u64,
            end: end as u64,
        });
        let auth_dropped = auth_scan.dropped.map(|(start, end)| DroppedBytes {
            start: start as u64,
            end: end as u64,
        });
        finish_journal(
            kernel,
            &loaded,
            applied,
            orphans,
            (dropped, scan.ignored_tail),
            (auth_dropped, auth_scan.ignored_tail, unresolved),
            lossy,
        )
    }

    /// How many objects are present in the restored image, including tombstones.
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// How many live keys sit in node slots, forwarder targets, or seals.
    pub fn live_key_count(&self) -> usize {
        let mut count = 0;
        for object in self.objects.values() {
            match object {
                Object::Node(node) => {
                    count += node.slots.iter().filter(|slot| slot.is_some()).count();
                }
                Object::Forwarder(fwd) => {
                    if fwd.target.is_some() {
                        count += 1;
                    }
                }
                Object::Seal(_) => count += 1,
                _ => {}
            }
        }
        count
    }

    /// Objects this domain can name by following the keys it holds.
    pub fn reachable_from(&self, actor: Oid) -> Result<Vec<Oid>> {
        let _ = self.slots_of(actor)?;
        let mut reached = BTreeSet::new();
        for key in self.seed_keys(actor)? {
            reached.extend(self.walk_authority(key));
        }
        Ok(reached.into_iter().collect())
    }

    /// Live objects that contain a key naming `target`.
    pub fn holders_of(&self, target: Oid) -> Vec<Oid> {
        let mut holders = Vec::new();
        for (oid, object) in &self.objects {
            let holds = match object {
                Object::Node(node) => node
                    .slots
                    .iter()
                    .flatten()
                    .any(|key| self.names(*key, target)),
                Object::Forwarder(fwd) => fwd.target.is_some_and(|key| self.names(key, target)),
                Object::Seal(seal) => self.names(seal.inner, target),
                _ => false,
            };
            if holds {
                holders.push(*oid);
            }
        }
        holders
    }

    fn seed_keys(&self, actor: Oid) -> Result<Vec<Key>> {
        let slots = self.slots_of(actor)?;
        let mut keys = Vec::new();
        for index in 0..SLOT_COUNT {
            if let Some(key) = self.node_slot(slots, index)? {
                keys.push(key);
            }
        }
        Ok(keys)
    }

    fn walk_authority(&self, seed: Key) -> BTreeSet<Oid> {
        let mut stack = vec![seed];
        let mut reached = BTreeSet::new();
        let mut walked_nodes = BTreeSet::new();
        let mut walked_forwarders = BTreeSet::new();
        let mut brands = BTreeSet::new();
        let mut seals = Vec::new();
        let mut opened_seals = BTreeSet::new();
        loop {
            while let Some(key) = stack.pop() {
                if self.lookup(key).is_err() {
                    continue;
                }
                reached.insert(key.oid);
                match key.kind {
                    KeyKind::Node(_) => {
                        if walked_nodes.insert(key.oid) {
                            if let Some(Object::Node(node)) = self.objects.get(&key.oid) {
                                stack.extend(node.slots.iter().flatten().copied());
                            }
                        }
                    }
                    KeyKind::Forwarder => {
                        if walked_forwarders.insert(key.oid) {
                            if let Some(Object::Forwarder(fwd)) = self.objects.get(&key.oid) {
                                if fwd.enabled {
                                    if let Some(target) = fwd.target {
                                        stack.push(target);
                                    }
                                }
                            }
                        }
                    }
                    KeyKind::Unsealer => {
                        if let Some(Object::Unsealer(obj)) = self.objects.get(&key.oid) {
                            brands.insert(obj.brand);
                        }
                    }
                    KeyKind::Seal => {
                        if let Some(Object::Seal(seal)) = self.objects.get(&key.oid) {
                            seals.push((key.oid, seal.brand, seal.inner));
                        }
                    }
                    _ => {}
                }
            }
            let mut progressed = false;
            for (oid, brand, inner) in &seals {
                if brands.contains(brand) && opened_seals.insert(*oid) {
                    stack.push(*inner);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        reached
    }

    fn names(&self, key: Key, target: Oid) -> bool {
        key.oid == target && self.lookup(key).is_ok()
    }

    fn invoke(
        &mut self,
        actor: Oid,
        slot: usize,
        message: &[u8],
        pass: &[usize],
        wants_reply: bool,
    ) -> Result<Vec<u8>> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if key.sensory {
            return Err(Error::InsufficientRights);
        }
        let KeyKind::Start { badge } = key.kind else {
            return Err(Error::WrongType { expected: "start" });
        };
        let program_id = match self.lookup(key)? {
            Object::Process(proc) => proc.program,
            _ => {
                return Err(Error::WrongType {
                    expected: "process",
                })
            }
        };
        // The start key is usable. Later failures still count as an invocation.
        self.charge_meter(actor)?;
        let callee = key.oid;
        let passed = self.collect_pass(actor, pass)?;
        // Reject a bad delivery before opening a call frame or running the program.
        self.check_deposit(callee, wants_reply, &passed)?;
        let resume = if wants_reply {
            let (nonce, alloc) = self.begin_call(actor)?;
            Some(Key {
                oid: actor,
                alloc,
                kind: KeyKind::Resume { nonce },
                sensory: false,
            })
        } else {
            None
        };
        if let Err(err) = self.deposit(callee, resume, &passed) {
            self.reclaim_delivery(callee, actor, resume.as_ref(), &passed, wants_reply);
            return Err(err);
        }
        let Some(program) = self.programs.get(&program_id).copied() else {
            self.reclaim_delivery(callee, actor, resume.as_ref(), &passed, wants_reply);
            return Err(Error::ProgramMissing(program_id));
        };
        let ran = program(self, callee, badge, message);
        self.clear_inbox(callee, &passed);
        if !wants_reply {
            return ran.map(|_| Vec::new());
        }
        match ran {
            Ok(()) => {
                let reply = self.take_reply(actor);
                if matches!(reply, Err(Error::NoReply)) {
                    if let Some(resume) = resume.as_ref() {
                        self.clear_delivered_resume(callee, resume);
                    }
                }
                reply
            }
            Err(err) => {
                self.abort_call(actor);
                if let Some(resume) = resume.as_ref() {
                    self.clear_delivered_resume(callee, resume);
                }
                Err(err)
            }
        }
    }

    /// Drops a resume key and any inbox keys left by a delivery that did not finish.
    fn reclaim_delivery(
        &mut self,
        callee: Oid,
        caller: Oid,
        resume: Option<&Key>,
        passed: &[Key],
        abort_frame: bool,
    ) {
        if abort_frame {
            self.abort_call(caller);
        }
        if let Some(resume) = resume {
            self.clear_delivered_resume(callee, resume);
        }
        self.clear_inbox(callee, passed);
    }

    /// Clears slot 0 when it still holds this call's resume key.
    ///
    /// A nested call must not remove a different caller's resume, so the key's
    /// caller and nonce both have to match.
    fn clear_delivered_resume(&mut self, callee: Oid, resume: &Key) {
        let Ok(slots) = self.slots_of(callee) else {
            return;
        };
        let Ok(Some(current)) = self.node_slot(slots, 0) else {
            return;
        };
        if current == *resume {
            let _ = self.set_slot(callee, 0, None);
        }
    }

    /// Drops keys left in the slots this invocation delivered into.
    ///
    /// Only `recv_start .. recv_start + delivered.len()` is considered, and a
    /// slot is cleared only when it still holds the key written at that index.
    /// A later slot that holds an identical key is not this delivery.
    fn clear_inbox(&mut self, callee: Oid, delivered: &[Key]) {
        let Ok((start, _)) = self.receive_spec(callee) else {
            return;
        };
        let Ok(slots) = self.slots_of(callee) else {
            return;
        };
        let base = usize::from(start);
        for (offset, expected) in delivered.iter().enumerate() {
            let index = base + offset;
            let Ok(Some(key)) = self.node_slot(slots, index) else {
                continue;
            };
            if key == *expected {
                let _ = self.set_slot(callee, index, None);
            }
        }
    }

    fn collect_pass(&self, actor: Oid, pass: &[usize]) -> Result<Vec<Key>> {
        if pass.len() > SLOT_COUNT {
            return Err(Error::Bounds);
        }
        let mut keys = Vec::with_capacity(pass.len());
        for slot in pass {
            let key = self.slot_key(actor, *slot)?;
            if matches!(key.kind, KeyKind::Resume { .. }) {
                return Err(Error::NotCopyable);
            }
            keys.push(key);
        }
        Ok(keys)
    }

    /// Checks delivery without writing.
    ///
    /// Slot 0 is reserved for the resume key and is written only by `call`.
    /// Passed keys land only in the callee's receive range. Too many keys is
    /// `Bounds`. An occupied slot in that range is `SlotOccupied`. The kernel
    /// clears each delivered slot after the program returns when that slot still
    /// holds the key from this invocation, so the range is an inbox.
    fn check_deposit(&self, callee: Oid, wants_resume: bool, passed: &[Key]) -> Result<()> {
        let (recv_start, recv_len) = self.receive_spec(callee)?;
        if passed.len() > usize::from(recv_len) {
            return Err(Error::Bounds);
        }
        let slots = self.slots_of(callee)?;
        if wants_resume && self.node_slot(slots, 0)?.is_some() {
            return Err(Error::SlotOccupied);
        }
        let base = usize::from(recv_start);
        for offset in 0..passed.len() {
            if self.node_slot(slots, base + offset)?.is_some() {
                return Err(Error::SlotOccupied);
            }
        }
        Ok(())
    }

    fn receive_spec(&self, callee: Oid) -> Result<(u8, u8)> {
        match self.objects.get(&callee) {
            Some(Object::Process(proc)) => Ok((proc.recv_start, proc.recv_len)),
            Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType {
                expected: "process",
            }),
            None => Err(Error::MissingObject),
        }
    }

    /// Writes a delivery that [`check_deposit`](Self::check_deposit) already accepted.
    ///
    /// On failure no further slot is written. The caller aborts an open call frame.
    fn deposit(&mut self, callee: Oid, resume: Option<Key>, passed: &[Key]) -> Result<()> {
        self.check_deposit(callee, resume.is_some(), passed)?;
        let (recv_start, _) = self.receive_spec(callee)?;
        if let Some(resume) = resume {
            self.set_slot(callee, 0, Some(resume))?;
        }
        let base = usize::from(recv_start);
        for (offset, key) in passed.iter().enumerate() {
            self.set_slot(callee, base + offset, Some(*key))?;
        }
        Ok(())
    }

    fn begin_call(&mut self, caller: Oid) -> Result<(u64, u64)> {
        let Some(Object::Process(proc)) = self.objects.get_mut(&caller) else {
            return Err(Error::WrongType {
                expected: "process",
            });
        };
        if proc.call.is_some() {
            return Err(Error::Busy);
        }
        let nonce = proc.next_resume;
        proc.next_resume = proc.next_resume.wrapping_add(1);
        let alloc = proc.header.alloc;
        proc.call = Some(CallFrame {
            nonce,
            consumed: false,
            reply: None,
        });
        Ok((nonce, alloc))
    }

    fn take_reply(&mut self, caller: Oid) -> Result<Vec<u8>> {
        let Some(Object::Process(proc)) = self.objects.get_mut(&caller) else {
            return Err(Error::MissingObject);
        };
        let Some(call) = proc.call.take() else {
            return Err(Error::NoReply);
        };
        if !call.consumed {
            return Err(Error::NoReply);
        }
        call.reply.ok_or(Error::NoReply)
    }

    fn abort_call(&mut self, caller: Oid) {
        if let Some(Object::Process(proc)) = self.objects.get_mut(&caller) {
            proc.call = None;
        }
    }

    fn charge_meter(&mut self, actor: Oid) -> Result<()> {
        let meter = match self.objects.get(&actor) {
            Some(Object::Process(proc)) => proc.meter,
            Some(Object::Tombstone { .. }) => return Err(Error::StaleKey),
            Some(_) => {
                return Err(Error::WrongType {
                    expected: "process",
                })
            }
            None => return Err(Error::MissingObject),
        };
        let Some(meter) = meter else {
            return Ok(());
        };
        match self.objects.get_mut(&meter) {
            Some(Object::Meter(obj)) => {
                if obj.remaining == 0 {
                    return Err(Error::MeterExhausted);
                }
                obj.remaining -= 1;
                Ok(())
            }
            Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType { expected: "meter" }),
            None => Err(Error::MissingObject),
        }
    }

    fn append_journal(
        &mut self,
        actor: Oid,
        slot: usize,
        kind: u8,
        token: u64,
        payload: &[u8],
        store: &mut Store,
    ) -> Result<u64> {
        if payload.len() > MAX_JOURNAL_PAYLOAD {
            return Err(Error::Bounds);
        }
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if key.sensory || !matches!(key.kind, KeyKind::Journal) {
            return Err(if matches!(key.kind, KeyKind::Journal) {
                Error::InsufficientRights
            } else {
                Error::WrongType {
                    expected: "journal",
                }
            });
        }
        let _ = self.lookup(key)?;
        if !self.durable_journals.contains(&key.oid) {
            return Err(Error::NotYetDurable);
        }
        let seq = self.journal_seq + 1;
        let record = encode_log(seq, key.oid, kind, token, payload);
        store.append_journal(&ser::frame(&record))?;
        self.journal_seq = seq;
        let entry = decode_entry(kind, seq, token, payload)?;
        match self.objects.get_mut(&key.oid) {
            Some(Object::Journal(journal)) if journal.header.alloc == key.alloc => {
                journal.entries.push(entry);
                Ok(seq)
            }
            _ => Err(Error::StaleKey),
        }
    }

    fn record_authority(&mut self, op: u8, oid: Oid, store: &mut Store) -> Result<()> {
        let seq = self.next_auth_seq(store)?;
        let mut raw = Vec::with_capacity(8 + 1 + 16);
        raw.extend_from_slice(&seq.to_le_bytes());
        raw.push(op);
        raw.extend_from_slice(&oid.raw().to_le_bytes());
        store.append_auth(&ser::frame(&raw))?;
        self.auth_seq = seq;
        Ok(())
    }

    /// Next sequence number, past both memory and any complete record already in the file.
    ///
    /// A failed append can leave a frame on disk without advancing `auth_seq`.
    /// Reusing that number would make recovery keep the unacknowledged record
    /// and skip the next acknowledged one.
    fn next_auth_seq(&self, store: &Store) -> Result<u64> {
        let mut max = self.auth_seq;
        let bytes = store.read_auth()?;
        if let Ok(scan) = ser::scan_auth(&bytes) {
            for (_, payload) in scan.frames {
                if payload.len() >= 8 {
                    let seq = u64::from_le_bytes(payload[..8].try_into().expect("8 bytes"));
                    if seq > max {
                        max = seq;
                    }
                }
            }
        }
        Ok(max.saturating_add(1))
    }

    /// Applies durable authority records that an earlier failed call left on disk.
    fn catch_up_authority(&mut self, store: &Store) -> Result<()> {
        let bytes = store.read_auth()?;
        let scan = match ser::scan_auth(&bytes) {
            Ok(scan) if scan.dropped.is_none() => scan,
            _ => return Ok(()),
        };
        let mut pending = Vec::new();
        for (_, payload) in scan.frames {
            match self.replay_authority(&payload)? {
                AuthReplay::Pending(record) => pending.push(record),
                AuthReplay::Done => {}
            }
        }
        for record in pending {
            if let AuthReplay::Pending(record) =
                self.replay_authority_record(record.seq, record.action, record.oid)
            {
                if record.seq > self.auth_seq {
                    self.auth_seq = record.seq;
                }
            }
        }
        Ok(())
    }

    fn replay_authority(&mut self, payload: &[u8]) -> Result<AuthReplay> {
        if payload.len() != 8 + 1 + 16 {
            return Err(Error::CheckpointCorrupt("bad auth record"));
        }
        let seq = u64::from_le_bytes(payload[..8].try_into().expect("8 bytes"));
        let action = match payload[8] {
            AUTH_DISABLE => AuthorityAction::DisableForwarder,
            AUTH_DESTROY => AuthorityAction::Destroy,
            _ => return Err(Error::CheckpointCorrupt("bad auth op")),
        };
        let oid = Oid(u128::from_le_bytes(
            payload[9..25].try_into().expect("16 bytes"),
        ));
        Ok(self.replay_authority_record(seq, action, oid))
    }

    fn replay_authority_record(
        &mut self,
        seq: u64,
        action: AuthorityAction,
        oid: Oid,
    ) -> AuthReplay {
        if seq <= self.auth_seq {
            return AuthReplay::Done;
        }
        let applied = match action {
            AuthorityAction::DisableForwarder => match self.objects.get_mut(&oid) {
                Some(Object::Forwarder(fwd)) => {
                    fwd.enabled = false;
                    true
                }
                Some(Object::Tombstone { .. }) => true,
                Some(_) | None => false,
            },
            AuthorityAction::Destroy => match self.objects.get(&oid) {
                None => false,
                Some(Object::Tombstone { .. }) => true,
                Some(_) => self.destroy_oid(oid).is_ok(),
            },
        };
        if applied {
            self.auth_seq = seq;
            AuthReplay::Done
        } else {
            AuthReplay::Pending(UnresolvedAuthority { seq, oid, action })
        }
    }

    fn replay_record(&mut self, payload: &[u8]) -> Result<Replay> {
        let (seq, journal, entry) = decode_log(payload)?;
        if seq <= self.journal_seq {
            return Ok(Replay::Stale);
        }
        self.journal_seq = seq;
        match self.objects.get_mut(&journal) {
            Some(Object::Journal(obj)) => {
                obj.entries.push(entry);
                Ok(Replay::Applied)
            }
            _ => {
                let payload_len = match &entry {
                    JournalEntry::Note { payload, .. } | JournalEntry::Intent { payload, .. } => {
                        payload.len() as u64
                    }
                    JournalEntry::IntentDone { .. } => 0,
                };
                Ok(Replay::Orphan {
                    seq,
                    journal,
                    payload_len,
                })
            }
        }
    }

    fn mark_journals_durable(&mut self) {
        self.durable_journals = self
            .objects
            .iter()
            .filter(|(_, object)| matches!(object, Object::Journal(_)))
            .map(|(oid, _)| *oid)
            .collect();
    }

    fn ensure_quiescent(&self) -> Result<()> {
        for object in self.objects.values() {
            if let Object::Process(proc) = object {
                if proc.call.is_some() {
                    return Err(Error::Busy);
                }
            }
        }
        Ok(())
    }

    fn destroy_oid(&mut self, oid: Oid) -> Result<()> {
        let is_bank = match self.objects.get(&oid) {
            None => return Err(Error::MissingObject),
            Some(Object::Tombstone { .. }) => return Ok(()),
            Some(Object::SpaceBank(_)) => true,
            Some(_) => false,
        };
        if is_bank {
            let children = match self.objects.get(&oid) {
                Some(Object::SpaceBank(bank)) => bank.allocated.clone(),
                _ => Vec::new(),
            };
            for child in children {
                if child != oid {
                    self.destroy_oid(child)?;
                }
            }
        }
        let (parent, refund, alloc) = match self.objects.get(&oid) {
            Some(Object::Tombstone { .. }) => return Ok(()),
            Some(Object::SpaceBank(bank)) => (
                bank.parent,
                bank.remaining.saturating_add(bank.header.cost),
                bank.header.alloc,
            ),
            Some(object) => {
                let header = object.header();
                (header.bank, header.cost, header.alloc)
            }
            None => return Err(Error::MissingObject),
        };
        if let Some(parent) = parent {
            self.credit(parent, refund);
            self.unlink(parent, oid);
        }
        self.objects.insert(
            oid,
            Object::Tombstone {
                alloc: alloc.saturating_add(1),
            },
        );
        Ok(())
    }

    fn effective(&self, mut key: Key) -> Result<Key> {
        let mut sensory = key.sensory;
        for _ in 0..32 {
            if !matches!(key.kind, KeyKind::Forwarder) {
                break;
            }
            let target = match self.lookup(key)? {
                Object::Forwarder(fwd) if fwd.enabled => fwd.target.ok_or(Error::Revoked)?,
                Object::Forwarder(_) => return Err(Error::Revoked),
                _ => {
                    return Err(Error::WrongType {
                        expected: "forwarder",
                    })
                }
            };
            sensory = sensory || target.sensory;
            key = target;
        }
        if matches!(key.kind, KeyKind::Forwarder) {
            return Err(Error::Revoked);
        }
        if sensory {
            key = key.as_sensory();
        }
        let _ = self.lookup(key)?;
        Ok(key)
    }

    fn bank_key(&self, actor: Oid, slot: usize) -> Result<Key> {
        let key = self.effective(self.slot_key(actor, slot)?)?;
        if key.sensory || !matches!(key.kind, KeyKind::SpaceBank) {
            return Err(if matches!(key.kind, KeyKind::SpaceBank) {
                Error::InsufficientRights
            } else {
                Error::WrongType {
                    expected: "space bank",
                }
            });
        }
        let _ = self.lookup(key)?;
        Ok(key)
    }

    fn install(&mut self, actor: Oid, slot: usize, key: Key, refund: &[Oid]) -> Result<()> {
        if let Err(err) = self.set_slot(actor, slot, Some(key)) {
            self.refund_oids(refund);
            return Err(err);
        }
        Ok(())
    }

    fn refund_oids(&mut self, oids: &[Oid]) {
        for oid in oids.iter().rev() {
            let _ = self.destroy_oid(*oid);
        }
    }

    fn ensure_funds(&self, bank: Oid, cost: u64) -> Result<()> {
        match self.objects.get(&bank) {
            Some(Object::SpaceBank(obj)) if obj.remaining >= cost => Ok(()),
            Some(Object::SpaceBank(_)) => Err(Error::QuotaExhausted),
            Some(_) => Err(Error::WrongType {
                expected: "space bank",
            }),
            None => Err(Error::MissingObject),
        }
    }

    fn mint(&mut self, bank: Key, cost: u64, build: impl FnOnce(Header) -> Object) -> Result<Oid> {
        self.debit(bank.oid, cost)?;
        let oid = self.alloc_oid();
        self.objects
            .insert(oid, build(Header::minted(bank.oid, cost)));
        self.register_child(bank.oid, oid);
        Ok(oid)
    }

    fn debit(&mut self, bank: Oid, cost: u64) -> Result<()> {
        match self.objects.get_mut(&bank) {
            Some(Object::SpaceBank(obj)) => {
                if obj.remaining < cost {
                    return Err(Error::QuotaExhausted);
                }
                obj.remaining -= cost;
                Ok(())
            }
            Some(_) => Err(Error::WrongType {
                expected: "space bank",
            }),
            None => Err(Error::MissingObject),
        }
    }

    fn credit(&mut self, bank: Oid, amount: u64) {
        if let Some(Object::SpaceBank(obj)) = self.objects.get_mut(&bank) {
            obj.remaining = obj.remaining.saturating_add(amount);
        }
    }

    fn unlink(&mut self, bank: Oid, child: Oid) {
        if let Some(Object::SpaceBank(obj)) = self.objects.get_mut(&bank) {
            obj.allocated.retain(|oid| *oid != child);
        }
    }

    fn register_child(&mut self, bank: Oid, child: Oid) {
        if let Some(Object::SpaceBank(obj)) = self.objects.get_mut(&bank) {
            obj.allocated.push(child);
        }
    }

    fn alloc_oid(&mut self) -> Oid {
        let oid = Oid(self.next_oid);
        self.next_oid += 1;
        oid
    }

    fn slots_of(&self, actor: Oid) -> Result<Oid> {
        match self.objects.get(&actor) {
            Some(Object::Process(proc)) => Ok(proc.slots),
            Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(_) => Err(Error::WrongType {
                expected: "process",
            }),
            None => Err(Error::MissingObject),
        }
    }

    fn slot_key(&self, actor: Oid, slot: usize) -> Result<Key> {
        let index = idx(slot)?;
        let slots = self.slots_of(actor)?;
        self.node_slot(slots, index)?.ok_or(Error::EmptySlot)
    }

    fn node_slot(&self, node: Oid, index: usize) -> Result<Option<Key>> {
        match self.objects.get(&node) {
            Some(Object::Node(obj)) => Ok(obj.slots[index]),
            Some(_) => Err(Error::WrongType { expected: "node" }),
            None => Err(Error::MissingObject),
        }
    }

    fn set_slot(&mut self, actor: Oid, slot: usize, key: Option<Key>) -> Result<()> {
        let index = idx(slot)?;
        let slots = self.slots_of(actor)?;
        match self.objects.get_mut(&slots) {
            Some(Object::Node(node)) => {
                node.slots[index] = key;
                Ok(())
            }
            Some(_) => Err(Error::WrongType { expected: "node" }),
            None => Err(Error::MissingObject),
        }
    }

    fn lookup(&self, key: Key) -> Result<&Object> {
        match self.objects.get(&key.oid) {
            Some(Object::Tombstone { .. }) => Err(Error::StaleKey),
            Some(object) if object.alloc() != key.alloc => Err(Error::StaleKey),
            Some(object) => Ok(object),
            None => Err(Error::MissingObject),
        }
    }

    fn encode_image(&self, generation: u64) -> Result<Vec<u8>> {
        let mut w = Writer::new();
        w.bytes(b"CCPU");
        w.u32(IMAGE_VERSION);
        w.u64(generation);
        w.u128(self.next_oid);
        w.u64(self.next_brand);
        w.u64(self.journal_seq);
        w.u64(self.auth_seq);
        w.u128(self.root.raw());
        w.u32(self.objects.len() as u32);
        for (oid, object) in &self.objects {
            w.u128(oid.raw());
            write_object(&mut w, object);
        }
        let mut body = w.finish();
        let sum = ser::crc32(&body);
        body.extend_from_slice(&sum.to_le_bytes());
        Ok(body)
    }

    fn decode_image(image: &[u8]) -> Result<Self> {
        if image.len() < 4 {
            return Err(Error::CheckpointCorrupt("truncated"));
        }
        let (body, sum_bytes) = image.split_at(image.len() - 4);
        let sum = u32::from_le_bytes(sum_bytes.try_into().expect("4 bytes"));
        if ser::crc32(body) != sum {
            return Err(Error::CheckpointCorrupt("checksum mismatch"));
        }
        let mut r = Reader::new(body);
        let mut magic = [0; 4];
        magic.copy_from_slice(&r.bytes(4)?);
        if &magic != b"CCPU" {
            return Err(Error::CheckpointCorrupt("bad magic"));
        }
        let version = r.u32()?;
        if version != IMAGE_VERSION {
            return Err(Error::CheckpointCorrupt("bad version"));
        }
        let generation = r.u64()?;
        let next_oid = r.u128()?;
        let next_brand = r.u64()?;
        let journal_seq = r.u64()?;
        let auth_seq = r.u64()?;
        let root = Oid(r.u128()?);
        let count = r.u32()? as usize;
        let mut objects = BTreeMap::new();
        for _ in 0..count {
            let oid = Oid(r.u128()?);
            let object = read_object(&mut r)?;
            objects.insert(oid, object);
        }
        r.finish()?;
        let durable_journals = objects
            .iter()
            .filter(|(_, object)| matches!(object, Object::Journal(_)))
            .map(|(oid, _)| *oid)
            .collect();
        Ok(Self {
            objects,
            next_oid,
            next_brand,
            committed_generation: generation,
            next_generation: generation.saturating_add(1),
            durable_journals,
            journal_seq,
            auth_seq,
            root,
            programs: BTreeMap::new(),
        })
    }
}

enum AuthReplay {
    Done,
    Pending(UnresolvedAuthority),
}

enum Replay {
    Applied,
    Stale,
    Orphan {
        seq: u64,
        journal: Oid,
        payload_len: u64,
    },
}

fn finish_journal(
    kernel: Kernel,
    loaded: &crate::store::LoadedCheckpoint,
    journal_records_applied: u64,
    orphan_records: Vec<OrphanRecord>,
    journal: (Option<DroppedBytes>, u64),
    auth: (Option<DroppedBytes>, u64, Vec<UnresolvedAuthority>),
    lossy: bool,
) -> Result<(Kernel, RecoveryReport)> {
    let (dropped, ignored_tail) = journal;
    let (auth_dropped, auth_ignored_tail, unresolved_authority) = auth;
    if !lossy {
        if let Some(dropped) = dropped.as_ref() {
            return Err(Error::JournalCorrupt {
                offset: dropped.start,
            });
        }
        if let Some(dropped) = auth_dropped.as_ref() {
            return Err(Error::JournalCorrupt {
                offset: dropped.start,
            });
        }
    }
    Ok((
        kernel,
        RecoveryReport {
            generation: loaded.generation,
            newer_rejected: loaded.newer_rejected.clone(),
            journal_records_applied,
            dropped_journal: dropped,
            ignored_tail,
            orphan_records,
            auth_dropped,
            auth_ignored_tail,
            unresolved_authority,
        },
    ))
}

/// Header, checksum, generation, and a full decode. The length is the file
/// itself: a short file fails the checksum or the header read.
fn validate_image(expected: u64, image: &[u8]) -> core::result::Result<(), String> {
    if image.len() < 4 {
        return Err("truncated".to_string());
    }
    let (body, sum_bytes) = image.split_at(image.len() - 4);
    let sum = u32::from_le_bytes(sum_bytes.try_into().expect("4 bytes"));
    if ser::crc32(body) != sum {
        return Err("checksum mismatch".to_string());
    }
    if body.len() < 4 + 4 + 8 {
        return Err("truncated header".to_string());
    }
    if &body[0..4] != b"CCPU" {
        return Err("bad magic".to_string());
    }
    let version = u32::from_le_bytes(body[4..8].try_into().expect("4 bytes"));
    if version != IMAGE_VERSION {
        return Err("bad version".to_string());
    }
    let generation = u64::from_le_bytes(body[8..16].try_into().expect("8 bytes"));
    if generation != expected {
        return Err(format!("generation {generation} does not match {expected}"));
    }
    Kernel::decode_image(image)
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn check_receive_range(start: u8, len: u8) -> Result<()> {
    let start = usize::from(start);
    let len = usize::from(len);
    let end = start.checked_add(len).ok_or(Error::Bounds)?;
    if start == 0 || start >= SLOT_COUNT || end > SLOT_COUNT {
        Err(Error::Bounds)
    } else {
        Ok(())
    }
}

fn idx(slot: usize) -> Result<usize> {
    if slot < SLOT_COUNT {
        Ok(slot)
    } else {
        Err(Error::Bounds)
    }
}

fn meter_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Meter,
        sensory: false,
    }
}

fn journal_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Journal,
        sensory: false,
    }
}

fn forwarder_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Forwarder,
        sensory: false,
    }
}

fn sealer_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Sealer,
        sensory: false,
    }
}

fn unsealer_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Unsealer,
        sensory: false,
    }
}

fn seal_key(oid: Oid) -> Key {
    Key {
        oid,
        alloc: 1,
        kind: KeyKind::Seal,
        sensory: false,
    }
}

fn encode_log(seq: u64, journal: Oid, kind: u8, token: u64, payload: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u64(seq);
    w.u128(journal.raw());
    w.u8(kind);
    w.u64(token);
    w.u32(payload.len() as u32);
    w.bytes(payload);
    w.finish()
}

fn decode_entry(kind: u8, seq: u64, token: u64, payload: &[u8]) -> Result<JournalEntry> {
    match kind {
        1 => Ok(JournalEntry::Note {
            seq,
            payload: payload.to_vec(),
        }),
        2 => Ok(JournalEntry::Intent {
            seq,
            token,
            payload: payload.to_vec(),
        }),
        3 => Ok(JournalEntry::IntentDone { seq, token }),
        _ => Err(Error::CheckpointCorrupt("bad journal kind")),
    }
}

fn decode_log(bytes: &[u8]) -> Result<(u64, Oid, JournalEntry)> {
    let mut r = Reader::new(bytes);
    let seq = r.u64()?;
    let journal = Oid(r.u128()?);
    let kind = r.u8()?;
    let token = r.u64()?;
    let len = r.u32()? as usize;
    let payload = r.bytes(len)?;
    r.finish()?;
    Ok((seq, journal, decode_entry(kind, seq, token, &payload)?))
}

fn write_object(w: &mut Writer, object: &Object) {
    let header = object.header();
    let tag = match object {
        Object::Page(_) => 1,
        Object::Node(_) => 2,
        Object::Process(_) => 3,
        Object::SpaceBank(_) => 4,
        Object::Meter(_) => 5,
        Object::Forwarder(_) => 6,
        Object::Sealer(_) => 7,
        Object::Unsealer(_) => 8,
        Object::Seal(_) => 9,
        Object::Journal(_) => 10,
        Object::Tombstone { .. } => 11,
    };
    w.u8(tag);
    w.u64(header.alloc);
    match header.bank {
        Some(bank) => {
            w.u8(1);
            w.u128(bank.raw());
        }
        None => w.u8(0),
    }
    w.u64(header.cost);
    match object {
        Object::Page(page) => w.bytes(&page.data),
        Object::Node(node) => {
            for slot in &node.slots {
                write_key(w, *slot);
            }
        }
        Object::Process(proc) => {
            w.u128(proc.slots.raw());
            w.u32(proc.program);
            match proc.meter {
                Some(meter) => {
                    w.u8(1);
                    w.u128(meter.raw());
                }
                None => w.u8(0),
            }
            w.u64(proc.next_resume);
            w.u8(proc.recv_start);
            w.u8(proc.recv_len);
            match &proc.call {
                None => w.u8(0),
                Some(call) => {
                    w.u8(1);
                    w.u64(call.nonce);
                    w.u8(u8::from(call.consumed));
                    match &call.reply {
                        None => w.u8(0),
                        Some(reply) => {
                            w.u8(1);
                            w.u32(reply.len() as u32);
                            w.bytes(reply);
                        }
                    }
                }
            }
        }
        Object::SpaceBank(bank) => {
            w.u64(bank.remaining);
            match bank.parent {
                Some(parent) => {
                    w.u8(1);
                    w.u128(parent.raw());
                }
                None => w.u8(0),
            }
            w.u32(bank.allocated.len() as u32);
            for child in &bank.allocated {
                w.u128(child.raw());
            }
        }
        Object::Meter(meter) => w.u64(meter.remaining),
        Object::Forwarder(fwd) => {
            w.u8(u8::from(fwd.enabled));
            write_key(w, fwd.target);
        }
        Object::Sealer(obj) | Object::Unsealer(obj) => w.u64(obj.brand),
        Object::Seal(seal) => {
            w.u64(seal.brand);
            write_key(w, Some(seal.inner));
        }
        Object::Journal(journal) => {
            w.u32(journal.entries.len() as u32);
            for entry in &journal.entries {
                match entry {
                    JournalEntry::Note { seq, payload } => {
                        w.u8(1);
                        w.u64(*seq);
                        w.u64(0);
                        w.u32(payload.len() as u32);
                        w.bytes(payload);
                    }
                    JournalEntry::Intent {
                        seq,
                        token,
                        payload,
                    } => {
                        w.u8(2);
                        w.u64(*seq);
                        w.u64(*token);
                        w.u32(payload.len() as u32);
                        w.bytes(payload);
                    }
                    JournalEntry::IntentDone { seq, token } => {
                        w.u8(3);
                        w.u64(*seq);
                        w.u64(*token);
                        w.u32(0);
                    }
                }
            }
        }
        Object::Tombstone { .. } => {}
    }
}

fn read_header(r: &mut Reader<'_>) -> Result<Header> {
    let alloc = r.u64()?;
    let bank = if r.u8()? == 1 {
        Some(Oid(r.u128()?))
    } else {
        None
    };
    let cost = r.u64()?;
    Ok(Header { alloc, bank, cost })
}

fn read_object(r: &mut Reader<'_>) -> Result<Object> {
    let tag = r.u8()?;
    let header = read_header(r)?;
    match tag {
        1 => Ok(Object::Page(Page {
            header,
            data: r.bytes(PAGE_SIZE)?,
        })),
        2 => {
            let mut slots = [None; SLOT_COUNT];
            for slot in &mut slots {
                *slot = read_key(r)?;
            }
            Ok(Object::Node(Box::new(Node { header, slots })))
        }
        3 => {
            let slots = Oid(r.u128()?);
            let program = r.u32()?;
            let meter = if r.u8()? == 1 {
                Some(Oid(r.u128()?))
            } else {
                None
            };
            let next_resume = r.u64()?;
            let recv_start = r.u8()?;
            let recv_len = r.u8()?;
            check_receive_range(recv_start, recv_len)
                .map_err(|_| Error::CheckpointCorrupt("bad receive range"))?;
            let call = if r.u8()? == 1 {
                let nonce = r.u64()?;
                let consumed = r.u8()? == 1;
                let reply = if r.u8()? == 1 {
                    let len = r.u32()? as usize;
                    Some(r.bytes(len)?)
                } else {
                    None
                };
                Some(CallFrame {
                    nonce,
                    consumed,
                    reply,
                })
            } else {
                None
            };
            Ok(Object::Process(Process {
                header,
                slots,
                program,
                meter,
                next_resume,
                recv_start,
                recv_len,
                call,
            }))
        }
        4 => {
            let remaining = r.u64()?;
            let parent = if r.u8()? == 1 {
                Some(Oid(r.u128()?))
            } else {
                None
            };
            let count = r.u32()? as usize;
            let mut allocated = Vec::with_capacity(count);
            for _ in 0..count {
                allocated.push(Oid(r.u128()?));
            }
            Ok(Object::SpaceBank(SpaceBank {
                header,
                remaining,
                parent,
                allocated,
            }))
        }
        5 => Ok(Object::Meter(Meter {
            header,
            remaining: r.u64()?,
        })),
        6 => {
            let enabled = r.u8()? == 1;
            let target = read_key(r)?;
            Ok(Object::Forwarder(Forwarder {
                header,
                enabled,
                target,
            }))
        }
        7 => Ok(Object::Sealer(BrandObject {
            header,
            brand: r.u64()?,
        })),
        8 => Ok(Object::Unsealer(BrandObject {
            header,
            brand: r.u64()?,
        })),
        9 => {
            let brand = r.u64()?;
            let inner = read_key(r)?.ok_or(Error::CheckpointCorrupt("seal missing inner"))?;
            Ok(Object::Seal(Seal {
                header,
                brand,
                inner,
            }))
        }
        10 => {
            let count = r.u32()? as usize;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let kind = r.u8()?;
                let seq = r.u64()?;
                let token = r.u64()?;
                let len = r.u32()? as usize;
                let payload = r.bytes(len)?;
                entries.push(decode_entry(kind, seq, token, &payload)?);
            }
            Ok(Object::Journal(Journal { header, entries }))
        }
        11 => Ok(Object::Tombstone {
            alloc: header.alloc,
        }),
        _ => Err(Error::CheckpointCorrupt("bad object tag")),
    }
}

fn write_key(w: &mut Writer, key: Option<Key>) {
    let Some(key) = key else {
        w.u8(0);
        return;
    };
    w.u8(1);
    w.u128(key.oid.raw());
    w.u64(key.alloc);
    w.u8(u8::from(key.sensory));
    match key.kind {
        KeyKind::Page(rights) => {
            w.u8(1);
            w.u8(rights_byte(rights));
        }
        KeyKind::Node(rights) => {
            w.u8(2);
            w.u8(rights_byte(rights));
        }
        KeyKind::Start { badge } => {
            w.u8(3);
            w.u64(badge);
        }
        KeyKind::Resume { nonce } => {
            w.u8(4);
            w.u64(nonce);
        }
        KeyKind::Forwarder => w.u8(5),
        KeyKind::SpaceBank => w.u8(6),
        KeyKind::Meter => w.u8(7),
        KeyKind::Sealer => w.u8(8),
        KeyKind::Unsealer => w.u8(9),
        KeyKind::Seal => w.u8(10),
        KeyKind::Journal => w.u8(11),
    }
}

fn read_key(r: &mut Reader<'_>) -> Result<Option<Key>> {
    if r.u8()? == 0 {
        return Ok(None);
    }
    let oid = Oid(r.u128()?);
    let alloc = r.u64()?;
    let sensory = r.u8()? == 1;
    let kind = match r.u8()? {
        1 => KeyKind::Page(rights_from(r.u8()?)?),
        2 => KeyKind::Node(rights_from(r.u8()?)?),
        3 => KeyKind::Start { badge: r.u64()? },
        4 => KeyKind::Resume { nonce: r.u64()? },
        5 => KeyKind::Forwarder,
        6 => KeyKind::SpaceBank,
        7 => KeyKind::Meter,
        8 => KeyKind::Sealer,
        9 => KeyKind::Unsealer,
        10 => KeyKind::Seal,
        11 => KeyKind::Journal,
        _ => return Err(Error::CheckpointCorrupt("bad key kind")),
    };
    Ok(Some(Key {
        oid,
        alloc,
        kind,
        sensory,
    }))
}

fn rights_byte(rights: DataRights) -> u8 {
    match rights {
        DataRights::ReadWrite => 0,
        DataRights::ReadOnly => 1,
        DataRights::Sense => 2,
    }
}

fn rights_from(byte: u8) -> Result<DataRights> {
    match byte {
        0 => Ok(DataRights::ReadWrite),
        1 => Ok(DataRights::ReadOnly),
        2 => Ok(DataRights::Sense),
        _ => Err(Error::CheckpointCorrupt("bad rights")),
    }
}

#[cfg(test)]
mod phase0_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn reply_twice(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
        let key = kernel.slot_key(me, 0)?;
        kernel.set_slot(me, 1, Some(key))?;
        kernel.reply(me, 0, message)?;
        kernel.reply(me, 1, message)
    }

    #[test]
    fn snapshot_roundtrip_keeps_page_bytes_and_oids() {
        let mut kernel = Kernel::boot(1_000_000);
        let root = kernel.root();
        kernel.create_page(root, 0, 1).unwrap();
        kernel.write_page(root, 1, 0, b"abc").unwrap();
        let next = kernel.next_oid;
        let image = kernel.encode_image(4).unwrap();
        let restored = Kernel::decode_image(&image).unwrap();
        assert_eq!(
            restored.read_page(restored.root(), 1, 0, 3).unwrap(),
            b"abc"
        );
        assert_eq!(restored.committed_generation(), 4);
        assert_eq!(restored.next_oid, next);
    }

    #[test]
    fn resume_copy_cannot_reply_twice() {
        let mut kernel = Kernel::boot(1_000_000);
        let root = kernel.root();
        kernel.register_program(7, reply_twice);
        kernel
            .create_process(
                root,
                0,
                NewProcess {
                    program: 7,
                    badge: 1,
                    meter_slot: None,
                    start_slot: 1,
                    slots_slot: 2,
                    recv_start: 1,
                    recv_len: 0,
                },
            )
            .unwrap();
        let err = kernel.call(root, 1, b"x", &[]).unwrap_err();
        assert_eq!(err, Error::ResumeConsumed);
    }

    fn checkpoint_while_running(
        kernel: &mut Kernel,
        _me: Oid,
        _badge: u64,
        _message: &[u8],
    ) -> Result<()> {
        kernel.ensure_quiescent()
    }

    #[test]
    fn checkpoint_is_refused_mid_call() {
        let mut kernel = Kernel::boot(1_000_000);
        let root = kernel.root();
        kernel.register_program(3, checkpoint_while_running);
        kernel
            .create_process(
                root,
                0,
                NewProcess {
                    program: 3,
                    badge: 1,
                    meter_slot: None,
                    start_slot: 1,
                    slots_slot: 2,
                    recv_start: 1,
                    recv_len: 0,
                },
            )
            .unwrap();
        let err = kernel.call(root, 1, b"", &[]).unwrap_err();
        assert_eq!(err, Error::Busy);
    }
}
