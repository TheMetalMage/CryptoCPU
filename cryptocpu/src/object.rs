// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::key::Key;
use crate::oid::Oid;

pub(crate) const SLOT_COUNT: usize = 16;
pub(crate) const PAGE_SIZE: usize = 4096;
pub(crate) const PAGE_COST: u64 = 4096;
pub(crate) const OBJECT_COST: u64 = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub alloc: u64,
    pub bank: Option<Oid>,
    pub cost: u64,
}

impl Header {
    pub(crate) fn primordial() -> Self {
        Self {
            alloc: 1,
            bank: None,
            cost: 0,
        }
    }

    pub(crate) fn minted(bank: Oid, cost: u64) -> Self {
        Self {
            alloc: 1,
            bank: Some(bank),
            cost,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Page {
    pub header: Header,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub header: Header,
    pub slots: [Option<Key>; SLOT_COUNT],
}

impl Node {
    pub(crate) fn empty(header: Header) -> Self {
        Self {
            header,
            slots: [None; SLOT_COUNT],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallFrame {
    pub nonce: u64,
    pub consumed: bool,
    pub reply: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Process {
    pub header: Header,
    pub slots: Oid,
    pub program: u32,
    pub meter: Option<Oid>,
    pub next_resume: u64,
    /// First slot of the range that may receive passed keys. Never 0.
    pub recv_start: u8,
    /// Number of passed keys accepted. Zero until the process opts in.
    pub recv_len: u8,
    /// When false, an occupied slot in the receive range rejects delivery.
    pub recv_overwrite: bool,
    pub call: Option<CallFrame>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpaceBank {
    pub header: Header,
    pub remaining: u64,
    pub parent: Option<Oid>,
    pub allocated: Vec<Oid>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Meter {
    pub header: Header,
    pub remaining: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Forwarder {
    pub header: Header,
    pub enabled: bool,
    pub target: Option<Key>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrandObject {
    pub header: Header,
    pub brand: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seal {
    pub header: Header,
    pub brand: u64,
    pub inner: Key,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JournalEntry {
    Note {
        seq: u64,
        payload: Vec<u8>,
    },
    Intent {
        seq: u64,
        token: u64,
        payload: Vec<u8>,
    },
    IntentDone {
        seq: u64,
        token: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Journal {
    pub header: Header,
    pub entries: Vec<JournalEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Object {
    Page(Page),
    Node(Box<Node>),
    Process(Process),
    SpaceBank(SpaceBank),
    Meter(Meter),
    Forwarder(Forwarder),
    Sealer(BrandObject),
    Unsealer(BrandObject),
    Seal(Seal),
    Journal(Journal),
    Tombstone { alloc: u64 },
}

impl Object {
    pub(crate) fn header(&self) -> Header {
        match self {
            Object::Page(o) => o.header,
            Object::Node(o) => o.header,
            Object::Process(o) => o.header,
            Object::SpaceBank(o) => o.header,
            Object::Meter(o) => o.header,
            Object::Forwarder(o) => o.header,
            Object::Sealer(o) | Object::Unsealer(o) => o.header,
            Object::Seal(o) => o.header,
            Object::Journal(o) => o.header,
            Object::Tombstone { alloc } => Header {
                alloc: *alloc,
                bank: None,
                cost: 0,
            },
        }
    }

    pub(crate) fn alloc(&self) -> u64 {
        self.header().alloc
    }
}
