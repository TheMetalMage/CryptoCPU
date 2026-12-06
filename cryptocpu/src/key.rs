// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::error::{Error, Result};
use crate::oid::Oid;

/// How much a page or node key is allowed to do. Sense is transitively read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataRights {
    ReadWrite,
    ReadOnly,
    Sense,
}

impl DataRights {
    pub(crate) fn rank(self) -> u8 {
        match self {
            DataRights::ReadWrite => 2,
            DataRights::ReadOnly => 1,
            DataRights::Sense => 0,
        }
    }

    /// Rights may stay the same or shrink. They never grow.
    pub(crate) fn weaken_to(self, target: DataRights) -> Result<DataRights> {
        if target.rank() <= self.rank() {
            Ok(target)
        } else {
            Err(Error::InsufficientRights)
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            DataRights::ReadWrite => "rw",
            DataRights::ReadOnly => "ro",
            DataRights::Sense => "sense",
        }
    }
}

/// Requested change when copying a key. `None` keeps the current rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weaken {
    None,
    ReadOnly,
    Sense,
}

/// Public description of a slot. It cannot be turned back into a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLabel {
    Page { rights: DataRights },
    Node { rights: DataRights },
    Start { badge: u64 },
    Resume,
    Forwarder,
    SpaceBank,
    Meter,
    Sealer,
    Unsealer,
    Seal,
    Journal,
}

/// What a process can see about one of its slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotView {
    pub target: Oid,
    pub label: KeyLabel,
    pub sensory: bool,
}

impl KeyLabel {
    pub fn name(self) -> &'static str {
        match self {
            KeyLabel::Page { .. } => "page",
            KeyLabel::Node { .. } => "node",
            KeyLabel::Start { .. } => "start",
            KeyLabel::Resume => "resume",
            KeyLabel::Forwarder => "forwarder",
            KeyLabel::SpaceBank => "space-bank",
            KeyLabel::Meter => "meter",
            KeyLabel::Sealer => "sealer",
            KeyLabel::Unsealer => "unsealer",
            KeyLabel::Seal => "seal",
            KeyLabel::Journal => "journal",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyKind {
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

impl KeyKind {
    pub(crate) fn label(self) -> KeyLabel {
        match self {
            KeyKind::Page(rights) => KeyLabel::Page { rights },
            KeyKind::Node(rights) => KeyLabel::Node { rights },
            KeyKind::Start { badge } => KeyLabel::Start { badge },
            KeyKind::Resume { .. } => KeyLabel::Resume,
            KeyKind::Forwarder => KeyLabel::Forwarder,
            KeyKind::SpaceBank => KeyLabel::SpaceBank,
            KeyKind::Meter => KeyLabel::Meter,
            KeyKind::Sealer => KeyLabel::Sealer,
            KeyKind::Unsealer => KeyLabel::Unsealer,
            KeyKind::Seal => KeyLabel::Seal,
            KeyKind::Journal => KeyLabel::Journal,
        }
    }
}

/// Kernel-protected capability. Not part of the public API, so callers cannot mint one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Key {
    pub oid: Oid,
    pub alloc: u64,
    pub kind: KeyKind,
    /// Set when the key was obtained through a sense key. Cannot be cleared.
    pub sensory: bool,
}

impl Key {
    pub(crate) fn page(oid: Oid, alloc: u64, rights: DataRights) -> Self {
        Self {
            oid,
            alloc,
            kind: KeyKind::Page(rights),
            sensory: false,
        }
    }

    pub(crate) fn node(oid: Oid, alloc: u64, rights: DataRights) -> Self {
        Self {
            oid,
            alloc,
            kind: KeyKind::Node(rights),
            sensory: false,
        }
    }

    pub(crate) fn start(oid: Oid, alloc: u64, badge: u64) -> Self {
        Self {
            oid,
            alloc,
            kind: KeyKind::Start { badge },
            sensory: false,
        }
    }

    pub(crate) fn bank(oid: Oid, alloc: u64) -> Self {
        Self {
            oid,
            alloc,
            kind: KeyKind::SpaceBank,
            sensory: false,
        }
    }

    pub(crate) fn as_sensory(mut self) -> Self {
        self.sensory = true;
        match &mut self.kind {
            KeyKind::Page(rights) | KeyKind::Node(rights) => *rights = DataRights::Sense,
            _ => {}
        }
        self
    }

    pub(crate) fn weaken(self, how: Weaken) -> Result<Self> {
        let target = match how {
            Weaken::None => return Ok(self),
            Weaken::ReadOnly => DataRights::ReadOnly,
            Weaken::Sense => DataRights::Sense,
        };
        match self.kind {
            KeyKind::Page(rights) => {
                let rights = rights.weaken_to(target)?;
                Ok(Self {
                    kind: KeyKind::Page(rights),
                    ..self
                })
            }
            KeyKind::Node(rights) => {
                let rights = rights.weaken_to(target)?;
                Ok(Self {
                    kind: KeyKind::Node(rights),
                    ..self
                })
            }
            _ => Err(Error::InsufficientRights),
        }
    }
}
