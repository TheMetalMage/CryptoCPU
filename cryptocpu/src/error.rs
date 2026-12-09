// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;

/// Failures of the prototype kernel. These are API results, not panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    EmptySlot,
    /// A call or send tried to deposit into a slot that already held a key.
    SlotOccupied,
    WrongType {
        expected: &'static str,
    },
    InsufficientRights,
    StaleKey,
    Revoked,
    QuotaExhausted,
    MeterExhausted,
    ResumeConsumed,
    NotResumable,
    NotCopyable,
    NoReply,
    Busy,
    Bounds,
    MissingObject,
    SealedBrandMismatch,
    ProgramMissing(u32),
    CheckpointCorrupt(&'static str),
    FaultInjected,
    Expectation(&'static str),
    Io(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::EmptySlot => write!(f, "empty key slot"),
            Error::SlotOccupied => write!(f, "destination slot occupied"),
            Error::WrongType { expected } => write!(f, "wrong key type, expected {expected}"),
            Error::InsufficientRights => write!(f, "insufficient rights"),
            Error::StaleKey => write!(f, "stale key"),
            Error::Revoked => write!(f, "forwarder revoked"),
            Error::QuotaExhausted => write!(f, "space bank quota exhausted"),
            Error::MeterExhausted => write!(f, "meter exhausted"),
            Error::ResumeConsumed => write!(f, "resume key already used"),
            Error::NotResumable => write!(f, "resume key is not valid here"),
            Error::NotCopyable => write!(f, "this key cannot be copied"),
            Error::NoReply => write!(f, "callee did not reply"),
            Error::Busy => write!(f, "a call is in progress"),
            Error::Bounds => write!(f, "out of bounds"),
            Error::MissingObject => write!(f, "object does not exist"),
            Error::SealedBrandMismatch => write!(f, "sealer brand mismatch"),
            Error::ProgramMissing(id) => write!(f, "no program registered for id {id}"),
            Error::CheckpointCorrupt(why) => write!(f, "checkpoint corrupt: {why}"),
            Error::FaultInjected => write!(f, "injected checkpoint fault"),
            Error::Expectation(what) => write!(f, "demo expectation failed: {what}"),
            Error::Io(msg) => write!(f, "io error: {msg}"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn io(err: std::io::Error) -> Error {
    Error::Io(err.to_string())
}
