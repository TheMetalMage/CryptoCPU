// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

//! Phase 0 user-space prototype of CryptoCPU.
//!
//! This crate is a single-threaded library that runs inside a host process.
//! It is not a kernel. It implements the object and capability rules from the
//! design draft so they can be tested before any isolation boundary exists.
//!
//! # What the host must be trusted for
//!
//! - The `actor` argument is the simulated current domain. Nothing here stops
//!   the host from passing a different domain's id.
//! - Guest programs are Rust functions registered by the host. A program id
//!   survives a checkpoint; the function itself does not, and must be
//!   registered again after recovery.
//! - Checkpoints are full generation images with an atomic commit rename, not
//!   per-page copy-on-write. The journal is a separate append-only log.
//! - There is no hardware isolation, no Wasm machine interface, and no device
//!   gateway. A bug in this crate is a bug in the host's trust boundary.
//!
//! # Invariants the API is meant to uphold
//!
//! 1. Keys are not minted from bytes by user code. A key exists only because
//!    a kernel operation put it in a slot.
//! 2. Copying a key can keep or shrink its rights, including the sensory bit,
//!    and cannot grow them. Unsealing is the explicit amplification path.
//! 3. Page, node, and invocation operations follow a key in the actor's slots.
//! 4. `reachable_from` and `holders_of` walk the key graph.
//! 5. A destroyed object's allocation count changes, so keys minted earlier fail.

#![forbid(unsafe_code)]

mod error;
mod kernel;
mod key;
mod object;
mod oid;
mod scenario;
mod ser;
mod store;

pub use error::{Error, Result};
pub use kernel::{
    AuthorityAction, DroppedBytes, Kernel, NewProcess, OrphanRecord, Program, RecoveryReport,
    UnresolvedAuthority,
};
pub use key::{DataRights, KeyLabel, SlotView, Weaken};
pub use oid::Oid;
pub use scenario::run as run_demo;
pub use store::{FaultPoint, RejectedFile, Store, RETAINED_GENERATIONS};
