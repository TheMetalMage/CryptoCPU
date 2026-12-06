// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fmt;

/// 128-bit object identity. Values are allocated monotonically and never reused.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Oid(pub(crate) u128);

impl Oid {
    pub const fn raw(self) -> u128 {
        self.0
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}", self.0)
    }
}

impl fmt::Debug for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Oid({:#x})", self.0)
    }
}
