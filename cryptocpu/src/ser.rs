// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use crate::error::{Error, Result};

/// IEEE CRC-32 (ISO-HDLC), reflected polynomial 0xEDB88320.
pub(crate) fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub(crate) fn u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn u128(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) {
        self.buf.extend_from_slice(value);
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, at: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(len)
            .ok_or(Error::CheckpointCorrupt("overflow"))?;
        if end > self.buf.len() {
            return Err(Error::CheckpointCorrupt("truncated"));
        }
        let slice = &self.buf[self.at..end];
        self.at = end;
        Ok(slice)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
    }

    pub(crate) fn u128(&mut self) -> Result<u128> {
        let bytes = self.take(16)?;
        Ok(u128::from_le_bytes(bytes.try_into().expect("16 bytes")))
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<Vec<u8>> {
        Ok(self.take(len)?.to_vec())
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.at != self.buf.len() {
            Err(Error::CheckpointCorrupt("trailing bytes"))
        } else {
            Ok(())
        }
    }
}

/// Length-prefixed frame with a CRC.
pub(crate) fn frame(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + payload.len());
    body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    body.extend_from_slice(payload);
    let sum = crc32(&body);
    body.extend_from_slice(&sum.to_le_bytes());
    body
}

/// A journal scan. `dropped` is set only when a bad frame is followed by a
/// later valid frame. A short or bad final frame leaves `dropped` empty.
pub(crate) struct JournalScan {
    pub frames: Vec<(usize, Vec<u8>)>,
    pub dropped: Option<(usize, usize)>,
}

pub(crate) fn scan_journal(bytes: &[u8]) -> JournalScan {
    let mut frames = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if let Some((next, payload)) = valid_frame(bytes, at) {
            frames.push((at, payload));
            at = next;
            continue;
        }
        let later = (at + 1..bytes.len()).any(|pos| valid_frame(bytes, pos).is_some());
        if later {
            return JournalScan {
                frames,
                dropped: Some((at, bytes.len())),
            };
        }
        break;
    }
    JournalScan {
        frames,
        dropped: None,
    }
}

fn valid_frame(bytes: &[u8], at: usize) -> Option<(usize, Vec<u8>)> {
    if bytes.len().saturating_sub(at) < 8 {
        return None;
    }
    let len = u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes")) as usize;
    let body_end = at.checked_add(4 + len)?;
    let frame_end = body_end.checked_add(4)?;
    if frame_end > bytes.len() {
        return None;
    }
    let body = &bytes[at..body_end];
    let sum = u32::from_le_bytes(bytes[body_end..frame_end].try_into().expect("4 bytes"));
    if crc32(body) != sum {
        return None;
    }
    Some((frame_end, body[4..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_vector() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn torn_frame_keeps_the_prefix() {
        let good = frame(b"keep");
        let mut bytes = good.clone();
        bytes.extend_from_slice(&[1, 2, 3]);
        let scan = scan_journal(&bytes);
        assert!(scan.dropped.is_none());
        assert_eq!(scan.frames.len(), 1);
        assert_eq!(scan.frames[0].1, b"keep");
    }
}
