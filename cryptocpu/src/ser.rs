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

/// Magic at the start of `JOURNAL.log`. Unknown values are rejected.
pub(crate) const JOURNAL_MAGIC: &[u8] = b"JRN1";

/// Magic at the start of `auth.log`. Same framing rules as the journal.
pub(crate) const AUTH_MAGIC: &[u8] = b"AUT1";

const FRAME_MARKER: [u8; 2] = [0xFF, 0xFE];

/// A framed journal record.
///
/// The on-disk body is `len || payload || crc`, with every `0xFF` written as
/// `0xFF 0x00`. The CRC covers the unstuffed length and payload. `0xFF 0xFE`
/// is the frame marker and cannot occur inside a stuffed body.
pub(crate) fn frame(payload: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(4 + payload.len() + 4);
    raw.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    raw.extend_from_slice(payload);
    let sum = crc32(&raw);
    raw.extend_from_slice(&sum.to_le_bytes());
    let mut out = Vec::with_capacity(2 + raw.len() + raw.len() / 8);
    out.extend_from_slice(&FRAME_MARKER);
    stuff(&raw, &mut out);
    out
}

fn stuff(raw: &[u8], out: &mut Vec<u8>) {
    for &byte in raw {
        if byte == 0xFF {
            out.push(0xFF);
            out.push(0x00);
        } else {
            out.push(byte);
        }
    }
}

/// A journal scan.
///
/// `dropped` is mid-log corruption, or a complete final frame whose CRC fails.
/// `ignored_tail` is a torn or zero-filled suffix. A fully clean log has
/// neither.
pub(crate) struct JournalScan {
    pub frames: Vec<(usize, Vec<u8>)>,
    pub dropped: Option<(usize, usize)>,
    pub ignored_tail: u64,
}

pub(crate) fn scan_journal(bytes: &[u8]) -> Result<JournalScan> {
    if let Some(scan) = torn_header_scan(bytes, JOURNAL_MAGIC) {
        return Ok(scan);
    }
    scan_framed(bytes, JOURNAL_MAGIC)
}

pub(crate) fn scan_auth(bytes: &[u8]) -> Result<JournalScan> {
    if let Some(scan) = torn_header_scan(bytes, AUTH_MAGIC) {
        return Ok(scan);
    }
    scan_framed(bytes, AUTH_MAGIC)
}

/// A crash while writing a 4-byte magic leaves a proper prefix, or that prefix plus zeros.
///
/// A full four-byte magic that is not this log's magic is a different format and
/// stays an error. A short file that is not a prefix of the magic is not a torn
/// write of this log, so it is an error too. An empty file and an all-zero file
/// are handled by [`scan_framed`].
fn torn_header_scan(bytes: &[u8], magic: &[u8]) -> Option<JournalScan> {
    if bytes.is_empty() || bytes.iter().all(|byte| *byte == 0) {
        return None;
    }
    let torn = if bytes.len() < magic.len() {
        bytes == &magic[..bytes.len()]
    } else {
        (1..magic.len())
            .any(|n| bytes.starts_with(&magic[..n]) && bytes[n..].iter().all(|byte| *byte == 0))
    };
    if !torn {
        return None;
    }
    Some(JournalScan {
        frames: Vec::new(),
        dropped: None,
        ignored_tail: bytes.len() as u64,
    })
}

fn scan_framed(bytes: &[u8], magic: &[u8]) -> Result<JournalScan> {
    if bytes.is_empty() {
        return Ok(JournalScan {
            frames: Vec::new(),
            dropped: None,
            ignored_tail: 0,
        });
    }
    if bytes.iter().all(|byte| *byte == 0) {
        return Ok(JournalScan {
            frames: Vec::new(),
            dropped: None,
            ignored_tail: bytes.len() as u64,
        });
    }
    if bytes.len() < magic.len() || &bytes[..magic.len()] != magic {
        return Err(Error::UnknownJournalFormat);
    }
    let mut frames = Vec::new();
    let mut at = magic.len();
    while at < bytes.len() {
        if bytes[at..].iter().all(|byte| *byte == 0) {
            return Ok(JournalScan {
                frames,
                dropped: None,
                ignored_tail: (bytes.len() - at) as u64,
            });
        }
        if !is_marker(bytes, at) {
            if later_valid_frame(bytes, at + 1).is_some() {
                return Ok(corrupt(frames, at, bytes.len()));
            }
            return Ok(JournalScan {
                frames,
                dropped: None,
                ignored_tail: (bytes.len() - at) as u64,
            });
        }
        match read_frame(bytes, at) {
            FrameRead::Valid { next, payload } => {
                frames.push((at, payload));
                at = next;
            }
            FrameRead::Incomplete => {
                return Ok(JournalScan {
                    frames,
                    dropped: None,
                    ignored_tail: (bytes.len() - at) as u64,
                });
            }
            FrameRead::Bad => return Ok(corrupt(frames, at, bytes.len())),
        }
    }
    Ok(JournalScan {
        frames,
        dropped: None,
        ignored_tail: 0,
    })
}

fn corrupt(frames: Vec<(usize, Vec<u8>)>, start: usize, end: usize) -> JournalScan {
    JournalScan {
        frames,
        dropped: Some((start, end)),
        ignored_tail: 0,
    }
}

enum FrameRead {
    Valid {
        next: usize,
        payload: Vec<u8>,
    },
    /// The frame runs past the end of the file.
    Incomplete,
    /// A complete frame with a bad CRC, or a marker / illegal byte before the
    /// frame finished.
    Bad,
}

fn is_marker(bytes: &[u8], at: usize) -> bool {
    at + 1 < bytes.len() && bytes[at] == FRAME_MARKER[0] && bytes[at + 1] == FRAME_MARKER[1]
}

fn later_valid_frame(bytes: &[u8], from: usize) -> Option<usize> {
    let mut at = from;
    while at + 1 < bytes.len() {
        if is_marker(bytes, at) {
            if let FrameRead::Valid { .. } = read_frame(bytes, at) {
                return Some(at);
            }
        }
        at += 1;
    }
    None
}

fn read_frame(bytes: &[u8], at: usize) -> FrameRead {
    if !is_marker(bytes, at) {
        return FrameRead::Incomplete;
    }
    let mut raw = Vec::new();
    let mut index = at + 2;
    let mut need: Option<usize> = None;
    while index < bytes.len() {
        if bytes[index] == 0xFF {
            if index + 1 >= bytes.len() {
                return FrameRead::Incomplete;
            }
            match bytes[index + 1] {
                0x00 => {
                    raw.push(0xFF);
                    index += 2;
                }
                0xFE => return FrameRead::Bad,
                _ => return FrameRead::Bad,
            }
        } else {
            raw.push(bytes[index]);
            index += 1;
        }
        if need.is_none() && raw.len() >= 4 {
            let payload_len = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes")) as usize;
            match payload_len.checked_add(8) {
                Some(total) => need = Some(total),
                None => return FrameRead::Bad,
            }
        }
        if let Some(total) = need {
            if raw.len() >= total {
                let body = &raw[..total - 4];
                let sum = u32::from_le_bytes(raw[total - 4..total].try_into().expect("4 bytes"));
                if crc32(body) != sum {
                    return FrameRead::Bad;
                }
                return FrameRead::Valid {
                    next: index,
                    payload: body[4..].to_vec(),
                };
            }
        }
    }
    FrameRead::Incomplete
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
        let mut bytes = JOURNAL_MAGIC.to_vec();
        bytes.extend_from_slice(&frame(b"keep"));
        bytes.extend_from_slice(&[1, 2, 3]);
        let scan = scan_journal(&bytes).unwrap();
        assert!(scan.dropped.is_none());
        assert_eq!(scan.ignored_tail, 3);
        assert_eq!(scan.frames.len(), 1);
        assert_eq!(scan.frames[0].1, b"keep");
    }

    #[test]
    fn torn_auth_header_is_ignored_and_a_full_wrong_magic_is_not() {
        assert_eq!(scan_auth(b"A").unwrap().ignored_tail, 1);
        assert!(scan_auth(b"A").unwrap().frames.is_empty());
        assert_eq!(scan_auth(b"AU").unwrap().ignored_tail, 2);
        assert_eq!(scan_auth(b"AUT").unwrap().ignored_tail, 3);
        assert_eq!(scan_auth(b"AU\0\0").unwrap().ignored_tail, 4);
        assert!(scan_auth(b"AUT\0\0\0").unwrap().frames.is_empty());
        let mut complete = b"AUT1".to_vec();
        complete.extend_from_slice(&[0, 0]);
        let scan = scan_auth(&complete).unwrap();
        assert!(scan.dropped.is_none());
        assert_eq!(scan.ignored_tail, 2);
        assert!(scan_auth(b"XXXX").is_err());
        assert!(scan_auth(b"AUT2").is_err());
        assert!(scan_auth(b"B").is_err());
    }

    #[test]
    fn torn_journal_header_is_ignored_and_a_full_wrong_magic_is_not() {
        assert_eq!(scan_journal(b"J").unwrap().ignored_tail, 1);
        assert!(scan_journal(b"J").unwrap().frames.is_empty());
        assert_eq!(scan_journal(b"JR").unwrap().ignored_tail, 2);
        assert_eq!(scan_journal(b"JRN").unwrap().ignored_tail, 3);
        assert_eq!(scan_journal(b"JR\0\0").unwrap().ignored_tail, 4);
        assert!(scan_journal(b"JRN\0\0\0").unwrap().frames.is_empty());
        let mut complete = b"JRN1".to_vec();
        complete.extend_from_slice(&[0, 0]);
        let scan = scan_journal(&complete).unwrap();
        assert!(scan.dropped.is_none());
        assert_eq!(scan.ignored_tail, 2);
        assert!(scan_journal(b"XXXX").is_err());
        assert!(scan_journal(b"AUT1").is_err());
        assert!(scan_journal(b"B").is_err());
    }
}
