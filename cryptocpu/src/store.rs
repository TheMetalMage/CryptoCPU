// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{self, Error, Result};
use crate::ser::crc32;

/// Where a checkpoint is cut off so tests can observe the previous commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPoint {
    /// Snapshot bytes are durable, but the generation file is not published.
    BeforeSnapshotRename,
    /// The generation file is published, but the commit record is not.
    BeforeCommitRename,
}

/// Directory-backed checkpoint and journal.
///
/// A commit is a `COMMIT` file that names one complete generation image.
/// Replacing `COMMIT` is a rename, so a crash before that rename leaves the
/// previous commit in place. The journal is a separate append-only log of
/// framed records; a torn tail is ignored on recovery.
pub struct Store {
    dir: PathBuf,
    fault: Option<FaultPoint>,
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(error::io)?;
        Ok(Self { dir, fault: None })
    }

    pub fn inject_fault(&mut self, fault: FaultPoint) {
        self.fault = Some(fault);
    }

    pub(crate) fn commit_image(&mut self, generation: u64, image: &[u8]) -> Result<()> {
        let partial = self.dir.join(format!("gen-{generation}.partial"));
        let published = self.dir.join(format!("gen-{generation}.bin"));
        write_synced(&partial, image)?;
        if self.fault == Some(FaultPoint::BeforeSnapshotRename) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        fs::rename(&partial, &published).map_err(error::io)?;
        sync_dir(&self.dir)?;

        let mut commit = Vec::new();
        commit.extend_from_slice(b"CMT1");
        commit.extend_from_slice(&generation.to_le_bytes());
        commit.extend_from_slice(&crc32(image).to_le_bytes());
        let commit_partial = self.dir.join("COMMIT.partial");
        write_synced(&commit_partial, &commit)?;
        if self.fault == Some(FaultPoint::BeforeCommitRename) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        fs::rename(&commit_partial, self.dir.join("COMMIT")).map_err(error::io)?;
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub(crate) fn read_committed(&self) -> Result<Vec<u8>> {
        let commit_path = self.dir.join("COMMIT");
        let commit = fs::read(&commit_path).map_err(|_| Error::CheckpointCorrupt("no commit"))?;
        if commit.len() != 4 + 8 + 4 || &commit[0..4] != b"CMT1" {
            return Err(Error::CheckpointCorrupt("bad commit header"));
        }
        let generation = u64::from_le_bytes(commit[4..12].try_into().expect("8 bytes"));
        let expected = u32::from_le_bytes(commit[12..16].try_into().expect("4 bytes"));
        let image = fs::read(self.dir.join(format!("gen-{generation}.bin")))
            .map_err(|_| Error::CheckpointCorrupt("missing generation"))?;
        if crc32(&image) != expected {
            return Err(Error::CheckpointCorrupt("checksum mismatch"));
        }
        Ok(image)
    }

    pub(crate) fn append_journal(&mut self, payload: &[u8]) -> Result<()> {
        let path = self.dir.join("JOURNAL.log");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(error::io)?;
        file.write_all(payload).map_err(error::io)?;
        file.sync_all().map_err(error::io)?;
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub(crate) fn read_journal(&self) -> Result<Vec<u8>> {
        let path = self.dir.join("JOURNAL.log");
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(err) => Err(error::io(err)),
        }
    }
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create(path).map_err(error::io)?;
    file.write_all(bytes).map_err(error::io)?;
    file.sync_all().map_err(error::io)?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<()> {
    let file = File::open(dir).map_err(error::io)?;
    file.sync_all().map_err(error::io)?;
    Ok(())
}
