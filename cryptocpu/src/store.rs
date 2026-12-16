// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{self, Error, Result};
use crate::ser::crc32;

/// How many generation images a successful commit keeps.
///
/// The generation named by `COMMIT` is kept even when it is not among these.
pub const RETAINED_GENERATIONS: usize = 3;

/// Where a checkpoint is cut off so tests can observe the previous commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPoint {
    /// Snapshot bytes are durable, but the generation file is not published.
    BeforeSnapshotRename,
    /// The generation file is published, but the commit record is not.
    BeforeCommitRename,
    /// `gen-N.bin` has been renamed into place, and the directory is not yet synced.
    AfterSnapshotRename,
    /// `COMMIT` names the new generation, but the directory is not yet synced.
    AfterCommitRename,
    /// The generation file is left truncated to `at` bytes and is not published.
    TruncateGeneration { at: usize },
    /// `COMMIT` is durable, then retention returns an error.
    RetentionFails,
    /// The authority record is not written.
    BeforeAuthWrite,
    /// The authority bytes are in the file, and the file is not yet synced.
    BeforeAuthFsync,
    /// The authority file is synced, and the directory is not.
    AfterAuthFsync,
    /// A new `auth.log` has its magic, and the first frame is not written.
    AfterAuthMagic,
    /// `auth.log` has been truncated for rewrite, and the replacement is not written.
    DuringAuthRewrite,
    /// `auth.log` was truncated and only the first `at` bytes of `AUT1` were written.
    TornAuthHeader { at: usize },
    /// The journal record is not written.
    BeforeJournalWrite,
    /// A new journal has its magic, and the first frame is not written.
    AfterJournalMagic,
    /// The journal bytes are in the file, and the file is not yet synced.
    BeforeJournalFsync,
    /// The journal file is synced, and the directory is not.
    AfterJournalFsync,
    /// Old generation files were unlinked, and the directory is not yet synced.
    BeforeRetentionDirSync,
    /// Generation files outside the retain set were unlinked; stray partials remain.
    BetweenRetentionUnlinkLoops,
}

/// One image recovery refused before it found a usable generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedFile {
    pub name: String,
    pub reason: String,
}

/// Directory-backed checkpoint and journal.
///
/// A commit is a `COMMIT` file that names one complete generation image.
/// Replacing `COMMIT` is a rename, so a crash before that rename leaves the
/// previous commit in place. Recovery tries that generation and then every
/// older `gen-N.bin` whose header and checksum verify. The journal is a
/// separate append-only log of framed records.
pub struct Store {
    dir: PathBuf,
    fault: Option<FaultPoint>,
    retention_warning: Option<String>,
}

pub(crate) struct LoadedCheckpoint {
    pub generation: u64,
    pub image: Vec<u8>,
    pub newer_rejected: Vec<RejectedFile>,
}

impl Store {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(error::io)?;
        Ok(Self {
            dir,
            fault: None,
            retention_warning: None,
        })
    }

    /// Returns a retention error recorded after a commit that already succeeded.
    ///
    /// The warning is taken once. `None` means retention has not failed since
    /// the last call.
    pub fn take_retention_warning(&mut self) -> Option<String> {
        self.retention_warning.take()
    }

    pub(crate) fn record_warning(&mut self, warning: impl Into<String>) {
        if self.retention_warning.is_none() {
            self.retention_warning = Some(warning.into());
        }
    }

    pub fn inject_fault(&mut self, fault: FaultPoint) {
        self.fault = Some(fault);
    }

    pub(crate) fn commit_image(&mut self, generation: u64, image: &[u8]) -> Result<()> {
        let partial = self.dir.join(format!("gen-{generation}.partial"));
        let published = self.dir.join(format!("gen-{generation}.bin"));
        if let Some(FaultPoint::TruncateGeneration { at }) = self.fault {
            self.fault = None;
            let end = at.min(image.len());
            write_synced(&partial, &image[..end])?;
            return Err(Error::FaultInjected);
        }
        write_synced(&partial, image)?;
        if self.fault == Some(FaultPoint::BeforeSnapshotRename) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        fs::rename(&partial, &published).map_err(error::io)?;
        if self.fault == Some(FaultPoint::AfterSnapshotRename) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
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
        if self.fault == Some(FaultPoint::AfterCommitRename) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        sync_dir(&self.dir)?;
        if let Err(err) = self.retain(generation) {
            self.retention_warning = Some(err.to_string());
        }
        Ok(())
    }

    /// Loads the newest image that passes `accept`.
    ///
    /// Order: the generation named by `COMMIT`, then every `gen-N.bin` in
    /// descending N. `accept` checks the header, the CRC, and a full decode.
    pub(crate) fn read_committed(
        &self,
        mut accept: impl FnMut(u64, &[u8]) -> core::result::Result<(), String>,
    ) -> Result<LoadedCheckpoint> {
        let mut rejected = Vec::new();
        let mut preferred = None;
        match self.read_commit_pointer() {
            Ok(pointer) => {
                let name = format!("gen-{}.bin", pointer.generation);
                match self.read_generation(pointer.generation) {
                    Ok(image) if crc32(&image) == pointer.checksum => {
                        match accept(pointer.generation, &image) {
                            Ok(()) => {
                                return Ok(LoadedCheckpoint {
                                    generation: pointer.generation,
                                    image,
                                    newer_rejected: Vec::new(),
                                });
                            }
                            Err(reason) => rejected.push(RejectedFile { name, reason }),
                        }
                    }
                    Ok(_) => rejected.push(RejectedFile {
                        name,
                        reason: "checksum mismatch".to_string(),
                    }),
                    Err(reason) => rejected.push(RejectedFile { name, reason }),
                }
                preferred = Some(pointer.generation);
            }
            Err(reason) => rejected.push(RejectedFile {
                name: "COMMIT".to_string(),
                reason,
            }),
        }

        let mut generations = self.generation_files()?;
        generations.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        for (generation, path) in generations {
            if preferred == Some(generation) {
                continue;
            }
            let name = path
                .file_name()
                .map(|file| file.to_string_lossy().into_owned())
                .unwrap_or_else(|| format!("gen-{generation}.bin"));
            let image = match fs::read(&path) {
                Ok(bytes) => bytes,
                Err(err) => {
                    rejected.push(RejectedFile {
                        name,
                        reason: err.to_string(),
                    });
                    continue;
                }
            };
            match accept(generation, &image) {
                Ok(()) => {
                    return Ok(LoadedCheckpoint {
                        generation,
                        image,
                        newer_rejected: rejected,
                    });
                }
                Err(reason) => rejected.push(RejectedFile { name, reason }),
            }
        }

        let detail = if rejected.is_empty() {
            "no checkpoint files".to_string()
        } else {
            rejected
                .iter()
                .map(|file| format!("{}: {}", file.name, file.reason))
                .collect::<Vec<_>>()
                .join("; ")
        };
        Err(Error::NoRecoverableCheckpoint(detail))
    }

    pub(crate) fn highest_generation(&self) -> Result<u64> {
        let files = self.generation_files()?;
        Ok(files
            .into_iter()
            .map(|(generation, _)| generation)
            .max()
            .unwrap_or(0))
    }

    pub(crate) fn append_journal(&mut self, payload: &[u8]) -> Result<()> {
        if self.fault == Some(FaultPoint::BeforeJournalWrite) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        let path = self.dir.join("JOURNAL.log");
        let existing = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(error::io)?;
        if existing == 0 {
            file.write_all(crate::ser::JOURNAL_MAGIC)
                .map_err(error::io)?;
            if self.fault == Some(FaultPoint::AfterJournalMagic) {
                self.fault = None;
                return Err(Error::FaultInjected);
            }
        }
        file.write_all(payload).map_err(error::io)?;
        if self.fault == Some(FaultPoint::BeforeJournalFsync) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        file.sync_all().map_err(error::io)?;
        if self.fault == Some(FaultPoint::AfterJournalFsync) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub(crate) fn read_journal(&self) -> Result<Vec<u8>> {
        read_log(&self.dir.join("JOURNAL.log"))
    }

    /// Appends one framed authority record and syncs it before returning.
    ///
    /// Faults fire before the write, after the write and before the file sync,
    /// or after the file sync and before the directory sync. A fault returns
    /// [`Error::FaultInjected`] and leaves any earlier bytes already written.
    pub(crate) fn append_auth(&mut self, payload: &[u8]) -> Result<()> {
        if self.fault == Some(FaultPoint::BeforeAuthWrite) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        let path = self.dir.join("auth.log");
        let existing = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(error::io)?;
        if existing == 0 {
            file.write_all(crate::ser::AUTH_MAGIC).map_err(error::io)?;
            if self.fault == Some(FaultPoint::AfterAuthMagic) {
                self.fault = None;
                return Err(Error::FaultInjected);
            }
        }
        file.write_all(payload).map_err(error::io)?;
        if self.fault == Some(FaultPoint::BeforeAuthFsync) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        file.sync_all().map_err(error::io)?;
        if self.fault == Some(FaultPoint::AfterAuthFsync) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        sync_dir(&self.dir)?;
        Ok(())
    }

    pub(crate) fn read_auth(&self) -> Result<Vec<u8>> {
        read_log(&self.dir.join("auth.log"))
    }

    /// Rewrites `auth.log` so only records with `seq` greater than `auth_seq` remain.
    pub(crate) fn retain_auth_after(&mut self, auth_seq: u64) -> Result<()> {
        let path = self.dir.join("auth.log");
        if !path.exists() {
            return Ok(());
        }
        let bytes = read_log(&path)?;
        let scan = crate::ser::scan_auth(&bytes)?;
        if scan.dropped.is_some() {
            return Ok(());
        }
        let mut kept = Vec::new();
        for (_, payload) in scan.frames {
            if payload.len() < 8 {
                continue;
            }
            let seq = u64::from_le_bytes(payload[..8].try_into().expect("8 bytes"));
            if seq > auth_seq {
                kept.extend_from_slice(&crate::ser::frame(&payload));
            }
        }
        let mut file = File::create(&path).map_err(error::io)?;
        if self.fault == Some(FaultPoint::DuringAuthRewrite) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        if let Some(FaultPoint::TornAuthHeader { at }) = self.fault {
            self.fault = None;
            let n = at.min(crate::ser::AUTH_MAGIC.len());
            if n > 0 && n < crate::ser::AUTH_MAGIC.len() {
                file.write_all(&crate::ser::AUTH_MAGIC[..n])
                    .map_err(error::io)?;
            }
            return Err(Error::FaultInjected);
        }
        file.write_all(crate::ser::AUTH_MAGIC).map_err(error::io)?;
        file.write_all(&kept).map_err(error::io)?;
        file.sync_all().map_err(error::io)?;
        sync_dir(&self.dir)?;
        Ok(())
    }

    fn read_commit_pointer(&self) -> core::result::Result<CommitPointer, String> {
        let commit = fs::read(self.dir.join("COMMIT")).map_err(|_| "no commit".to_string())?;
        if commit.len() != 4 + 8 + 4 || &commit[0..4] != b"CMT1" {
            return Err("bad commit header".to_string());
        }
        let generation = u64::from_le_bytes(commit[4..12].try_into().expect("8 bytes"));
        let checksum = u32::from_le_bytes(commit[12..16].try_into().expect("4 bytes"));
        Ok(CommitPointer {
            generation,
            checksum,
        })
    }

    fn read_generation(&self, generation: u64) -> core::result::Result<Vec<u8>, String> {
        fs::read(self.dir.join(format!("gen-{generation}.bin")))
            .map_err(|_| "missing generation".to_string())
    }

    fn generation_files(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(error::io)? {
            let entry = entry.map_err(error::io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(generation) = generation_of(name) else {
                continue;
            };
            found.push((generation, entry.path()));
        }
        Ok(found)
    }

    /// Deletes generation files outside the retained set, and stray partials.
    ///
    /// Called only after `COMMIT` and its directory sync have succeeded.
    ///
    /// A failure here does not undo the commit. The caller records it.
    fn retain(&mut self, committed: u64) -> Result<()> {
        if self.fault == Some(FaultPoint::RetentionFails) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        let mut files = self.generation_files()?;
        files.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let mut keep = std::collections::BTreeSet::new();
        for (generation, _) in files.iter().take(RETAINED_GENERATIONS) {
            keep.insert(*generation);
        }
        keep.insert(committed);
        for (generation, path) in &files {
            if !keep.contains(generation) {
                fs::remove_file(path).map_err(error::io)?;
            }
        }
        if self.fault == Some(FaultPoint::BetweenRetentionUnlinkLoops) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        for entry in fs::read_dir(&self.dir).map_err(error::io)? {
            let entry = entry.map_err(error::io)?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.ends_with(".partial") {
                fs::remove_file(entry.path()).map_err(error::io)?;
            }
        }
        if self.fault == Some(FaultPoint::BeforeRetentionDirSync) {
            self.fault = None;
            return Err(Error::FaultInjected);
        }
        sync_dir(&self.dir)?;
        Ok(())
    }
}

struct CommitPointer {
    generation: u64,
    checksum: u32,
}

fn generation_of(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("gen-")?;
    let number = rest.strip_suffix(".bin")?;
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

fn read_log(path: &Path) -> Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(error::io(err)),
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
