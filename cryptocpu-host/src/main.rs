// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use cryptocpu::{Kernel, Oid, RecoveryReport, Store};

fn main() {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args[0] == "demo" {
        if !args.is_empty() {
            args.remove(0);
        }
        if !args.is_empty() {
            eprintln!("usage: cryptocpu-host [demo]");
            process::exit(1);
        }
        run_demo();
        return;
    }
    if args[0] == "verify" {
        args.remove(0);
        match parse_verify(&args) {
            Ok(opts) => process::exit(run_verify(&opts)),
            Err(message) => {
                eprintln!("{message}");
                eprintln!("usage: cryptocpu-host verify --store <dir> [--audit <oid>]");
                process::exit(1);
            }
        }
    }
    eprintln!("usage: cryptocpu-host [demo | verify --store <dir> [--audit <oid>]]");
    process::exit(1);
}

fn run_demo() {
    let dir = env::temp_dir().join(format!("cryptocpu-demo-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(err) = cryptocpu::run_demo(&dir, &mut io::stdout()) {
        eprintln!("demo failed: {err}");
        let _ = fs::remove_dir_all(&dir);
        process::exit(1);
    }
    let _ = fs::remove_dir_all(&dir);
}

struct VerifyOpts {
    store: PathBuf,
    audit: Option<Oid>,
}

fn parse_verify(args: &[String]) -> Result<VerifyOpts, String> {
    let mut store = None;
    let mut audit = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => {
                i += 1;
                let path = args
                    .get(i)
                    .ok_or_else(|| "missing path after --store".to_string())?;
                store = Some(PathBuf::from(path));
            }
            "--audit" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "missing oid after --audit".to_string())?;
                audit = Some(Oid::from_str(raw)?);
            }
            other => return Err(format!("unexpected argument: {other}")),
        }
        i += 1;
    }
    let store = store.ok_or_else(|| "missing --store <dir>".to_string())?;
    Ok(VerifyOpts { store, audit })
}

/// Exit codes: 0 clean recovery, 2 recoverable with warnings, 1 failed.
fn run_verify(opts: &VerifyOpts) -> i32 {
    let mut out = io::stdout();
    match verify_store(&opts.store, opts.audit.as_ref(), &mut out) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("verify failed: {err}");
            1
        }
    }
}

fn verify_store(
    store_dir: &Path,
    audit: Option<&Oid>,
    out: &mut dyn Write,
) -> Result<i32, String> {
    if !store_dir.is_dir() {
        return Err(format!("store directory missing: {}", store_dir.display()));
    }

    let copy_dir = scratch_copy_dir();
    copy_dir_recursive(store_dir, &copy_dir).map_err(|err| format!("copy store: {err}"))?;

    let store = Store::open(&copy_dir).map_err(|err| format!("open copy: {err}"))?;
    let (kernel, report) = match Kernel::recover_with_report(&store) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = fs::remove_dir_all(&copy_dir);
            return Err(format!("recovery failed: {err}"));
        }
    };

    print_report(out, &kernel, &report).map_err(|err| err.to_string())?;
    if let Some(oid) = audit {
        print_audit(out, &kernel, *oid).map_err(|err| err.to_string())?;
    }

    let code = exit_code_for(&report);
    let _ = fs::remove_dir_all(&copy_dir);
    Ok(code)
}

fn exit_code_for(report: &RecoveryReport) -> i32 {
    // A torn journal tail sets `ignored_tail` and is not an exit-2 condition:
    // recovery treats it as a clean prefix. Exit 2 is only for rejected newer
    // generations, dropped journal bytes, or unresolved authority records.
    let dropped = report.dropped_journal.is_some();
    if !report.newer_rejected.is_empty() || dropped || !report.unresolved_authority.is_empty() {
        2
    } else {
        0
    }
}

fn print_report(out: &mut dyn Write, kernel: &Kernel, report: &RecoveryReport) -> io::Result<()> {
    writeln!(out, "generation recovered: {}", report.generation)?;
    if report.newer_rejected.is_empty() {
        writeln!(out, "generations rejected: 0")?;
    } else {
        writeln!(
            out,
            "generations rejected: {}",
            report.newer_rejected.len()
        )?;
        for file in &report.newer_rejected {
            writeln!(out, "  {}: {}", file.name, file.reason)?;
        }
    }
    writeln!(
        out,
        "journal records applied: {}",
        report.journal_records_applied
    )?;
    match &report.dropped_journal {
        None => writeln!(out, "dropped journal records: 0")?,
        Some(dropped) => writeln!(
            out,
            "dropped journal records: bytes {}..{}",
            dropped.start, dropped.end
        )?,
    }
    writeln!(out, "ignored tail bytes: {}", report.ignored_tail)?;
    writeln!(out, "orphan records: {}", report.orphan_records.len())?;
    for orphan in &report.orphan_records {
        writeln!(
            out,
            "  seq {} journal {} payload_len {}",
            orphan.seq, orphan.journal, orphan.payload_len
        )?;
    }
    writeln!(
        out,
        "unresolved authority records: {}",
        report.unresolved_authority.len()
    )?;
    for record in &report.unresolved_authority {
        writeln!(
            out,
            "  seq {} oid {} {:?}",
            record.seq, record.oid, record.action
        )?;
    }
    writeln!(out, "objects: {}", kernel.object_count())?;
    writeln!(out, "live keys: {}", kernel.live_key_count())?;
    Ok(())
}

fn print_audit(out: &mut dyn Write, kernel: &Kernel, oid: Oid) -> io::Result<()> {
    let holders = kernel.holders_of(oid);
    write!(out, "holders_of({oid}):")?;
    if holders.is_empty() {
        writeln!(out, " (none)")?;
    } else {
        writeln!(out)?;
        for holder in holders {
            writeln!(out, "  {holder}")?;
        }
    }
    let root = kernel.root();
    match kernel.reachable_from(root) {
        Ok(reached) => {
            write!(out, "reachable_from({root}):")?;
            if reached.is_empty() {
                writeln!(out, " (none)")?;
            } else {
                writeln!(out)?;
                for target in &reached {
                    writeln!(out, "  {target}")?;
                }
            }
            if reached.contains(&oid) {
                writeln!(out, "audit target {oid} is reachable from root")?;
            } else {
                writeln!(out, "audit target {oid} is not reachable from root")?;
            }
        }
        Err(err) => writeln!(out, "reachable_from({root}): error: {err}")?,
    }
    Ok(())
}

fn scratch_copy_dir() -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    env::temp_dir().join(format!(
        "cryptocpu-verify-{}-{}-{nanos}",
        process::id(),
        nanos
    ))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_file() {
            fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io::Write;

    use cryptocpu::{Kernel, Store};

    fn scratch(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = env::temp_dir().join(format!(
            "cryptocpu-host-{name}-{}-{nanos}",
            process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn fingerprint(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut map = BTreeMap::new();
        fn walk(base: &Path, dir: &Path, map: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let rel = path
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                if entry.file_type().unwrap().is_dir() {
                    walk(base, &path, map);
                } else if entry.file_type().unwrap().is_file() {
                    map.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        walk(dir, dir, &mut map);
        map
    }

    fn healthy_store(dir: &Path) -> Oid {
        let mut store = Store::open(dir).unwrap();
        let mut kernel = Kernel::boot(1_000_000);
        let root = kernel.root();
        let page = kernel.create_page(root, 0, 1).unwrap();
        kernel.write_page(root, 1, 0, b"ok").unwrap();
        kernel.create_journal(root, 0, 2).unwrap();
        kernel.checkpoint(&mut store).unwrap();
        kernel
            .journal_note(root, 2, b"note", &mut store)
            .unwrap();
        page
    }

    #[test]
    fn verify_healthy_store_exits_0_and_leaves_bytes_unchanged() {
        let dir = scratch("healthy");
        let page = healthy_store(&dir);
        let before = fingerprint(&dir);
        let mut out = Vec::new();
        let code = verify_store(&dir, Some(&page), &mut out).unwrap();
        assert_eq!(code, 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("generation recovered: 1"), "{text}");
        assert!(text.contains("generations rejected: 0"), "{text}");
        assert!(text.contains("ignored tail bytes: 0"), "{text}");
        assert!(text.contains("holders_of("), "{text}");
        assert!(text.contains("reachable_from("), "{text}");
        assert_eq!(fingerprint(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_torn_journal_tail_exits_0() {
        // A torn journal tail is a normal recovery: earlier complete records
        // stay, `ignored_tail` names the skipped suffix, and no newer generation
        // is rejected, no journal bytes are dropped mid-log, and no authority
        // record is unresolved. Exit 0 per those rules (ignored_tail alone is
        // not an exit-2 condition).
        let dir = scratch("torn");
        let _ = healthy_store(&dir);
        let mut log = fs::OpenOptions::new()
            .append(true)
            .open(dir.join("JOURNAL.log"))
            .unwrap();
        log.write_all(&[0xff, 0x01, 0x02]).unwrap();
        drop(log);
        let before = fingerprint(&dir);
        let mut out = Vec::new();
        let code = verify_store(&dir, None, &mut out).unwrap();
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&out));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("ignored tail bytes: 3"), "{text}");
        assert!(text.contains("generations rejected: 0"), "{text}");
        assert!(text.contains("dropped journal records: 0"), "{text}");
        assert_eq!(fingerprint(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_corrupt_newest_gen_exits_2_and_leaves_bytes_unchanged() {
        let dir = scratch("corrupt-gen");
        let mut store = Store::open(&dir).unwrap();
        let mut kernel = Kernel::boot(1_000_000);
        let root = kernel.root();
        kernel.create_page(root, 0, 1).unwrap();
        kernel.write_page(root, 1, 0, b"v1").unwrap();
        kernel.checkpoint(&mut store).unwrap();
        kernel.write_page(root, 1, 0, b"v2").unwrap();
        kernel.checkpoint(&mut store).unwrap();
        let path = dir.join("gen-2.bin");
        let mut bytes = fs::read(&path).unwrap();
        bytes.truncate(bytes.len() / 2);
        fs::write(&path, &bytes).unwrap();
        let before = fingerprint(&dir);
        let mut out = Vec::new();
        let code = verify_store(&dir, None, &mut out).unwrap();
        assert_eq!(code, 2, "{}", String::from_utf8_lossy(&out));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("generation recovered: 1"), "{text}");
        assert!(text.contains("generations rejected:"), "{text}");
        assert!(text.contains("gen-2.bin"), "{text}");
        assert_eq!(fingerprint(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_missing_directory_exits_1() {
        let dir = scratch("missing");
        let mut out = Vec::new();
        let err = verify_store(&dir, None, &mut out).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        assert_eq!(run_verify(&VerifyOpts { store: dir, audit: None }), 1);
    }

    #[test]
    fn exit_code_ignores_ignored_tail_alone() {
        let report = RecoveryReport {
            generation: 1,
            newer_rejected: Vec::new(),
            journal_records_applied: 1,
            dropped_journal: None,
            ignored_tail: 7,
            orphan_records: Vec::new(),
            auth_dropped: None,
            auth_ignored_tail: 0,
            unresolved_authority: Vec::new(),
        };
        assert_eq!(exit_code_for(&report), 0);
    }
}
