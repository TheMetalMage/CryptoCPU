// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use cryptocpu::{DataRights, Error, FaultPoint, Kernel, KeyLabel, NewProcess, Store, Weaken};

fn proc(
    program: u32,
    badge: u64,
    meter_slot: Option<usize>,
    start_slot: usize,
    slots_slot: usize,
) -> NewProcess {
    NewProcess {
        program,
        badge,
        meter_slot,
        start_slot,
        slots_slot,
        recv_start: 1,
        recv_len: 0,
    }
}

fn scratch(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path =
        std::env::temp_dir().join(format!("cryptocpu-{name}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    path
}

fn echo(
    kernel: &mut Kernel,
    me: cryptocpu::Oid,
    _badge: u64,
    message: &[u8],
) -> cryptocpu::Result<()> {
    kernel.reply(me, 0, message)
}

fn silent(
    _kernel: &mut Kernel,
    _me: cryptocpu::Oid,
    _badge: u64,
    _message: &[u8],
) -> cryptocpu::Result<()> {
    Ok(())
}

#[test]
fn demo_scenario_passes() {
    let dir = scratch("demo");
    let mut output = Vec::new();
    cryptocpu::run_demo(&dir, &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("demo passed"), "{text}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rights_only_shrink_and_sense_is_transitive() {
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    kernel.create_node(root, 0, 2).unwrap();
    kernel.store_key(root, 2, 0, 1).unwrap();
    kernel.copy_key(root, 2, 3, Weaken::ReadOnly).unwrap();
    kernel.fetch_key(root, 3, 0, 4).unwrap();
    let fetched = kernel.describe_slot(root, 4).unwrap().unwrap();
    assert_eq!(
        fetched.label,
        KeyLabel::Page {
            rights: DataRights::ReadWrite
        }
    );
    assert!(!fetched.sensory);
    assert_eq!(
        kernel.store_key(root, 3, 1, 1).unwrap_err(),
        Error::InsufficientRights
    );

    kernel.copy_key(root, 2, 5, Weaken::Sense).unwrap();
    kernel.fetch_key(root, 5, 0, 6).unwrap();
    let sensed = kernel.describe_slot(root, 6).unwrap().unwrap();
    assert_eq!(
        sensed.label,
        KeyLabel::Page {
            rights: DataRights::Sense
        }
    );
    assert!(sensed.sensory);
    assert_eq!(
        kernel.copy_key(root, 6, 7, Weaken::ReadOnly).unwrap_err(),
        Error::InsufficientRights
    );
}

#[test]
fn destroyed_keys_go_stale_and_oids_are_not_reused() {
    let dir = scratch("destroy");
    let mut store = Store::open(&dir).unwrap();
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    let first = kernel.create_page(root, 0, 1).unwrap();
    kernel.copy_key(root, 1, 2, Weaken::None).unwrap();
    kernel.destroy(root, 1, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(root, 2, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    let second = kernel.create_page(root, 0, 3).unwrap();
    assert_ne!(first, second);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn space_bank_destruction_reclaims_allocations() {
    let dir = scratch("bank");
    let mut store = Store::open(&dir).unwrap();
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_space_bank(root, 0, 8192, 1).unwrap();
    kernel.create_page(root, 1, 2).unwrap();
    kernel.write_page(root, 2, 0, b"x").unwrap();
    kernel.destroy(root, 1, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(root, 2, 0, 1).unwrap_err(),
        Error::StaleKey
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tiny_bank_cannot_allocate_a_page() {
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_space_bank(root, 0, 100, 1).unwrap();
    assert_eq!(
        kernel.create_page(root, 1, 2).unwrap_err(),
        Error::QuotaExhausted
    );
}

#[test]
fn meter_bounds_the_calling_domain() {
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.register_program(1, echo);
    kernel.create_meter(root, 0, 1, 1).unwrap();
    let agent = kernel
        .create_process(root, 0, proc(0, 9, Some(1), 2, 3))
        .unwrap();
    kernel
        .create_process(root, 0, proc(1, 2, None, 4, 5))
        .unwrap();
    kernel.store_key(root, 3, 0, 4).unwrap();
    assert_eq!(kernel.call(agent, 0, b"a", &[]).unwrap(), b"a");
    assert_eq!(
        kernel.call(agent, 0, b"b", &[]).unwrap_err(),
        Error::MeterExhausted
    );
}

#[test]
fn only_the_unsealer_can_open_a_sealed_key() {
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    kernel.write_page(root, 1, 0, b"secret").unwrap();
    kernel.create_sealer_pair(root, 0, 2, 3).unwrap();
    kernel.seal(root, 2, 1, 0, 4).unwrap();
    kernel.clear_slot(root, 1).unwrap();
    let client = kernel
        .create_process(root, 0, proc(0, 1, None, 5, 6))
        .unwrap();
    kernel.store_key(root, 6, 0, 4).unwrap();
    assert_eq!(
        kernel.read_page(client, 0, 0, 6).unwrap_err(),
        Error::WrongType { expected: "page" }
    );
    assert_eq!(
        kernel.unseal(client, 0, 0, 1).unwrap_err(),
        Error::WrongType {
            expected: "unsealer"
        }
    );
    kernel.unseal(root, 3, 4, 7).unwrap();
    assert_eq!(kernel.read_page(root, 7, 0, 6).unwrap(), b"secret");
}

#[test]
fn send_does_not_require_a_reply() {
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.register_program(1, silent);
    kernel
        .create_process(root, 0, proc(1, 1, None, 1, 2))
        .unwrap();
    assert_eq!(kernel.call(root, 1, b"", &[]).unwrap_err(), Error::NoReply);
    kernel.send(root, 1, b"", &[]).unwrap();
}

#[test]
fn crash_before_commit_rename_keeps_the_previous_generation() {
    let dir = scratch("crash");
    let mut store = Store::open(&dir).unwrap();
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_page(root, 0, 1).unwrap();
    kernel.write_page(root, 1, 0, b"v1").unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.write_page(root, 1, 0, b"v2").unwrap();
    store.inject_fault(FaultPoint::BeforeCommitRename);
    assert_eq!(
        kernel.checkpoint(&mut store).unwrap_err(),
        Error::FaultInjected
    );
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(restored.read_page(root, 1, 0, 2).unwrap(), b"v1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn torn_journal_tail_does_not_drop_the_previous_record() {
    let dir = scratch("journal");
    let mut store = Store::open(&dir).unwrap();
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    kernel.create_journal(root, 0, 1).unwrap();
    kernel.checkpoint(&mut store).unwrap();
    kernel.journal_note(root, 1, b"kept", &mut store).unwrap();
    let mut log = OpenOptions::new()
        .append(true)
        .open(dir.join("JOURNAL.log"))
        .unwrap();
    log.write_all(&[0xff, 0x01, 0x02]).unwrap();
    drop(log);
    let restored = Kernel::recover(&store).unwrap();
    assert_eq!(
        restored.journal_notes(root, 1).unwrap(),
        vec![b"kept".to_vec()]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forwarder_disable_removes_authority_but_not_the_stored_target() {
    let dir = scratch("fwd");
    let mut store = Store::open(&dir).unwrap();
    let mut kernel = Kernel::boot(1_000_000);
    let root = kernel.root();
    let page = kernel.create_page(root, 0, 1).unwrap();
    kernel.copy_key(root, 1, 2, Weaken::Sense).unwrap();
    let forwarder = kernel.create_forwarder(root, 0, 2, 3).unwrap();
    let agent = kernel
        .create_process(root, 0, proc(0, 1, None, 4, 5))
        .unwrap();
    kernel.store_key(root, 5, 0, 3).unwrap();
    assert!(kernel.reachable_from(agent).unwrap().contains(&page));
    kernel.disable_forwarder(root, 3, &mut store).unwrap();
    assert_eq!(
        kernel.read_page(agent, 0, 0, 1).unwrap_err(),
        Error::Revoked
    );
    assert!(kernel.holders_of(page).contains(&forwarder));
    assert!(!kernel.reachable_from(agent).unwrap().contains(&page));
    let _ = fs::remove_dir_all(&dir);
}
