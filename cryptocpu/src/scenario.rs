// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Write;
use std::path::Path;

use crate::error::{self, Error, Result};
use crate::kernel::Kernel;
use crate::key::{DataRights, KeyLabel, Weaken};
use crate::oid::Oid;
use crate::store::Store;

fn echo(kernel: &mut Kernel, me: Oid, _badge: u64, message: &[u8]) -> Result<()> {
    kernel.reply(me, 0, message)
}

fn say(log: &mut dyn Write, line: impl AsRef<str>) -> Result<()> {
    writeln!(log, "{}", line.as_ref()).map_err(error::io)
}

fn expect(cond: bool, what: &'static str) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(Error::Expectation(what))
    }
}

fn expect_err<T>(
    result: Result<T>,
    what: &'static str,
    pred: impl FnOnce(&Error) -> bool,
) -> Result<()> {
    match result {
        Err(err) if pred(&err) => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(Error::Expectation(what)),
    }
}

/// Scripted confinement, invocation, checkpoint, and recovery demo.
pub fn run(dir: &Path, log: &mut dyn Write) -> Result<()> {
    let mut store = Store::open(dir)?;
    let mut kernel = Kernel::boot(1 << 20);
    let root = kernel.root();
    say(log, format!("root {root}"))?;

    kernel.create_page(root, 0, 1)?;
    kernel.write_page(root, 1, 0, b"hello")?;
    let mailbox = kernel.describe_slot(root, 1)?.expect("mailbox key").target;
    kernel.copy_key(root, 1, 2, Weaken::Sense)?;
    kernel.create_forwarder(root, 0, 2, 3)?;
    let forwarder = kernel.describe_slot(root, 3)?.expect("forwarder").target;

    kernel.create_meter(root, 0, 32, 4)?;
    let agent = kernel.create_process(
        root,
        0,
        crate::NewProcess {
            program: 0,
            badge: 7,
            meter_slot: Some(4),
            start_slot: 5,
            slots_slot: 6,
            recv_start: 1,
            recv_len: 0,
            recv_overwrite: false,
        },
    )?;
    say(log, format!("agent {agent}"))?;
    kernel.create_page(root, 0, 7)?;
    // Agent slots: 0 forwarder, 1 private page, 2 meter. Echo is installed below.
    kernel.store_key(root, 6, 0, 3)?;
    kernel.store_key(root, 6, 1, 7)?;
    kernel.store_key(root, 6, 2, 4)?;
    kernel.clear_slot(root, 7)?;

    expect(
        &kernel.read_page(agent, 0, 0, 5)? == b"hello",
        "agent reads mailbox",
    )?;
    say(log, "ok  agent read mailbox through a forwarder")?;
    expect_err(
        kernel.write_page(agent, 0, 0, b"nope"),
        "agent write",
        |err| err == &Error::InsufficientRights,
    )?;
    say(log, "ok  agent cannot write the mailbox")?;
    expect_err(kernel.read_page(agent, 4, 0, 1), "empty slot", |err| {
        err == &Error::EmptySlot
    })?;
    say(log, "ok  agent cannot name a page it was not given")?;
    expect_err(
        kernel.copy_key(root, 2, 8, Weaken::ReadOnly),
        "amplify",
        |err| err == &Error::InsufficientRights,
    )?;
    say(log, "ok  a sense key cannot be strengthened")?;

    kernel.create_node(root, 0, 8)?;
    kernel.store_key(root, 8, 0, 1)?;
    kernel.copy_key(root, 8, 9, Weaken::Sense)?;
    kernel.fetch_key(root, 9, 0, 10)?;
    let fetched = kernel.describe_slot(root, 10)?.expect("fetched");
    match fetched.label {
        KeyLabel::Page { rights } => {
            expect(
                rights == DataRights::Sense && fetched.sensory,
                "sense downgrade",
            )?;
        }
        _ => return Err(Error::Expectation("sense fetch did not yield a page key")),
    }
    say(log, "ok  fetch through a sense node downgrades the key")?;

    kernel.register_program(1, echo);
    kernel.create_process(
        root,
        0,
        crate::NewProcess {
            program: 1,
            badge: 1,
            meter_slot: None,
            start_slot: 12,
            slots_slot: 13,
            recv_start: 1,
            recv_len: 0,
            recv_overwrite: false,
        },
    )?;
    kernel.store_key(root, 6, 3, 12)?;
    kernel.clear_slot(root, 6)?;
    kernel.create_journal(root, 0, 11)?;

    let generation = kernel.checkpoint(&mut store)?;
    say(log, format!("ok  checkpoint generation {generation}"))?;
    kernel.write_page(agent, 1, 0, b"dirty")?;
    kernel.journal_intent(root, 11, 99, b"send", &mut store)?;

    let mut kernel = Kernel::recover(&store)?;
    kernel.register_program(1, echo);
    expect(
        kernel.read_page(agent, 1, 0, 5)?.as_slice() == [0; 5],
        "rollback",
    )?;
    expect(
        &kernel.read_page(agent, 0, 0, 5)? == b"hello",
        "mailbox kept",
    )?;
    expect(kernel.open_intents(root, 11)? == vec![99], "intent replay")?;
    say(
        log,
        "ok  recovery kept the checkpoint and replayed the journal",
    )?;

    let reply = kernel.call(agent, 3, b"ping", &[])?;
    expect(&reply == b"ping", "echo reply")?;
    say(log, "ok  call returned once through a resume key")?;

    expect(
        kernel.reachable_from(agent)?.contains(&mailbox),
        "reachable before revoke",
    )?;
    kernel.disable_forwarder(root, 3)?;
    expect_err(kernel.read_page(agent, 0, 0, 5), "revoked", |err| {
        err == &Error::Revoked
    })?;
    expect(
        &kernel.read_page(root, 1, 0, 5)? == b"hello",
        "root keeps its own key",
    )?;
    expect(
        !kernel.reachable_from(agent)?.contains(&mailbox),
        "not reachable after revoke",
    )?;
    let holders = kernel.holders_of(mailbox);
    expect(
        holders.contains(&forwarder),
        "forwarder still holds the target key",
    )?;
    say(
        log,
        "ok  disabling the forwarder revoked the agent and not the root",
    )?;
    say(log, "demo passed")?;
    Ok(())
}
