// Copyright (C) 2026 TheMetalMage
// SPDX-License-Identifier: GPL-3.0-or-later

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::process;

fn main() {
    let dir = env::temp_dir().join(format!("cryptocpu-demo-{}", process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(err) = cryptocpu::run_demo(&dir, &mut std::io::stdout()) {
        eprintln!("demo failed: {err}");
        let _ = fs::remove_dir_all(&dir);
        process::exit(1);
    }
    let _ = fs::remove_dir_all(&dir);
}
