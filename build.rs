// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::{env, path::PathBuf, process::Command};

fn main() {
    let src = "xdp/stint.c";
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("stint.o");
    println!("cargo:rerun-if-changed={src}");

    let ok = Command::new("clang")
        .args(["-O2", "-g", "-target", "bpf", "-c", src, "-o"])
        .arg(&out)
        .status()
        .expect("failed to run clang")
        .success();
    assert!(ok, "clang failed to compile {src}");
}
