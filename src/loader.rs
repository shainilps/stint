// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use aya::{
    EbpfLoader,
    programs::{
        Xdp, XdpFlags,
        links::{FdLink, PinnedLink},
    },
};
use clap::ValueEnum;

use crate::maps::MAP_DIR;

pub const LINK_PIN: &str = "/sys/fs/bpf/stint_link";
const ATTACH_FILE: &str = "/run/stint/attach";

const PROG: &str = "stint";

#[derive(Clone, Copy, ValueEnum)]
pub enum Mode {
    Auto,
    Native,
    Generic,
}

pub struct Attached {
    pub dev: String,
    pub mode: String,
}

pub fn is_up() -> bool {
    Path::new(LINK_PIN).exists()
}

pub fn attached() -> Option<Attached> {
    let s = fs::read_to_string(ATTACH_FILE).ok()?;
    let (dev, mode) = s.trim().split_once(' ')?;
    Some(Attached {
        dev: dev.to_string(),
        mode: mode.to_string(),
    })
}

pub fn up(dev: &str, mode: Mode) -> Result<&'static str> {
    if is_up() {
        bail!("already up, run `stint down` first");
    }
    fs::create_dir_all(MAP_DIR)?;

    let mut bpf = EbpfLoader::new()
        .map_pin_path(MAP_DIR)
        .load(aya::include_bytes_aligned!(concat!(
            env!("OUT_DIR"),
            "/stint.o"
        )))?;

    let prog: &mut Xdp = bpf
        .program_mut(PROG)
        .context("program `stint` not found in stint.o")?
        .try_into()?;
    prog.load()?;

    let (link_id, used) = match mode {
        Mode::Native => (
            prog.attach(dev, XdpFlags::DRV_MODE)
                .with_context(|| format!("`{dev}` doesn't support native XDP"))?,
            "native",
        ),
        Mode::Generic => (
            prog.attach(dev, XdpFlags::SKB_MODE)
                .with_context(|| format!("can't attach XDP to `{dev}`"))?,
            "generic",
        ),
        Mode::Auto => match prog.attach(dev, XdpFlags::DRV_MODE) {
            Ok(id) => (id, "native"),
            Err(_) => (
                prog.attach(dev, XdpFlags::SKB_MODE)
                    .with_context(|| format!("can't attach XDP to `{dev}`"))?,
                "generic",
            ),
        },
    };

    let link: FdLink = prog.take_link(link_id)?.try_into()?;
    link.pin(LINK_PIN)?;

    if let Some(dir) = Path::new(ATTACH_FILE).parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(ATTACH_FILE, format!("{dev} {used}"))?;

    Ok(used)
}

pub fn down() -> Result<()> {
    if is_up() {
        PinnedLink::from_pin(LINK_PIN)?.unpin()?;
    }
    if Path::new(MAP_DIR).exists() {
        fs::remove_dir_all(MAP_DIR)?;
    }
    let _ = fs::remove_file(ATTACH_FILE);
    Ok(())
}
