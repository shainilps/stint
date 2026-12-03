use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use aya::{
    EbpfLoader,
    programs::{
        Xdp, XdpFlags,
        links::{FdLink, PinnedLink},
    },
};

use crate::maps::MAP_DIR;

pub const LINK_PIN: &str = "/sys/fs/bpf/stint_link";

const PROG: &str = "stint";

pub fn is_up() -> bool {
    Path::new(LINK_PIN).exists()
}

pub fn up(dev: &str) -> Result<()> {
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

    let link_id = prog
        .attach(dev, XdpFlags::SKB_MODE)
        .with_context(|| format!("can't attach XDP to `{dev}`"))?;

    let link: FdLink = prog.take_link(link_id)?.try_into()?;
    link.pin(LINK_PIN)?;

    Ok(())
}

pub fn down() -> Result<()> {
    if is_up() {
        PinnedLink::from_pin(LINK_PIN)?.unpin()?;
    }
    if Path::new(MAP_DIR).exists() {
        fs::remove_dir_all(MAP_DIR)?;
    }
    Ok(())
}
