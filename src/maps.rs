// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use aya::maps::{
    Array, HashMap, LpmTrie, Map, MapData, MapError, PerCpuArray, RingBuf, lpm_trie::Key,
};

use crate::cidr::Cidr;

pub const MAP_DIR: &str = "/sys/fs/bpf/stint_maps";

pub const DEFAULT_RATE: u64 = 5;
pub const DEFAULT_CAPACITY: u64 = 10;

pub const STAT_PASS: u32 = 0;
pub const STAT_RATE_LIMITED: u32 = 1;
pub const STAT_BLOCKED: u32 = 2;
pub const STAT_IPV6: u32 = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub tokens: u64,
    pub last_ns: u64,
    pub pending_drops: u64,
    pub last_report_ns: u64,
}

unsafe impl aya::Pod for Bucket {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub rate: u64,
    pub capacity: u64,
    pub ipv6_pass: u64,
}

unsafe impl aya::Pod for Config {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Block {
    pub expiry: u64,
    pub prefixlen: u32,
    pub origin: u32,
}

unsafe impl aya::Pod for Block {}

pub const ORIGIN_MANUAL: u32 = 0;
pub const ORIGIN_AUTO: u32 = 1;

impl Block {
    pub fn is_active(&self, now: u64) -> bool {
        self.expiry == 0 || now < self.expiry
    }

    pub fn origin_name(&self) -> &'static str {
        if self.origin == ORIGIN_AUTO { "auto" } else { "manual" }
    }

    pub fn remaining_secs(&self, now: u64) -> Option<u64> {
        if self.expiry == 0 {
            None
        } else {
            Some(self.expiry.saturating_sub(now) / 1_000_000_000)
        }
    }
}

pub const REASON_RATE_LIMITED: u32 = 1;
pub const REASON_BLOCKED: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Event {
    pub ts: u64,
    pub ip: u32,
    pub reason: u32,
}

impl Event {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GuardEvent {
    pub ts: u64,
    pub drops: u64,
    pub ip: u32,
    pub _pad: u32,
}

impl GuardEvent {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return None;
        }
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }
}

fn open(name: &str) -> Result<MapData> {
    MapData::from_pin(format!("{MAP_DIR}/{name}"))
        .with_context(|| format!("can't open map `{name}`, is stint up? (and running with sudo?)"))
}

pub fn buckets() -> Result<HashMap<MapData, u32, Bucket>> {
    Ok(HashMap::try_from(Map::LruHashMap(open("token_bucket")?))?)
}

pub fn blocklist() -> Result<LpmTrie<MapData, u32, Block>> {
    Ok(LpmTrie::try_from(Map::LpmTrie(open("blocklist")?))?)
}

pub fn config() -> Result<Array<MapData, Config>> {
    Ok(Array::try_from(Map::Array(open("config")?))?)
}

pub fn stats() -> Result<PerCpuArray<MapData, u64>> {
    Ok(PerCpuArray::try_from(Map::PerCpuArray(open("stats")?))?)
}

pub fn events() -> Result<RingBuf<MapData>> {
    Ok(RingBuf::try_from(Map::RingBuf(open("events")?))?)
}

pub fn guard_events() -> Result<RingBuf<MapData>> {
    Ok(RingBuf::try_from(Map::RingBuf(open("guard_events")?))?)
}

pub fn ip(key: u32) -> Ipv4Addr {
    Ipv4Addr::from(key.to_ne_bytes())
}

pub fn now_ns() -> Result<u64> {
    let uptime = std::fs::read_to_string("/proc/uptime").context("can't read /proc/uptime")?;
    let secs: f64 = uptime
        .split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .context("can't parse /proc/uptime")?;
    Ok((secs * 1_000_000_000.0) as u64)
}

pub fn block(cidr: Cidr, ttl_secs: Option<u64>, origin: u32) -> Result<()> {
    let expiry = match ttl_secs {
        None => 0,
        Some(s) => now_ns()? + s * 1_000_000_000,
    };
    let value = Block {
        expiry,
        prefixlen: cidr.prefix as u32,
        origin,
    };
    Ok(blocklist()?.insert(&cidr.key(), value, 0)?)
}

pub fn active_block(ip: Ipv4Addr) -> Result<Option<Block>> {
    let map = blocklist()?;
    let now = now_ns()?;
    let data = u32::from_ne_bytes(ip.octets());
    let mut prefixlen = 32;

    loop {
        let b = match map.get(&Key::new(prefixlen, data), 0) {
            Ok(b) => b,
            Err(MapError::KeyNotFound) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if b.is_active(now) {
            return Ok(Some(b));
        }
        if b.prefixlen == 0 {
            return Ok(None);
        }
        prefixlen = b.prefixlen - 1;
    }
}

pub fn unblock(cidr: Cidr) -> Result<()> {
    blocklist()?
        .remove(&cidr.key())
        .with_context(|| format!("{cidr} is not blocked"))
}

pub fn blocked() -> Result<Vec<(Cidr, Block)>> {
    blocklist()?
        .iter()
        .map(|entry| {
            let (k, v) = entry?;
            Ok((Cidr::from_key(k), v))
        })
        .collect()
}

pub fn sweep() -> Result<usize> {
    let now = now_ns()?;
    let expired: Vec<Cidr> = blocked()?
        .into_iter()
        .filter(|(_, b)| !b.is_active(now))
        .map(|(c, _)| c)
        .collect();

    let mut map = blocklist()?;
    for cidr in &expired {
        map.remove(&cidr.key())?;
    }
    Ok(expired.len())
}

pub fn read_config() -> Result<Config> {
    let c = config()?.get(&0, 0)?;
    Ok(Config {
        rate: if c.rate == 0 { DEFAULT_RATE } else { c.rate },
        capacity: if c.capacity == 0 { DEFAULT_CAPACITY } else { c.capacity },
        ipv6_pass: c.ipv6_pass,
    })
}

pub fn write_config(c: Config) -> Result<()> {
    Ok(config()?.set(0, c, 0)?)
}

pub fn stat(index: u32) -> Result<u64> {
    Ok(stats()?.get(&index, 0)?.iter().sum())
}
