use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use aya::maps::{Array, HashMap, LpmTrie, Map, MapData, PerCpuArray, RingBuf};

use crate::cidr::Cidr;

pub const MAP_DIR: &str = "/sys/fs/bpf/stint_maps";

pub const DEFAULT_RATE: u64 = 5;
pub const DEFAULT_CAPACITY: u64 = 10;

pub const STAT_PASS: u32 = 0;
pub const STAT_RATE_LIMITED: u32 = 1;
pub const STAT_BLOCKED: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub tokens: u64,
    pub last_ns: u64,
}

unsafe impl aya::Pod for Bucket {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub rate: u64,
    pub capacity: u64,
}

unsafe impl aya::Pod for Config {}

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

fn open(name: &str) -> Result<MapData> {
    MapData::from_pin(format!("{MAP_DIR}/{name}"))
        .with_context(|| format!("can't open map `{name}`, is stint up? (and running with sudo?)"))
}

pub fn buckets() -> Result<HashMap<MapData, u32, Bucket>> {
    Ok(HashMap::try_from(Map::LruHashMap(open("token_bucket")?))?)
}

pub fn blocklist() -> Result<LpmTrie<MapData, u32, u8>> {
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

pub fn ip(key: u32) -> Ipv4Addr {
    Ipv4Addr::from(key.to_ne_bytes())
}

pub fn block(cidr: Cidr) -> Result<()> {
    Ok(blocklist()?.insert(&cidr.key(), 1u8, 0)?)
}

pub fn unblock(cidr: Cidr) -> Result<()> {
    blocklist()?
        .remove(&cidr.key())
        .with_context(|| format!("{cidr} is not blocked"))
}

pub fn blocked() -> Result<Vec<Cidr>> {
    blocklist()?
        .keys()
        .map(|k| Ok(Cidr::from_key(k?)))
        .collect()
}

pub fn read_config() -> Result<Config> {
    let c = config()?.get(&0, 0)?;
    Ok(Config {
        rate: if c.rate == 0 { DEFAULT_RATE } else { c.rate },
        capacity: if c.capacity == 0 { DEFAULT_CAPACITY } else { c.capacity },
    })
}

pub fn write_config(c: Config) -> Result<()> {
    Ok(config()?.set(0, c, 0)?)
}

pub fn stat(index: u32) -> Result<u64> {
    Ok(stats()?.get(&index, 0)?.iter().sum())
}
