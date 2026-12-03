use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use aya::{
    Pod,
    maps::{HashMap, Map, MapData, MapError},
};

pub const MAP_DIR: &str = "/sys/fs/bpf/stint_maps";

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub tokens: u64,
    pub last_ns: u64,
}

unsafe impl aya::Pod for Bucket {}

fn open(name: &str) -> Result<MapData> {
    MapData::from_pin(format!("{MAP_DIR}/{name}"))
        .with_context(|| format!("can't open map `{name}`, is stint up? (and running with sudo?)"))
}

pub fn buckets() -> Result<HashMap<MapData, u32, Bucket>> {
    Ok(HashMap::try_from(Map::LruHashMap(open("token_bucket")?))?)
}

pub fn blocklist() -> Result<HashMap<MapData, u32, u8>> {
    Ok(HashMap::try_from(Map::HashMap(open("blocklist")?))?)
}

pub fn ip(key: u32) -> Ipv4Addr {
    Ipv4Addr::from(key.to_ne_bytes())
}

pub fn key(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

pub fn add<V: Pod>(
    map: &mut HashMap<MapData, u32, V>,
    ip: Ipv4Addr,
    value: V,
) -> Result<(), MapError> {
    map.insert(key(ip), value, 0)
}

pub fn delete<V: Pod>(map: &mut HashMap<MapData, u32, V>, ip: Ipv4Addr) -> Result<(), MapError> {
    map.remove(&key(ip))
}
