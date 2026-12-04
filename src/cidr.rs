// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::{fmt, net::Ipv4Addr, str::FromStr};

use aya::maps::lpm_trie::Key;

#[derive(Clone, Copy, PartialEq)]
pub struct Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
        Self {
            addr: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        }
    }

    pub fn key(&self) -> Key<u32> {
        Key::new(self.prefix as u32, u32::from_ne_bytes(self.addr.octets()))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        Self::new(ip, self.prefix).addr == self.addr
    }

    pub fn from_key(key: Key<u32>) -> Self {
        Self {
            addr: Ipv4Addr::from(key.data().to_ne_bytes()),
            prefix: key.prefix_len() as u8,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().map_err(|_| format!("bad prefix in `{s}`"))?),
            None => (s, 32),
        };
        if prefix > 32 {
            return Err(format!("prefix must be 0-32, got {prefix}"));
        }
        let addr: Ipv4Addr = addr.parse().map_err(|_| format!("bad IP `{addr}`"))?;
        Ok(Self::new(addr, prefix))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.prefix == 32 {
            write!(f, "{}", self.addr)
        } else {
            write!(f, "{}/{}", self.addr, self.prefix)
        }
    }
}
