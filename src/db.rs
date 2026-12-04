// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::{fs, net::Ipv4Addr, path::Path};

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

use crate::cidr::Cidr;

pub const DB_PATH: &str = "/var/lib/stint/stint.db";

pub struct Db(Connection);

pub struct Totals {
    pub bans: i64,
    pub offenders: i64,
}

#[derive(Clone, PartialEq)]
pub struct Settings {
    pub threshold: u64,
    pub window: u64,
    pub bans: Vec<u64>,
    pub forgive: u64,
    pub allow: Vec<Cidr>,
}

impl Db {
    pub fn open() -> Result<Self> {
        if let Some(dir) = Path::new(DB_PATH).parent() {
            fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
        }
        let conn = Connection::open(DB_PATH).with_context(|| format!("can't open {DB_PATH}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS offenders (
                ip           TEXT PRIMARY KEY,
                offenses     INTEGER NOT NULL,
                last_offense INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS bans (
                id        INTEGER PRIMARY KEY,
                ip        TEXT    NOT NULL,
                banned_at INTEGER NOT NULL,
                duration  INTEGER NOT NULL,
                drops     INTEGER NOT NULL,
                offense   INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                id           INTEGER PRIMARY KEY CHECK (id = 1),
                threshold    INTEGER NOT NULL,
                window_secs  INTEGER NOT NULL,
                bans         TEXT    NOT NULL,
                forgive_secs INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS allowlist (
                cidr TEXT PRIMARY KEY
            );",
        )?;

        let fresh: i64 = conn.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?;
        if fresh == 0 {
            conn.execute(
                "INSERT INTO settings (id, threshold, window_secs, bans, forgive_secs)
                 VALUES (1, 50, 10, '60,600,3600,86400', 86400)",
                [],
            )?;
            conn.execute("INSERT OR IGNORE INTO allowlist (cidr) VALUES ('127.0.0.1')", [])?;
        }

        Ok(Self(conn))
    }

    pub fn settings(&self) -> Result<Settings> {
        let (threshold, window, bans, forgive): (i64, i64, String, i64) = self.0.query_row(
            "SELECT threshold, window_secs, bans, forgive_secs FROM settings WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
        let bans = bans
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<u64>())
            .collect::<Result<Vec<_>, _>>()
            .context("corrupt bans setting in db")?;

        let mut stmt = self.0.prepare("SELECT cidr FROM allowlist ORDER BY cidr")?;
        let allow = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .filter_map(|r| r.ok()?.parse::<Cidr>().ok())
            .collect();

        Ok(Settings {
            threshold: threshold as u64,
            window: window as u64,
            bans,
            forgive: forgive as u64,
            allow,
        })
    }

    pub fn save_settings(&self, s: &Settings) -> Result<()> {
        let bans: Vec<String> = s.bans.iter().map(|b| b.to_string()).collect();
        self.0.execute(
            "UPDATE settings SET threshold = ?1, window_secs = ?2, bans = ?3, forgive_secs = ?4 WHERE id = 1",
            params![s.threshold as i64, s.window as i64, bans.join(","), s.forgive as i64],
        )?;
        Ok(())
    }

    pub fn allow(&self, cidr: Cidr) -> Result<bool> {
        let n = self.0.execute(
            "INSERT OR IGNORE INTO allowlist (cidr) VALUES (?1)",
            params![cidr.to_string()],
        )?;
        Ok(n > 0)
    }

    pub fn disallow(&self, cidr: Cidr) -> Result<bool> {
        let n = self
            .0
            .execute("DELETE FROM allowlist WHERE cidr = ?1", params![cidr.to_string()])?;
        Ok(n > 0)
    }

    pub fn next_offense(&self, ip: Ipv4Addr, now: i64, forgive_secs: u64) -> Result<u32> {
        let row: Option<(u32, i64)> = self
            .0
            .query_row(
                "SELECT offenses, last_offense FROM offenders WHERE ip = ?1",
                params![ip.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let previous = match row {
            Some((n, last)) if now - last <= forgive_secs as i64 => n,
            _ => 0,
        };
        let offense = previous + 1;

        self.0.execute(
            "INSERT INTO offenders (ip, offenses, last_offense) VALUES (?1, ?2, ?3)
             ON CONFLICT(ip) DO UPDATE SET offenses = ?2, last_offense = ?3",
            params![ip.to_string(), offense, now],
        )?;
        Ok(offense)
    }

    pub fn record_ban(
        &self,
        ip: Ipv4Addr,
        now: i64,
        duration_secs: u64,
        drops: u64,
        offense: u32,
    ) -> Result<()> {
        self.0.execute(
            "INSERT INTO bans (ip, banned_at, duration, drops, offense) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![ip.to_string(), now, duration_secs as i64, drops as i64, offense],
        )?;
        Ok(())
    }

    pub fn totals(&self) -> Result<Totals> {
        Ok(Totals {
            bans: self.0.query_row("SELECT COUNT(*) FROM bans", [], |r| r.get(0))?,
            offenders: self.0.query_row("SELECT COUNT(*) FROM offenders", [], |r| r.get(0))?,
        })
    }
}
