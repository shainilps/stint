// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
use std::{
    collections::{HashMap, VecDeque},
    fs::{self, OpenOptions},
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use clap::Args;

use crate::{
    cidr::Cidr,
    db::{Db, Settings},
    duration, loader,
    maps::{self, GuardEvent, ORIGIN_AUTO},
};

const PID_FILE: &str = "/run/stint/guard.pid";
const LOG_FILE: &str = "/var/log/stint/guard.log";
const NS: u64 = 1_000_000_000;

#[derive(Args)]
pub struct SetOpts {
    #[arg(long, help = "Drops within the window that trigger a ban")]
    pub threshold: Option<u64>,
    #[arg(long, value_parser = duration::parse, help = "How far back to count drops, e.g. 10s")]
    pub window: Option<u64>,
    #[arg(
        long,
        value_delimiter = ',',
        value_parser = duration::parse,
        help = "Ban length per offense, e.g. 1m,10m,1h,1d; repeat offenders move up the list"
    )]
    pub bans: Option<Vec<u64>>,
    #[arg(
        long,
        value_parser = duration::parse,
        help = "Reset an IP's offense count after this long without a ban, e.g. 24h"
    )]
    pub forgive: Option<u64>,
}

pub fn set(opts: SetOpts) -> Result<()> {
    if opts.threshold.is_none()
        && opts.window.is_none()
        && opts.bans.is_none()
        && opts.forgive.is_none()
    {
        bail!("nothing to set, use --threshold, --window, --bans and/or --forgive");
    }
    if opts.threshold == Some(0) {
        bail!("threshold must be > 0");
    }
    if opts.bans.as_ref().is_some_and(|b| b.is_empty()) {
        bail!("--bans needs at least one duration");
    }

    let db = Db::open()?;
    let mut s = db.settings()?;
    if let Some(v) = opts.threshold {
        s.threshold = v;
    }
    if let Some(v) = opts.window {
        s.window = v;
    }
    if let Some(v) = opts.bans {
        s.bans = v;
    }
    if let Some(v) = opts.forgive {
        s.forgive = v;
    }
    db.save_settings(&s)?;

    print_settings(&s);
    if running_pid().is_some() {
        println!("(running guard picks this up within 10s)");
    }
    Ok(())
}

pub fn allow(cidr: Cidr) -> Result<()> {
    if Db::open()?.allow(cidr)? {
        println!("allowed {cidr}");
    } else {
        println!("{cidr} is already allowed");
    }
    Ok(())
}

pub fn disallow(cidr: Cidr) -> Result<()> {
    if !Db::open()?.disallow(cidr)? {
        bail!("{cidr} is not in the allowlist");
    }
    println!("removed {cidr} from the allowlist");
    Ok(())
}

fn print_settings(s: &Settings) {
    let bans: Vec<String> = s.bans.iter().map(|b| duration::format(*b)).collect();
    let allow: Vec<String> = s.allow.iter().map(|a| a.to_string()).collect();
    println!("threshold: {} drops", s.threshold);
    println!("window:    {}", duration::format(s.window));
    println!("bans:      {}", bans.join(" → "));
    println!("forgive:   {}", duration::format(s.forgive));
    println!(
        "allow:     {}",
        if allow.is_empty() { "(none)".into() } else { allow.join(", ") }
    );
}

fn summary(s: &Settings) -> String {
    let bans: Vec<String> = s.bans.iter().map(|b| duration::format(*b)).collect();
    format!(
        "{} drops / {}, bans {}, forgive after {}, {} allowed",
        s.threshold,
        duration::format(s.window),
        bans.join(" → "),
        duration::format(s.forgive),
        s.allow.len()
    )
}

pub fn running_pid() -> Option<u32> {
    let pid: u32 = fs::read_to_string(PID_FILE).ok()?.trim().parse().ok()?;
    let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let cmdline = String::from_utf8_lossy(&cmdline);
    if cmdline.contains("stint") && cmdline.contains("guard") {
        Some(pid)
    } else {
        None
    }
}

pub fn status() -> Result<()> {
    match running_pid() {
        Some(pid) => println!("guard: running (pid {pid})"),
        None => println!("guard: not running"),
    }
    println!();

    let db = Db::open()?;
    print_settings(&db.settings()?);
    println!();

    let t = db.totals()?;
    println!("bans so far:      {} ({} offenders on record)", t.bans, t.offenders);
    if loader::is_up() {
        let now = maps::now_ns()?;
        let active = maps::blocked()?
            .iter()
            .filter(|(_, b)| b.origin == ORIGIN_AUTO && b.is_active(now))
            .count();
        println!("active auto-bans: {active}");
    }
    println!("log:              {LOG_FILE}");
    Ok(())
}

pub fn up() -> Result<()> {
    if let Some(pid) = running_pid() {
        bail!("guard is already running (pid {pid})");
    }
    if !loader::is_up() {
        bail!("stint is down, run `stint up` first");
    }
    Db::open()?;

    for path in [LOG_FILE, PID_FILE] {
        if let Some(dir) = Path::new(path).parent() {
            fs::create_dir_all(dir).with_context(|| format!("can't create {}", dir.display()))?;
        }
    }
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(LOG_FILE)
        .with_context(|| format!("can't open {LOG_FILE}"))?;

    let exe = std::env::current_exe()?;
    let mut child = Command::new("setsid")
        .arg(exe)
        .arg("guard")
        .arg("run")
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .context("can't start guard (is `setsid` installed?)")?;

    thread::sleep(Duration::from_millis(300));
    if let Some(status) = child.try_wait()? {
        bail!("guard exited right away ({status}), see {LOG_FILE}");
    }

    println!("guard up (pid {}), logging to {LOG_FILE}", child.id());
    Ok(())
}

pub fn down() -> Result<bool> {
    let Some(pid) = running_pid() else {
        let _ = fs::remove_file(PID_FILE);
        return Ok(false);
    };
    let ok = Command::new("kill")
        .arg(pid.to_string())
        .status()
        .context("can't run `kill`")?
        .success();
    if !ok {
        bail!("failed to stop guard (pid {pid})");
    }
    let _ = fs::remove_file(PID_FILE);
    Ok(true)
}

pub fn run() -> Result<()> {
    if let Some(dir) = Path::new(PID_FILE).parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(PID_FILE, std::process::id().to_string())?;

    let db = Db::open()?;
    let mut settings = db.settings()?;
    let mut ring = maps::guard_events()?;
    let start = maps::now_ns()?;
    let mut windows: HashMap<Ipv4Addr, VecDeque<(u64, u64)>> = HashMap::new();
    let mut last_housekeeping = Instant::now();

    log(&format!("guard started: {}", summary(&settings)));

    loop {
        while let Some(item) = ring.next() {
            let Some(e) = GuardEvent::from_bytes(&item) else {
                continue;
            };
            if e.ts < start {
                continue;
            }
            if let Err(err) = handle(&settings, &db, &mut windows, e) {
                log(&format!("error: {err:#}"));
            }
        }

        if last_housekeeping.elapsed() >= Duration::from_secs(10) {
            match db.settings() {
                Ok(fresh) if fresh != settings => {
                    settings = fresh;
                    log(&format!("settings reloaded: {}", summary(&settings)));
                }
                Ok(_) => {}
                Err(err) => log(&format!("error reloading settings: {err:#}")),
            }

            let now = maps::now_ns()?;
            let window_ns = settings.window * NS;
            windows.retain(|_, w| w.back().is_some_and(|(ts, _)| ts + window_ns >= now));
            last_housekeeping = Instant::now();
        }

        thread::sleep(Duration::from_millis(100));
    }
}

fn handle(
    s: &Settings,
    db: &Db,
    windows: &mut HashMap<Ipv4Addr, VecDeque<(u64, u64)>>,
    e: GuardEvent,
) -> Result<()> {
    let ip = maps::ip(e.ip);
    if s.allow.iter().any(|c| c.contains(ip)) {
        return Ok(());
    }

    let window_ns = s.window * NS;
    let w = windows.entry(ip).or_default();
    w.push_back((e.ts, e.drops));
    while w.front().is_some_and(|(ts, _)| ts + window_ns < e.ts) {
        w.pop_front();
    }

    let drops: u64 = w.iter().map(|(_, d)| d).sum();
    if drops <= s.threshold {
        return Ok(());
    }
    w.clear();

    if maps::active_block(ip)?.is_some() {
        return Ok(());
    }

    let now = unix_now();
    let offense = db.next_offense(ip, now, s.forgive)?;
    let step = (offense as usize - 1).min(s.bans.len() - 1);
    let ttl = s.bans[step];

    maps::block(Cidr::new(ip, 32), Some(ttl), ORIGIN_AUTO)?;
    db.record_ban(ip, now, ttl, drops, offense)?;

    log(&format!(
        "banned {ip} for {} (offense #{offense}, {drops} drops in {})",
        duration::format(ttl),
        duration::format(s.window)
    ));
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn log(msg: &str) {
    let secs = unix_now() % 86_400;
    println!(
        "{:02}:{:02}:{:02} UTC  {msg}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    );
}
