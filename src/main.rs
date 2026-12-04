// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
mod cidr;
mod db;
mod duration;
mod guard;
mod loader;
mod maps;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use cidr::Cidr;
use guard::SetOpts;

#[derive(Parser)]
#[command(name = "stint", about = "XDP rate limiter")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Up {
        #[arg(long, default_value = "lo")]
        dev: String,
        #[arg(
            long,
            value_enum,
            default_value_t = loader::Mode::Auto,
            help = "XDP mode: auto tries native (in the driver) and falls back to generic (in the kernel stack)"
        )]
        mode: loader::Mode,
        #[arg(long, help = "Also start guard with its saved settings")]
        guard: bool,
    },
    Down,
    Status,
    Stats,
    Watch,
    #[command(
        about = "Show the rate limit config, or change it with `config set`",
        after_help = "Each source IP gets its own bucket of tokens. Every packet spends one token; \
                      when the bucket is empty, packets from that IP are dropped.\n\
                      The bucket refills at `rate` tokens per second, up to `capacity`."
    )]
    Config {
        #[command(subcommand)]
        action: Option<ConfigCmd>,
    },
    List {
        #[arg(long)]
        blocklist: bool,
        #[arg(long)]
        bucket: bool,
    },
    #[command(
        about = "Block an IP or CIDR range, permanently or for a while",
        after_help = "Examples:\n  stint block 1.2.3.4\n  stint block 1.2.3.4 --for 10m\n  stint block 10.0.0.0/8 --for 1h30m\n\nBlocking something that is already blocked replaces its expiry."
    )]
    Block {
        #[arg(help = "IP (1.2.3.4) or CIDR range (10.0.0.0/8)")]
        cidr: Cidr,
        #[arg(
            long = "for",
            value_name = "DURATION",
            value_parser = duration::parse,
            help = "How long to block: a number + unit (s, m, h, d, w), combinable like 1h30m. Leave out to block permanently"
        )]
        ttl: Option<u64>,
    },
    Unblock {
        cidr: Cidr,
    },
    #[command(
        about = "Auto-ban daemon: show status and settings, `guard up` / `guard down` to start and stop",
        after_help = "guard reads per-IP drop reports from the kernel. When an IP racks up more than \
                      `threshold` drops within `window`, it is banned for the next step of `bans`.\n\
                      Bans live in the kernel blocklist and expire on their own, even if guard stops.\n\
                      Offense history is kept in /var/lib/stint/stint.db."
    )]
    Guard {
        #[command(subcommand)]
        action: Option<GuardCmd>,
    },
}

#[derive(Subcommand)]
enum GuardCmd {
    #[command(about = "Start guard in the background with the saved settings")]
    Up,
    #[command(about = "Stop guard")]
    Down,
    #[command(
        about = "Change guard settings; a running guard picks them up within 10s",
        after_help = "Examples:\n  stint guard set --threshold 100\n  stint guard set --window 30s\n  stint guard set --bans 5m,1h,1d --forgive 7d\n\n\
                      Defaults: threshold 50, window 10s, bans 1m,10m,1h,1d, forgive 24h."
    )]
    Set(SetOpts),
    #[command(about = "Never auto-ban this IP or CIDR range")]
    Allow {
        #[arg(help = "IP (1.2.3.4) or CIDR range (10.0.0.0/8)")]
        cidr: Cidr,
    },
    #[command(about = "Remove an IP or CIDR range from the allowlist")]
    Disallow {
        #[arg(help = "IP (1.2.3.4) or CIDR range (10.0.0.0/8)")]
        cidr: Cidr,
    },
    #[command(hide = true)]
    Run,
}

#[derive(Subcommand)]
enum ConfigCmd {
    #[command(
        about = "Change the rate limit; takes effect immediately, no reload",
        after_help = "Examples:\n  stint config set --rate 20\n  stint config set --capacity 50\n  stint config set --rate 100 --capacity 200\n\n\
                      Sustained limit = rate packets/sec per IP. Short bursts of up to capacity packets are allowed."
    )]
    Set {
        #[arg(
            long,
            value_name = "PER_SEC",
            help = "Packets per second allowed per source IP (refill speed), default 5"
        )]
        rate: Option<u64>,
        #[arg(
            long,
            value_name = "PACKETS",
            help = "Max burst size per source IP (bucket size), default 10"
        )]
        capacity: Option<u64>,
        #[arg(
            long,
            value_enum,
            help = "What to do with IPv6 traffic (not rate limited yet), default drop"
        )]
        ipv6: Option<Ipv6Policy>,
    },
}

#[derive(Clone, Copy, PartialEq, clap::ValueEnum)]
enum Ipv6Policy {
    Drop,
    Pass,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Up { dev, mode, guard } => {
            let used = loader::up(&dev, mode)?;
            println!("stint up on {dev} ({used})");
            if guard {
                guard::up()?;
            }
            Ok(())
        }
        Cmd::Down => {
            if guard::down()? {
                println!("guard down");
            }
            loader::down()?;
            println!("stint down");
            Ok(())
        }
        Cmd::Status => status(),
        Cmd::Stats => stats(),
        Cmd::Watch => watch(),
        Cmd::Config { action: None } => show_config(),
        Cmd::Config {
            action: Some(ConfigCmd::Set { rate, capacity, ipv6 }),
        } => set(rate, capacity, ipv6),
        Cmd::List { blocklist, bucket } => list(blocklist, bucket),
        Cmd::Block { cidr, ttl } => {
            maps::sweep()?;
            maps::block(cidr, ttl, maps::ORIGIN_MANUAL)?;
            match ttl {
                Some(s) => println!("blocked {cidr} for {}", duration::format(s)),
                None => println!("blocked {cidr} permanently"),
            }
            Ok(())
        }
        Cmd::Unblock { cidr } => {
            maps::unblock(cidr)?;
            println!("unblocked {cidr}");
            Ok(())
        }
        Cmd::Guard { action: None } => guard::status(),
        Cmd::Guard {
            action: Some(GuardCmd::Up),
        } => guard::up(),
        Cmd::Guard {
            action: Some(GuardCmd::Down),
        } => {
            if guard::down()? {
                println!("guard down");
            } else {
                println!("guard was not running");
            }
            Ok(())
        }
        Cmd::Guard {
            action: Some(GuardCmd::Set(opts)),
        } => guard::set(opts),
        Cmd::Guard {
            action: Some(GuardCmd::Allow { cidr }),
        } => guard::allow(cidr),
        Cmd::Guard {
            action: Some(GuardCmd::Disallow { cidr }),
        } => guard::disallow(cidr),
        Cmd::Guard {
            action: Some(GuardCmd::Run),
        } => guard::run(),
    }
}

fn status() -> Result<()> {
    if !loader::is_up() {
        println!("stint: down");
        return Ok(());
    }

    maps::sweep()?;
    match loader::attached() {
        Some(a) => println!("stint: up on {} ({})", a.dev, a.mode),
        None => println!("stint: up"),
    }
    println!("tracked IPs: {}", maps::buckets()?.keys().count());
    println!("blocked:     {}", maps::blocked()?.len());
    match guard::running_pid() {
        Some(pid) => println!("guard:       running (pid {pid})"),
        None => println!("guard:       not running"),
    }
    Ok(())
}

fn stats() -> Result<()> {
    let pass = maps::stat(maps::STAT_PASS)?;
    let rate_limited = maps::stat(maps::STAT_RATE_LIMITED)?;
    let blocked = maps::stat(maps::STAT_BLOCKED)?;
    let ipv6 = maps::stat(maps::STAT_IPV6)?;
    let total = pass + rate_limited + blocked + ipv6;

    println!("{:<14} {:>12}", "passed", pass);
    println!("{:<14} {:>12}", "rate-limited", rate_limited);
    println!("{:<14} {:>12}", "blocked", blocked);
    println!("{:<14} {:>12}", "ipv6 dropped", ipv6);
    println!("{:<14} {:>12}", "total", total);
    Ok(())
}

fn watch() -> Result<()> {
    let mut ring = maps::events()?;
    println!("watching drops, ctrl+c to stop");

    loop {
        while let Some(item) = ring.next() {
            let Some(e) = maps::Event::from_bytes(&item) else {
                continue;
            };
            let reason = match e.reason {
                maps::REASON_BLOCKED => "blocked",
                maps::REASON_RATE_LIMITED => "rate-limited",
                _ => "unknown",
            };
            let secs = e.ts / 1_000_000_000;
            let micros = (e.ts % 1_000_000_000) / 1_000;
            println!("[{secs:>6}.{micros:06}]  {:<15}  {reason}", maps::ip(e.ip));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn show_config() -> Result<()> {
    let c = maps::read_config()?;
    println!("rate:     {} packets/sec per IP", c.rate);
    println!("capacity: {} packets burst per IP", c.capacity);
    println!("ipv6:     {}", if c.ipv6_pass == 0 { "drop" } else { "pass" });
    Ok(())
}

fn set(rate: Option<u64>, capacity: Option<u64>, ipv6: Option<Ipv6Policy>) -> Result<()> {
    if rate.is_none() && capacity.is_none() && ipv6.is_none() {
        bail!("nothing to set, use --rate, --capacity and/or --ipv6");
    }
    if rate == Some(0) || capacity == Some(0) {
        bail!("rate and capacity must be > 0");
    }

    let mut c = maps::read_config()?;
    if let Some(r) = rate {
        c.rate = r;
    }
    if let Some(cap) = capacity {
        c.capacity = cap;
    }
    if let Some(p) = ipv6 {
        c.ipv6_pass = (p == Ipv6Policy::Pass) as u64;
    }
    maps::write_config(c)?;

    show_config()
}

fn list(blocklist: bool, bucket: bool) -> Result<()> {
    let both = !blocklist && !bucket;

    if bucket || both {
        println!("{:<15} {:>6} {:>16}", "IP", "TOKENS", "LAST_NS");
        for entry in maps::buckets()?.iter() {
            let (key, b) = entry?;
            println!("{:<15} {:>6} {:>16}", maps::ip(key), b.tokens, b.last_ns);
        }
    }

    if blocklist || both {
        if both {
            println!();
        }
        maps::sweep()?;
        let now = maps::now_ns()?;
        println!("{:<18} {:<7} {}", "BLOCKED", "ORIGIN", "EXPIRES");
        for (cidr, b) in maps::blocked()? {
            let expires = match b.remaining_secs(now) {
                None => "never".to_string(),
                Some(s) => format!("in {}", duration::format(s)),
            };
            println!("{:<18} {:<7} {expires}", cidr.to_string(), b.origin_name());
        }
    }

    Ok(())
}
