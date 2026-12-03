mod cidr;
mod loader;
mod maps;

use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

use cidr::Cidr;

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
    },
    Down,
    Status,
    Stats,
    Watch,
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
    Block {
        cidr: Cidr,
    },
    Unblock {
        cidr: Cidr,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    Set {
        #[arg(long)]
        rate: Option<u64>,
        #[arg(long)]
        capacity: Option<u64>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Up { dev } => {
            loader::up(&dev)?;
            println!("stint up on {dev}");
            Ok(())
        }
        Cmd::Down => {
            loader::down()?;
            println!("stint down");
            Ok(())
        }
        Cmd::Status => status(),
        Cmd::Stats => stats(),
        Cmd::Watch => watch(),
        Cmd::Config { action: None } => show_config(),
        Cmd::Config {
            action: Some(ConfigCmd::Set { rate, capacity }),
        } => set(rate, capacity),
        Cmd::List { blocklist, bucket } => list(blocklist, bucket),
        Cmd::Block { cidr } => {
            maps::block(cidr)?;
            println!("blocked {cidr}");
            Ok(())
        }
        Cmd::Unblock { cidr } => {
            maps::unblock(cidr)?;
            println!("unblocked {cidr}");
            Ok(())
        }
    }
}

fn status() -> Result<()> {
    if !loader::is_up() {
        println!("stint: down");
        return Ok(());
    }

    println!("stint: up");
    println!("tracked IPs: {}", maps::buckets()?.keys().count());
    println!("blocked:     {}", maps::blocked()?.len());
    Ok(())
}

fn stats() -> Result<()> {
    let pass = maps::stat(maps::STAT_PASS)?;
    let rate_limited = maps::stat(maps::STAT_RATE_LIMITED)?;
    let blocked = maps::stat(maps::STAT_BLOCKED)?;
    let total = pass + rate_limited + blocked;

    println!("{:<14} {:>12}", "passed", pass);
    println!("{:<14} {:>12}", "rate-limited", rate_limited);
    println!("{:<14} {:>12}", "blocked", blocked);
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
    println!("rate:     {} tokens/sec", c.rate);
    println!("capacity: {} tokens", c.capacity);
    Ok(())
}

fn set(rate: Option<u64>, capacity: Option<u64>) -> Result<()> {
    if rate.is_none() && capacity.is_none() {
        bail!("nothing to set, use --rate and/or --capacity");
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
        println!("BLOCKED");
        for cidr in maps::blocked()? {
            println!("{cidr}");
        }
    }

    Ok(())
}
