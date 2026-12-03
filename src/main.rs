mod loader;
mod maps;

use std::net::Ipv4Addr;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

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
    List {
        #[arg(long)]
        blocklist: bool,
        #[arg(long)]
        bucket: bool,
    },
    Block {
        ip: Ipv4Addr,
    },
    Unblock {
        ip: Ipv4Addr,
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
        Cmd::List { blocklist, bucket } => list(blocklist, bucket),
        Cmd::Block { ip } => {
            maps::add(&mut maps::blocklist()?, ip, 1u8)?;
            println!("blocked {ip}");
            Ok(())
        }
        Cmd::Unblock { ip } => {
            maps::delete(&mut maps::blocklist()?, ip)
                .with_context(|| format!("{ip} is not blocked"))?;
            println!("unblocked {ip}");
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
    println!("blocked IPs: {}", maps::blocklist()?.keys().count());
    Ok(())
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
        for key in maps::blocklist()?.keys() {
            println!("{}", maps::ip(key?));
        }
    }

    Ok(())
}
