use clap::{Parser, Subcommand};
use std::net::Ipv4Addr;

#[derive(Parser)]
#[command(name = "stint", about = "XDP rate limter")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    List,
    Block { ip: Ipv4Addr },
    Unblock { ip: Ipv4Addr },
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::List => println!("list!"),
        Cmd::Block { ip } => println!("block {ip}"),
        Cmd::Unblock { ip } => println!("un block {ip}"),
    }
}
