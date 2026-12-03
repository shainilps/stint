# stint

A per-IP rate limiter and blocklist in XDP, with a small Rust CLI and an auto-ban daemon.

## install

Needs Rust, clang, libbpf headers (`libbpf-devel` on Fedora) and Linux 5.9+.

```bash
cargo build --release
```

## run

Everything needs root.

```
stint up [--dev lo] [--guard]     load and attach, optionally start guard too
stint up --mode native            auto (default) | native | generic
stint down
stint status
stint stats
stint watch                       every drop, live
stint list [--bucket|--blocklist]

stint block 10.0.0.0/8 --for 1h   leave out --for to block forever
stint unblock 10.0.0.0/8

stint config
stint config set --rate 20 --capacity 50
stint config set --ipv6 pass       drop (default) | pass

stint guard
stint guard up / down
stint guard set --threshold 100 --window 30s --bans 5m,1h,1d --forgive 7d
stint guard allow 192.168.0.0/16
stint guard disallow 192.168.0.0/16
```

## guard

- bans IPs with more than `threshold` drops within `window`
- repeat offenders get longer bans, an IP clean for `forgive` starts over
- never touches manual blocks or allowlisted IPs
- bans expire in the kernel, even if guard dies

## testing

```
sudo stint up --guard
./test/actors.py
```

## limits

- IPv4 only, IPv6 is dropped by default
