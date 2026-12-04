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

## benchmark

Native XDP on veth, kernel 7.2, median of 3 runs ([full results](benchmark/results/SUMMARY.md)):

- 37–63 ns per packet in the program, ~100–115 ns on live traffic
- blocked is the cheapest path (37 ns), it exits before the token bucket
- blocklist size doesn't matter: 50k entries cost the same as 1k (41 ns)
- overlapping expired blocks cost ~K² lookups: 0–2 in practice (60–83 ns), 32 stacked is 2.6 µs
- max packets/sec not measured yet

## limits

- IPv4 only, IPv6 is dropped by default

## license

Dual-licensed under [GPL-2.0-or-later](LICENSE-GPL) or [BSD-2-Clause](LICENSE-BSD), your choice.
