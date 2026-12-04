# benchmark

Benchmarks stint's XDP program on a veth pair in its own network namespace. It sets everything up, runs, and tears it all down again.

Needs root, a release build (`cargo build --release`) and `bpftool`.

## run

```
sudo ./benchmark/bench.py          all levels
sudo ./benchmark/bench.py 2        one level
sudo ./benchmark/bench.py 1 3      several
sudo ./benchmark/bench.py 2-3      a range
```

Save a run as `results/bench<levels>.<run>.log`:

```
sudo ./benchmark/bench.py 1-2 | tee benchmark/results/bench1-2.1.log
```

## levels

```
1   live traffic     Python UDP senders, ns/pkt from bpf_stats, per path
2   micro            BPF_PROG_TEST_RUN on a crafted packet: paths, blocklist size, overlap loop
3   throughput       pktgen flood, max packets/sec on one core
```

Level 3 needs the `pktgen` kernel module (`kernel-modules-internal` on Fedora, matching `uname -r`). Without it, level 3 is skipped.

## options

```
--seconds 5          level 1: seconds per path
--senders 4          levels 1, 3: source IPs (1-10)
--repeat 1000000     level 2: runs per round
--count 5000000      level 3: packets per path
--timeout 60         level 3: stop pktgen after this many seconds
```

## files

```
bench.py     the benchmark
net.sh       veth + netns: up / down / status
start.sh     net.sh up + attach stint to bench0
stop.sh      detach stint + net.sh down
results/     logs and SUMMARY.md
```

The network is `bench0` (10.200.0.1, host) and `bench1` (10.200.0.2 + 10.200.0.101.., netns `stint-bench`).
