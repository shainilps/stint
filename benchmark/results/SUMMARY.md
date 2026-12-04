# stint benchmark results

Date: 2026-12-04
Kernel: 7.2.15-200.fc44.x86_64, 8 CPUs
Setup: veth pair (`bench0` host, `bench1` in netns `stint-bench`), XDP in **native** mode on `bench0`
Command: `sudo ./benchmark/bench.py 1-2`, run 3 times (`bench1-2.1.log`, `bench1-2.2.log`, `bench1-2.3.log`)
Level 3 (pktgen throughput) not run: the `pktgen` module is not installed.

All numbers below are the median of the 3 runs.

## Level 1: live traffic + bpf_stats

4 Python UDP senders, 5 s per path, `ns/pkt = run_time_ns / run_cnt`.

| path         | ns/pkt (runs)          | median | seen / sent |
|--------------|------------------------|-------:|------------:|
| passed       | 115.0 / 79.5 / 118.3   | 115.0  | 5–10%       |
| rate-limited | 115.9 / 115.3 / 121.7  | 115.9  | ~71%        |
| blocked      | 101.0 / 100.6 / 98.0   | 100.6  | ~76%        |

Every phase was 100% on the expected path.

## Level 2: micro (BPF_PROG_TEST_RUN)

Same crafted packet, 1,000,000 runs x 5 rounds per case, no network involved.

| case                       | ns/pkt |
|----------------------------|-------:|
| pass                       | 60     |
| rate-limited               | 63     |
| blocked                    | 37     |
| blocked, +1,000 entries    | 41     |
| blocked, +10,000 entries   | 41     |
| blocked, +50,000 entries   | 41     |
| pass, 1 expired overlap    | 72     |
| pass, 2 expired overlaps   | 83     |
| pass, 4 expired overlaps   | 117    |
| pass, 8 expired overlaps   | 223    |
| pass, 16 expired overlaps  | 721    |
| pass, 32 expired overlaps  | 2606   |

All cases returned the expected verdict. Run-to-run spread was about 3%.

## Findings

1. **Blocked is the cheapest path.** It exits at `is_blocked` before the token bucket (37 ns micro, ~100 ns live). Pass and rate-limited cost about the same (60–63 ns micro, ~115 ns live).

2. **Blocklist size barely matters.** 37 ns with 1 entry, 41 ns with 1k, still 41 ns with 50k. An LPM trie lookup walks at most 32 levels (one per address bit), so cost depends on prefix depth, not entry count. The 37 → 41 step is the trie outgrowing the CPU cache.

3. **The overlap loop in `is_blocked` costs about K², not K.** Each loop step is a full trie lookup from the root, and K nested entries make the trie K levels deep, so K steps visit about K²/2 nodes. Extra cost per added overlap grows from +12 ns (K=1) to +118 ns (K=32).
   - Real use: the guard never creates overlaps (it checks `active_block` before banning), so K is 0–2 and the cost is 60–83 ns.
   - Worst case: 32 stacked expired entries make every packet from that IP about 43x slower (2.6 µs). Only an admin can build that. A "no overlapping entries" insert rule would rule it out and let `is_blocked` be a single lookup.

4. **Live cost is about 2x the micro cost** (blocked: ~100 vs 37 ns). The difference is bpf_stats overhead (two clock reads per packet), cache misses on real packet buffers, and per-IP bucket entries. Micro numbers show the program's own cost, live numbers are closer to a real system.

## Caveats

- **Level 1 `passed` row is unreliable.** Only 5–10% of sent packets reached XDP: passed packets go up the host stack (UDP lookup + ICMP port unreachable), the veth receive queue fills, and packets are dropped before XDP runs. Fewer samples plus cache churn from the stack make it noisy (79.5–118 ns). Trust the drop rows.
- **Level 1 packet rates are limited by the Python senders**, not stint. They say nothing about max throughput.
- **bpf_stats adds overhead** to every live number. Use them for comparisons, not as absolute cost.
- **Rate-limited and blocked call `emit()` on every packet.** Nothing reads the events ring during the benchmark, so it fills and `bpf_ringbuf_reserve` fails cheaply. With `stint watch` running, those paths may cost more.

## Not done yet

- Level 3 (max packets/sec with pktgen). Needs `kernel-modules-internal` matching the running kernel.
- Comparison against a "no overlaps" design with a single lookup in `is_blocked`.
