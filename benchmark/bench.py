#!/usr/bin/env python3
import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SELF = str(Path(__file__).resolve())
STINT = os.environ.get("STINT", str(HERE.parent / "target" / "release" / "stint"))
NS = "stint-bench"
HOST_DEV = "bench0"
NS_DEV = "bench1"
TARGET = "10.200.0.1"
ATTACH_FILE = Path("/run/stint/attach")
STATS_SYSCTL = Path("/proc/sys/kernel/bpf_stats_enabled")
BLOCKLIST = "/sys/fs/bpf/stint_maps/blocklist"
PKTGEN = "/proc/net/pktgen"
MAX_SENDERS = 10
XDP_DROP = 1
XDP_PASS = 2
HIGH = "10000000"
PATHS = ("passed", "rate-limited", "blocked")


def run(*cmd):
    p = subprocess.run(cmd, text=True, capture_output=True)
    if p.returncode != 0:
        sys.exit(f"command failed: {' '.join(cmd)}\n{p.stdout}{p.stderr}")
    return p.stdout


def stint(*args):
    return run(STINT, *args)


def reset(mode, rate=HIGH):
    stint("down")
    stint("up", "--dev", HOST_DEV, "--mode", mode)
    stint("config", "set", "--rate", rate, "--capacity", rate)


def counters():
    c = {}
    for line in stint("stats").splitlines():
        name, _, value = line.rpartition(" ")
        c[name.strip()] = int(value)
    return c


def table(headers, rows):
    widths = [max(len(c) for c in col) for col in zip(headers, *rows)]

    def line(cells):
        return "  " + "  ".join(
            c.ljust(w) if i == 0 else c.rjust(w) for i, (c, w) in enumerate(zip(cells, widths))
        )

    print()
    print(line(headers))
    for r in rows:
        print(line(r))
    print()


def prog_stats():
    data = json.loads(run("bpftool", "prog", "show", "name", "stint", "--json"))
    progs = [p for p in (data if isinstance(data, list) else [data]) if p.get("type") == "xdp"]
    return sum(p.get("run_cnt", 0) for p in progs), sum(p.get("run_time_ns", 0) for p in progs)


def send(src, seconds):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((src, 0))
    payload = b"x" * 18
    addr = (TARGET, 9)
    sent = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        for _ in range(1000):
            try:
                sock.sendto(payload, addr)
                sent += 1
            except OSError:
                pass
    print(sent)


def flood(path, srcs, seconds):
    c0, (r0, t0) = counters(), prog_stats()
    procs = [
        subprocess.Popen(
            ["ip", "netns", "exec", NS, sys.executable, "-I", SELF, "send", src, str(seconds)],
            stdout=subprocess.PIPE,
            text=True,
        )
        for src in srcs
    ]
    sent = sum(int(p.communicate()[0] or 0) for p in procs)
    time.sleep(0.2)
    c1, (r1, t1) = counters(), prog_stats()
    runs, run_ns, hit = r1 - r0, t1 - t0, c1[path] - c0[path]
    return [
        path,
        f"{sent:,}",
        f"{runs:,}",
        f"{run_ns / runs:.1f}" if runs else "-",
        f"{100 * hit / runs:.1f}%" if runs else "-",
    ]


def level1(mode, srcs, seconds):
    print(f"\n== level 1: live traffic + bpf_stats, {len(srcs)} senders, {seconds:g}s per path")
    STATS_SYSCTL.write_text("1")
    try:
        reset(mode)
        print("  passed")
        flood("passed", srcs, 1)
        rows = [flood("passed", srcs, seconds)]

        print("  rate-limited")
        stint("config", "set", "--rate", "1", "--capacity", "1")
        rows.append(flood("rate-limited", srcs, seconds))

        print("  blocked")
        for src in srcs:
            stint("block", src)
        rows.append(flood("blocked", srcs, seconds))
    finally:
        STATS_SYSCTL.write_text("0")

    table(["path", "sent", "seen", "ns/pkt", "on path"], rows)
    print("  sent    = packets the Python senders handed to the kernel")
    print("  seen    = times the XDP program ran (bpf_stats run_cnt)")
    print("  ns/pkt  = average time inside the XDP program, real packets")
    print("  on path = share of seen packets that took the expected path")


def packet(src):
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 46, 0, 0, 64, socket.IPPROTO_UDP, 0,
        socket.inet_aton(src), socket.inet_aton(TARGET),
    )
    udp = struct.pack("!HHHH", 12345, 9, 26, 0)
    eth = bytes.fromhex("020000000001" "020000000002" "0800")
    return eth + ip + udp + b"x" * 18


def entry(cidr, expiry):
    net = ipaddress.ip_network(cidr, strict=False)
    key = struct.pack("<I", net.prefixlen) + net.network_address.packed
    value = struct.pack("<QII", expiry, net.prefixlen, 0)
    return f"map update pinned {BLOCKLIST} key hex {key.hex(' ')} value hex {value.hex(' ')}"


def load(entries):
    if not entries:
        return
    with tempfile.NamedTemporaryFile("w", suffix=".bpftool") as f:
        f.write("\n".join(entries) + "\n")
        f.flush()
        run("bpftool", "batch", "file", f.name)


def prog_run(src, repeat, rounds=5):
    samples, ret = [], None
    with tempfile.NamedTemporaryFile(suffix=".pkt") as f:
        f.write(packet(src))
        f.flush()
        for _ in range(rounds):
            out = run("bpftool", "prog", "run", "name", "stint", "data_in", f.name, "repeat", str(repeat))
            m = re.search(r"Return value: (\d+), duration[^:]*: (\d+)ns", out)
            if not m:
                sys.exit(f"can't parse bpftool output:\n{out}")
            ret = int(m.group(1))
            samples.append(int(m.group(2)))
    return statistics.median(samples), min(samples), max(samples), ret


def level2(mode, repeat):
    print(f"\n== level 2: micro, BPF_PROG_TEST_RUN, {repeat:,} runs x 5 rounds per case")
    src = "10.99.0.1"
    cases = [
        ("pass", XDP_PASS, HIGH, []),
        ("rate-limited", XDP_DROP, "1", []),
        ("blocked", XDP_DROP, HIGH, [entry(f"{src}/32", 0)]),
    ]
    for n in (1_000, 10_000, 50_000):
        filler = [entry(f"{ipaddress.IPv4Address('172.16.0.0') + i}/32", 0) for i in range(n)]
        cases.append((f"blocked, +{n:,} other entries", XDP_DROP, HIGH, filler + [entry(f"{src}/32", 0)]))
    for k in (1, 2, 4, 8, 16, 32):
        chain = [entry(f"{src}/{32 - i}", 1) for i in range(k)]
        cases.append((f"pass, {k} expired overlaps", XDP_PASS, HIGH, chain))

    rows = []
    for label, expect, rate, entries in cases:
        print(f"  {label}")
        reset(mode, rate)
        load(entries)
        med, lo, hi, ret = prog_run(src, repeat)
        rows.append([label, f"{med:.0f}", f"{lo}-{hi}", "ok" if ret == expect else f"WRONG (ret {ret})"])

    table(["case", "ns/pkt", "range", "path"], rows)
    print("  ns/pkt = median of 5 rounds, same crafted packet every run, no network involved")
    print("  range  = fastest and slowest round")
    print("  path   = ok if the program returned what that case expects (PASS or DROP)")
    print("  +N other entries:   blocklist size, does the LPM lookup slow down as it grows?")
    print("  K expired overlaps: K expired entries stacked over the IP, is_blocked does K+1 lookups")


def ns_sh(cmd, timeout=None):
    return subprocess.run(
        ["ip", "netns", "exec", NS, "sh", "-c", cmd], text=True, capture_output=True, timeout=timeout
    )


def pg_write(file, value):
    p = ns_sh(f"echo '{value}' > {PKTGEN}/{file}")
    if p.returncode != 0:
        sys.exit(f"pktgen rejected '{value}' for {file}: {p.stderr.strip()}")


def pktgen_phase(path, timeout):
    c0 = counters()
    timed_out = False
    try:
        ns_sh(f"echo start > {PKTGEN}/pgctrl", timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        ns_sh(f"echo stop > {PKTGEN}/pgctrl")
    time.sleep(0.2)
    c1 = counters()

    result = ns_sh(f"cat {PKTGEN}/{NS_DEV}").stdout
    usec = int(m.group(1)) if (m := re.search(r"OK: (\d+)\(", result)) else 0
    sent = int(m.group(1)) if (m := re.search(r"usec, (\d+) \(", result)) else 0
    tx_pps = int(m.group(1)) if (m := re.search(r"(\d+)pps", result)) else 0
    seen = sum(c1[p] - c0[p] for p in PATHS)
    hit = c1[path] - c0[path]

    return [
        path + (" (timed out)" if timed_out else ""),
        f"{sent:,}",
        f"{tx_pps:,}",
        f"{seen / (usec / 1e6):,.0f}" if usec else "-",
        f"{100 * max(sent - seen, 0) / sent:.1f}%" if sent else "-",
        f"{100 * hit / seen:.1f}%" if seen else "-",
    ]


def level3(mode, srcs, count, timeout):
    print(f"\n== level 3: throughput, pktgen, {count:,} packets per path")
    if subprocess.run(["modinfo", "-n", "pktgen"], capture_output=True).returncode != 0:
        print("  skipped: the pktgen kernel module isn't available on this system")
        print(f"  on Fedora it ships in: kernel-modules-internal-{os.uname().release}")
        return

    loaded_here = not Path("/sys/module/pktgen").exists()
    if loaded_here:
        run("modprobe", "pktgen")
    thread = f"kpktgend_{os.cpu_count() - 1}"
    try:
        reset(mode)
        mac = Path(f"/sys/class/net/{HOST_DEV}/address").read_text().strip()
        pg_write(thread, "rem_device_all")
        pg_write(thread, f"add_device {NS_DEV}")
        for cmd in (
            f"count {count}",
            "clone_skb 0",
            "burst 1",
            "pkt_size 60",
            "delay 0",
            f"dst {TARGET}",
            f"dst_mac {mac}",
            f"src_min {srcs[0]}",
            f"src_max {srcs[-1]}",
            "flag IPSRC_RND",
            "udp_dst_min 9",
            "udp_dst_max 9",
        ):
            pg_write(NS_DEV, cmd)

        print("  passed")
        rows = [pktgen_phase("passed", timeout)]

        print("  rate-limited")
        stint("config", "set", "--rate", "1", "--capacity", "1")
        rows.append(pktgen_phase("rate-limited", timeout))

        print("  blocked")
        for src in srcs:
            stint("block", src)
        rows.append(pktgen_phase("blocked", timeout))
    finally:
        ns_sh(f"echo stop > {PKTGEN}/pgctrl")
        ns_sh(f"echo rem_device_all > {PKTGEN}/{thread}")
        if loaded_here:
            subprocess.run(["modprobe", "-r", "pktgen"], capture_output=True)

    table(["path", "sent", "gen pkts/s", "xdp pkts/s", "lost", "on path"], rows)
    print("  gen pkts/s = how fast pktgen generated packets")
    print("  xdp pkts/s = how fast the XDP program handled them")
    print("  lost       = sent but never reached XDP; near 0% means XDP kept up with the generator")
    print(f"  pktgen and XDP share CPU {os.cpu_count() - 1}, so this is what one core can do for both")


def parse_levels(tokens):
    levels = set()
    for part in ",".join(tokens).split(","):
        if not part:
            continue
        lo, _, hi = part.partition("-")
        levels.update(range(int(lo), int(hi or lo) + 1))
    if not levels or not levels <= {1, 2, 3}:
        raise ValueError
    return sorted(levels)


def main():
    if sys.argv[1:2] == ["send"]:
        send(sys.argv[2], float(sys.argv[3]))
        return

    ap = argparse.ArgumentParser(
        description="Benchmark stint's XDP program on a veth pair",
        epilog="examples:\n"
        "  sudo ./benchmark/bench.py          all levels\n"
        "  sudo ./benchmark/bench.py 2        micro only\n"
        "  sudo ./benchmark/bench.py 1 3      levels 1 and 3\n"
        "  sudo ./benchmark/bench.py 2-3      levels 2 to 3",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "levels",
        nargs="*",
        default=["1-3"],
        help="1 = live traffic, 2 = micro (test run), 3 = throughput (pktgen); e.g. 2, 1 3, 1,3, 2-3",
    )
    ap.add_argument("--seconds", type=float, default=5, help="Level 1: seconds of traffic per path")
    ap.add_argument("--senders", type=int, default=4, help=f"Levels 1 and 3: source IPs (1-{MAX_SENDERS})")
    ap.add_argument("--repeat", type=int, default=1_000_000, help="Level 2: program runs per round")
    ap.add_argument("--count", type=int, default=5_000_000, help="Level 3: packets per path")
    ap.add_argument("--timeout", type=float, default=60, help="Level 3: stop pktgen after this many seconds per path")
    args = ap.parse_args()

    try:
        levels = parse_levels(args.levels)
    except ValueError:
        ap.error("levels must be 1, 2 or 3, e.g. 2, 1 3, 1,3 or 2-3")
    if os.geteuid() != 0:
        sys.exit("run as root: sudo ./benchmark/bench.py")
    if not 1 <= args.senders <= MAX_SENDERS:
        sys.exit(f"--senders must be between 1 and {MAX_SENDERS}")
    if not os.access(STINT, os.X_OK):
        sys.exit(f"{STINT} not found, run 'cargo build --release' first")
    if not shutil.which("bpftool"):
        sys.exit("bpftool not found")

    srcs = [f"10.200.0.{101 + i}" for i in range(args.senders)]

    if ATTACH_FILE.exists() and ATTACH_FILE.read_text().split()[0] == HOST_DEV:
        print(f"found a leftover benchmark setup on {HOST_DEV}, removing it")
        run(str(HERE / "stop.sh"))
    elif Path(f"/run/netns/{NS}").exists():
        print(f"found a leftover {NS} namespace, removing it")
        run(str(HERE / "net.sh"), "down")

    print("setting up veth pair and attaching stint")
    run(str(HERE / "start.sh"))
    old_stats = STATS_SYSCTL.read_text().strip()
    try:
        STATS_SYSCTL.write_text("0")
        mode = ATTACH_FILE.read_text().split()[1]
        print(f"stint on {HOST_DEV} ({mode} mode), kernel {os.uname().release}, levels {levels}")
        for level in levels:
            if level == 1:
                level1(mode, srcs, args.seconds)
            elif level == 2:
                level2(mode, args.repeat)
            else:
                level3(mode, srcs, args.count, args.timeout)
    except KeyboardInterrupt:
        print("\ninterrupted, cleaning up")
    finally:
        STATS_SYSCTL.write_text(old_stats)
        print("tearing down")
        run(str(HERE / "stop.sh"))


if __name__ == "__main__":
    main()
