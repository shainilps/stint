#!/usr/bin/env python3
import argparse
import random
import socket
import sys
import threading
import time

SINK = ("127.0.0.1", 9999)
SLICE = 0.01

PROFILES = [
    ("good", 50),
    ("bursty", 30),
    ("flood", 20),
]

stop = threading.Event()
lock = threading.Lock()


def log(msg):
    with lock:
        print(time.strftime("%H:%M:%S"), msg, flush=True)


def random_ip():
    while True:
        ip = f"127.{random.randint(1, 254)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
        if ip != "127.0.0.1":
            return ip


def rate_for(profile, base):
    if profile == "good":
        return base
    if profile == "bursty":
        return 60 if random.random() < 0.15 else base
    return base


class Actor(threading.Thread):
    def __init__(self, ip, profile, lifetime):
        super().__init__(daemon=True)
        self.ip = ip
        self.profile = profile
        self.lifetime = lifetime
        self.sent = 0
        if profile == "good":
            self.base = random.uniform(1, 3)
        elif profile == "bursty":
            self.base = random.uniform(2, 4)
        else:
            self.base = random.uniform(200, 2000)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((ip, 0))

    def run(self):
        end = time.monotonic() + self.lifetime
        payload = b"x" * 32
        while not stop.is_set() and time.monotonic() < end:
            pps = rate_for(self.profile, self.base)
            credit = 0.0
            second_end = time.monotonic() + 1.0
            while time.monotonic() < second_end and not stop.is_set():
                slice_end = time.monotonic() + SLICE
                credit += pps * SLICE
                n = int(credit)
                credit -= n
                for _ in range(n):
                    try:
                        self.sock.sendto(payload, SINK)
                        self.sent += 1
                    except OSError:
                        pass
                delay = slice_end - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
        self.sock.close()


def pick_profile():
    names = [p for p, _ in PROFILES]
    weights = [w for _, w in PROFILES]
    return random.choices(names, weights)[0]


def main():
    ap = argparse.ArgumentParser(description="random local actors hammering lo for stint testing")
    ap.add_argument("--actors", type=int, default=8, help="how many actors run at once")
    ap.add_argument("--min-life", type=int, default=20, help="shortest actor lifetime in seconds")
    ap.add_argument("--max-life", type=int, default=60, help="longest actor lifetime in seconds")
    ap.add_argument("--repeat", type=float, default=0.3, help="chance a new flooder reuses an old flooder ip")
    ap.add_argument("--seed", type=int, help="random seed for reproducible runs")
    args = ap.parse_args()

    if args.seed is not None:
        random.seed(args.seed)

    sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sink.bind(SINK)

    actors = []
    flooders = []

    def spawn():
        profile = pick_profile()
        if profile == "flood" and flooders and random.random() < args.repeat:
            ip = random.choice(flooders)
            tag = " (repeat offender)"
        else:
            ip = random_ip()
            tag = ""
        if profile == "flood" and ip not in flooders:
            flooders.append(ip)
        life = random.randint(args.min_life, args.max_life)
        a = Actor(ip, profile, life)
        a.start()
        actors.append(a)
        log(f"+ {ip:<16} {profile:<7} ~{a.base:7.1f} pps  for {life}s{tag}")

    log(f"sink {SINK[0]}:{SINK[1]}, {args.actors} actors, ctrl+c to stop")
    for _ in range(args.actors):
        spawn()

    try:
        while True:
            time.sleep(0.5)
            for a in list(actors):
                if not a.is_alive():
                    actors.remove(a)
                    log(f"- {a.ip:<16} {a.profile:<7} left, sent {a.sent}")
                    spawn()
    except KeyboardInterrupt:
        stop.set()
        log("stopping")
        for a in actors:
            a.join(timeout=2)
        sink.close()
        sys.exit(0)


if __name__ == "__main__":
    main()
