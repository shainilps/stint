// SPDX-License-Identifier: GPL-2.0-or-later OR BSD-2-Clause
#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

#define NS_PER_SEC 1000000000ULL
#define DEFAULT_RATE 5ULL
#define DEFAULT_CAPACITY 10ULL

struct bucket {
    __u64 tokens;
    __u64 last_ns;
    __u64 pending_drops;
    __u64 last_report_ns;
};

struct lpm_key {
    __u32 prefixlen;
    __u32 addr;
};

struct block {
    __u64 expiry;
    __u32 prefixlen;
    __u32 origin;
};

struct config {
    __u64 rate;
    __u64 capacity;
    __u64 ipv6_pass;
};

enum {
    STAT_PASS,
    STAT_RATE_LIMITED,
    STAT_BLOCKED,
    STAT_IPV6,
    STAT_MAX,
};

enum {
    REASON_RATE_LIMITED = 1,
    REASON_BLOCKED = 2,
};

struct event {
    __u64 ts;
    __u32 ip;
    __u32 reason;
};

struct guard_event {
    __u64 ts;
    __u64 drops;
    __u32 ip;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, __u32);
    __type(value, struct bucket);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} token_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __type(key, struct lpm_key);
    __type(value, struct block);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocklist SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct config);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} guard_events SEC(".maps");

static __always_inline int count(__u32 stat, int action) {
    __u64 *v = bpf_map_lookup_elem(&stats, &stat);
    if (v)
        (*v)++;
    return action;
}

static __always_inline void emit(__u32 ip, __u32 reason) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return;

    e->ts = bpf_ktime_get_ns();
    e->ip = ip;
    e->reason = reason;

    bpf_ringbuf_submit(e, 0);
}

static __always_inline void report(struct bucket *b, __u32 ip, __u64 now) {
    __u64 since = now > b->last_report_ns ? now - b->last_report_ns : 0;

    if (since > 2 * NS_PER_SEC)
        b->pending_drops = 0;
    b->pending_drops++;

    if (since < NS_PER_SEC)
        return;

    struct guard_event *e = bpf_ringbuf_reserve(&guard_events, sizeof(*e), 0);
    if (!e)
        return;

    e->ts = bpf_ktime_get_boot_ns();
    e->drops = b->pending_drops;
    e->ip = ip;
    e->_pad = 0;
    bpf_ringbuf_submit(e, 0);

    b->pending_drops = 0;
    b->last_report_ns = now;
}

static __always_inline int is_blocked(__u32 ip) {
    struct lpm_key lk = { .prefixlen = 32, .addr = ip };
    __u64 now = bpf_ktime_get_boot_ns();

    for (int i = 0; i < 33; i++) {
        struct block *b = bpf_map_lookup_elem(&blocklist, &lk);
        if (!b)
            return 0;
        if (b->expiry == 0 || now < b->expiry)
            return 1;
        if (b->prefixlen == 0)
            return 0;
        lk.prefixlen = b->prefixlen - 1;
    }
    return 0;
}

SEC("xdp")
int stint(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u32 zero = 0;
    struct config *cfg = bpf_map_lookup_elem(&config, &zero);

    if (eth->h_proto == bpf_htons(ETH_P_IPV6)) {
        if (cfg && cfg->ipv6_pass)
            return XDP_PASS;
        return count(STAT_IPV6, XDP_DROP);
    }

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 key = ip->saddr;

    if (is_blocked(key)) {
        emit(key, REASON_BLOCKED);
        return count(STAT_BLOCKED, XDP_DROP);
    }

    __u64 rate = DEFAULT_RATE;
    __u64 cap = DEFAULT_CAPACITY;
    if (cfg) {
        if (cfg->rate)
            rate = cfg->rate;
        if (cfg->capacity)
            cap = cfg->capacity;
    }
    __u64 fill_ns = cap * NS_PER_SEC / rate;

    __u64 now = bpf_ktime_get_ns();

    struct bucket *b = bpf_map_lookup_elem(&token_bucket, &key);
    if (!b) {
        struct bucket init = {};
        init.tokens = cap;
        init.last_ns = now;
        bpf_map_update_elem(&token_bucket, &key, &init, BPF_NOEXIST);

        b = bpf_map_lookup_elem(&token_bucket, &key);
        if (!b)
            return count(STAT_PASS, XDP_PASS);
    }

    __u64 tokens = b->tokens;
    __u64 last = b->last_ns;

    __u64 elapsed = now > last ? now - last : 0;
    if (elapsed >= fill_ns) {
        tokens = cap;
        last = now;
    } else {
        __u64 add = elapsed * rate / NS_PER_SEC;
        if (add > 0) {
            tokens += add;
            last += add * NS_PER_SEC / rate;
        }
    }
    if (tokens > cap)
        tokens = cap;

    int pass = 0;
    if (tokens > 0) {
        tokens--;
        pass = 1;
    }

    b->tokens = tokens;
    b->last_ns = last;

    if (!pass) {
        emit(key, REASON_RATE_LIMITED);
        report(b, key, now);
    }

    return pass ? count(STAT_PASS, XDP_PASS) : count(STAT_RATE_LIMITED, XDP_DROP);
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
