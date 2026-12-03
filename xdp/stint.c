#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>

#define NS_PER_SEC 1000000000ULL
#define RATE 5ULL
#define CAPACITY 10ULL
#define FILL_NS (CAPACITY * NS_PER_SEC / RATE)

struct bucket {
    __u64 tokens;
    __u64 last_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct bucket);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} token_bucket SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u8);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} blocklist SEC(".maps");

SEC("xdp")
int stint(struct xdp_md *ctx) {

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);

    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 key = ip->saddr;

    if (bpf_map_lookup_elem(&blocklist, &key))
        return XDP_DROP;

    __u64 now = bpf_ktime_get_ns();

    struct bucket *b = bpf_map_lookup_elem(&token_bucket, &key);
    if (!b) {
        struct bucket init = {};
        init.tokens = CAPACITY;
        init.last_ns = now;
        bpf_map_update_elem(&token_bucket, &key, &init, BPF_NOEXIST);

        b = bpf_map_lookup_elem(&token_bucket, &key);
        if (!b)
            return XDP_PASS;
    }

    int pass = 0;
    __u64 tokens = b->tokens;
    __u64 last = b->last_ns;

    __u64 elapsed = now > last ? now - last : 0;
    if (elapsed >= FILL_NS) {
        tokens = CAPACITY;
        last = now;
    } else {
        __u64 add = elapsed * RATE / NS_PER_SEC;
        if (add > 0) {
            tokens += add;
            if (tokens > CAPACITY)
                tokens = CAPACITY;
            last += add * NS_PER_SEC / RATE;
        }
    }

    if (tokens > 0) {
        tokens--;
        pass = 1;
    }

    b->tokens = tokens;
    b->last_ns = last;

    return pass ? XDP_PASS : XDP_DROP;
}

char LICENSE[] SEC("license") = "MIT";
