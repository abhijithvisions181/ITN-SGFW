// ITN SecureGate OS — Optional XDP/eBPF High-Speed Packet Drop & Flow Pre-Filter
// Compile on Debian target with: clang -O2 -g -target bpf -c xdp_fastpath.c -o xdp_fastpath.o
// Attach to WAN NIC: ip link set dev eth0 xdpgeneric obj xdp_fastpath.o sec xdp
// Developed by INTERTECHNEEDS

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

// BPF map populated by securegate-configd for emergency /24 or /32 hardware-rate drops
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);   // IPv4 source address (network byte order)
    __type(value, __u64); // Dropped packet counter
} sg_blocklist_v4 SEC(".maps");

SEC("xdp")
int securegate_xdp_ingress(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != __constant_htons(ETH_P_IP))
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    __u32 src_ip = ip->saddr;
    __u64 *drop_count = bpf_map_lookup_elem(&sg_blocklist_v4, &src_ip);
    if (drop_count) {
        __sync_fetch_and_add(drop_count, 1);
        return XDP_DROP;
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
