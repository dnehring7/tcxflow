// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file test_bpf_native.c
 * @brief The BPF program compiled as ordinary C, for what BPF_PROG_TEST_RUN cannot produce
 *
 * Packets beyond 64 KiB (BIG TCP, jumbograms), other CPUs changing a flow between a read and a compare-and-swap, and
 * connections with every kind of NAT. The helpers the program calls are implemented here. This checks the program's
 * logic, tests/test_bpf.c the program in the kernel.
 */

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "flow.h"
#include "test.h"

static __u64 cas(__u64 *ptr, __u64 old, __u64 val); // another CPU may store between the read and this
static __u32 cas_nat(__u32 *ptr, __u32 old, __u32 val) { return __sync_val_compare_and_swap(ptr, old, val); }
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the builtin
#define __sync_val_compare_and_swap(ptr, old, val) _Generic((ptr), __u32 *: cas_nat, __u64 *: cas)((ptr), (old), (val))
#include "../src/tcxflow.bpf.c" // NOLINT(bugprone-suspicious-include): the program under test
#undef __sync_val_compare_and_swap

static constexpr int MAP_SLOTS = 4;

static uint8_t packet[200000];
static struct sk_buff kctx;
static struct flow_stats counters;
static struct {
    struct flow_key key;
    struct flow_val val;
} slot[MAP_SLOTS];
static int n_slots;
static __u64 clock_now;
static const __u64 *race_ptr; // the timestamp another CPU changes ...
static __u64 race_val;        // ... to this value, once
static int race_insert;       // another CPU inserts the flow just before the program
static __u64 race_first;
static alignas(8) struct nf_conn conn; // the only connection the kernel tracks ...
static bool conn_known;                // ... if it does already
static bool race_lookup;               // another CPU handles the packet during the next lookup, which finds nothing
static int read_fails;                 // the last of this many reads of kernel memory fails, 0 = none
static struct {
    struct flow_key key;
    struct flow_nat val;
} echo[MAP_SLOTS]; // the map of the pings
static int n_echoes;
static int n_lookups;
static int n_released;

static __u64 cas(__u64 *ptr, __u64 old, __u64 val) {
    if (ptr == race_ptr) {
        *ptr = race_val;
        race_ptr = nullptr;
    }
    return __sync_val_compare_and_swap(ptr, old, val);
}

void *bpf_cast_to_kern_ctx([[maybe_unused]] void *obj) { return &kctx; }

long bpf_skb_load_bytes(const void *skb, __u32 offset, void *to, __u32 len) {
    const struct __sk_buff *s = skb;

    if (offset > s->len || len > s->len - offset) {
        return -1;
    }
    memcpy(to, packet + offset, len);
    return 0;
}

void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == &active) {
        return &flows0;
    }
    if (map == &stats) {
        return &counters;
    }
    if (map == &echoes) {
        for (int i = 0; i < n_echoes; i++) {
            if (!memcmp(&echo[i].key, key, sizeof(echo[i].key))) {
                return &echo[i].val;
            }
        }
        return nullptr;
    }
    for (int i = 0; i < n_slots; i++) {
        if (!memcmp(&slot[i].key, key, sizeof(slot[i].key))) {
            return &slot[i].val;
        }
    }
    return nullptr;
}

long bpf_map_update_elem(void *map, const void *key, const void *value, [[maybe_unused]] __u64 flags) {
    if (map == &echoes) {
        struct flow_nat *known = bpf_map_lookup_elem(map, key);

        if (!known && n_echoes < MAP_SLOTS) {
            memcpy(&echo[n_echoes].key, key, sizeof(echo[n_echoes].key));
            known = &echo[n_echoes++].val;
        }
        CHECK(known != nullptr);
        if (known) {
            memcpy(known, value, sizeof(*known));
        }
        return 0;
    }
    if (n_slots == MAP_SLOTS) {
        return -1;
    }
    memcpy(&slot[n_slots].key, key, sizeof(slot[n_slots].key));
    memcpy(&slot[n_slots].val, value, sizeof(slot[n_slots].val));
    if (race_insert) { // the other CPU won: its entry, with its clock reading, is in the map
        race_insert = 0;
        slot[n_slots].val.first_ns = slot[n_slots].val.last_ns = race_first;
        slot[n_slots].val.packets = slot[n_slots].val.bytes = 0;
        n_slots++;
        return -1;
    }
    n_slots++;
    return 0;
}

__u64 bpf_ktime_get_coarse_ns() { return clock_now; }

long bpf_probe_read_kernel(void *dst, __u32 size, const void *src) {
    if (read_fails) {
        read_fails--;
        if (!read_fails) {
            memset(dst, 0, size);
            return -1;
        }
    }
    memcpy(dst, src, size);
    return 0;
}

/* As the kernel: it finds a connection by either of its tuples, and says which one it was. */
struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *skb, struct bpf_sock_tuple *tuple, __u32 tuple_len,
                                  struct bpf_ct_opts *opts, __u32 opts_len) {
    const bool v4 = tuple_len == sizeof(tuple->ipv4);
    const size_t alen = v4 ? 4 : 16;
    const void *saddr = v4 ? (const void *)&tuple->ipv4.saddr : tuple->ipv6.saddr;
    const void *daddr = v4 ? (const void *)&tuple->ipv4.daddr : tuple->ipv6.daddr;
    const __be16 sport = v4 ? tuple->ipv4.sport : tuple->ipv6.sport;
    const __be16 dport = v4 ? tuple->ipv4.dport : tuple->ipv6.dport;

    n_lookups++;
    CHECK(v4 || tuple_len == sizeof(tuple->ipv6));
    CHECK_EQ(opts_len, 12);
    CHECK_EQ(opts->netns_id, BPF_F_CURRENT_NETNS);
    CHECK_EQ(opts->reserved[0] | opts->reserved[1], 0);
    CHECK(opts->l4proto == IPPROTO_TCP || opts->l4proto == IPPROTO_UDP);
    if (race_lookup) {
        int (*const other_cpu)(struct __sk_buff *) = tcxflow_ingress;

        race_lookup = false;
        CHECK_EQ(other_cpu(skb), TCX_NEXT);
        return nullptr;
    }
    for (int dir = 0; conn_known && dir < 2; dir++) {
        const struct nf_conntrack_tuple *t = &conn.tuplehash[dir].tuple;

        if (!memcmp(&t->src.u3, saddr, alen) && !memcmp(&t->dst.u3, daddr, alen) && t->src.u.all == sport &&
            t->dst.u.all == dport) {
            opts->dir = (__u8)dir;
            return &conn;
        }
    }
    return nullptr;
}

void bpf_ct_release(struct nf_conn *ct) {
    CHECK(ct == &conn);
    n_released++;
}

/* A fresh packet of len bytes: Ethernet header, protocol and GSO metadata. */
static struct __sk_buff reset(uint16_t proto, uint32_t len, uint32_t gso_segs, uint32_t gso_size) {
    memset(packet, 0, sizeof(packet));
    memset(&counters, 0, sizeof(counters));
    memset(slot, 0, sizeof(slot));
    n_slots = 0;
    clock_now = 1000;
    race_ptr = nullptr;
    race_insert = 0;
    kctx = (struct sk_buff){.head = packet, .data = packet, .network_header = 14};
    packet[12] = (uint8_t)(proto >> 8);
    packet[13] = (uint8_t)proto;
    return (struct __sk_buff){
        .len = len,
        .protocol = htons(proto),
        .gso_segs = gso_segs,
        .gso_size = gso_size,
        .ifindex = 1,
    };
}

static void put16(uint32_t off, uint32_t v) {
    packet[off] = (uint8_t)(v >> 8);
    packet[off + 1] = (uint8_t)v;
}

static void put32(uint32_t off, uint32_t v) {
    put16(off, v >> 16);
    put16(off + 2, v & 0xffff);
}

/* IPv6 header at 14 with payload length 0, and a Hop-by-Hop header with a Jumbo Payload option. */
static void ipv6_jumbo(uint8_t next, uint32_t jumbo_len) {
    packet[14] = 0x60;
    packet[20] = 0; // next header: hop-by-hop
    packet[54] = next;
    packet[55] = 0; // 8 bytes
    packet[56] = 0xc2;
    packet[57] = 4;
    put32(58, jumbo_len);
}

/* A TCP header without options at off, ACK set. */
static void tcp(uint32_t off) {
    put16(off, 40000);
    put16(off + 2, 443);
    packet[off + 12] = 5 << 4;
    packet[off + 13] = 0x10;
}

/* Linux removes the Jumbo Payload header of IPv6 BIG TCP before segmentation: every segment is 8 bytes shorter. */
static void test_ipv6_big_tcp_jumbo_header() {
    const uint32_t payload = 100000;
    const uint32_t len = 14 + 40 + 8 + 20 + payload;

    for (int derived = 0; derived < 2; derived++) {
        struct __sk_buff skb = reset(ETH_P_IPV6, len, derived ? 0 : 100, 1000);

        ipv6_jumbo(IPPROTO_TCP, 8 + 20 + payload);
        tcp(62);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
        CHECK_EQ(n_slots, 1);
        CHECK_EQ(counters.c[STAT_TRUNC], 0);
        CHECK_EQ(slot[0].val.packets, 100);
        CHECK_EQ(slot[0].val.bytes, payload + (100 * (40 + 20))); // no segment has the 8 bytes
        CHECK_EQ(ntohs(slot[0].key.dport), 443);
    }
}

/* BIG TCP without that header (newer kernels), and IPv4: the length comes from the packet. */
static void test_big_tcp_without_length() {
    const uint32_t payload = 100000;
    struct __sk_buff skb = reset(ETH_P_IPV6, 14 + 40 + 20 + payload, 0, 1000);

    packet[14] = 0x60;
    packet[20] = IPPROTO_TCP;
    tcp(54);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(slot[0].val.packets, 100);
    CHECK_EQ(slot[0].val.bytes, payload + (100 * 60));

    skb = reset(ETH_P_IP, 14 + 20 + 20 + payload, 0, 1000);
    packet[14] = 0x45;
    packet[23] = IPPROTO_TCP; // total length 0
    tcp(34);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(slot[0].val.packets, 100);
    CHECK_EQ(slot[0].val.bytes, payload + (100 * 40));
}

/* A jumbogram without GSO (RFC 2675) is one packet on the wire, Hop-by-Hop header included. */
static void test_ipv6_jumbogram() {
    const uint32_t payload = 70000;
    struct __sk_buff skb = reset(ETH_P_IPV6, 14 + 40 + 8 + 8 + payload, 0, 0);

    ipv6_jumbo(IPPROTO_UDP, 8 + 8 + payload);
    put16(62, 5353);
    put16(64, 53); // UDP length 0: a jumbogram
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(counters.c[STAT_TRUNC], 0);
    CHECK_EQ(slot[0].val.packets, 1);
    CHECK_EQ(slot[0].val.bytes, 40 + 8 + 8 + payload);
    CHECK_EQ(ntohs(slot[0].key.dport), 53);
}

/* Jumbo lengths up to 65535, or beyond the packet: malformed. */
static void test_ipv6_jumbo_invalid() {
    static const uint32_t lens[] = {65535, 8 + 8 + 70000 + 1};

    for (size_t i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        struct __sk_buff skb = reset(ETH_P_IPV6, 14 + 40 + 8 + 8 + 70000, 0, 0);

        ipv6_jumbo(IPPROTO_UDP, lens[i]);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        CHECK_EQ(n_slots, 0);
        CHECK_EQ(counters.c[STAT_TRUNC], 1);
    }
}

/* An IPv4 UDP packet at 14, payload 8. */
static struct __sk_buff udp4() {
    const struct __sk_buff skb = reset(ETH_P_IP, 14 + 20 + 8, 0, 0);

    packet[14] = 0x45;
    put16(16, 28);
    packet[23] = IPPROTO_UDP;
    put16(38, 8);
    return skb;
}

/* Another CPU stores a timestamp first: the program tries again, and the latest last_ns, earliest first_ns wins. */
static void test_timestamp_races() {
    struct __sk_buff skb = udp4();

    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT); // the flow, at 1000
    clock_now = 2000;
    race_ptr = &slot[0].val.last_ns;
    race_val = 1500; // stored by the other CPU after this program read 1000
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(slot[0].val.last_ns, 2000);
    clock_now = 2200;
    race_ptr = &slot[0].val.last_ns;
    race_val = 2500; // a later time than this packet's: it stays
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(slot[0].val.last_ns, 2500);
    CHECK_EQ(slot[0].val.packets, 3);

    skb = udp4(); // both CPUs insert the flow; the other one wins with a later clock reading
    clock_now = 2500;
    race_insert = 1;
    race_first = 3000;
    race_ptr = &slot[0].val.first_ns;
    race_val = 2800; // and a third CPU lowers it, but not to this packet's time
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(slot[0].val.first_ns, 2500);
    CHECK_EQ(slot[0].val.packets, 1);
}

/* nat_enabled is read-only, as in the kernel, where the exporter sets it before loading. */
static void set_nat(bool on) {
    const uintptr_t page = (uintptr_t)sysconf(_SC_PAGESIZE);
    const volatile uintptr_t addr = (uintptr_t)&nat_enabled; // compilers must not know what is written to

    // NOLINTBEGIN(performance-no-int-to-ptr): the cast away from const is the point
    CHECK_EQ(mprotect((void *)(addr & ~(page - 1)), page, PROT_READ | PROT_WRITE), 0);
    *(volatile bool *)addr = on;
    // NOLINTEND(performance-no-int-to-ptr)
    CHECK_EQ(nat_enabled, on);
}

/** One end of a connection: the last byte of its address, 10 for 192.0.2.10 or 2001:db8::10, and port. */
struct end {
    uint8_t host;
    uint16_t port;
};

static void put_end(int ipver, struct end e, __u8 *addr, __be16 *port) {
    static const uint8_t net4[4] = {192, 0, 2, 0};
    static const uint8_t net6[16] = {0x20, 0x01, 0x0d, 0xb8};

    memset(addr, 0, 16);
    memcpy(addr, ipver == 4 ? net4 : net6, ipver == 4 ? 4 : 16);
    addr[ipver == 4 ? 3 : 15] = e.host;
    *port = htons(e.port);
}

/* Put a packet from src to dst with l4 bytes behind the IP header at off; returns where those begin. */
static uint32_t put_packet(uint32_t off, int ipver, uint8_t proto, struct end src, struct end dst, uint32_t l4) {
    const uint32_t l3 = ipver == 4 ? 20 : 40;
    const uint32_t alen = ipver == 4 ? 4 : 16;
    const uint32_t addrs = off + l3 - (2 * alen); // both IP headers end with the addresses
    __u8 addr[16];
    __be16 port = 0;

    packet[off] = ipver == 4 ? 0x45 : 0x60;
    put16(off + (ipver == 4 ? 2 : 4), ipver == 4 ? l3 + l4 : l4);
    packet[off + (ipver == 4 ? 9 : 6)] = proto;
    off += l3;
    if (proto == IPPROTO_TCP) {
        tcp(off);
    } else {
        put16(off + 4, l4);
    }
    put_end(ipver, src, addr, &port);
    memcpy(packet + addrs, addr, alen);
    memcpy(packet + off, &port, 2);
    put_end(ipver, dst, addr, &port);
    memcpy(packet + addrs + alen, addr, alen);
    memcpy(packet + off + 2, &port, 2);
    return off;
}

/* A UDP or TCP packet from src to dst, without payload. */
static struct __sk_buff packet_between(int ipver, uint8_t proto, struct end src, struct end dst) {
    const uint32_t l4 = proto == IPPROTO_TCP ? 20 : 8;
    const uint32_t l3 = ipver == 4 ? 20 : 40;
    const struct __sk_buff skb = reset(ipver == 4 ? ETH_P_IP : ETH_P_IPV6, 14 + l3 + l4, 0, 0);

    (void)put_packet(14, ipver, proto, src, dst, l4);
    return skb;
}

static uint8_t icmp_proto(int ipver) { return ipver == 4 ? IPPROTO_ICMP : IPPROTO_ICMPV6; }

/* The header of an echo request or reply; the identifier is src's port. */
static void put_echo(int ipver, uint32_t off, struct end src, bool request) {
    static const uint8_t types[2][2] = {{0, 8}, {129, 128}};

    put32(off, 0);
    packet[off] = types[ipver == 6][request];
    put16(off + 4, src.port);
    put16(off + 6, 1); // sequence number
}

static struct __sk_buff echo_between(int ipver, struct end src, struct end dst, bool request) {
    const uint32_t l3 = ipver == 4 ? 20 : 40;
    const struct __sk_buff skb = reset(ipver == 4 ? ETH_P_IP : ETH_P_IPV6, 14 + l3 + 8, 0, 0);

    put_echo(ipver, put_packet(14, ipver, icmp_proto(ipver), src, dst, 8), src, request);
    return skb;
}

/* A "destination unreachable" from src to dst about a packet of qsrc to qdst, 8 bytes of whose header it has. */
static struct __sk_buff error_between(int ipver, struct end src, struct end dst, uint8_t proto, struct end qsrc,
                                      struct end qdst) {
    const uint32_t l3 = ipver == 4 ? 20 : 40;
    const struct __sk_buff skb = reset(ipver == 4 ? ETH_P_IP : ETH_P_IPV6, 14 + (2 * (l3 + 8)), 0, 0);
    uint32_t off = put_packet(14, ipver, icmp_proto(ipver), src, dst, 8 + l3 + 8);

    put32(off, 0);
    put32(off + 4, 0);
    packet[off] = ipver == 4 ? 3 : 1;
    off = put_packet(off + 8, ipver, proto, qsrc, qdst, 8);
    if (proto == icmp_proto(ipver)) {
        put_echo(ipver, off, qsrc, true);
    }
    return skb;
}

static void set_tuple(int ipver, int dir, struct end src, struct end dst) {
    struct nf_conntrack_tuple *t = &conn.tuplehash[dir].tuple;

    put_end(ipver, src, (__u8 *)&t->src.u3, &t->src.u.all);
    put_end(ipver, dst, (__u8 *)&t->dst.u3, &t->dst.u.all);
}

/* As the kernel before the egress program: the packet has the connection, and its direction in the low bits. */
static void set_nfct(int info) { kctx._nfct = (unsigned long)&conn | (unsigned long)info; }

/* The flow has been resolved to src and dst on the other side of NAT. */
static void check_nat(int ipver, enum flow_nat_state state, struct end src, struct end dst) {
    const struct flow_nat *nat = &slot[0].val.nat;
    __u8 addr[16];
    __be16 port = 0;

    CHECK_EQ(nat->state, state);
    put_end(ipver, src, addr, &port);
    CHECK(memcmp(nat->src, addr, 16) == 0);
    CHECK_EQ(nat->sport, port);
    put_end(ipver, dst, addr, &port);
    CHECK(memcmp(nat->dst, addr, 16) == 0);
    CHECK_EQ(nat->dport, port);
}

/*
 * A connection from a to b, which NAT makes one from a2 to b2: every kind of NAT, both directions, on the interface
 * before it and on the one behind it, IPv4 and IPv6, TCP and UDP.
 */
static void test_nat_both_sides() {
    static const struct end client = {10, 40000};
    static const struct end server = {20, 443};
    static const struct end gateway = {1, 61000};
    static const struct end forwarded = {1, 8443};
    static const struct {
        struct end a, b, a2, b2;
    } nats[] = {
        {client, server, gateway, server},    // SNAT, masquerading
        {client, forwarded, client, server},  // DNAT, a port forward
        {client, forwarded, gateway, server}, // both: hairpin NAT
        {client, server, client, server},     // none
    };
    static const struct {
        int ipver;
        uint8_t proto;
    } kinds[] = {{4, IPPROTO_UDP}, {4, IPPROTO_TCP}, {6, IPPROTO_UDP}, {6, IPPROTO_TCP}};

    set_nat(true);
    conn_known = true;
    for (size_t i = 0; i < sizeof(nats) / sizeof(nats[0]) * 4; i++) {
        const struct end a = nats[i / 4].a;
        const struct end b = nats[i / 4].b;
        const struct end a2 = nats[i / 4].a2;
        const struct end b2 = nats[i / 4].b2;
        const enum flow_nat_state state = i / 4 == 3 ? FLOW_NAT_NONE : FLOW_NAT_DONE;
        const int ipver = kinds[i % 4].ipver;
        const uint8_t proto = kinds[i % 4].proto;
        struct __sk_buff skb = packet_between(ipver, proto, a, b);

        set_tuple(ipver, 0, a, b);
        set_tuple(ipver, 1, b2, a2);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT); // the request comes in ...
        check_nat(ipver, state, a2, b2);
        skb = packet_between(ipver, proto, a2, b2);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT); // ... and goes out
        check_nat(ipver, state, a, b);
        skb = packet_between(ipver, proto, b2, a2);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT); // the reply comes in ...
        check_nat(ipver, state, b, a);
        skb = packet_between(ipver, proto, b, a);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT); // ... and goes out
        check_nat(ipver, state, b2, a2);
    }
    CHECK_EQ(n_lookups, 4 * 4 * 4);
    CHECK_EQ(n_released, n_lookups); // no reference left behind
    set_nat(false);
}

/* The first packet of an incoming connection comes before the kernel tracks it; untracked flows. */
static void test_nat_retry() {
    static const struct end client = {10, 40000};
    static const struct end forwarded = {1, 8443};
    static const struct end server = {20, 443};
    struct __sk_buff skb = packet_between(4, IPPROTO_TCP, client, forwarded);

    set_nat(true);
    n_lookups = 0;
    conn_known = false;
    set_tuple(4, 0, client, forwarded);
    set_tuple(4, 1, server, client);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
    conn_known = true;
    race_lookup = true;
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_lookups, 2); // the overlapping packet could not start a second lookup
    CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    check_nat(4, FLOW_NAT_DONE, client, server);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_lookups, 3); // known: not asked again
    CHECK_EQ(slot[0].val.packets, 5);

    skb = packet_between(4, IPPROTO_TCP, client, forwarded);
    n_lookups = 0;
    conn_known = false;
    for (int i = 0; i < 100; i++) {
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    }
    CHECK_EQ(n_lookups, NAT_TRY_PACKETS); // a flow without connection does not pay for every packet
    CHECK_EQ(slot[0].val.packets, 100);
    set_nat(false);
}

/* A tuple that could not be read whole is not a translation: the next packet asks again. */
static void test_nat_read_fails() {
    static const struct end client = {10, 40000};
    static const struct end gateway = {1, 61000};
    static const struct end server = {20, 443};
    struct __sk_buff skb;

    set_nat(true);
    conn_known = true;
    set_tuple(4, 0, client, server);
    set_tuple(4, 1, server, gateway);
    for (int nth = 1; nth <= 4; nth++) {
        skb = packet_between(4, IPPROTO_UDP, server, gateway);
        n_lookups = n_released = 0;
        read_fails = nth;
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        CHECK_EQ(read_fails, 0);
        CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
        CHECK_EQ(n_released, 1);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        check_nat(4, FLOW_NAT_DONE, server, client);
        CHECK_EQ(n_released, n_lookups);
    }
    for (int nth = 1; nth <= 2; nth++) {
        skb = echo_between(4, gateway, server, true);
        n_echoes = 0;
        set_nfct(IP_CT_NEW);
        read_fails = nth;
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
        CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
        CHECK_EQ(n_echoes, 0);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
        CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_DONE);
    }
    set_nat(false);
}

/* The CPU that lost the race to insert a flow looks it up if the winner found nothing. */
static void test_nat_insert_race() {
    static const struct end client = {10, 40000};
    static const struct end gateway = {1, 61000};
    static const struct end server = {20, 443};
    struct __sk_buff skb = packet_between(4, IPPROTO_UDP, server, gateway);

    set_nat(true);
    conn_known = true;
    set_tuple(4, 0, client, server);
    set_tuple(4, 1, server, gateway);
    race_insert = 1;
    race_first = clock_now;
    read_fails = 1; // the entry inserted is this packet's own, without a mapping
    n_lookups = 0;
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(n_lookups, 2);
    check_nat(4, FLOW_NAT_DONE, server, client);
    set_nat(false);
}

/* Pings of two internal hosts to one server, seen from the same address: a flow each and way, with the host's own. */
static void test_nat_ping_out() {
    static const struct end server = {20, 0};

    set_nat(true);
    n_lookups = 0;
    for (int ipver = 4; ipver <= 6; ipver += 2) {
        n_echoes = 0;
        for (uint8_t host = 10; host <= 11; host++) {
            const struct end client = {host, 7}; // both use the identifier 7, one gets another in NAT
            const struct end gateway = {1, host};
            const struct end reply = {20, host};
            struct __sk_buff skb = echo_between(ipver, gateway, server, true);

            set_tuple(ipver, 0, client, server);
            set_tuple(ipver, 1, reply, gateway);
            set_nfct(IP_CT_NEW);
            CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
            check_nat(ipver, FLOW_NAT_DONE, (struct end){host, 0}, server);
            CHECK_EQ(n_echoes, host - 9);
        }
        for (uint8_t host = 10; host <= 11; host++) {
            const struct end reply = {20, host};
            struct __sk_buff skb = echo_between(ipver, reply, (struct end){1, 0}, false);
            const __u32 first = slot[0].key.conn;

            CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
            check_nat(ipver, FLOW_NAT_DONE, server, (struct end){host, 0});
            put16(14 + (ipver == 4 ? 20 : 40) + 4, 1000U + host); // nobody asked
            CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
            CHECK_EQ(n_slots, 2); // another identifier: another flow
            CHECK(slot[0].key.conn != slot[1].key.conn && slot[0].key.conn != first);
            CHECK_EQ(slot[1].val.nat.state, FLOW_NAT_UNKNOWN);
        }
        // A request with the same identifier and addresses the other way is not a reply.
        struct __sk_buff skb = echo_between(ipver, (struct end){20, 10}, (struct end){1, 0}, true);

        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
    }
    CHECK_EQ(n_lookups, 0); // the kernel would refuse ICMP
    set_nat(false);
}

/* A ping from outside, forwarded to an internal host: known once the first reply has gone out. */
static void test_nat_ping_in() {
    static const struct end client = {20, 9};
    static const struct end forwarded = {1, 9};
    static const struct end server = {10, 9};

    set_nat(true);
    for (int ipver = 4; ipver <= 6; ipver += 2) {
        for (int nat = 1; nat >= 0; nat--) {
            const struct end inside = nat ? server : forwarded;
            const enum flow_nat_state state = nat ? FLOW_NAT_DONE : FLOW_NAT_NONE;
            struct __sk_buff skb = echo_between(ipver, client, forwarded, true);

            if (nat) { // then the router answers itself: that replaces what was known
                n_echoes = 0;
                CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
                CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
            }
            set_tuple(ipver, 0, client, forwarded);
            set_tuple(ipver, 1, inside, client);
            skb = echo_between(ipver, forwarded, client, false);
            CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
            CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN); // conntrack is told to leave it alone
            set_nfct(IP_CT_ESTABLISHED_REPLY);
            CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
            check_nat(ipver, state, (struct end){inside.host, 0}, (struct end){client.host, 0});
            skb = echo_between(ipver, client, forwarded, true);
            CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
            check_nat(ipver, state, (struct end){client.host, 0}, (struct end){inside.host, 0});
            CHECK_EQ(n_echoes, 1);
        }
    }
    set_nat(false);
}

/*
 * Errors about packets of a connection, from its other end or from a router on the way: they belong to the internal
 * host of that connection, and their sender stays who it is.
 */
static void test_nat_icmp_errors() {
    static const struct end client = {10, 40000};
    static const struct end gateway = {1, 61000};
    static const struct end server = {20, 443};
    static const struct end router = {99, 0};
    static const struct end inside = {10, 0};
    static const struct end outside = {1, 0};
    static const uint8_t protos[] = {IPPROTO_UDP, IPPROTO_TCP};

    set_nat(true);
    conn_known = true;
    n_lookups = n_released = 0;
    for (unsigned i = 0; i < 4; i++) {
        const int ipver = i & 1U ? 6 : 4;
        const uint8_t proto = protos[i / 2];
        struct __sk_buff skb = error_between(ipver, router, outside, proto, gateway, server);
        __u32 conn1 = 0;

        set_tuple(ipver, 0, client, server);
        set_tuple(ipver, 1, server, gateway);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT); // about a packet the client has sent
        check_nat(ipver, FLOW_NAT_DONE, router, inside);
        conn1 = slot[0].key.conn;
        skb = error_between(ipver, router, outside, proto, (struct end){1, 61001}, server);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        CHECK(slot[0].key.conn != conn1); // another connection
        CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);

        skb = error_between(ipver, outside, server, proto, server, gateway);
        set_nfct(IP_CT_RELATED);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT); // the client does not want the server's packet
        check_nat(ipver, FLOW_NAT_DONE, inside, (struct end){server.host, 0});

        // Without NAT, from a router behind this one: it is not the connection's address.
        set_tuple(ipver, 0, client, server);
        set_tuple(ipver, 1, server, client);
        skb = error_between(ipver, router, server, proto, server, client);
        set_nfct(IP_CT_RELATED);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
        check_nat(ipver, FLOW_NAT_NONE, router, (struct end){server.host, 0});
        skb = error_between(ipver, router, client, proto, client, server);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        check_nat(ipver, FLOW_NAT_NONE, router, inside);

        // Forwarded: the translated end is the source of the packet the error is about.
        set_tuple(ipver, 0, server, gateway);
        set_tuple(ipver, 1, client, server);
        skb = error_between(ipver, router, outside, proto, gateway, server);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        check_nat(ipver, FLOW_NAT_DONE, router, inside);
    }
    for (int ipver = 4; ipver <= 6; ipver += 2) { // about a ping
        struct __sk_buff skb = echo_between(ipver, (struct end){1, 5}, server, true);

        n_echoes = 0;
        set_tuple(ipver, 0, (struct end){10, 5}, (struct end){server.host, 0});
        set_tuple(ipver, 1, (struct end){server.host, 5}, outside);
        set_nfct(IP_CT_NEW);
        CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
        skb = error_between(ipver, router, outside, icmp_proto(ipver), (struct end){1, 5}, server);
        CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
        check_nat(ipver, FLOW_NAT_DONE, router, inside);
    }
    CHECK_EQ(n_released, n_lookups - 4); // the unknown connection has no reference
    set_nat(false);
}

/* Messages without a connection, and quotes that say nothing about it: counted, and nothing looked up. */
static void test_nat_icmp_without_connection() {
    static const struct end a = {10, 40000};
    static const struct end b = {20, 443};
    static const struct end r = {99, 0};

    set_nat(true);
    n_lookups = n_echoes = 0;
    for (int ipver = 4; ipver <= 6; ipver += 2) {
        const uint32_t l3 = ipver == 4 ? 20 : 40;
        const uint32_t quote = 14 + l3 + 8;

        for (int i = 0; i < 6; i++) {
            struct __sk_buff skb = error_between(ipver, r, a, IPPROTO_UDP, a, b);

            switch (i) {
                case 0: // redirect; neighbor solicitation
                    packet[14 + l3] = ipver == 4 ? 5 : 135;
                    break;
                case 1: // 7 bytes of the quoted transport header, the 8th is padding of the frame
                    put16(ipver == 4 ? 16 : 18, (ipver == 4 ? l3 : 0) + 8 + l3 + 7);
                    break;
                case 2: // the quote ends inside its IP header, though the frame goes on
                    put16(ipver == 4 ? 16 : 18, (ipver == 4 ? l3 : 0) + 8 + l3 - 1);
                    break;
                case 3: // a later fragment has no ports; an IPv6 one has a header chain
                    if (ipver == 4) {
                        put16(quote + 6, 100);
                    } else {
                        packet[quote + 6] = 44;
                    }
                    break;
                case 4: // GRE
                    packet[quote + (ipver == 4 ? 9 : 6)] = 47;
                    break;
                default: // an echo cut off before its identifier
                    skb = echo_between(ipver, a, b, true);
                    skb.len -= 4;
                    put16(ipver == 4 ? 16 : 18, (ipver == 4 ? l3 : 0) + 4);
                    break;
            }
            CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
            CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
            CHECK_EQ(counters.c[STAT_TRUNC], 0);
            CHECK_EQ(n_slots, 2);
            CHECK_EQ(slot[0].key.conn, 0);
            CHECK_EQ(slot[0].val.nat.state, FLOW_NAT_UNKNOWN);
        }
    }
    CHECK_EQ(n_lookups + n_echoes, 0);
    set_nat(false);
}

/* No lookup for later fragments, nor with nat off, when all pings of two addresses stay one flow. */
static void test_nat_not_looked_up() {
    static const struct end a = {10, 40000};
    static const struct end b = {20, 443};
    struct __sk_buff skb = packet_between(4, IPPROTO_UDP, a, b);

    n_lookups = n_echoes = 0;
    conn_known = true;
    set_tuple(4, 0, a, b);
    set_tuple(4, 1, b, a);
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    skb = echo_between(4, a, b, true);
    set_nfct(IP_CT_NEW);
    CHECK_EQ(tcxflow_egress(&skb), TCX_NEXT);
    CHECK_EQ(slot[0].key.conn, 0);
    CHECK_EQ(n_echoes, 0);
    set_nat(true);
    skb = packet_between(4, IPPROTO_UDP, a, b);
    put16(20, 100); // a later fragment: no ports
    CHECK_EQ(tcxflow_ingress(&skb), TCX_NEXT);
    CHECK_EQ(n_slots, 1);
    CHECK_EQ(slot[0].key.sport, 0);
    CHECK_EQ(n_lookups, 0);
    set_nat(false);
}

int main() {
    RUN_TEST(test_ipv6_big_tcp_jumbo_header);
    RUN_TEST(test_big_tcp_without_length);
    RUN_TEST(test_ipv6_jumbogram);
    RUN_TEST(test_ipv6_jumbo_invalid);
    RUN_TEST(test_timestamp_races);
    RUN_TEST(test_nat_both_sides);
    RUN_TEST(test_nat_retry);
    RUN_TEST(test_nat_insert_race);
    RUN_TEST(test_nat_read_fails);
    RUN_TEST(test_nat_ping_out);
    RUN_TEST(test_nat_ping_in);
    RUN_TEST(test_nat_icmp_errors);
    RUN_TEST(test_nat_icmp_without_connection);
    RUN_TEST(test_nat_not_looked_up);
    return test_summary();
}
