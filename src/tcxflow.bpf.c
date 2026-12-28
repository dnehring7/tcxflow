// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file tcxflow.bpf.c
 * @brief BPF program: flow metering on tcx ingress and egress
 *
 * Every IPv4/IPv6 packet on an attached interface is added to one of two flow maps, the one active[0] points to. Once
 * per second the exporter points active[0] at the other map and drains the idle one: a few batch calls, on entries no
 * program touches any more, as the kernel waits for every running one before an update of an array of maps returns.
 * Packets are never modified or dropped: every path returns TCX_NEXT, so other tcx programs still run.
 */

#include <linux/types.h>

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h> // IWYU pragma: keep (include-cleaner does not count the IPPROTO_* uses)
#include <linux/in6.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/netfilter/nf_conntrack_common.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "flow.h"

static constexpr __u16 IP_MF = 0x2000;         ///< more fragments flag of iphdr.frag_off
static constexpr __u16 IP_OFFSET = 0x1fff;     ///< fragment offset bits of iphdr.frag_off
static constexpr __u8 ECN_MASK = 0x03;         ///< ECN bits of the TOS / traffic class byte
static constexpr int VLAN_MAX = 2;             ///< VLAN tags in the packet parsed at most (QinQ)
static constexpr __u16 VLAN_VID_MASK = 0x0fff; ///< VLAN ID bits of a tag control information field
static constexpr int IPV6_EXT_MAX = 6;         ///< IPv6 extension headers parsed: each once, destination options twice
static constexpr __u32 BIG_LEN = 65535;        ///< longest packet a length field can describe
static constexpr int CAS_TRIES = 8;            ///< compare-and-swap attempts on a timestamp before giving up
static constexpr __u32 NAT_TRY_PACKETS = 8;    ///< look for the connection of a flow in its first packets only
static constexpr __u8 NEXTHDR_HOP = 0;         ///< IPv6 hop-by-hop options header
static constexpr __u8 NEXTHDR_ROUTING = 43;    ///< IPv6 routing header
static constexpr __u8 NEXTHDR_FRAG = 44;       ///< IPv6 fragment header
static constexpr __u8 NEXTHDR_AUTH = 51;       ///< IPv6 authentication header
static constexpr __u8 NEXTHDR_DEST = 60;       ///< IPv6 destination options header
static constexpr __u8 PROTO_ICMPV6 = 58;       ///< IPPROTO_ICMPV6
static constexpr __u32 ICMP_LEN = 8;           ///< ICMP header: with an echo's identifier, or before a quoted packet
static constexpr __u64 NFCT_INFOMASK = 7;      ///< bits of sk_buff._nfct with the enum ip_conntrack_info

static_assert(sizeof(struct flow_key) == 56, "flow_key layout");
static_assert(sizeof(struct flow_val) == 80, "flow_val layout");

/// @cond BPF_MAPS
// libbpf rejects static maps and programs: they keep external linkage, as the license does.
// NOLINTBEGIN(misc-use-internal-linkage,cppcoreguidelines-avoid-non-const-global-variables)
struct flow_map { // preallocated (the default): the packet path never allocates memory
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 131072); // set by the exporter (max-flows)
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} flows0 SEC(".maps"), flows1 SEC(".maps");

struct flow_map_template { // of the maps in active
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); // not compared: small, as libbpf creates one during loading
    __type(key, struct flow_key);
    __type(value, struct flow_val);
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
    __uint(max_entries, 1);
    __type(key, __u32);
    __array(values, struct flow_map_template);
} active SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct flow_stats);
} stats SEC(".maps");

// Where the echoes coming in go to, learned from those going out: the kernel's lookup refuses ICMP. Only with nat.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384); // 500 new pings per second: conntrack forgets one after 30 seconds
    __type(key, struct flow_key);
    __type(value, struct flow_nat);
} echoes SEC(".maps");

const volatile bool nat_enabled = false; // set before loading: the verifier removes the code behind it if false
// NOLINTEND(misc-use-internal-linkage,cppcoreguidelines-avoid-non-const-global-variables)

// The kernel's structs, only the fields read here: CO-RE takes their offsets from the running kernel's BTF.
struct [[clang::preserve_access_index]] sk_buff {
    unsigned char *head;
    unsigned char *data;
    unsigned long _nfct;
    __u16 network_header;
};

union [[clang::preserve_access_index]] nf_inet_addr {
    __u32 all[4];
};
union [[clang::preserve_access_index]] nf_conntrack_man_proto {
    __be16 all;
};
struct [[clang::preserve_access_index]] nf_conntrack_man {
    union nf_inet_addr u3;
    union nf_conntrack_man_proto u;
};
struct [[clang::preserve_access_index]] nf_conntrack_tuple {
    struct nf_conntrack_man src;
    struct {
        union nf_inet_addr u3;
        union {
            __be16 all;
        } u;
    } dst;
};
struct [[clang::preserve_access_index]] nf_conntrack_tuple_hash {
    struct nf_conntrack_tuple tuple;
};
struct [[clang::preserve_access_index]] nf_conn {
    struct nf_conntrack_tuple_hash tuplehash[2];
};

struct bpf_ct_opts { // the 12-byte form without zones: Linux 6.6 knows no other, newer kernels still take it
    __s32 netns_id;
    __s32 error;
    __u8 l4proto;
    __u8 dir;
    __u8 reserved[2];
};

extern void *bpf_cast_to_kern_ctx(void *obj) __ksym; // costs nothing: the verifier makes it a register copy
// Weak: they are in the nf_conntrack module, and tcxflow has to load without it.
extern struct nf_conn *bpf_skb_ct_lookup(struct __sk_buff *skb, struct bpf_sock_tuple *tuple, __u32 tuple_len,
                                         struct bpf_ct_opts *opts, __u32 opts_len) __ksym __weak;
extern void bpf_ct_release(struct nf_conn *ct) __ksym __weak;
/// @endcond

/* Add to two counters: per CPU, so without atomic operations. */
static __always_inline void count(__u32 idx, __u64 n, __u32 idx2, __u64 n2) {
    __u32 zero = 0;
    struct flow_stats *st = bpf_map_lookup_elem(&stats, &zero);

    if (st && idx < STAT_MAX && idx2 < STAT_MAX) {
        st->c[idx] += n;
        st->c[idx2] += n2;
    }
}

static __always_inline void count_one(__u32 idx) { count(idx, 1, idx, 0); }

/* Move a timestamp forward (later) or backward to now. If another CPU stores first, try again from its value. */
static __always_inline void cas_time(__u64 *t, __u64 now, bool later) {
    __u64 seen = *t;

#pragma unroll
    for (int i = 0; i < CAS_TRIES && (later ? seen < now : now < seen); i++) {
        const __u64 prev = __sync_val_compare_and_swap(t, seen, now);

        if (prev == seen) {
            break;
        }
        seen = prev;
    }
}

static __always_inline bool ipv6_ext(__u8 nh) {
    return nh == NEXTHDR_HOP || nh == NEXTHDR_ROUTING || nh == NEXTHDR_DEST || nh == NEXTHDR_FRAG || nh == NEXTHDR_AUTH;
}

/**
 * Load sizeof(*dst) bytes at offset @p off from skb->data. Not direct packet access: some drivers (mlx4, gve) leave
 * headers in paged data, and a copy needs no bounds proofs for the verifier.
 */
#define LOAD(off, dst) bpf_skb_load_bytes(skb, (off), (dst), sizeof(*(dst)))

/*
 * Fill in the other side of NAT from the connection of a TCP or UDP packet and return its state. An ingress packet, not
 * translated yet, is one of the connection's two tuples; an egress packet, translated, is the other one reversed. Not
 * inlined: called in several places, for the first packets of a flow only.
 */
static __noinline enum flow_nat_state find_nat(struct __sk_buff *skb, const struct flow_key *key,
                                               struct flow_nat *nat) {
    const bool out = key->dir == FLOW_DIR_OUT;
    const __u8 *src = out ? key->dst : key->src;
    const __u8 *dst = out ? key->src : key->dst;
    const __be16 sport = out ? key->dport : key->sport;
    const __be16 dport = out ? key->sport : key->dport;
    struct bpf_ct_opts opts = {.netns_id = BPF_F_CURRENT_NETNS, .l4proto = key->proto};
    struct bpf_sock_tuple tuple = {};
    const struct nf_conntrack_tuple *other = nullptr;
    struct nf_conn *ct = nullptr;
    __u32 len = sizeof(tuple.ipv6);
    bool failed = false;

    if (!bpf_ksym_exists(bpf_skb_ct_lookup) || !bpf_ksym_exists(bpf_ct_release)) {
        return FLOW_NAT_UNKNOWN;
    }
    if (key->ipver == 4) {
        len = sizeof(tuple.ipv4);
        __builtin_memcpy(&tuple.ipv4.saddr, src, 4);
        __builtin_memcpy(&tuple.ipv4.daddr, dst, 4);
        tuple.ipv4.sport = sport;
        tuple.ipv4.dport = dport;
    } else {
        __builtin_memcpy(tuple.ipv6.saddr, src, 16);
        __builtin_memcpy(tuple.ipv6.daddr, dst, 16);
        tuple.ipv6.sport = sport;
        tuple.ipv6.dport = dport;
    }
    ct = bpf_skb_ct_lookup(skb, &tuple, len, &opts, sizeof(opts));
    if (!ct) {
        return FLOW_NAT_UNKNOWN;
    }
    other = opts.dir ? &ct->tuplehash[0].tuple : &ct->tuplehash[1].tuple; // CO-RE needs constant array indexes
    failed = bpf_probe_read_kernel(out ? nat->src : nat->dst, 16, &other->src.u3) ||
             bpf_probe_read_kernel(out ? nat->dst : nat->src, 16, &other->dst.u3) ||
             bpf_probe_read_kernel(out ? &nat->sport : &nat->dport, 2, &other->src.u.all) ||
             bpf_probe_read_kernel(out ? &nat->dport : &nat->sport, 2, &other->dst.u.all);
    bpf_ct_release(ct);
    if (failed) {
        return FLOW_NAT_UNKNOWN;
    }
    return nat->sport != key->sport || nat->dport != key->dport || __builtin_memcmp(nat->src, key->src, 16) != 0 ||
                   __builtin_memcmp(nat->dst, key->dst, 16) != 0
               ? FLOW_NAT_DONE
               : FLOW_NAT_NONE;
}

/* 1: echo request, 0: echo reply, -1: another ICMP message. */
static __always_inline int echo_kind(bool v4, __u8 type) {
    if (type == (v4 ? 8 : 128)) {
        return 1;
    }
    return type == (v4 ? 0 : 129) ? 0 : -1;
}

/*
 * The connection of an ICMP message, as the addresses and ports of its packets coming in; returns 0 if there is none.
 * An echo has its own (identifier and kind in place of the ports), an error that of the packet it quotes, which went
 * the other way. conn->conn is for the flow key: after NAT, the pings of all internal hosts differ only in it.
 */
static __noinline int icmp_conn(struct __sk_buff *skb, const struct flow_key *key, __u32 off, __u32 end,
                                struct flow_key *conn) {
    const bool v4 = key->ipver == 4;
    const __u8 type = (__u8)(bpf_ntohs(key->dport) >> 8);
    const bool error = v4 ? type == 3 || type == 11 || type == 12 : type >= 1 && type <= 4;
    const bool turn = error != (key->dir == FLOW_DIR_OUT);
    __u8 *src = turn ? conn->dst : conn->src;
    __u8 *dst = turn ? conn->src : conn->dst;
    __be16 l4[4]; // of an echo, or of the packet quoted, always with at least 8 bytes
    __u32 word = 0;
    int kind = 0;

    __builtin_memset(conn, 0, sizeof(*conn));
    conn->ipver = key->ipver;
    conn->proto = key->proto;
    if (error) {
        off += ICMP_LEN;
        if (v4) {
            struct iphdr ip;

            if (off + sizeof(ip) > end || LOAD(off, &ip) || ip.ihl < 5 || (ip.frag_off & bpf_htons(IP_OFFSET))) {
                return 0;
            }
            conn->proto = ip.protocol;
            __builtin_memcpy(src, &ip.saddr, 4);
            __builtin_memcpy(dst, &ip.daddr, 4);
            off += ip.ihl * 4U;
        } else {
            struct ipv6hdr ip6;

            if (off + sizeof(ip6) > end || LOAD(off, &ip6)) {
                return 0;
            }
            conn->proto = ip6.nexthdr;
            __builtin_memcpy(src, &ip6.saddr, 16);
            __builtin_memcpy(dst, &ip6.daddr, 16);
            off += sizeof(ip6);
        }
    } else {
        __builtin_memcpy(src, key->src, 16);
        __builtin_memcpy(dst, key->dst, 16);
    }
    if (off + sizeof(l4) > end || LOAD(off, &l4)) {
        return 0;
    }
    if (conn->proto == IPPROTO_TCP || conn->proto == IPPROTO_UDP) {
        conn->sport = l4[turn ? 1 : 0];
        conn->dport = l4[turn ? 0 : 1];
    } else {
        kind = conn->proto == key->proto ? echo_kind(v4, (__u8)(bpf_ntohs(l4[0]) >> 8)) : -1;
        if (kind < 0) {
            return 0;
        }
        conn->sport = l4[2];
        conn->dport = (__be16)(turn ? !kind : kind);
    }
    conn->conn = ((__u32)conn->sport << 16) | conn->dport;
#pragma unroll
    for (int i = 0; i < 16; i += 4) {
        __builtin_memcpy(&word, conn->src + i, 4);
        conn->conn ^= word;
        __builtin_memcpy(&word, conn->dst + i, 4);
        conn->conn ^= word;
    }
    return 1;
}

/*
 * As find_nat() for an ICMP message of connection conn: going out, the packet still has the kernel's connection; coming
 * in, it is looked up. A router that sends an error keeps its address unless the connection's is translated.
 */
static __noinline enum flow_nat_state find_icmp_nat(struct __sk_buff *skb, const struct flow_key *key,
                                                    const struct flow_key *conn, struct flow_nat *nat) {
    const bool out = key->dir == FLOW_DIR_OUT;
    const bool echo = conn->proto == key->proto;
    struct flow_nat in = {}; // the other side of NAT for the connection's packets coming in
    bool src = false;
    bool dst = false;

    if (!bpf_ksym_exists(bpf_skb_ct_lookup) || !bpf_ksym_exists(bpf_ct_release)) {
        return FLOW_NAT_UNKNOWN; // without conntrack, sk_buff has no _nfct
    }
    if (out) {
        const struct sk_buff *kskb = bpf_cast_to_kern_ctx(skb);
        const __u64 nfct = kskb->_nfct;
        // NOLINTNEXTLINE(performance-no-int-to-ptr): the kernel keeps both in one word
        const struct nf_conn *ct = (const struct nf_conn *)(nfct & ~NFCT_INFOMASK);
        const struct nf_conntrack_tuple *own = nullptr;

        if (!ct) {
            return FLOW_NAT_UNKNOWN;
        }
        own = (nfct & NFCT_INFOMASK) >= IP_CT_IS_REPLY ? &ct->tuplehash[1].tuple : &ct->tuplehash[0].tuple;
        if (bpf_probe_read_kernel(in.src, 16, &own->dst.u3) || bpf_probe_read_kernel(in.dst, 16, &own->src.u3)) {
            return FLOW_NAT_UNKNOWN;
        }
        if (echo) {
            (void)bpf_map_update_elem(&echoes, conn, &in, BPF_ANY);
        }
    } else if (echo) {
        const struct flow_nat *known = bpf_map_lookup_elem(&echoes, conn);

        if (!known) {
            return FLOW_NAT_UNKNOWN;
        }
        in = *known;
    } else if (find_nat(skb, conn, &in) == FLOW_NAT_UNKNOWN) {
        return FLOW_NAT_UNKNOWN;
    }
    src = __builtin_memcmp(in.src, conn->src, 16) != 0;
    dst = __builtin_memcmp(in.dst, conn->dst, 16) != 0;
    if (out) {
        __builtin_memcpy(nat->src, dst ? in.dst : key->src, 16);
        __builtin_memcpy(nat->dst, src ? in.src : key->dst, 16);
    } else {
        __builtin_memcpy(nat->src, src ? in.src : key->src, 16);
        __builtin_memcpy(nat->dst, dst ? in.dst : key->dst, 16);
    }
    return src || dst ? FLOW_NAT_DONE : FLOW_NAT_NONE;
}

static __always_inline int account(struct __sk_buff *skb, enum flow_dir dir) {
    const struct sk_buff *kskb = bpf_cast_to_kern_ctx(skb);
    struct flow_key key = {};
    struct flow_key conn; // of an ICMP message, if icmp is set
    struct flow_val *val = nullptr;
    __be16 proto = (__be16)skb->protocol; // the upper 16 bits are always 0
    __u32 off = 0;
    __u32 l4off = 0;
    __u32 hdrs = 0;
    __u32 transient = 0;
    __u32 tcpfl = 0;
    __u32 need = 0;
    __u32 zero = 0;
    __u64 headroom = 0;
    __u64 l3len = 0;
    __u64 end = 0;
    __u64 pkts = 0;
    __u64 bytes = 0;
    __u64 now = 0;
    __u8 l4proto = 0;
    __u8 ecn = 0;
    int has_l4 = 1; // not bool: that costs 7% more instructions here, 2-3 ns per packet
    int first_frag = 0;
    int icmp = 0;
    void *flows = nullptr;

    // Offsets count from skb->data, as skb->len: the link layer header, or the IP header (WireGuard, tun, PPP).
    headroom = (__u64)kskb->data - (__u64)kskb->head;
    barrier_var(headroom); // not narrowed: the verifier allows the difference of two pointers only in 64 bits
    off = (__u32)(kskb->network_header - headroom);

    key.vlan = (__u16)(skb->vlan_tci & VLAN_VID_MASK); // the outer tag: stripped on ingress, not inserted yet on egress
    // Tags left in the packet (QinQ, stacked VLAN devices) come after it. Parsed from the Ethernet header: the network
    // header points to the first tag on ingress, past the tags on egress.
    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD)) {
        off = ETH_HLEN;
#pragma unroll
        for (int i = 0; i < VLAN_MAX; i++) {
            __be16 tag[2]; // TCI, then the ethertype it encapsulates

            if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD)) {
                break;
            }
            if (LOAD(off, &tag)) {
                goto trunc;
            }
            if (!key.vlan) {
                key.vlan = bpf_ntohs(tag[0]) & VLAN_VID_MASK;
            } else if (!key.vlan_inner) {
                key.vlan_inner = bpf_ntohs(tag[0]) & VLAN_VID_MASK;
            }
            proto = tag[1];
            off += sizeof(tag);
        }
    }

    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;

        if (LOAD(off, &ip) || ip.version != 4 || ip.ihl < 5) {
            goto trunc;
        }
        key.ipver = 4;
        __builtin_memcpy(key.src, &ip.saddr, 4);
        __builtin_memcpy(key.dst, &ip.daddr, 4);
        key.tos = ip.tos & (__u8)~ECN_MASK; // ECN marks change within a flow
        ecn = ip.tos & ECN_MASK;
        l4proto = ip.protocol;
        l3len = bpf_ntohs(ip.tot_len);
        hdrs = ip.ihl * 4;
        l4off = off + hdrs;
        // Only a BIG TCP super-packet (GSO, over 64 KiB) has no length.
        if (!l3len && skb->gso_size && skb->len - off > BIG_LEN) {
            l3len = skb->len - off;
        } else if (l3len < hdrs || l3len > skb->len - off) {
            goto trunc;
        }
        if (ip.frag_off & bpf_htons(IP_OFFSET)) {
            has_l4 = 0; // only the first fragment has the ports: later ones form their own flow
        } else if (ip.frag_off & bpf_htons(IP_MF)) {
            first_frag = 1;
        }
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip6;
        __u8 tclass = 0;
        __u8 nh = 0;

        if (LOAD(off, &ip6) || ip6.version != 6) {
            goto trunc;
        }
        key.ipver = 6;
        __builtin_memcpy(key.src, &ip6.saddr, 16);
        __builtin_memcpy(key.dst, &ip6.daddr, 16);
        tclass = (__u8)(((unsigned)ip6.priority << 4) | ((unsigned)ip6.flow_lbl[0] >> 4));
        key.tos = tclass & (__u8)~ECN_MASK;
        ecn = tclass & ECN_MASK;
        l3len = bpf_ntohs(ip6.payload_len) + sizeof(ip6);
        l4off = off + sizeof(ip6);
        nh = ip6.nexthdr;
        // No length: an empty payload, a jumbogram (RFC 2675) or a BIG TCP super-packet. The last two have it in a
        // Jumbo Payload option, except BIG TCP of newer kernels.
        if (!ip6.payload_len) {
            __u8 jh[8]; // a Hop-by-Hop header with just that option: next, length 0, type, 4, length

            if (nh == NEXTHDR_HOP && !LOAD(l4off, &jh) && jh[1] == 0 && jh[2] == IPV6_TLV_JUMBO && jh[3] == 4) {
                l3len = sizeof(ip6) + (((__u32)jh[4] << 24) | ((__u32)jh[5] << 16) | ((__u32)jh[6] << 8) | jh[7]);
                if (l3len <= sizeof(ip6) + BIG_LEN) { // a jumbo length must exceed 65535
                    goto trunc;
                }
                if (skb->gso_size && jh[0] == IPPROTO_TCP) {
                    transient = 8; // BIG TCP: Linux removes this header before segmentation
                }
            } else if (skb->gso_size && skb->len - off > BIG_LEN) {
                l3len = skb->len - off;
            }
        }
        if (l3len > skb->len - off) {
            goto trunc;
        }
#pragma unroll
        for (int i = 0; i < IPV6_EXT_MAX; i++) {
            __u8 eh[8];

            if (!ipv6_ext(nh)) {
                break;
            }
            if (l4off + sizeof(eh) > off + l3len || LOAD(l4off, &eh)) {
                goto trunc;
            }
            if (nh == NEXTHDR_FRAG) {
                l4off += 8;
                if ((((unsigned)eh[2] << 8) | eh[3]) & 0xfff8) {
                    has_l4 = 0; // not the first fragment
                    nh = eh[0];
                    break;
                }
            } else if (nh == NEXTHDR_AUTH) {
                if (!eh[1]) { // shorter than its SPI and sequence number (RFC 4302)
                    goto trunc;
                }
                l4off += (eh[1] + 2U) * 4U;
            } else {
                l4off += (eh[1] + 1U) * 8U;
            }
            nh = eh[0];
            if (l4off > off + l3len) {
                goto trunc;
            }
        }
        if (has_l4 && ipv6_ext(nh)) {
            has_l4 = 0; // a longer chain is valid (RFC 8200): counted with the header where parsing stopped
        }
        l4proto = nh;
        hdrs = l4off - off;
    } else {
        count_one(STAT_NONIP);
        return TCX_NEXT;
    }
    key.proto = l4proto;
    end = off + l3len;

    // The transport header must fit into the IP length: what follows is padding. Only an IPv4 first fragment may end
    // inside it, and counts without ports, like the later ones; that of IPv6 has the whole header chain (RFC 8200).
    if (has_l4) {
        if (l4proto == IPPROTO_TCP) {
            need = 20;
        } else if (l4proto == IPPROTO_SCTP || l4proto == IPPROTO_DCCP) {
            need = 12;
        } else if (l4proto == IPPROTO_UDP || l4proto == IPPROTO_UDPLITE) {
            need = 8;
        } else if (l4proto == IPPROTO_ICMP || l4proto == PROTO_ICMPV6) {
            need = 4; // type, code, checksum
        }
        if (l4off + need > end) {
            if (!first_frag) {
                goto trunc;
            }
            has_l4 = 0;
            need = 0;
        }
    }
    if (has_l4 && l4proto == IPPROTO_TCP) {
        __u8 th[14]; // ports, sequence, acknowledgment, data offset, flags

        if (LOAD(l4off, &th)) {
            goto trunc;
        }
        need = (th[12] >> 4) * 4U;
        if (need < 20 || (l4off + need > end && !first_frag)) { // a first fragment may end inside the options
            goto trunc;
        }
        __builtin_memcpy(&key.sport, &th[0], 2);
        __builtin_memcpy(&key.dport, &th[2], 2);
        tcpfl = th[13] | ((th[12] & 0x0fU) << 8); // all 12 bits besides the data offset
    } else if (has_l4 && (l4proto == IPPROTO_ICMP || l4proto == PROTO_ICMPV6)) {
        __u8 tc[2];

        if (LOAD(l4off, &tc)) {
            goto trunc;
        }
        key.dport = bpf_htons(((unsigned)tc[0] << 8) | tc[1]);
        if (nat_enabled) {
            key.dir = dir;
            icmp = icmp_conn(skb, &key, l4off, (__u32)end, &conn);
            key.conn = icmp ? conn.conn : 0;
        }
    } else if (has_l4 && need) { // UDP, UDP-Lite, SCTP and DCCP start with the ports
        __be16 ports[4];         // UDP: then its length and checksum
        __u32 ulen = 0;

        if (LOAD(l4off, &ports)) {
            goto trunc;
        }
        // As the kernel: at least a header, at most the IP payload. 0 in IPv6 is a jumbogram (RFC 2675); in a first
        // fragment the length covers all fragments, in a GRO/GSO packet it is the stack's.
        ulen = bpf_ntohs(ports[2]);
        if (l4proto == IPPROTO_UDP &&
            ((ulen < 8 && (ulen || key.ipver != 6)) || (ulen > end - l4off && !first_frag && !skb->gso_size))) {
            goto trunc;
        }
        key.sport = ports[0];
        key.dport = ports[1];
    }
    hdrs += need;

    pkts = skb->gso_segs;                         // GRO/TSO super-packets: every segment counts, with its own headers
    if (!pkts && skb->gso_size && l3len > hdrs) { // untrusted (virtio-net, tun/tap): derived as in the kernel
        pkts = (l3len - hdrs + skb->gso_size - 1) / skb->gso_size;
    }
    if (!pkts) {
        pkts = 1;
    }
    bytes = l3len - transient + ((pkts - 1) * (hdrs - transient));

    key.dir = dir; // one record per interface and direction, like the NetFlow of a hardware router
    if (dir == FLOW_DIR_IN) {
        key.in_if = skb->ifindex;
    } else {
        key.out_if = skb->ifindex;
        key.in_if = skb->ingress_ifindex; // 0 if sent by this host
    }

    flows = bpf_map_lookup_elem(&active, &zero);
    if (!flows) { // for the verifier: the exporter fills active[0] before attaching
        return TCX_NEXT;
    }
    now = bpf_ktime_get_coarse_ns(); // cheaper than a clock read; jiffies resolution suits flow times
    val = bpf_map_lookup_elem(flows, &key);
    if (!val) {
        struct flow_val nv = {
            .first_ns = now,
            .last_ns = now,
            .packets = pkts,
            .bytes = bytes,
            .tcp_flags = tcpfl,
            .ecn = ecn,
        };

        if (nat_enabled && has_l4 && (icmp || l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP)) {
            nv.nat.state = icmp ? find_icmp_nat(skb, &key, &conn, &nv.nat) : find_nat(skb, &key, &nv.nat);
        }
        if (!bpf_map_update_elem(flows, &key, &nv, BPF_NOEXIST)) {
            return TCX_NEXT;
        }
        val = bpf_map_lookup_elem(flows, &key); // lost a race against another CPU, or the map is full
        if (!val) {
            count(STAT_FULL_PKTS, pkts, STAT_FULL_BYTES, bytes);
            return TCX_NEXT;
        }
        cas_time(&val->first_ns, now, false); // the winner's clock reading may be later
    }
    // The first packet of an incoming connection passes here before the kernel tracks it. One CPU at a time asks again:
    // a slower one that found nothing would overwrite what another has found.
    if (nat_enabled && val->nat.state == FLOW_NAT_UNKNOWN && val->packets < NAT_TRY_PACKETS && has_l4 &&
        (icmp || l4proto == IPPROTO_TCP || l4proto == IPPROTO_UDP) &&
        __sync_val_compare_and_swap(&val->nat.state, FLOW_NAT_UNKNOWN, FLOW_NAT_RESOLVING) == FLOW_NAT_UNKNOWN) {
        val->nat.state = icmp ? find_icmp_nat(skb, &key, &conn, &val->nat) : find_nat(skb, &key, &val->nat);
    }
    __sync_fetch_and_add(&val->packets, pkts); // atomic: several CPUs can count one flow (local egress, RSS)
    __sync_fetch_and_add(&val->bytes, bytes);
    if (val->last_ns < now) {               // once per jiffy and flow, not per packet
        cas_time(&val->last_ns, now, true); // a plain store could put an older time over a newer one
    }
    if ((val->tcp_flags | tcpfl) != val->tcp_flags) { // flags rarely change: skip the atomic OR
        __sync_fetch_and_or(&val->tcp_flags, tcpfl);
    }
    return TCX_NEXT;

trunc:
    count_one(STAT_TRUNC);
    return TCX_NEXT;
}

// NOLINTBEGIN(misc-use-internal-linkage,cppcoreguidelines-avoid-non-const-global-variables)
int tcxflow_ingress(struct __sk_buff *skb);
int tcxflow_egress(struct __sk_buff *skb);
int tcxflow_nat_available(struct __sk_buff *skb);

/** tcx ingress program: account the packet as inbound. @return TCX_NEXT: it always continues unchanged */
SEC("tcx/ingress")
int tcxflow_ingress(struct __sk_buff *skb /**< the packet */) { return account(skb, FLOW_DIR_IN); }

/** tcx egress program: account the packet as outbound. @return TCX_NEXT: it always continues unchanged */
SEC("tcx/egress")
int tcxflow_egress(struct __sk_buff *skb /**< the packet */) { return account(skb, FLOW_DIR_OUT); }

/** Not attached: run once to learn whether the kernel functions for nat were found. @return 1 if they were, else 0 */
SEC("tcx/ingress")
int tcxflow_nat_available([[maybe_unused]] struct __sk_buff *skb /**< unused */) {
    return bpf_ksym_exists(bpf_skb_ct_lookup) && bpf_ksym_exists(bpf_ct_release);
}

/** Program license for the kernel, which lets it use GPL-only helpers. "GPL" means v2 or later, as for modules. */
char LICENSE[] SEC("license") = "GPL";
// NOLINTEND(misc-use-internal-linkage,cppcoreguidelines-avoid-non-const-global-variables)
