// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file flow.h
 * @brief Flow key, flow counters and statistics shared by the BPF program and userspace: kernel UAPI types only
 */

#ifndef TCXFLOW_FLOW_H
#define TCXFLOW_FLOW_H

#include <linux/types.h>

constexpr __u8 FLOW_PROTO_ICMP = 1;    ///< IPPROTO_ICMP
constexpr __u8 FLOW_PROTO_TCP = 6;     ///< IPPROTO_TCP
constexpr __u8 FLOW_PROTO_ICMPV6 = 58; ///< IPPROTO_ICMPV6

/** Direction of a flow record relative to the metered interface; one byte, as in struct flow_key. */
enum flow_dir : __u8 {
    FLOW_DIR_IN = 0,  /**< tcx ingress: packet received on the interface */
    FLOW_DIR_OUT = 1, /**< tcx egress: packet sent out of the interface */
};

/** Flow key: hashed and compared as raw bytes, so without implicit padding. IPv4 addresses use the first 4 bytes. */
struct flow_key {
    __u32 in_if;       /**< ingressInterface; 0 for packets sent by this host */
    __u32 out_if;      /**< egressInterface; 0 on ingress (routing not done yet) */
    __u8 src[16];      /**< source address */
    __u8 dst[16];      /**< destination address */
    __be16 sport;      /**< source port (network order); 0 unless TCP, UDP, UDP-Lite, SCTP or DCCP */
    __be16 dport;      /**< destination port; ICMP and ICMPv6: type << 8 | code (network order) */
    __u8 proto;        /**< IP protocol */
    __u8 tos;          /**< IPv4 TOS or IPv6 traffic class without the ECN bits: the DSCP */
    enum flow_dir dir; /**< direction */
    __u8 ipver;        /**< 4 or 6 */
    __u16 vlan;        /**< outer VLAN ID seen in the packet, 0 = untagged */
    __u16 vlan_inner;  /**< inner VLAN ID (QinQ), 0 = none */
    __u32 conn;        /**< ICMP with nat: tells the connections of the messages apart; else 0 */
};

/** What the connection tracking lookup (nat) told about a flow. */
enum flow_nat_state : __u8 {
    FLOW_NAT_UNKNOWN = 0, /**< not looked up, or no connection found (yet) */
    FLOW_NAT_NONE,        /**< a connection without address translation */
    FLOW_NAT_DONE,        /**< translated: the other fields are valid */
    FLOW_NAT_RESOLVING,   /**< one CPU is looking it up: seen by the BPF program only */
};

/**
 * Addresses and ports of a flow on the other side of NAT, in the direction of its packets. For ingress flows that is
 * after NAT, for egress flows, whose packets have been translated already, before it. The ports of ICMP are 0.
 */
struct flow_nat {
    __u8 src[16]; /**< source address, IPv4 in the first 4 bytes */
    __u8 dst[16]; /**< destination address */
    __be16 sport; /**< source port (network order) */
    __be16 dport; /**< destination port (network order) */
    __u32 state;  /**< flow_nat_state; 32 bits for BPF atomics */
};

/** Counters of one flow within one measurement interval. */
struct flow_val {
    __u64 first_ns;      /**< first packet, CLOCK_MONOTONIC (coarse) */
    __u64 last_ns;       /**< last packet, CLOCK_MONOTONIC (coarse) */
    __u64 packets;       /**< on-wire packets: GRO/TSO segments are counted individually */
    __u64 bytes;         /**< layer 3 bytes */
    __u32 tcp_flags;     /**< OR of all TCP flags seen */
    __u32 ecn;           /**< ECN bits of the first packet (the key has only the DSCP); 32 bits: no padding */
    struct flow_nat nat; /**< the other side of NAT */
};

/** Indexes into struct flow_stats. Exceptions only: the totals follow from the drained flows, at no cost per packet. */
enum flow_stat {
    STAT_NONIP,      /**< packets ignored: neither IPv4 nor IPv6 */
    STAT_TRUNC,      /**< packets ignored: malformed or cut short (lengths that do not fit) */
    STAT_FULL_PKTS,  /**< packets NOT accounted: flow table full */
    STAT_FULL_BYTES, /**< bytes NOT accounted: flow table full */
    STAT_MAX,
};

/** Per-CPU counters kept by the BPF program. */
struct flow_stats {
    __u64 c[STAT_MAX]; /**< indexed by enum flow_stat */
};

#endif // TCXFLOW_FLOW_H
