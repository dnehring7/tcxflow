// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file ipfix.h
 * @brief IPFIX (RFC 7011) message encoder
 *
 * Collects flow records into messages of at most max_len bytes for a send callback. There is one template for IPv4 and
 * one for IPv6, and with nat one more each for translated flows. They go out with the first message, then after the
 * refresh interval and every IPFIX_TPL_REFRESH_MSGS messages, so a restarted collector learns them quickly;
 * ipfix_tick() sends them while no records are exported.
 */

#ifndef TCXFLOW_IPFIX_H
#define TCXFLOW_IPFIX_H

#include <stddef.h>
#include <stdint.h>

#include "flow.h"

constexpr uint16_t IPFIX_VERSION = 10;          ///< version number in the message header
constexpr size_t IPFIX_MSG_MAX = 1400;          ///< largest message: fits a 1500-byte MTU with IPv6, UDP and tunnels
constexpr size_t IPFIX_MSG_MIN = 112;           ///< smallest limit without NAT: one IPv6 record
constexpr size_t IPFIX_MSG_MIN_NAT = 148;       ///< smallest limit with NAT: one IPv6 NAT record
constexpr size_t IPFIX_MSG_UNKNOWN = 464;       ///< limit for an unknown path MTU: 512-byte packets, less IPv6 and UDP
constexpr size_t IPFIX_HDR_LEN = 16;            ///< message header length
constexpr size_t IPFIX_HDR_SEQ = 8;             ///< offset of the sequence number in the header
constexpr uint16_t IPFIX_SET_TEMPLATE = 2;      ///< set id of a template set
constexpr uint16_t IPFIX_TPL_V4 = 256;          ///< template id of IPv4 records
constexpr uint16_t IPFIX_TPL_V6 = 257;          ///< template id of IPv6 records
constexpr uint16_t IPFIX_TPL_NAT4 = 258;        ///< template id of IPv4 records with NAT
constexpr uint16_t IPFIX_TPL_NAT6 = 259;        ///< template id of IPv6 records with NAT
constexpr size_t IPFIX_REC_V4 = 68;             ///< IPv4 data record length
constexpr size_t IPFIX_REC_V6 = 92;             ///< IPv6 data record length
constexpr size_t IPFIX_REC_NAT4 = 80;           ///< IPv4 data record length with NAT
constexpr size_t IPFIX_REC_NAT6 = 128;          ///< IPv6 data record length with NAT
constexpr unsigned IPFIX_TPL_REFRESH_MSGS = 20; ///< repeat the templates after this many messages

/** IPFIX flowEndReason (RFC 7012). */
enum ipfix_end_reason {
    IPFIX_END_IDLE = 1,     /**< idle timeout */
    IPFIX_END_ACTIVE = 2,   /**< active timeout */
    IPFIX_END_DETECTED = 3, /**< end of flow detected (TCP FIN/RST, or a new NAT mapping) */
    IPFIX_END_FORCED = 4,   /**< forced end (shutdown, or the NAT mapping got known or lost) */
    IPFIX_END_LACK = 5,     /**< lack of resources: the flow cache is full */
};

/** One flow record to export. */
struct ipfix_record {
    const struct flow_key *key; /**< addresses, ports, protocol, interfaces, direction */
    const struct flow_nat *nat; /**< the other side of NAT, used when NAT templates are enabled */
    uint64_t start_ms;          /**< flowStartMilliseconds (Unix epoch) */
    uint64_t end_ms;            /**< flowEndMilliseconds (Unix epoch) */
    uint64_t packets;           /**< packetDeltaCount */
    uint64_t bytes;             /**< octetDeltaCount */
    uint8_t tos;                /**< ipClassOfService: the flow's DSCP, the ECN bits of its first packet */
    uint16_t tcp_flags;         /**< tcpControlBits */
    uint16_t vlan;              /**< outer VLAN ID on the metered interface, 0 = none */
    uint16_t vlan_inner;        /**< inner VLAN ID (QinQ), 0 = none */
    uint8_t end_reason;         /**< enum ipfix_end_reason */
};

/** Called with every finished message. */
typedef void (*ipfix_send_fn)(void *ctx, const uint8_t *msg, size_t len);

/** Encoder state. */
struct ipfix_exporter {
    uint8_t msg[IPFIX_MSG_MAX]; /**< message being built */
    size_t len;                 /**< bytes used in msg, 0 = no message started */
    size_t max_len;             /**< message size limit, see ipfix_set_max_len() */
    size_t set_off;             /**< offset of the open data set */
    uint16_t set_id;            /**< template id of the open data set, 0 = none */
    uint32_t records;           /**< data records in the current message */
    uint32_t seq;               /**< sequence number: data records sent before this message */
    uint32_t domain;            /**< observation domain id */
    unsigned n_tpl;             /**< templates used: 2, with NAT 4 */
    unsigned msgs_since_tpl;    /**< messages sent since the last template set */
    uint64_t tpl_refresh_ns;    /**< templates again after this long */
    uint64_t tpl_sent_ns;       /**< CLOCK_MONOTONIC time of the last template set */
    uint64_t wait_ns;           /**< a partly filled message is sent after this long */
    uint64_t started_ns;        /**< CLOCK_MONOTONIC time the open message started */
    ipfix_send_fn send;         /**< receives finished messages */
    void *ctx;                  /**< passed to send */
    uint64_t n_messages;        /**< messages sent in total */
    uint64_t n_records;         /**< data records sent in total */
};

/** Set up an exporter; messages are limited to IPFIX_MSG_MAX bytes until ipfix_set_max_len() is called. */
void ipfix_init(struct ipfix_exporter *x, ///< exporter
                uint32_t domain,          ///< observation domain id for every message header
                bool nat,                 ///< also announce the templates for records with NAT
                uint64_t refresh_ns,      ///< send the templates again after this long (template-refresh)
                uint64_t wait_ns,         ///< a partly filled message waits this long (export-interval)
                ipfix_send_fn send,       ///< receives every finished message
                void *ctx                 ///< passed to @p send
);

/**
 * Limit the message size, at least to the minimum for the enabled templates and at most to IPFIX_MSG_MAX. A message
 * buffered under a larger limit is split when sent.
 */
void ipfix_set_max_len(struct ipfix_exporter *x, ///< exporter
                       size_t max_len            ///< bytes; 0 = unknown path MTU: IPFIX_MSG_UNKNOWN
);

/**
 * A message with just the templates, for a collector that has to learn them before the next message: all if they fit
 * into the message limit, else one per message.
 * @return message length, 0 if there is no such message (or @p buf is too small)
 */
[[nodiscard]] size_t ipfix_template_message(const struct ipfix_exporter *x, ///< exporter
                                            unsigned index,                 ///< 0 for the first message, then 1, 2, ...
                                            uint32_t now_sec,               ///< Unix time for the message header
                                            uint8_t *buf,                   ///< receives the message
                                            size_t len                      ///< size of @p buf
);

/**
 * Call once per second: sends the open message once it is about wait_ns old, and the templates when a refresh is due,
 * independent of that wait and also while no flow ends.
 */
void ipfix_tick(struct ipfix_exporter *x, ///< exporter
                uint64_t now_ns,          ///< CLOCK_MONOTONIC time
                uint32_t now_sec          ///< Unix time for the message header
);

/** Add one record, sending the current message first if the record does not fit. */
void ipfix_add(struct ipfix_exporter *x,       ///< exporter
               const struct ipfix_record *rec, ///< flow record
               uint64_t now_ns,                ///< CLOCK_MONOTONIC time, decides when templates are repeated
               uint32_t now_sec                ///< Unix time for the message header
);

/** Send the current message, if any. */
void ipfix_flush(struct ipfix_exporter *x, ///< exporter
                 uint32_t now_sec          ///< Unix time for the message header
);

#endif // TCXFLOW_IPFIX_H
