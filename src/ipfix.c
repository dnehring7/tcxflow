// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file ipfix.c
 * @brief IPFIX (RFC 7011) message encoder
 */

#include "ipfix.h"

#include <linux/types.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "flow.h"
#include "util.h"

/** Information element: IANA id and encoded length. */
struct ipfix_ie {
    uint16_t id;  /**< IANA information element id */
    uint16_t len; /**< encoded length in bytes */
};

/**
 * Data template: addresses first, then the fields common to IPv4 and IPv6. All have a fixed length, so every record of
 * a template has the same size. Collectors look for ICMP type and code in icmpTypeCode, not in a port.
 */
#define FIELDS(src_id, dst_id, alen, icmp_id)                                                                          \
    {src_id, alen},     /* sourceIPv4Address / sourceIPv6Address */                                                    \
        {dst_id, alen}, /* destinationIPv4Address / destinationIPv6Address */                                          \
        {7, 2},         /* sourceTransportPort */                                                                      \
        {11, 2},        /* destinationTransportPort */                                                                 \
        {icmp_id, 2},   /* icmpTypeCodeIPv4 / icmpTypeCodeIPv6 */                                                      \
        {4, 1},         /* protocolIdentifier */                                                                       \
        {5, 1},         /* ipClassOfService */                                                                         \
        {6, 2},         /* tcpControlBits */                                                                           \
        {10, 4},        /* ingressInterface */                                                                         \
        {14, 4},        /* egressInterface */                                                                          \
        {58, 2},        /* vlanId */                                                                                   \
        {59, 2},        /* postVlanId */                                                                               \
        {245, 2},       /* dot1qCustomerVlanId */                                                                      \
        {255, 2},       /* postDot1qCustomerVlanId */                                                                  \
        {61, 1},        /* flowDirection */                                                                            \
        {2, 8},         /* packetDeltaCount */                                                                         \
        {1, 8},         /* octetDeltaCount */                                                                          \
        {152, 8},       /* flowStartMilliseconds */                                                                    \
        {153, 8},       /* flowEndMilliseconds */                                                                      \
        {136, 1},       /* flowEndReason */

/** What NAT made of the addresses and ports, at the end of the records of translated flows. */
#define NAT_FIELDS(src_id, dst_id, alen)                                                                               \
    {src_id, alen},     /* postNATSourceIPv4Address / postNATSourceIPv6Address */                                      \
        {dst_id, alen}, /* postNATDestinationIPv4Address / postNATDestinationIPv6Address */                            \
        {227, 2},       /* postNAPTSourceTransportPort */                                                              \
        {228, 2},       /* postNAPTDestinationTransportPort */

static const struct ipfix_ie tpl_v4[] = {FIELDS(8, 12, 4, 32)};
static const struct ipfix_ie tpl_v6[] = {FIELDS(27, 28, 16, 139)};
static const struct ipfix_ie tpl_nat4[] = {FIELDS(8, 12, 4, 32) NAT_FIELDS(225, 226, 4)};
static const struct ipfix_ie tpl_nat6[] = {FIELDS(27, 28, 16, 139) NAT_FIELDS(281, 282, 16)};

static constexpr size_t N_IE = sizeof(tpl_v4) / sizeof(tpl_v4[0]);       ///< information elements without NAT
static constexpr size_t N_IE_NAT = sizeof(tpl_nat4) / sizeof(tpl_v4[0]); ///< information elements with NAT
static constexpr size_t TPL_LEN = 4 + (N_IE * 4);                        ///< one template record without NAT
static constexpr size_t TPL_NAT_LEN = 4 + (N_IE_NAT * 4);                ///< one template record with NAT
static constexpr unsigned N_TPL = 4;                                     ///< templates, those with NAT last
static constexpr size_t TPL_SET_MAX = 4 + (2 * (TPL_LEN + TPL_NAT_LEN)); ///< the template set with all templates

/** The templates, by template id from IPFIX_TPL_V4 on. */
static const struct ipfix_template {
    const struct ipfix_ie *ie; /**< information elements */
    uint16_t n_ie;             /**< their number */
    uint16_t rec_len;          /**< data record length */
} templates[N_TPL] = {
    {tpl_v4, N_IE, IPFIX_REC_V4},
    {tpl_v6, N_IE, IPFIX_REC_V6},
    {tpl_nat4, N_IE_NAT, IPFIX_REC_NAT4},
    {tpl_nat6, N_IE_NAT, IPFIX_REC_NAT6},
};
static_assert(IPFIX_TPL_NAT4 == IPFIX_TPL_V4 + 2 && IPFIX_TPL_NAT6 == IPFIX_TPL_V6 + 2, "template ids");

// In each mode the smallest limit holds the largest record and a template on its own.
static_assert(IPFIX_HDR_LEN + 4 + IPFIX_REC_V6 == IPFIX_MSG_MIN, "IPFIX_MSG_MIN");
static_assert(IPFIX_HDR_LEN + 4 + TPL_LEN <= IPFIX_MSG_MIN, "template message without NAT");
static_assert(IPFIX_HDR_LEN + 4 + IPFIX_REC_NAT6 == IPFIX_MSG_MIN_NAT, "IPFIX_MSG_MIN_NAT");
static_assert(IPFIX_HDR_LEN + 4 + TPL_NAT_LEN <= IPFIX_MSG_MIN_NAT, "template message with NAT");

/* Byte-wise big-endian stores: the message buffer has no alignment. */
static uint8_t *put8(uint8_t *p, uint8_t v) {
    *p = v;
    return p + 1;
}

static uint8_t *put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
    return p + 2;
}

static uint8_t *put32(uint8_t *p, uint32_t v) { return put16(put16(p, (uint16_t)(v >> 16)), (uint16_t)v); }

static uint8_t *put64(uint8_t *p, uint64_t v) { return put32(put32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

static uint16_t get16(const uint8_t *p) { return (uint16_t)(((unsigned)p[0] << 8) | p[1]); }

static uint8_t *put_bytes(uint8_t *p, const void *src, size_t len) {
    memcpy(p, src, len);
    return p + len;
}

/* A template set with n templates from the first one on; returns its end. */
static uint8_t *put_template_set(uint8_t *set, unsigned first, unsigned n) {
    uint8_t *p = set + 4;

    for (unsigned t = first; t < first + n; t++) {
        p = put16(put16(p, (uint16_t)(IPFIX_TPL_V4 + t)), templates[t].n_ie);
        for (size_t i = 0; i < templates[t].n_ie; i++) {
            p = put16(put16(p, templates[t].ie[i].id), templates[t].ie[i].len);
        }
    }
    (void)put16(put16(set, IPFIX_SET_TEMPLATE), (uint16_t)(p - set));
    return p;
}

/* The template set with all templates in use. */
static size_t template_set_len(const struct ipfix_exporter *x) {
    return x->n_tpl == N_TPL ? TPL_SET_MAX : 4 + (2 * TPL_LEN);
}

static uint8_t *put_header(uint8_t *p, size_t len, uint32_t now_sec, uint32_t seq, uint32_t domain) {
    return put32(put32(put32(put16(put16(p, IPFIX_VERSION), (uint16_t)len), now_sec), seq), domain);
}

static bool templates_due(const struct ipfix_exporter *x, uint64_t now_ns) {
    return x->msgs_since_tpl >= IPFIX_TPL_REFRESH_MSGS || now_ns - x->tpl_sent_ns >= x->tpl_refresh_ns;
}

size_t ipfix_template_message(const struct ipfix_exporter *x, unsigned index, uint32_t now_sec, uint8_t *buf,
                              size_t len) {
    const bool all = IPFIX_HDR_LEN + template_set_len(x) <= x->max_len;
    size_t msg_len = IPFIX_HDR_LEN + template_set_len(x);

    if (index >= (all ? 1 : x->n_tpl)) {
        return 0;
    }
    if (!all) {
        msg_len = IPFIX_HDR_LEN + 4 + 4 + (templates[index].n_ie * 4UL);
    }
    if (msg_len > len) {
        return 0;
    }
    // The sequence number counts data records only: a template message has that of the next one.
    (void)put_template_set(put_header(buf, msg_len, now_sec, x->seq, x->domain), index, all ? x->n_tpl : 1);
    return msg_len;
}

static void begin_message(struct ipfix_exporter *x) {
    x->len = IPFIX_HDR_LEN;
    x->set_id = 0;
    x->records = 0;
}

/*
 * Begin a message, with the templates when a refresh is due: a collector that just (re)started decodes it at once.
 * Under a small path MTU they leave no room for a record: then they go in messages of their own first.
 */
static void start_message(struct ipfix_exporter *x, uint64_t now_ns, uint32_t now_sec) {
    x->started_ns = now_ns;
    begin_message(x);
    if (!templates_due(x, now_ns)) {
        return;
    }
    if (IPFIX_HDR_LEN + template_set_len(x) + 4 + templates[x->n_tpl - 1].rec_len <= x->max_len) {
        x->len = (size_t)(put_template_set(x->msg + x->len, 0, x->n_tpl) - x->msg);
    } else {
        uint8_t buf[IPFIX_HDR_LEN + TPL_SET_MAX];
        size_t n = 0;

        for (unsigned i = 0; (n = ipfix_template_message(x, i, now_sec, buf, sizeof(buf))) != 0; i++) {
            x->send(x->ctx, buf, n);
            x->n_messages++;
        }
    }
    x->msgs_since_tpl = 0;
    x->tpl_sent_ns = now_ns;
}

static void close_set(struct ipfix_exporter *x) {
    if (x->set_id) {
        (void)put16(x->msg + x->set_off + 2, (uint16_t)(x->len - x->set_off));
    }
    x->set_id = 0;
}

static void open_set(struct ipfix_exporter *x, uint16_t id) {
    close_set(x);
    x->set_off = x->len;
    (void)put16(x->msg + x->len, id);
    x->len += 4;
    x->set_id = id;
}

/* Addresses and ports of one side of NAT: those in nat, or without it those seen on the interface. */
static uint8_t *put_endpoints(uint8_t *p, const struct flow_key *k, const struct flow_nat *nat) {
    const size_t alen = k->ipver == 6 ? 16 : 4;

    p = put_bytes(p, nat ? nat->src : k->src, alen);
    p = put_bytes(p, nat ? nat->dst : k->dst, alen);
    if (k->proto == FLOW_PROTO_ICMP || k->proto == FLOW_PROTO_ICMPV6) { // no ports: dport is type and code
        return put32(p, 0);
    }
    p = put_bytes(p, nat ? &nat->sport : &k->sport, 2); // already in network order
    return put_bytes(p, nat ? &nat->dport : &k->dport, 2);
}

static bool fits(const struct ipfix_exporter *x, size_t rlen, uint16_t id) {
    return x->len + rlen + (x->set_id != id ? 4 : 0) <= x->max_len;
}

void ipfix_init(struct ipfix_exporter *x, uint32_t domain, bool nat, uint64_t refresh_ns, uint64_t wait_ns,
                ipfix_send_fn send, void *ctx) {
    memset(x, 0, sizeof(*x));
    x->domain = domain;
    x->n_tpl = nat ? N_TPL : 2;
    x->tpl_refresh_ns = refresh_ns;
    x->wait_ns = wait_ns;
    x->max_len = IPFIX_MSG_MAX;
    x->send = send;
    x->ctx = ctx;
    x->msgs_since_tpl = IPFIX_TPL_REFRESH_MSGS; // first message carries the templates
}

void ipfix_set_max_len(struct ipfix_exporter *x, size_t max_len) {
    const size_t min_len = x->n_tpl == N_TPL ? IPFIX_MSG_MIN_NAT : IPFIX_MSG_MIN;

    if (!max_len) { // RFC 7011: 512-byte packets when the path MTU is unknown
        max_len = IPFIX_MSG_UNKNOWN;
    }
    if (max_len > IPFIX_MSG_MAX) {
        max_len = IPFIX_MSG_MAX;
    }
    x->max_len = max_len < min_len ? min_len : max_len;
}

void ipfix_tick(struct ipfix_exporter *x, uint64_t now_ns, uint32_t now_sec) {
    // By age, so skipped ticks count; half a tick early, so jitter on the tick grid costs no tick.
    if (x->len && now_ns - x->started_ns + (NSEC_PER_SEC / 2) > x->wait_ns) {
        ipfix_flush(x, now_sec);
    }
    if (templates_due(x, now_ns)) {
        ipfix_flush(x, now_sec); // the data waiting goes first
        start_message(x, now_ns, now_sec);
    }
    // Templates, also those ipfix_add() started a message with, never wait for batched data.
    if (x->len > IPFIX_HDR_LEN && get16(x->msg + IPFIX_HDR_LEN) == IPFIX_SET_TEMPLATE) {
        ipfix_flush(x, now_sec);
    }
}

static void send_message(struct ipfix_exporter *x, uint32_t now_sec) {
    close_set(x);
    (void)put_header(x->msg, x->len, now_sec, x->seq, x->domain);
    x->send(x->ctx, x->msg, x->len);
    x->seq += x->records; // even when sending failed: the gap tells the collector that records were lost (RFC 7011)
    x->n_messages++;
    x->n_records += x->records;
    x->msgs_since_tpl++;
    x->len = 0;
}

/* The path MTU shrank while the message was buffered: repack its fixed-length records in order. */
static void split_message(struct ipfix_exporter *x, uint32_t now_sec) {
    uint8_t msg[IPFIX_MSG_MAX];
    const size_t len = x->len;

    memcpy(msg, x->msg, len);
    begin_message(x);
    for (size_t off = IPFIX_HDR_LEN, end = 0; off < len; off = end) {
        const uint16_t id = get16(msg + off);

        end = off + get16(msg + off + 2);
        for (size_t pos = off + 4, rlen = 0; pos < end; pos += rlen) {
            rlen = id == IPFIX_SET_TEMPLATE ? 4 + (get16(msg + pos + 2) * 4UL) : templates[id - IPFIX_TPL_V4].rec_len;
            if (!fits(x, rlen, id)) {
                send_message(x, now_sec);
                begin_message(x);
            }
            if (x->set_id != id) {
                open_set(x, id);
            }
            memcpy(x->msg + x->len, msg + pos, rlen);
            x->len += rlen;
            x->records += id != IPFIX_SET_TEMPLATE;
        }
    }
    send_message(x, now_sec);
}

void ipfix_flush(struct ipfix_exporter *x, uint32_t now_sec) {
    if (!x->len) {
        return;
    }
    if (x->len == IPFIX_HDR_LEN) { // the templates went on their own and no record followed
        x->len = 0;
        return;
    }
    close_set(x); // complete the set lengths split_message() reads
    if (x->len > x->max_len) {
        split_message(x, now_sec);
    } else {
        send_message(x, now_sec);
    }
}

void ipfix_add(struct ipfix_exporter *x, const struct ipfix_record *rec, uint64_t now_ns, uint32_t now_sec) {
    const struct flow_key *k = rec->key;
    const bool v6 = k->ipver == 6;
    const bool icmp = k->proto == FLOW_PROTO_ICMP || k->proto == FLOW_PROTO_ICMPV6;
    const bool out = k->dir == FLOW_DIR_OUT;
    const struct flow_nat *nat = x->n_tpl == N_TPL ? rec->nat : nullptr; // only with its template announced
    const uint16_t id = (uint16_t)((v6 ? IPFIX_TPL_V6 : IPFIX_TPL_V4) + (nat ? 2 : 0));
    const size_t rlen = templates[id - IPFIX_TPL_V4].rec_len;
    const __be16 none = 0;
    uint8_t *p = nullptr;

    if (!x->len) {
        start_message(x, now_ns, now_sec);
    }
    if (!fits(x, rlen, id)) {
        ipfix_flush(x, now_sec);
        start_message(x, now_ns, now_sec);
    }
    if (x->set_id != id) {
        open_set(x, id);
    }

    // Source and destination are those before NAT, as in RFC 8158, though egress packets were seen after it.
    p = put_endpoints(x->msg + x->len, k, out ? nat : nullptr);
    p = put_bytes(p, icmp ? &k->dport : &none, 2); // ICMP type and code
    p = put8(put8(p, k->proto), rec->tos);
    p = put16(p, k->proto == FLOW_PROTO_TCP ? rec->tcp_flags : 0);
    p = put32(put32(p, k->in_if), k->out_if);
    // The VLAN of the metered interface; the elements of the other direction stay 0.
    p = put16(put16(p, out ? 0 : rec->vlan), out ? rec->vlan : 0);
    p = put16(put16(p, out ? 0 : rec->vlan_inner), out ? rec->vlan_inner : 0);
    p = put8(p, k->dir);
    p = put64(put64(p, rec->packets), rec->bytes);
    p = put64(put64(p, rec->start_ms), rec->end_ms);
    p = put8(p, rec->end_reason);
    if (nat) {
        (void)put_endpoints(p, k, out ? nullptr : nat);
    }

    x->len += rlen;
    x->records++;
    if (!fits(x, IPFIX_REC_V4, IPFIX_TPL_V4)) {
        ipfix_flush(x, now_sec); // full: waiting gains nothing
    }
}
