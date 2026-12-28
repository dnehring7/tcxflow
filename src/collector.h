// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file collector.h
 * @brief IPFIX collector addresses: parsing and UDP sockets
 */

#ifndef TCXFLOW_COLLECTOR_H
#define TCXFLOW_COLLECTOR_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h> // struct mmsghdr

#define COLLECTOR_DEFAULT_PORT "4739" ///< IANA port for IPFIX, used when an address has none

/** A collector: its socket and the state of the message stream to it. */
struct collector {
    const char *name;       /**< address as configured, for log messages */
    int fd;                 /**< connected UDP socket from collector_open(), -1 = none */
    int family;             /**< address family of fd, 0 = not looked up yet */
    uint64_t sent;          /**< messages sent */
    uint64_t errors;        /**< messages that could not be sent */
    uint64_t failing;       /**< messages not sent since the last one that was */
    uint64_t wait_until_ns; /**< wait for room in a full send buffer until then (CLOCK_MONOTONIC), 0 = never */
    bool refused;           /**< the last message was refused: the collector is down or restarting */
    bool templates_due;     /**< send the templates before the next message */
};

/**
 * Writes the index-th message with just the templates into @p buf (ipfix_template_message()). The collector gives it
 * the sequence number of the message it precedes.
 * @return message length, 0 after the last message
 */
typedef size_t (*collector_templates_fn)(void *ctx, unsigned index, uint8_t *buf, size_t len);

/**
 * Split "host:port", "[ipv6]:port", "host" or "[ipv6]"; a missing port becomes COLLECTOR_DEFAULT_PORT.
 * @return 0, or -1 if @p spec is malformed or a part does not fit
 */
[[nodiscard]] int collector_split(const char *spec, ///< collector address
                                  char *host,       ///< receives the host name or address, without brackets
                                  size_t hostlen,   ///< size of @p host
                                  char *port,       ///< receives the port
                                  size_t portlen    ///< size of @p port
);

/**
 * Open a connected, non-blocking UDP socket, trying every address the name resolves to in turn.
 * @return socket descriptor, or -1 with a message in @p err
 */
[[nodiscard]] int collector_open(const char *spec, ///< collector address, see collector_split()
                                 char *err,        ///< receives the error message
                                 size_t errlen     ///< size of @p err
);

/**
 * Largest IPFIX message that fits the path MTU of a collector (the route's, or less if discovery found so).
 * @return bytes, 0 if unknown
 */
[[nodiscard]] size_t collector_max_message(struct collector *c /**< collector, the first call looks up its family */);

/**
 * Send one message, with the templates first where the collector needs them.
 *
 * A connected UDP socket reports an ICMP error (collector down or restarting) on the next send, which then fails with
 * ECONNREFUSED and sends nothing: the templates, which a restarted collector no longer knows, go out, then the message
 * once more. One that could not be sent may have carried the templates: they precede the next one. Only the first
 * failure and the recovery are logged. A full send buffer is waited for until c->wait_until_ns.
 * @return 0, or -1 (errno set) if the message was not sent
 */
[[nodiscard]] int collector_export(struct collector *c,              ///< collector
                                   const void *msg,                  ///< message
                                   size_t len,                       ///< message length
                                   collector_templates_fn templates, ///< writes the template messages
                                   void *ctx                         ///< passed to @p templates
);

/** Send messages as collector_export() does, but with one sendmmsg() call while the collector takes them. */
void collector_export_batch(struct collector *c,              ///< collector
                            struct mmsghdr *msgs,             ///< messages, one iovec each; msg_len is overwritten
                            unsigned n,                       ///< number of messages
                            collector_templates_fn templates, ///< writes the template messages
                            void *ctx                         ///< passed to @p templates
);

#endif // TCXFLOW_COLLECTOR_H
