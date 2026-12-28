// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file meter.h
 * @brief BPF side: load the embedded program, attach it with tcx, swap and drain the flow maps
 */

#ifndef TCXFLOW_METER_H
#define TCXFLOW_METER_H

#include <stdint.h>

#include "flow.h"

struct bpf_link;
struct bpf_program;
struct tcxflow_bpf;

/** Loaded BPF object, with its programs and flow maps indexed for direct use. */
struct meter {
    struct tcxflow_bpf *skel;    /**< programs and maps (bpftool skeleton), nullptr = not loaded */
    struct bpf_program *prog[2]; /**< [FLOW_DIR_IN] ingress and [FLOW_DIR_OUT] egress program */
    int flows_fd[2];             /**< flows0 and flows1 */
    uint32_t active;             /**< index the BPF side currently writes to */
    int ncpus;                   /**< possible CPUs (per-CPU map size) */
    struct flow_stats *percpu;   /**< buffer for one read of the per-CPU statistics */
};

/** Called for every flow drained from a map. */
typedef void (*meter_flow_fn)(void *ctx, const struct flow_key *key, const struct flow_val *val);

/** Show libbpf's informational and debug messages too (default: warnings only). */
void meter_set_verbose(bool verbose /**< true for all messages */);

/**
 * Load the embedded BPF object; flows0 is active.
 * @return 0 or -errno; -EOPNOTSUPP without the kernel functions for @p nat (no nf_conntrack, or no CAP_SYS_ADMIN)
 */
[[nodiscard]] int meter_open(struct meter *m,    ///< receives the loaded object
                             uint32_t max_flows, ///< entries of each flow map
                             bool nat            ///< look up the other side of NAT of every flow
);

/**
 * Attach a program in the current network namespace, in front of the tcx programs already on the interface.
 * @return link to destroy on shutdown, or nullptr with errno set
 */
[[nodiscard]] struct bpf_link *meter_attach(const struct meter *m, ///< object from meter_open()
                                            int ifindex,           ///< interface index
                                            enum flow_dir dir      ///< tcx ingress or egress
);

/**
 * The interface a link is attached to. The kernel detaches the links of a deleted interface, so a new one with the same
 * name and index has none.
 * @return interface index, or 0 if the link is detached
 */
[[nodiscard]] unsigned meter_link_ifindex(const struct bpf_link *link /**< link from meter_attach() */);

/**
 * Point the BPF side at the other flow map. Returns after every program run that may still write to the previous one
 * (the kernel waits for an RCU grace period).
 * @return index of the now idle map for meter_drain(), or -errno
 */
[[nodiscard]] int meter_swap(struct meter *m /**< object from meter_open() */);

/** Move every flow out of an idle flow map. @return number of flows, or -errno */
[[nodiscard]] int meter_drain(const struct meter *m, ///< object from meter_open()
                              int idx,               ///< map index from meter_swap()
                              meter_flow_fn fn,      ///< receives every flow
                              void *ctx              ///< passed to @p fn
);

/** Sum the per-CPU statistics. @return 0 or -errno */
[[nodiscard]] int meter_stats(const struct meter *m, ///< object from meter_open()
                              uint64_t out[STAT_MAX] ///< receives the counters, indexed by enum flow_stat
);

/** Unload everything, once the links are destroyed. Works on a zeroed object. */
void meter_close(struct meter *m /**< object from meter_open() */);

#endif // TCXFLOW_METER_H
