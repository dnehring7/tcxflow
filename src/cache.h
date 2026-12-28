// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file cache.h
 * @brief Userspace flow cache: aggregates per-second BPF counters until a flow ends
 *
 * Every operation is O(1) per flow: a chained hash table finds a flow, and three lists in time order let
 * cache_expire() stop at the first flow that has not ended:
 *
 * - idle list: flows without TCP FIN/RST, least recently updated first (inactive timeout);
 * - fin list: flows with FIN or RST, least recently updated first (2 s linger);
 * - age list: all flows, oldest first (active timeout).
 *
 * The flows of a drained BPF map come in hash order, so the lists are in time order only up to the second it collected.
 * One that collected longer (tcxflow stalled) is sorted when its batch ends. Entries refer to each other by index:
 * every link stays valid when their array grows.
 */

#ifndef TCXFLOW_CACHE_H
#define TCXFLOW_CACHE_H

#include <stddef.h>
#include <stdint.h>

#include "flow.h"

/** Links of an entry in a doubly linked list of entries. */
struct cache_link {
    uint32_t prev; /**< previous entry, CACHE_NIL at the head */
    uint32_t next; /**< next entry, CACHE_NIL at the tail */
};

/** A cached flow. */
struct flow_entry {
    struct flow_key key;    /**< flow identity */
    uint64_t first_ns;      /**< first packet, CLOCK_MONOTONIC */
    uint64_t last_ns;       /**< last packet, CLOCK_MONOTONIC */
    uint64_t packets;       /**< packets since the flow record started */
    uint64_t bytes;         /**< bytes since the flow record started */
    uint16_t tcp_flags;     /**< OR of all TCP flags (12 bits) */
    uint8_t ecn;            /**< ECN bits of the first packet */
    uint8_t batch;          /**< batch of the last update (modulo 256) */
    uint32_t next;          /**< next entry in the bucket chain or free list */
    struct cache_link idle; /**< place in the idle or fin list */
    struct cache_link age;  /**< place in the age list */
    struct flow_nat nat;    /**< the other side of NAT; last, as it is rarely read */
};

/** Head and tail of a list of entries. */
struct cache_list {
    uint32_t head; /**< first entry, CACHE_NIL if empty */
    uint32_t tail; /**< last entry, CACHE_NIL if empty */
};

/** When cached flows end. All values in nanoseconds. */
struct expire_policy {
    uint64_t inactive_ns; /**< no packet for this long: flow ended (idle timeout) */
    uint64_t active_ns;   /**< flow record older than this: export it (active timeout) */
    uint64_t fin_ns;      /**< TCP FIN or RST seen and idle this long: flow ended */
};

/** Receives every flow the cache removes, with its IPFIX flowEndReason. */
typedef void (*cache_export_fn)(void *ctx, const struct flow_entry *entry, uint8_t reason);

/** The cache, from cache_init() to cache_destroy(). */
struct flow_cache {
    uint32_t *bucket;            /**< chain heads, CACHE_NIL = empty */
    uint32_t n_buckets;          /**< power of two */
    struct flow_entry *entries;  /**< entry storage */
    uint32_t capacity;           /**< allocated entries */
    uint32_t used;               /**< entries ever handed out */
    uint32_t free_list;          /**< first free entry, CACHE_NIL = none */
    uint32_t count;              /**< flows currently cached */
    uint32_t limit;              /**< flows cached at most */
    uint64_t seed[2];            /**< random hash key */
    bool grow_failed;            /**< an allocation failed: no new one before the next cache_expire() */
    struct cache_list idle;      /**< flows without FIN/RST, by last update */
    struct cache_list fin;       /**< flows with FIN/RST, by last update */
    struct cache_list age;       /**< all flows, by creation */
    struct expire_policy policy; /**< when flows end */
    cache_export_fn export_fn;   /**< receives every flow that ended */
    void *ctx;                   /**< passed to export_fn */
    uint8_t batch;               /**< current batch, see cache_batch_begin() */
    uint64_t batch_min_ns;       /**< earliest first packet in the current batch */
    uint64_t batch_max_ns;       /**< latest last packet in the current batch */
};

constexpr uint32_t CACHE_NIL = UINT32_MAX;                ///< no entry: end of a bucket chain, a list or the free list
constexpr uint64_t CACHE_BATCH_SPREAD_NS = 1'250'000'000; ///< a batch spreading wider is sorted (normal: one second)

/**
 * Set up an empty cache; @p n_buckets is rounded up to a power of two.
 * @return 0, -EINVAL, -ENOMEM, or -errno without a random hash seed; the cache is then empty and cache_add() fails
 */
[[nodiscard]] int cache_init(struct flow_cache *c,               ///< cache to set up
                             uint32_t n_buckets,                 ///< initial hash buckets (1 to 2^31)
                             uint32_t limit,                     ///< flows cached at most
                             const struct expire_policy *policy, ///< when flows end
                             cache_export_fn export_fn,          ///< receives every flow that ended
                             void *ctx                           ///< passed to @p export_fn
);

/** Free all memory. */
void cache_destroy(struct flow_cache *c /**< cache from cache_init() */);

/**
 * Add the counters of one interval. Intervals should come in time order, which keeps the lists sorted.
 *
 * The record of a flow ends if its packets had stopped for longer than its timeout before the interval, or if its NAT
 * mapping changed (a connection of another internal host): it is exported, and the interval starts a new one. An
 * interval whose mapping was not found is kept apart from those with one.
 * @return 0, -ENOMEM, or -ENOSPC for a new flow if the cache is full or its bucket has 32 flows (not by chance)
 */
[[nodiscard]] int cache_add(struct flow_cache *c,       ///< cache
                            const struct flow_key *key, ///< flow identity
                            const struct flow_val *val  ///< counters of the interval, added to the cached flow
);

/** Begin a batch: the intervals of one drained map. */
void cache_batch_begin(struct flow_cache *c /**< cache */);

/**
 * End a batch. If its intervals spread over more than CACHE_BATCH_SPREAD_NS (the map collected longer than usual), the
 * flows it updated are sorted into time order, so that none that ended waits behind a younger one.
 */
void cache_batch_end(struct flow_cache *c /**< cache */);

/** Remove and export the flows that have ended: O(flows exported), not O(flows cached). @return flows exported */
uint32_t cache_expire(struct flow_cache *c, ///< cache
                      uint64_t now_ns,      ///< CLOCK_MONOTONIC time
                      bool force            ///< export every flow (shutdown)
);

/** Memory allocated for entries and buckets, used or not. @return bytes */
[[nodiscard]] size_t cache_memory(const struct flow_cache *c /**< cache */);

#endif // TCXFLOW_CACHE_H
