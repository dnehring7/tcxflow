// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file config.h
 * @brief Configuration: command line options and the configuration file
 *
 * The configuration file holds the same options as the command line, one per line:
 *
 *     # comment
 *     netns            dataplane
 *     interface        eth0
 *     interface        eth1:in
 *     collector        192.0.2.10:4739
 *     inactive-timeout 15
 *
 * "option value" and "option = value" are both accepted. Command line and file both go through config_set().
 */

#ifndef TCXFLOW_CONFIG_H
#define TCXFLOW_CONFIG_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifndef CONFIG_DEFAULT_PATH // the Makefile sets it from SYSCONFDIR, where `make install` puts the file
#define CONFIG_DEFAULT_PATH "/etc/tcxflow/tcxflow.conf" ///< configuration file read without `--config`
#endif
#define CONFIG_DEFAULT_SOCKET "/run/tcxflow/tcxflow.sock" ///< default control socket

constexpr int CONFIG_MAX_IFACES = 64;     ///< interfaces at most
constexpr int CONFIG_MAX_COLLECTORS = 8;  ///< collectors at most
constexpr size_t CONFIG_NAME_MAX = 16;    ///< interface name buffer (IFNAMSIZ)
constexpr size_t CONFIG_STRING_MAX = 256; ///< netns and collector address buffer
constexpr size_t CONFIG_SOCKET_MAX = 108; ///< control socket path buffer (sizeof(sockaddr_un.sun_path))
constexpr int CONFIG_N_OPTIONS = 12;      ///< options config_set() knows

/** Names of the options config_set() knows: the command line offers exactly these. */
extern const char *const config_options[CONFIG_N_OPTIONS];

/** One metered interface. */
struct iface_config {
    char name[CONFIG_NAME_MAX]; /**< interface name inside the namespace */
    bool dir[2];                /**< meter [FLOW_DIR_IN] and/or [FLOW_DIR_OUT] */
};

/** Complete configuration: fixed-size arrays, nothing to allocate or free. */
struct config {
    char netns[CONFIG_STRING_MAX];                             /**< namespace of the interfaces, "" = tcxflow's own */
    struct iface_config ifaces[CONFIG_MAX_IFACES];             /**< interfaces to meter */
    int n_ifaces;                                              /**< entries used in ifaces */
    char collectors[CONFIG_MAX_COLLECTORS][CONFIG_STRING_MAX]; /**< "host:port" or "[v6]:port" */
    int n_collectors;                                          /**< entries used in collectors */
    uint32_t observation_domain;                               /**< IPFIX observation domain id */
    uint32_t template_refresh;                                 /**< templates at least every so many seconds */
    uint32_t export_interval;                                  /**< seconds a partly filled message waits at most */
    uint32_t inactive_timeout;                                 /**< seconds */
    uint32_t active_timeout;                                   /**< seconds */
    uint32_t max_flows;                                        /**< BPF flow table size per one-second interval */
    uint32_t cache_flows;                                      /**< flows cached at most, 0 = 8 * max_flows */
    bool nat;                                                  /**< look up and export the other side of NAT */
    char socket[CONFIG_SOCKET_MAX];                            /**< control socket path */
};

/** Fill in the defaults (no interfaces, no collectors). */
void config_init(struct config *cfg /**< configuration to initialize */);

/** Apply one option, such as key "interface" with value "eth0:in". @return 0, or -1 with a message in @p err */
[[nodiscard]] int config_set(struct config *cfg, ///< configuration to change
                             const char *key,    ///< option name without the dashes
                             const char *value,  ///< option value
                             char *err,          ///< receives the error message
                             size_t errlen       ///< size of @p err
);

/** Apply every option in a file, one per line; '#' starts a comment. @return 0, or -1 with a message in @p err */
[[nodiscard]] int config_read(struct config *cfg, ///< configuration to change
                              FILE *fp,           ///< file to read
                              const char *name,   ///< used in messages: "name:line: problem"
                              char *err,          ///< receives the error message
                              size_t errlen       ///< size of @p err
);

/** Open a file for config_read(). @return 0, or -1 with a message in @p err */
[[nodiscard]] int config_load(struct config *cfg, ///< configuration to change
                              const char *path,   ///< file to read
                              char *err,          ///< receives the error message
                              size_t errlen       ///< size of @p err
);

/** Check that at least one interface and one collector are configured. @return 0, or -1 with a message in @p err */
[[nodiscard]] int config_validate(const struct config *cfg, ///< configuration to check
                                  char *err,                ///< receives the error message
                                  size_t errlen             ///< size of @p err
);

#endif // TCXFLOW_CONFIG_H
