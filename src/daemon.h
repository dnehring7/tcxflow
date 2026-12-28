// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file daemon.h
 * @brief The exporter: attach, meter, aggregate, export, answer control requests
 */

#ifndef TCXFLOW_DAEMON_H
#define TCXFLOW_DAEMON_H

#include "config.h"

/**
 * Run the exporter until SIGTERM, SIGINT or SIGHUP, or until a metered interface or its namespace disappears or the
 * flow maps cannot be drained for a while. Every cached flow is exported before it returns.
 *
 * The sockets are created first, in the namespace tcxflow was started in; then the BPF program is loaded, and tcxflow
 * enters cfg->netns (if set) and attaches to the interfaces there.
 * @return exit status: 0, or 1 on errors, a vanished interface or messages of the final export that could not be sent
 */
[[nodiscard]] int daemon_run(const struct config *cfg /**< validated configuration */);

#endif // TCXFLOW_DAEMON_H
