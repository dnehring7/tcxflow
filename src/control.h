// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file control.h
 * @brief Control socket: lets "tcxflow stats" and "tcxflow interfaces" query the running exporter
 *
 * Protocol: the client connects to the Unix socket, sends one line ("stats" or "interfaces") and reads plain text until
 * the daemon closes the connection.
 */

#ifndef TCXFLOW_CONTROL_H
#define TCXFLOW_CONTROL_H

#include <stddef.h>
#include <stdio.h>

/**
 * Create the listening socket (mode 0600) and, if missing, its parent directory. An exclusive lock on "path.lock"
 * guards it: a socket nobody listens on is left over and replaced.
 * @return descriptor, or -1: EADDRINUSE if another tcxflow holds the lock or another program listens there, EEXIST if
 *         something other than a socket is there
 */
[[nodiscard]] int control_listen(const char *path, ///< socket path
                                 int *lock_fd      ///< receives the lock's descriptor; keep it open like the socket
);

/**
 * Accept one pending client and read its command line, waiting 200 ms at most.
 * @return non-blocking client descriptor (reply with dprintf(), then close it), or -1
 */
[[nodiscard]] int control_accept(int listen_fd, ///< descriptor from control_listen()
                                 char *cmd,     ///< receives the command, without the newline
                                 size_t cmdlen  ///< size of @p cmd
);

/** Client side: send a command and copy the reply. @return 0, or -1 (ENODATA: no reply at all, not tcxflow) */
[[nodiscard]] int control_request(const char *path, ///< control socket of the daemon
                                  const char *cmd,  ///< "stats" or "interfaces"
                                  FILE *out         ///< receives the reply
);

#endif // TCXFLOW_CONTROL_H
