// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Dirk Nehring <dnehring@gmx.net>
/**
 * @file vlan.h
 * @brief VLAN IDs of VLAN interfaces (eth0.100, eth0.100.200)
 *
 * Packets on a VLAN interface carry no tag any more, so its VLAN IDs come from its configuration instead:
 * /proc/net/vlan/config of the current network namespace.
 */

#ifndef TCXFLOW_VLAN_H
#define TCXFLOW_VLAN_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/** Find an interface in a /proc/net/vlan/config listing ("eth0.100 | 100 | eth0"). @return VLAN ID, 0 if not found */
[[nodiscard]] uint16_t vlan_parse(FILE *fp,         ///< the listing
                                  const char *name, ///< interface name
                                  char *lower,      ///< receives the interface the VLAN interface sits on
                                  size_t lowerlen   ///< size of @p lower
);

/**
 * VLAN IDs of an interface in the current network namespace: for eth0.100 outer 100, for a stacked eth0.100.200 outer
 * 100 and inner 200, 0 for interfaces that are no VLAN.
 */
void vlan_of_interface(const char *name, ///< interface name
                       uint16_t *outer,  ///< receives the outer VLAN ID
                       uint16_t *inner   ///< receives the inner VLAN ID (QinQ)
);

#endif // TCXFLOW_VLAN_H
