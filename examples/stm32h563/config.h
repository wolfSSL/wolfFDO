/* config.h

 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfFDO.
 *
 * wolfFDO is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfFDO is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/* wolfIP configuration for the wolfFDO agent on the NUCLEO-H563ZI: one
 * Ethernet interface, DHCP, the TCP connection to the FDO servers plus
 * the UDP sockets DHCP and DNS use internally. */

#ifndef WOLF_CONFIG_H
#define WOLF_CONFIG_H

#define CONFIG_IPFILTER          0
#define ETHERNET
#define LINK_MTU                 1536
#define MAX_TCPSOCKETS           4
#define MAX_UDPSOCKETS           2
#define MAX_ICMPSOCKETS          1
#define RXBUF_SIZE               (LINK_MTU * 2)
#define TXBUF_SIZE               (LINK_MTU * 2)
#define MAX_NEIGHBORS            16
#define WOLFIP_MAX_INTERFACES    1
#define WOLFIP_ENABLE_FORWARDING 0
#define WOLFIP_ENABLE_LOOPBACK   0
#define WOLFIP_ENABLE_DHCP       1
#define WOLFIP_VLAN              0
#define WOLFIP_VLAN_MAX          4

/* static fallback when no lease arrives; each can be set from EXTRA_CFLAGS */
#ifndef WOLFIP_IP
#define WOLFIP_IP                "192.168.1.230"
#endif
#ifndef WOLFIP_NETMASK
#define WOLFIP_NETMASK           "255.255.255.0"
#endif
#ifndef WOLFIP_GW
#define WOLFIP_GW                "192.168.1.1"
#endif
#ifndef WOLFIP_STATIC_DNS_IP
#define WOLFIP_STATIC_DNS_IP     "192.168.1.1"
#endif

#define DHCP
#define DHCP_DISCOVER_RETRIES    3
#define DHCP_REQUEST_RETRIES     3

#endif /* WOLF_CONFIG_H */
