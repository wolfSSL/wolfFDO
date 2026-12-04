/* config.h
 *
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

/* wolfIP configuration for tests/test_wolfip.c: the socket count and
 * buffer sizes of the NUCLEO-H563ZI agent (examples/stm32h563/config.h),
 * a static address instead of DHCP, and the server stack as the DNS
 * server. */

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
#define WOLFIP_ENABLE_DHCP       0
#define WOLFIP_VLAN              0
#define WOLFIP_VLAN_MAX          4

#define WOLFIP_STATIC_DNS_IP     "10.0.0.1"

#endif /* WOLF_CONFIG_H */
