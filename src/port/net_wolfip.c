/* net_wolfip.c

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

#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_wolfip.h>

/* the DNS client calls back without an argument, so the instance waiting
 * on a lookup is named here: one lookup at a time */
static WOLFFDO_NET_WOLFIP* dnsActive;

static void dns_cb(uint32_t ip)
{
    if (dnsActive != NULL) {
        dnsActive->dnsIp = ip;
        dnsActive->dnsDone = 1;
    }
}

static void step(WOLFFDO_NET_WOLFIP* n)
{
    (void)wolfIP_poll(n->stack, (uint64_t)n->nowMs());
}

static uint32_t since(const WOLFFDO_NET_WOLFIP* n, uint32_t start)
{
    return n->nowMs() - start;
}

static int parse_ip4(const char* host, ip4* out)
{
    uint32_t v = 0u;
    uint32_t part = 0u;
    int dots = 0;
    int digits = 0;

    for (; *host != '\0'; host++) {
        if ((*host >= '0') && (*host <= '9')) {
            part = (part * 10u) + (uint32_t)(*host - '0');
            if (part > 255u) {
                return 0;
            }
            digits++;
        }
        else if ((*host == '.') && (digits > 0) && (dots < 3)) {
            v = (v << 8) | part;
            part = 0u;
            digits = 0;
            dots++;
        }
        else {
            return 0;
        }
    }
    if ((dots != 3) || (digits == 0)) {
        return 0;
    }
    *out = (v << 8) | part;
    return 1;
}

static int fail(WOLFFDO_NET_WOLFIP* n, int op, int rc)
{
    n->lastOp = op;
    n->lastRc = rc;
    return -1;
}

static int resolve(WOLFFDO_NET_WOLFIP* n, const char* host, ip4* out)
{
    uint16_t id = 0u;
    uint32_t start;
    int rc;

    if (parse_ip4(host, out)) {
        return 0;
    }
    n->dnsDone = 0;
    n->dnsIp = 0u;
    dnsActive = n;
    rc = nslookup(n->stack, host, &id, dns_cb);
    if (rc < 0) {
        dnsActive = NULL;
        return fail(n, WOLFFDO_NET_WOLFIP_OP_DNS, rc);
    }
    start = n->nowMs();
    while (!n->dnsDone && (since(n, start) < n->connectTimeoutMs)) {
        step(n);
    }
    dnsActive = NULL;
    if (!n->dnsDone || (n->dnsIp == 0u)) {
        return fail(n, WOLFFDO_NET_WOLFIP_OP_DNS, 0);
    }
    *out = n->dnsIp;
    return 0;
}

static int wip_close(void* ctx)
{
    WOLFFDO_NET_WOLFIP* n = (WOLFFDO_NET_WOLFIP*)ctx;

    uint32_t start;
    int rc;

    if ((n != NULL) && (n->fd >= 0)) {
        /* the slot is free again once the FIN handshake has run */
        start = n->nowMs();
        do {
            rc = wolfIP_sock_close(n->stack, n->fd);
            step(n);
        } while ((rc == -WOLFIP_EAGAIN) && (since(n, start) < 1000u));
        n->fd = -1;
    }
    return 0;
}

static int wip_connect(void* ctx, const char* host, uint16_t port, int tls,
                       const WOLFFDO_HASH* svCertHash)
{
    WOLFFDO_NET_WOLFIP* n = (WOLFFDO_NET_WOLFIP*)ctx;
    struct wolfIP_sockaddr_in addr;
    ip4 ip = 0u;
    uint32_t start;
    int rc;

    (void)svCertHash;
    if ((n == NULL) || (n->stack == NULL) || tls) {
        return -1;
    }
    (void)wip_close(n);
    if (resolve(n, host, &ip) != 0) {
        return -1;
    }
    n->fd = wolfIP_sock_socket(n->stack, AF_INET, IPSTACK_SOCK_STREAM, 0);
    if (n->fd < 0) {
        rc = n->fd;
        n->fd = -1;
        return fail(n, WOLFFDO_NET_WOLFIP_OP_SOCKET, rc);
    }
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(port);
    addr.sin_addr.s_addr = ee32(ip);
    start = n->nowMs();
    do {
        rc = wolfIP_sock_connect(n->stack, n->fd,
                                 (struct wolfIP_sockaddr*)&addr, sizeof(addr));
        if (rc == -WOLFIP_EAGAIN) {
            step(n);
        }
    } while ((rc == -WOLFIP_EAGAIN) && (since(n, start) < n->connectTimeoutMs));
    if (rc != 0) {
        (void)wip_close(n);
        return fail(n, WOLFFDO_NET_WOLFIP_OP_CONNECT, rc);
    }
    return 0;
}

static int wip_send(void* ctx, const uint8_t* buf, size_t sz)
{
    WOLFFDO_NET_WOLFIP* n = (WOLFFDO_NET_WOLFIP*)ctx;
    size_t done = 0u;
    uint32_t start;
    int w;

    if ((n == NULL) || (n->fd < 0)) {
        return -1;
    }
    start = n->nowMs();
    while (done < sz) {
        w = wolfIP_sock_send(n->stack, n->fd, buf + done, sz - done, 0);
        if (w > 0) {
            done += (size_t)w;
            start = n->nowMs();
        }
        else if ((w == -WOLFIP_EAGAIN) || (w == 0)) {
            if (since(n, start) >= n->connectTimeoutMs) {
                return fail(n, WOLFFDO_NET_WOLFIP_OP_SEND, w);
            }
            step(n);
        }
        else {
            return fail(n, WOLFFDO_NET_WOLFIP_OP_SEND, w);
        }
    }
    step(n);
    return 0;
}

static int wip_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                    uint32_t timeoutMs)
{
    WOLFFDO_NET_WOLFIP* n = (WOLFFDO_NET_WOLFIP*)ctx;
    uint32_t start;
    int r;

    if ((n == NULL) || (n->fd < 0) || (got == NULL)) {
        return -1;
    }
    start = n->nowMs();
    for (;;) {
        r = wolfIP_sock_recv(n->stack, n->fd, buf, sz, 0);
        if (r > 0) {
            *got = (size_t)r;
            return 0;
        }
        if (r == -WOLFIP_EAGAIN) {
            if (since(n, start) >= timeoutMs) {
                return fail(n, WOLFFDO_NET_WOLFIP_OP_RECV, r);
            }
            step(n);
            continue;
        }
        /* closed by the peer or torn down */
        n->lastOp = WOLFFDO_NET_WOLFIP_OP_RECV;
        n->lastRc = r;
        *got = 0u;
        return 0;
    }
}

const WOLFFDO_NET_CB wolfFDO_NetWolfIP = {
    wip_connect, wip_send, wip_recv, wip_close
};

int wolfFDO_NetWolfIPInit(WOLFFDO_NET_WOLFIP* n, struct wolfIP* stack,
                          uint32_t (*nowMs)(void))
{
    if ((n == NULL) || (stack == NULL) || (nowMs == NULL)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    n->stack = stack;
    n->nowMs = nowMs;
    n->connectTimeoutMs = 10000u;
    n->fd = -1;
    n->lastOp = 0;
    n->lastRc = 0;
    n->dnsIp = 0u;
    n->dnsDone = 0;
    return WOLFFDO_SUCCESS;
}
