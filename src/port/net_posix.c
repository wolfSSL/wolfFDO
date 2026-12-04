/* net_posix.c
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

#define _POSIX_C_SOURCE 200112L

#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_posix.h>

static int posix_connect(void* ctx, const char* host, uint16_t port, int tls,
                         const WOLFFDO_HASH* svCertHash)
{
    WOLFFDO_NET_POSIX* n = (WOLFFDO_NET_POSIX*)ctx;
    struct addrinfo hints;
    struct addrinfo* res = NULL;
    struct addrinfo* ai;
    char portStr[8];
    int ret = -1;

    (void)svCertHash;
    if ((n == NULL) || tls) {
        return -1;
    }
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portStr, sizeof(portStr), "%u", (unsigned)port);
    if (getaddrinfo(host, portStr, &hints, &res) != 0) {
        return -1;
    }
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            continue;
        }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            n->fd = fd;
            ret = 0;
            break;
        }
        close(fd);
    }
    freeaddrinfo(res);
    return ret;
}

static int posix_send(void* ctx, const uint8_t* buf, size_t sz)
{
    WOLFFDO_NET_POSIX* n = (WOLFFDO_NET_POSIX*)ctx;
    size_t done = 0u;

    while (done < sz) {
        ssize_t w = send(n->fd, buf + done, sz - done, 0);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int posix_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                      uint32_t timeoutMs)
{
    WOLFFDO_NET_POSIX* n = (WOLFFDO_NET_POSIX*)ctx;
    struct pollfd pfd;
    ssize_t r;

    pfd.fd = n->fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, (int)timeoutMs) <= 0) {
        return -1;
    }
    r = recv(n->fd, buf, sz, 0);
    if (r < 0) {
        return -1;
    }
    *got = (size_t)r;
    return 0;
}

static int posix_close(void* ctx)
{
    WOLFFDO_NET_POSIX* n = (WOLFFDO_NET_POSIX*)ctx;

    if (n->fd >= 0) {
        close(n->fd);
        n->fd = -1;
    }
    return 0;
}

const WOLFFDO_NET_CB wolfFDO_NetPosix = {
    posix_connect, posix_send, posix_recv, posix_close
};

int wolfFDO_NetPosixInit(WOLFFDO_NET_POSIX* n)
{
    if (n == NULL) {
        return WOLFFDO_E_INVALID_ARG;
    }
    n->fd = -1;
    return WOLFFDO_SUCCESS;
}
