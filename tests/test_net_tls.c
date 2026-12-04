/* test_net_tls.c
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

/* The TLS transport against a bare loopback listener: a TLS connection
 * with no trust anchor is refused before any handshake, a plain one and a
 * development-mode one go through. */

#include <unistd.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <wolffdo/port/net_posix.h>
#include <wolffdo/port/net_tls.h>
#include "test_suite.h"

/* TLS over a fresh POSIX transport */
static int tls_init(WOLFFDO_NET_TLS* n, WOLFFDO_NET_POSIX* tcp)
{
    wolfFDO_NetPosixInit(tcp);
    return wolfFDO_NetTlsInit(n, &wolfFDO_NetPosix, tcp);
}

static int listen_loopback(uint16_t* port)
{
    struct sockaddr_in sa;
    socklen_t len = (socklen_t)sizeof(sa);
    int fd;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if ((bind(fd, (struct sockaddr*)&sa, len) != 0) ||
        (listen(fd, 8) != 0) ||
        (getsockname(fd, (struct sockaddr*)&sa, &len) != 0)) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

static int test_tls_fail_closed(void)
{
    WOLFFDO_NET_POSIX tcp;
    WOLFFDO_NET_TLS n;
    uint16_t port = 0u;
    int lfd;
    int cfd;

    lfd = listen_loopback(&port);
    CHECK(lfd >= 0);
    CHECK(tls_init(&n, &tcp) == 0);

    /* no RendezvousInfo hash, no pin, no CA: refused with the socket shut */
    CHECK(wolfFDO_NetTls.connect(&n, "127.0.0.1", port, 1, NULL) != 0);
    CHECK(tcp.fd < 0);
    CHECK(n.ssl == NULL);
    /* the refused connection still sits in the listener's queue */
    cfd = accept(lfd, NULL, NULL);
    CHECK(cfd >= 0);
    close(cfd);

    /* a plain connection is not the transport's business */
    CHECK(wolfFDO_NetTls.connect(&n, "127.0.0.1", port, 0, NULL) == 0);
    CHECK(tcp.fd >= 0);
    CHECK(wolfFDO_NetTls.close(&n) == 0);

    wolfFDO_NetTlsFree(&n);
    close(lfd);
    return 0;
}

static int test_tls_pin_mismatch(void)
{
    WOLFFDO_NET_POSIX tcp;
    WOLFFDO_NET_TLS n;
    WOLFFDO_HASH pin;
    uint16_t port = 0u;
    int lfd;
    int ret;
    pid_t child;

    lfd = listen_loopback(&port);
    CHECK(lfd >= 0);
    CHECK(tls_init(&n, &tcp) == 0);
    memset(&pin, 0, sizeof(pin));
    pin.type = WOLFFDO_HASH_SHA256;
    pin.len = 32u;
    CHECK(wolfFDO_NetTlsSetPin(&n, &pin) == 0);

    /* with a pin the handshake is attempted; a child answers the
     * ClientHello with garbage, so it fails and the socket is closed */
    child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd >= 0) {
            (void)!write(cfd, "no", 2u);
            close(cfd);
        }
        _exit(0);
    }
    ret = wolfFDO_NetTls.connect(&n, "127.0.0.1", port, 1, NULL);
    (void)waitpid(child, NULL, 0);
    CHECK(ret != 0);
    CHECK(tcp.fd < 0);

    wolfFDO_NetTlsFree(&n);
    close(lfd);
    return 0;
}

int test_net_tls(void)
{
    int failures = 0;

    printf("--- TLS transport ---\n");
    RUN(test_tls_fail_closed);
    RUN(test_tls_pin_mismatch);
    return failures;
}
