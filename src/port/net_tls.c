/* net_tls.c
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

#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_tls.h>
#include <wolfssl/error-ssl.h>

/* The pin wins over the chain: a certificate that hashes to the pinned
 * value is accepted whatever the CA check said. */
static int pin_verify(int preverify, WOLFSSL_X509_STORE_CTX* store)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)store->userCtx;
    const WOLFFDO_HASH* pin;
    WOLFFDO_HASH h;

    if ((n == NULL) || (store->totalCerts < 1) || (store->certs == NULL)) {
        return preverify;
    }
    pin = (n->connPin != NULL) ? n->connPin : (n->havePin ? &n->pin : NULL);
    if (pin == NULL) {
        return preverify;
    }
    if ((wolfFDO_Hash(pin->type, store->certs[0].buffer,
                      (size_t)store->certs[0].length, &h) == WOLFFDO_SUCCESS) &&
        (h.len == pin->len) && wolfFDO_CtEqual(h.val, pin->val, h.len)) {
        return 1;
    }
    return 0;
}

/* a name has a letter in it; an IPv6 literal has letters too but always a
 * colon, which no name does */
static int is_dns_name(const char* host)
{
    size_t i;
    int letter = 0;

    for (i = 0u; host[i] != '\0'; i++) {
        if (host[i] == ':') {
            return 0;
        }
        if (((host[i] >= 'a') && (host[i] <= 'z')) ||
            ((host[i] >= 'A') && (host[i] <= 'Z'))) {
            letter = 1;
        }
    }
    return letter;
}

/* wolfSSL reads and writes through the transport underneath; a read
 * waits as long as the caller's recv was told to (the handshake timeout
 * during connect). A read that times out is would-block to wolfSSL, which
 * keeps a partial record and the session for the next read; wolfSSL takes
 * a timeout as fatal. */
static int tls_io_recv(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;
    size_t got = 0u;

    (void)ssl;
    if ((n == NULL) || (sz <= 0)) {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (n->tcp->recv(n->tcpCtx, (uint8_t*)buf, (size_t)sz, &got,
                     n->ioTimeoutMs) != 0) {
        return WOLFSSL_CBIO_ERR_WANT_READ;
    }
    if (got == 0u) {
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    return (int)got;
}

static int tls_io_send(WOLFSSL* ssl, char* buf, int sz, void* ctx)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;

    (void)ssl;
    if ((n == NULL) || (sz <= 0)) {
        return WOLFSSL_CBIO_ERR_GENERAL;
    }
    if (n->tcp->send(n->tcpCtx, (const uint8_t*)buf, (size_t)sz) != 0) {
        return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    }
    return sz;
}

static int tls_connect(void* ctx, const char* host, uint16_t port, int tls,
                       const WOLFFDO_HASH* svCertHash)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;
    int ret;

    if ((n == NULL) || (n->ctx == NULL)) {
        return -1;
    }
    ret = n->tcp->connect(n->tcpCtx, host, port, 0, NULL);
    if ((ret != 0) || !tls) {
        return ret;
    }
    n->connPin = svCertHash;
    if ((svCertHash == NULL) && !n->havePin && !n->haveCa &&
        !n->allowUnverified) {
        (void)n->tcp->close(n->tcpCtx);
        return -1;
    }
    n->ssl = wolfSSL_new(n->ctx);
    ret = (n->ssl != NULL) ? 0 : -1;
    if (ret == 0) {
        wolfSSL_SetIOReadCtx(n->ssl, n);
        wolfSSL_SetIOWriteCtx(n->ssl, n);
    }
    if ((ret == 0) && is_dns_name(host)) {
        (void)wolfSSL_UseSNI(n->ssl, WOLFSSL_SNI_HOST_NAME, host,
                             (word16)strlen(host));
    }
    /* CA mode binds the certificate to the host: a DNS name against the
     * name entries, an address against the IP entries (wolfSSL built with
     * WOLFSSL_IP_ALT_NAME) */
    if ((ret == 0) && n->haveCa && (svCertHash == NULL) && !n->havePin) {
        ret = ((is_dns_name(host)
                    ? wolfSSL_check_domain_name(n->ssl, host)
                    : wolfSSL_check_ip_address(n->ssl, host)) ==
               WOLFSSL_SUCCESS) ? 0 : -1;
    }
    if (ret == 0) {
        if ((svCertHash == NULL) && !n->havePin && n->allowUnverified &&
            !n->haveCa) {
            wolfSSL_set_verify(n->ssl, WOLFSSL_VERIFY_NONE, NULL);
        }
        else {
            wolfSSL_set_verify(n->ssl, WOLFSSL_VERIFY_PEER, pin_verify);
            wolfSSL_SetCertCbCtx(n->ssl, n);
        }
        n->ioTimeoutMs = n->handshakeTimeoutMs;
        ret = (wolfSSL_connect(n->ssl) == WOLFSSL_SUCCESS) ? 0 : -1;
    }
    if (ret != 0) {
        if (n->ssl != NULL) {
            wolfSSL_free(n->ssl);
            n->ssl = NULL;
        }
        (void)n->tcp->close(n->tcpCtx);
    }
    return ret;
}

static int tls_send(void* ctx, const uint8_t* buf, size_t sz)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;
    size_t done = 0u;
    int w;

    if (n->ssl == NULL) {
        return n->tcp->send(n->tcpCtx, buf, sz);
    }
    while (done < sz) {
        w = wolfSSL_write(n->ssl, buf + done, (int)(sz - done));
        if (w <= 0) {
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int tls_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                    uint32_t timeoutMs)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;
    int r;
    int err;

    if (n->ssl == NULL) {
        return n->tcp->recv(n->tcpCtx, buf, sz, got, timeoutMs);
    }
    n->ioTimeoutMs = timeoutMs;
    r = wolfSSL_read(n->ssl, buf, (int)sz);
    if (r > 0) {
        *got = (size_t)r;
        return 0;
    }
    /* close_notify, or the transport closed without one: end of stream */
    err = wolfSSL_get_error(n->ssl, r);
    if ((r == 0) || (err == WOLFSSL_ERROR_ZERO_RETURN) ||
        (err == SOCKET_PEER_CLOSED_E)) {
        *got = 0u;
        return 0;
    }
    return -1;
}

static int tls_close(void* ctx)
{
    WOLFFDO_NET_TLS* n = (WOLFFDO_NET_TLS*)ctx;

    if (n->ssl != NULL) {
        (void)wolfSSL_shutdown(n->ssl);
        wolfSSL_free(n->ssl);
        n->ssl = NULL;
    }
    n->connPin = NULL;
    return n->tcp->close(n->tcpCtx);
}

const WOLFFDO_NET_CB wolfFDO_NetTls = { tls_connect, tls_send, tls_recv,
                                        tls_close };

int wolfFDO_NetTlsInit(WOLFFDO_NET_TLS* n, const WOLFFDO_NET_CB* tcp,
                       void* tcpCtx)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((n != NULL) && (tcp != NULL) && (tcp->connect != NULL) &&
        (tcp->send != NULL) && (tcp->recv != NULL) && (tcp->close != NULL)) {
        memset(n, 0, sizeof(*n));
        n->tcp = tcp;
        n->tcpCtx = tcpCtx;
        n->handshakeTimeoutMs = WOLFFDO_HTTP_TIMEOUT_MS;
        ret = (wolfSSL_Init() == WOLFSSL_SUCCESS) ? WOLFFDO_SUCCESS
                                                  : WOLFFDO_E_CRYPTO;
        if (ret == WOLFFDO_SUCCESS) {
            n->ctx = wolfSSL_CTX_new(wolfTLS_client_method());
            if (n->ctx == NULL) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            wolfSSL_CTX_SetIORecv(n->ctx, tls_io_recv);
            wolfSSL_CTX_SetIOSend(n->ctx, tls_io_send);
        }
    }
    return ret;
}

int wolfFDO_NetTlsSetCa(WOLFFDO_NET_TLS* n, const uint8_t* ca, size_t caLen,
                        int format)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((n != NULL) && (n->ctx != NULL) && (ca != NULL)) {
        ret = (wolfSSL_CTX_load_verify_buffer(n->ctx, ca, (long)caLen,
                                              format) == WOLFSSL_SUCCESS)
                  ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
        n->haveCa = (ret == WOLFFDO_SUCCESS);
    }
    return ret;
}

int wolfFDO_NetTlsSetPin(WOLFFDO_NET_TLS* n, const WOLFFDO_HASH* pin)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((n != NULL) && (pin != NULL) &&
        (wolfFDO_HashLen(pin->type) == (int)pin->len)) {
        n->pin = *pin;
        n->havePin = 1;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

void wolfFDO_NetTlsFree(WOLFFDO_NET_TLS* n)
{
    if (n != NULL) {
        if (n->ssl != NULL) {
            wolfSSL_free(n->ssl);
            n->ssl = NULL;
        }
        if (n->ctx != NULL) {
            wolfSSL_CTX_free(n->ctx);
            n->ctx = NULL;
        }
        wolfSSL_Cleanup();
    }
}
