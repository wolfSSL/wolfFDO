/* fdo_http.c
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
#include "fdo_internal.h"

#define HTTP_LINE_END "\r\n"

/* the connection failed before the server answered: the send itself, or an
 * end of stream before the first response byte (never leaves this file) */
#define HTTP_CLOSED 1

int wolfFDO_HttpInit(WOLFFDO_HTTP* http, const WOLFFDO_NET_CB* net,
                     void* netCtx)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((http != NULL) && (net != NULL) && (net->connect != NULL) &&
        (net->send != NULL) && (net->recv != NULL) && (net->close != NULL)) {
        memset(http, 0, sizeof(*http));
        http->net = net;
        http->netCtx = netCtx;
        http->timeoutMs = WOLFFDO_HTTP_TIMEOUT_MS;
        http->protVer = WOLFFDO_PROTVER;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

int wolfFDO_HttpSetServer(WOLFFDO_HTTP* http, const char* host, uint16_t port,
                          int tls)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((http != NULL) && (host != NULL)) {
        wolfFDO_HttpReset(http);
        http->host = host;
        http->port = port;
        http->tls = tls;
        http->svCertHash = NULL;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

void wolfFDO_HttpSetProtVer(WOLFFDO_HTTP* http, uint16_t protVer)
{
    if (http != NULL) {
        http->protVer = protVer;
    }
}

void wolfFDO_HttpSetServerCertHash(WOLFFDO_HTTP* http, const WOLFFDO_HASH* h)
{
    if (http != NULL) {
        http->svCertHash = h;
    }
}

void wolfFDO_HttpReset(WOLFFDO_HTTP* http)
{
    if (http != NULL) {
        if (http->connected && (http->net != NULL)) {
            (void)http->net->close(http->netCtx);
        }
        http->connected = 0;
        wolfFDO_Zero(http->token, sizeof(http->token));
        http->tokenLen = 0u;
    }
}

static int http_connect(WOLFFDO_HTTP* http)
{
    int ret = WOLFFDO_SUCCESS;

    if (!http->connected) {
        ret = http->net->connect(http->netCtx, http->host, http->port,
                               http->tls, http->svCertHash);
        if (ret == 0) {
            http->connected = 1;
        }
        else {
            ret = WOLFFDO_E_NET;
        }
    }
    return ret;
}

static void http_drop(WOLFFDO_HTTP* http)
{
    if (http->connected) {
        (void)http->net->close(http->netCtx);
        http->connected = 0;
    }
}

int wolfFDO_HttpIEquals(const char* a, const char* b, size_t len)
{
    size_t i;
    char x;
    char y;

    for (i = 0u; i < len; i++) {
        x = a[i];
        y = b[i];
        if ((x >= 'A') && (x <= 'Z')) {
            x = (char)(x + ('a' - 'A'));
        }
        if ((y >= 'A') && (y <= 'Z')) {
            y = (char)(y + ('a' - 'A'));
        }
        if (x != y) {
            return 0;
        }
    }
    return 1;
}

WOLFFDO_WGET_SHARED size_t wolfFDO_HttpHeadEnd(const uint8_t* buf, size_t have,
                                               size_t* scan)
{
    while ((*scan + 3u) < have) {
        if ((buf[*scan] == '\r') && (buf[*scan + 1u] == '\n') &&
            (buf[*scan + 2u] == '\r') && (buf[*scan + 3u] == '\n')) {
            return *scan + 4u;
        }
        (*scan)++;
    }
    return 0u;
}

WOLFFDO_WGET_SHARED int wolfFDO_HttpStatus(const uint8_t* buf, size_t hdrLen,
                                           uint64_t* status)
{
    /* status line: HTTP/1.x SP code SP reason */
    if ((hdrLen < 12u) || (memcmp(buf, "HTTP/1.", 7u) != 0)) {
        return WOLFFDO_E_HTTP;
    }
    return wolfFDO_HttpParseUint((const char*)buf + 9, 3u, status);
}

WOLFFDO_WGET_SHARED int wolfFDO_HttpNextLine(const uint8_t* buf,
                                              size_t hdrLen, size_t* pos,
                                              const char** line,
                                              size_t* lineLen)
{
    const char* l = (const char*)buf + *pos;
    size_t n = 0u;

    if (*pos >= hdrLen) {
        return 0;
    }
    while (((*pos + n + 1u) < hdrLen) &&
           !((l[n] == '\r') && (l[n + 1u] == '\n'))) {
        n++;
    }
    if (n == 0u) {
        return 0;
    }
    *line = l;
    *lineLen = n;
    *pos += n + 2u;
    return 1;
}

int wolfFDO_HttpHeaderIs(const char* line, size_t lineLen, const char* name,
                         size_t nameLen, const char** value, size_t* valueLen)
{
    int match = 0;
    size_t i;

    if ((lineLen > nameLen) && (line[nameLen] == ':')) {
        match = wolfFDO_HttpIEquals(line, name, nameLen);
    }
    if (match) {
        i = nameLen + 1u;
        while ((i < lineLen) && ((line[i] == ' ') || (line[i] == '\t'))) {
            i++;
        }
        *value = line + i;
        *valueLen = lineLen - i;
    }
    return match;
}

int wolfFDO_HttpParseUint(const char* s, size_t len, uint64_t* out)
{
    int ret = WOLFFDO_E_HTTP;
    uint64_t v = 0u;
    size_t i;

    if (len > 0u) {
        ret = WOLFFDO_SUCCESS;
        for (i = 0u; i < len; i++) {
            if ((s[i] < '0') || (s[i] > '9') || (v > (UINT64_MAX / 10u)) ||
                ((v == (UINT64_MAX / 10u)) &&
                 ((uint64_t)(s[i] - '0') > (UINT64_MAX % 10u)))) {
                ret = WOLFFDO_E_HTTP;
                break;
            }
            v = (v * 10u) + (uint64_t)(s[i] - '0');
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        *out = v;
    }
    return ret;
}

/* Fill buf until it holds the end of the header block; returns the header
 * length (including the blank line) through hdrLen and the number of bytes
 * read through total. */
static int http_read_header(WOLFFDO_HTTP* http, uint8_t* buf, size_t bufSz,
                            size_t* total, size_t* hdrLen)
{
    int ret = WOLFFDO_SUCCESS;
    size_t got = 0u;
    size_t have = 0u;
    size_t scan = 0u;
    int found = 0;

    while ((ret == WOLFFDO_SUCCESS) && !found) {
        if (have >= bufSz) {
            ret = WOLFFDO_E_BUFFER_SMALL;
            break;
        }
        ret = http->net->recv(http->netCtx, buf + have, bufSz - have, &got,
                              http->timeoutMs);
        if ((ret == 0) && (got == 0u) && (have == 0u)) {
            ret = HTTP_CLOSED;
            break;
        }
        if ((ret != 0) || (got == 0u)) {
            ret = WOLFFDO_E_NET;
            break;
        }
        have += got;
        *hdrLen = wolfFDO_HttpHeadEnd(buf, have, &scan);
        found = (*hdrLen != 0u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        *total = have;
    }
    return ret;
}

/* Send the request head and body, then read the response header. */
static int http_exchange(WOLFFDO_HTTP* http, const char* req, size_t reqLen,
                         uint8_t* buf, size_t bufSz, size_t bodyLen,
                         size_t* total, size_t* hdrLen)
{
    int ret = WOLFFDO_SUCCESS;

    if ((http->net->send(http->netCtx, (const uint8_t*)req, reqLen) != 0) ||
        ((bodyLen > 0u) &&
         (http->net->send(http->netCtx, buf, bodyLen) != 0))) {
        ret = HTTP_CLOSED;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = http_read_header(http, buf, bufSz, total, hdrLen);
    }
    return ret;
}

WOLFFDO_WGET_SHARED size_t wolfFDO_HttpPut(char* req, size_t reqSz, size_t pos,
                                           const char* s)
{
    size_t len = strlen(s);

    if ((pos == 0u) || ((pos + len) >= reqSz)) {
        return 0u;
    }
    memcpy(req + pos, s, len);
    return pos + len;
}

WOLFFDO_WGET_SHARED size_t wolfFDO_HttpPutUint(char* req, size_t reqSz,
                                               size_t pos, unsigned v)
{
    char digits[12];
    size_t n = 0u;

    do {
        digits[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0u);
    if ((pos == 0u) || ((pos + n) >= reqSz)) {
        return 0u;
    }
    while (n > 0u) {
        req[pos++] = digits[--n];
    }
    return pos;
}

WOLFFDO_WGET_SHARED size_t wolfFDO_HttpPutHost(char* req, size_t reqSz,
                                               size_t pos, const char* host,
                                               uint16_t port)
{
    if (strchr(host, ':') != NULL) {
        pos = wolfFDO_HttpPut(req, reqSz, pos, "[");
        pos = wolfFDO_HttpPut(req, reqSz, pos, host);
        pos = wolfFDO_HttpPut(req, reqSz, pos, "]:");
    }
    else {
        pos = wolfFDO_HttpPut(req, reqSz, pos, host);
        pos = wolfFDO_HttpPut(req, reqSz, pos, ":");
    }
    return wolfFDO_HttpPutUint(req, reqSz, pos, port);
}

/* POST /fdo/200/msg/<type>: the request head up to the empty line */
static size_t build_request(const WOLFFDO_HTTP* http, uint8_t msgType,
                            size_t bodyLen, char* req, size_t reqSz)
{
    size_t pos = 1u;

    req[0] = 'P';
    pos = wolfFDO_HttpPut(req, reqSz, pos, "OST ");
    pos = wolfFDO_HttpPut(req, reqSz, pos, (http->protVer == WOLFFDO_PROTVER_11)
                                       ? WOLFFDO_URL_PREFIX_11
                                       : WOLFFDO_URL_PREFIX);
    pos = wolfFDO_HttpPutUint(req, reqSz, pos, msgType);
    pos = wolfFDO_HttpPut(req, reqSz, pos, " HTTP/1.1" HTTP_LINE_END "Host: ");
    pos = wolfFDO_HttpPutHost(req, reqSz, pos, http->host, http->port);
    pos = wolfFDO_HttpPut(req, reqSz, pos, HTTP_LINE_END
                  "Content-Type: application/cbor" HTTP_LINE_END
                  "Content-Length: ");
    pos = wolfFDO_HttpPutUint(req, reqSz, pos, (unsigned)bodyLen);
    pos = wolfFDO_HttpPut(req, reqSz, pos, HTTP_LINE_END);
    if (http->tokenLen > 0u) {
        pos = wolfFDO_HttpPut(req, reqSz, pos, "Authorization: ");
        pos = wolfFDO_HttpPut(req, reqSz, pos, http->token);
        pos = wolfFDO_HttpPut(req, reqSz, pos, HTTP_LINE_END);
    }
    return wolfFDO_HttpPut(req, reqSz, pos, HTTP_LINE_END);
}

int wolfFDO_HttpPost(WOLFFDO_HTTP* http, uint8_t msgType, uint8_t* buf,
                     size_t bufSz, size_t bodyLen, size_t* respLen,
                     uint8_t* respType)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    char req[256 + WOLFFDO_MAX_TOKEN_SZ];
    size_t n;
    size_t total = 0u;
    size_t hdrLen = 0u;
    size_t pos;
    uint64_t status = 0u;
    uint64_t contentLen = 0u;
    int haveLen = 0;
    int haveType = 0;
    int closeAfter = 0;
    int reused = 0;
    uint64_t v;
    const char* line = NULL;
    size_t lineLen = 0u;
    const char* val = NULL;
    size_t valLen = 0u;

    if ((http != NULL) && (http->host != NULL) && (buf != NULL) &&
        (bodyLen <= bufSz) && (respLen != NULL) && (respType != NULL)) {
        n = build_request(http, msgType, bodyLen, req, sizeof(req));
        if (n == 0u) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        else {
            reused = http->connected;
            ret = http_connect(http);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = http_exchange(http, req, n, buf, bufSz, bodyLen, &total,
                                &hdrLen);
            /* a kept-alive connection the server closed while it sat idle:
             * nothing came back, so the body (still in buf) goes once more
             * on a fresh connection. The resend is the same bytes, which a
             * server that did act on them refuses as out of sequence. */
            if ((ret == HTTP_CLOSED) && reused) {
                http_drop(http);
                ret = http_connect(http);
                if (ret == WOLFFDO_SUCCESS) {
                    ret = http_exchange(http, req, n, buf, bufSz, bodyLen,
                                        &total, &hdrLen);
                }
            }
            if (ret == HTTP_CLOSED) {
                ret = WOLFFDO_E_NET;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            (wolfFDO_HttpStatus(buf, hdrLen, &status) != WOLFFDO_SUCCESS)) {
            ret = WOLFFDO_E_HTTP;
        }
        pos = 0u;
        while ((ret == WOLFFDO_SUCCESS) &&
               wolfFDO_HttpNextLine(buf, hdrLen, &pos, &line, &lineLen)) {
            if (wolfFDO_HttpHeaderIs(line, lineLen, "Content-Length", 14u,
                                     &val, &valLen)) {
                ret = wolfFDO_HttpParseUint(val, valLen, &contentLen);
                haveLen = 1;
            }
            else if (wolfFDO_HttpHeaderIs(line, lineLen, "Message-Type", 12u,
                                          &val, &valLen)) {
                ret = wolfFDO_HttpParseUint(val, valLen, &v);
                if ((ret == WOLFFDO_SUCCESS) && (v <= 0xFFu)) {
                    *respType = (uint8_t)v;
                    haveType = 1;
                }
            }
            else if (wolfFDO_HttpHeaderIs(line, lineLen, "Authorization", 13u,
                                          &val, &valLen)) {
                if (valLen >= WOLFFDO_MAX_TOKEN_SZ) {
                    ret = WOLFFDO_E_BUFFER_SMALL;
                }
                else {
                    memcpy(http->token, val, valLen);
                    http->token[valLen] = '\0';
                    http->tokenLen = valLen;
                }
            }
            else if (wolfFDO_HttpHeaderIs(line, lineLen, "Transfer-Encoding",
                                          17u, &val, &valLen)) {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
            else if (wolfFDO_HttpHeaderIs(line, lineLen, "Connection", 10u,
                                          &val, &valLen)) {
                if ((valLen == 5u) && (memcmp(val, "close", 5u) == 0)) {
                    closeAfter = 1;
                }
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (!haveLen || (contentLen > bufSz)) {
                ret = haveLen ? WOLFFDO_E_BUFFER_SMALL : WOLFFDO_E_HTTP;
            }
        }
        /* only a 2xx carries a protocol message; a server error without a
         * Message-Type is read as an ErrorMessage, anything else is HTTP
         * trouble */
        if ((ret == WOLFFDO_SUCCESS) && ((status < 200u) || (status >= 300u)) &&
            !(haveType && (*respType == WOLFFDO_MSG_ERROR)) &&
            !(!haveType && (status >= 500u))) {
            ret = WOLFFDO_E_HTTP;
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* move the body to the front of the buffer and finish reading */
            size_t have = total - hdrLen;
            memmove(buf, buf + hdrLen, have);
            while ((ret == WOLFFDO_SUCCESS) && (have < (size_t)contentLen)) {
                size_t got = 0u;
                if (http->net->recv(http->netCtx, buf + have,
                                    (size_t)contentLen - have, &got,
                                    http->timeoutMs) != 0) {
                    ret = WOLFFDO_E_NET;
                }
                else if (got == 0u) {
                    ret = WOLFFDO_E_NET;
                }
                else {
                    have += got;
                }
            }
            if (ret == WOLFFDO_SUCCESS) {
                *respLen = (size_t)contentLen;
                if (!haveType) {
                    if (status >= 500u) {
                        *respType = WOLFFDO_MSG_ERROR;
                    }
                    else {
                        ret = WOLFFDO_E_HTTP;
                    }
                }
            }
        }
        if ((ret != WOLFFDO_SUCCESS) || closeAfter) {
            http_drop(http);
        }
    }
    return ret;
}
