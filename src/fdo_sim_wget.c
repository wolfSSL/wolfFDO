/* fdo_sim_wget.c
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

/* fdo.wget device module (fdo-sim): the Owner sends active, optionally
 * sha-384, then name and url; the device fetches the URL over a connection
 * of its own, a slice per round, into the download sink, and answers done
 * with the byte count or error with a reason. A failed fetch is reported
 * that way and does not end TO2. */

#include <string.h>
#include "fdo_internal.h"

#ifndef WOLFFDO_NO_WGET

#define WG_MODULE  "fdo.wget"
#define WG_LINE_END "\r\n"

/* fetch states */
#define WG_IDLE    0
#define WG_START   1    /* url taken: connect and ask on the next round */
#define WG_HEADER  2
#define WG_BODY    3

/* chunked body states */
#define CK_SIZE         0   /* first hex digit of a chunk size */
#define CK_SIZE_MORE    1
#define CK_EXT          2   /* chunk extension, skipped */
#define CK_SIZE_LF      3
#define CK_DATA         4
#define CK_DATA_CR      5
#define CK_DATA_LF      6
#define CK_TRAILER      7   /* start of a trailer line, or the last CRLF */
#define CK_TRAILER_LINE 8
#define CK_END_LF       9
#define CK_DONE         10

/* reasons of the module's own, beside the WOLFFDO_E_* codes */
#define WG_REFUSED 1
#define WG_TIMEOUT 2
#define WG_STATUS  3
#define WG_SHA     4
#define WG_NONAME  5

static const char* wg_reason(int err)
{
    const char* s;

    switch (err) {
        case WG_REFUSED:            s = "url refused";             break;
        case WG_TIMEOUT:            s = "timeout";                 break;
        case WG_STATUS:             s = "http status not 200";     break;
        case WG_SHA:                s = "sha-384 mismatch";        break;
        case WG_NONAME:             s = "name not sent";           break;
        case WOLFFDO_E_NET:         s = "connection failed";       break;
        case WOLFFDO_E_HTTP:        s = "bad http response";       break;
        case WOLFFDO_E_UNSUPPORTED: s = "unsupported url or body"; break;
        case WOLFFDO_E_STORAGE:     s = "storage error";           break;
        case WOLFFDO_E_LIMIT:       s = "too large";               break;
        default:                    s = "failed";                  break;
    }
    return s;
}

static void wg_close(WOLFFDO_WGET* w)
{
    if (w->connected) {
        (void)w->net->close(w->netCtx);
        w->connected = 0;
    }
}

/* Abandon the fetch; a sink still open is ended as failed. */
static void wg_reset(WOLFFDO_WGET* w)
{
    wg_close(w);
    wolfFDO_DlStreamAbort(&w->stream);
    w->state = WG_IDLE;
    w->have = 0u;
    w->idle = 0u;
    w->length = 0u;
    w->stream.written = 0u;
    w->haveLength = 0;
    w->chunked = 0;
    w->chunkState = CK_SIZE;
    w->chunkLeft = 0u;
}

/* The fetch and everything the Owner sent for it. */
static void wg_clear(WOLFFDO_WGET* w)
{
    wg_reset(w);
    w->nameLen = 0u;
    w->haveSha = 0;
}

static int wg_fail(WOLFFDO_WGET* w, WOLFFDO_TO2* to2, int err)
{
    wg_clear(w);
    return wolfFDO_To2QueueTstr(to2, WG_MODULE ":error", wg_reason(err));
}

/* http://host[:port][/path] or https://...; an IPv6 host in brackets. No
 * user info, and no blank or control character anywhere, so nothing the
 * Owner sends can reach the request header as a line break. */
static int wg_url(WOLFFDO_WGET* w, const char* u, size_t n)
{
    size_t i;
    size_t start;
    size_t hostLen;
    uint64_t port;
    int ret = WOLFFDO_SUCCESS;

    for (i = 0u; i < n; i++) {
        if (((uint8_t)u[i] <= 0x20u) || ((uint8_t)u[i] >= 0x7Fu)) {
            return WOLFFDO_E_UNSUPPORTED;
        }
    }
    if ((n > 7u) && (memcmp(u, "http://", 7u) == 0)) {
        w->tls = 0;
        w->port = 80u;
        i = 7u;
    }
    else if ((n > 8u) && (memcmp(u, "https://", 8u) == 0)) {
        w->tls = 1;
        w->port = 443u;
        i = 8u;
    }
    else {
        return WOLFFDO_E_UNSUPPORTED;
    }
    if (u[i] == '[') {
        start = ++i;
        while ((i < n) && (u[i] != ']')) {
            i++;
        }
        if (i >= n) {
            return WOLFFDO_E_UNSUPPORTED;
        }
        hostLen = i - start;
        i++;
    }
    else {
        start = i;
        while ((i < n) && (u[i] != ':') && (u[i] != '/') && (u[i] != '?') &&
               (u[i] != '#')) {
            if (u[i] == '@') {
                return WOLFFDO_E_UNSUPPORTED;
            }
            i++;
        }
        hostLen = i - start;
    }
    if (hostLen == 0u) {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    else if (hostLen >= sizeof(w->host)) {
        ret = WOLFFDO_E_LIMIT;
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(w->host, u + start, hostLen);
        w->host[hostLen] = '\0';
        if ((i < n) && (u[i] == ':')) {
            start = ++i;
            while ((i < n) && (u[i] != '/') && (u[i] != '?') &&
                   (u[i] != '#')) {
                i++;
            }
            if ((wolfFDO_HttpParseUint(u + start, i - start, &port) != 0) ||
                (port == 0u) || (port > 0xFFFFu)) {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
            else {
                w->port = (uint16_t)port;
            }
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* the path and query; the fragment stays with the client */
        start = i;
        while ((i < n) && (u[i] != '#')) {
            i++;
        }
        n = i - start;
        if ((n + 2u) > sizeof(w->path)) {
            ret = WOLFFDO_E_LIMIT;
        }
        else if ((n == 0u) || (u[start] != '/')) {
            w->path[0] = '/';
            memcpy(w->path + 1, u + start, n);
            w->path[n + 1u] = '\0';
        }
        else {
            memcpy(w->path, u + start, n);
            w->path[n] = '\0';
        }
    }
    return ret;
}

static int wg_start(WOLFFDO_WGET* w)
{
    char* req = (char*)w->buf;
    size_t pos;

    if ((w->allow != NULL) &&
        (w->allow(w->allowCtx, w->host, w->port, w->tls) != 0)) {
        return WG_REFUSED;
    }
    req[0] = 'G';
    pos = wolfFDO_HttpPut(req, sizeof(w->buf), 1u, "ET ");
    pos = wolfFDO_HttpPut(req, sizeof(w->buf), pos, w->path);
    pos = wolfFDO_HttpPut(req, sizeof(w->buf), pos,
                          " HTTP/1.1" WG_LINE_END "Host: ");
    pos = wolfFDO_HttpPutHost(req, sizeof(w->buf), pos, w->host, w->port);
    pos = wolfFDO_HttpPut(req, sizeof(w->buf), pos, WG_LINE_END
                          "Connection: close" WG_LINE_END
                          "Accept-Encoding: identity" WG_LINE_END WG_LINE_END);
    if (pos == 0u) {
        return WOLFFDO_E_LIMIT;
    }
    if (w->net->connect(w->netCtx, w->host, w->port, w->tls, NULL) != 0) {
        return WOLFFDO_E_NET;
    }
    w->connected = 1;
    if (w->net->send(w->netCtx, w->buf, pos) != 0) {
        return WOLFFDO_E_NET;
    }
    w->state = WG_HEADER;
    w->have = 0u;
    return WOLFFDO_SUCCESS;
}

static int wg_write(WOLFFDO_WGET* w, const uint8_t* p, size_t n)
{
    int ret = WOLFFDO_SUCCESS;

    if (n == 0u) {
        return ret;
    }
    if (!w->chunked && w->haveLength && (n > (w->length - w->stream.written))) {
        ret = WOLFFDO_E_HTTP;
    }
    else if (n > (0xFFFFFFFFu - w->stream.written)) {
        ret = WOLFFDO_E_LIMIT;
    }
    else {
        ret = wolfFDO_DlStreamWrite(&w->stream, p, n);
    }
    return ret;
}

static int wg_hex(uint8_t c)
{
    int d = -1;

    if ((c >= '0') && (c <= '9')) {
        d = c - '0';
    }
    else if ((c >= 'a') && (c <= 'f')) {
        d = c - 'a' + 10;
    }
    else if ((c >= 'A') && (c <= 'F')) {
        d = c - 'A' + 10;
    }
    return d;
}

/* Transfer-Encoding: chunked, a byte at a time apart from the data, so a
 * chunk may end anywhere in a read. */
static int wg_chunked(WOLFFDO_WGET* w, const uint8_t* p, size_t n, int* done)
{
    int ret = WOLFFDO_SUCCESS;
    size_t i = 0u;
    size_t take;
    uint8_t c;
    int d;

    while ((ret == WOLFFDO_SUCCESS) && (i < n) &&
           (w->chunkState != CK_DONE)) {
        if (w->chunkState == CK_DATA) {
            take = n - i;
            if ((uint64_t)take > w->chunkLeft) {
                take = (size_t)w->chunkLeft;
            }
            ret = wg_write(w, p + i, take);
            i += take;
            w->chunkLeft -= take;
            if (w->chunkLeft == 0u) {
                w->chunkState = CK_DATA_CR;
            }
            continue;
        }
        c = p[i++];
        d = wg_hex(c);
        switch (w->chunkState) {
            case CK_SIZE:
            case CK_SIZE_MORE:
                if ((d >= 0) && (w->chunkLeft <= (UINT64_MAX >> 4))) {
                    w->chunkLeft = (w->chunkLeft << 4) | (uint64_t)d;
                    w->chunkState = CK_SIZE_MORE;
                }
                else if ((w->chunkState == CK_SIZE_MORE) &&
                         ((c == ';') || (c == ' ') || (c == '\t'))) {
                    w->chunkState = CK_EXT;
                }
                else if ((w->chunkState == CK_SIZE_MORE) && (c == '\r')) {
                    w->chunkState = CK_SIZE_LF;
                }
                else {
                    ret = WOLFFDO_E_HTTP;
                }
                break;
            case CK_EXT:
                if (c == '\r') {
                    w->chunkState = CK_SIZE_LF;
                }
                break;
            case CK_SIZE_LF:
                if (c != '\n') {
                    ret = WOLFFDO_E_HTTP;
                }
                else {
                    w->chunkState = (w->chunkLeft == 0u) ? CK_TRAILER
                                                         : CK_DATA;
                }
                break;
            case CK_DATA_CR:
                if (c != '\r') {
                    ret = WOLFFDO_E_HTTP;
                }
                w->chunkState = CK_DATA_LF;
                break;
            case CK_DATA_LF:
                if (c != '\n') {
                    ret = WOLFFDO_E_HTTP;
                }
                w->chunkState = CK_SIZE;
                break;
            case CK_TRAILER:
                w->chunkState = (c == '\r') ? CK_END_LF : CK_TRAILER_LINE;
                break;
            case CK_TRAILER_LINE:
                if (c == '\n') {
                    w->chunkState = CK_TRAILER;
                }
                break;
            case CK_END_LF:
                if (c != '\n') {
                    ret = WOLFFDO_E_HTTP;
                }
                w->chunkState = CK_DONE;
                break;
            default:
                ret = WOLFFDO_E_HTTP;
                break;
        }
    }
    *done = (w->chunkState == CK_DONE);
    return ret;
}

static int wg_body(WOLFFDO_WGET* w, const uint8_t* p, size_t n, int* done)
{
    int ret;

    if (w->chunked) {
        ret = wg_chunked(w, p, n, done);
    }
    else {
        ret = wg_write(w, p, n);
        *done = w->haveLength && (w->stream.written == w->length);
    }
    return ret;
}

/* The header is in once buf holds its blank line: the status must be 200,
 * the body is chunked or has a Content-Length or runs to the close. The
 * sink opens here, and what followed the header is body. */
static int wg_header(WOLFFDO_WGET* w, int* done)
{
    int ret = WOLFFDO_SUCCESS;
    size_t hdrLen;
    size_t pos = 0u;
    size_t lineLen = 0u;
    const char* line = NULL;
    const char* val = NULL;
    size_t valLen = 0u;
    uint64_t status = 0u;

    hdrLen = wolfFDO_HttpHeadEnd(w->buf, w->have, &pos);
    if (hdrLen == 0u) {
        return (w->have >= sizeof(w->buf)) ? WOLFFDO_E_HTTP : WOLFFDO_SUCCESS;
    }
    if (wolfFDO_HttpStatus(w->buf, hdrLen, &status) != WOLFFDO_SUCCESS) {
        ret = WOLFFDO_E_HTTP;
    }
    else if (status != 200u) {
        ret = WG_STATUS;
    }
    pos = 0u;
    while ((ret == WOLFFDO_SUCCESS) &&
           wolfFDO_HttpNextLine(w->buf, hdrLen, &pos, &line, &lineLen)) {
        if (wolfFDO_HttpHeaderIs(line, lineLen, "Content-Length", 14u, &val,
                                 &valLen)) {
            ret = wolfFDO_HttpParseUint(val, valLen, &w->length);
            w->haveLength = (ret == WOLFFDO_SUCCESS);
        }
        else if (wolfFDO_HttpHeaderIs(line, lineLen, "Transfer-Encoding", 17u,
                                      &val, &valLen)) {
            while ((valLen > 0u) &&
                   ((val[valLen - 1u] == ' ') || (val[valLen - 1u] == '\t'))) {
                valLen--;
            }
            /* "chunked", in any case, is the only transfer coding taken */
            if ((valLen == 7u) && wolfFDO_HttpIEquals(val, "chunked", 7u)) {
                w->chunked = 1;
            }
            else {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* a chunked body's own sizes win over any Content-Length */
        if (w->chunked) {
            w->haveLength = 0;
            w->length = 0u;
        }
        if (w->length > 0xFFFFFFFFu) {
            ret = WOLFFDO_E_LIMIT;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_DlStreamBegin(&w->stream, w->name, w->nameLen,
                                    (uint32_t)w->length, WOLFFDO_HASH_SHA384);
    }
    if (ret == WOLFFDO_SUCCESS) {
        w->state = WG_BODY;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wg_body(w, w->buf + hdrLen, w->have - hdrLen, done);
    }
    if ((ret == WOLFFDO_SUCCESS) && !w->chunked && w->haveLength &&
        (w->length == 0u)) {
        *done = 1;
    }
    return ret;
}

/* The body is all in: its SHA-384 must match when the Owner sent one. */
static int wg_finish(WOLFFDO_WGET* w, WOLFFDO_TO2* to2)
{
    int ret;
    int ok = 1;

    wg_close(w);
    ret = wolfFDO_DlStreamEnd(&w->stream, w->haveSha ? w->sha384 : NULL, &ok);
    if (ok) {
        ret = wolfFDO_To2QueueInt(to2, WG_MODULE ":done",
                                  (int64_t)w->stream.written);
        wg_clear(w);
    }
    else if (ret == WOLFFDO_SUCCESS) {
        ret = WG_SHA;
    }
    return ret;
}

/* The server closed: the end of a body without a length, or too soon. */
static int wg_eof(WOLFFDO_WGET* w, int* done)
{
    int ret = WOLFFDO_E_NET;

    if (w->state == WG_BODY) {
        if (w->chunked || w->haveLength) {
            ret = WOLFFDO_E_HTTP;
        }
        else {
            *done = 1;
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}

/* A round's share of the fetch: read while bytes keep coming within
 * WOLFFDO_WGET_RECV_MS, up to WOLFFDO_WGET_ROUND_SZ. A receive that fails
 * is a round without data: WOLFFDO_WGET_IDLE_ROUNDS of those in a row end
 * the fetch. */
static int wg_poll(void* ctx, WOLFFDO_TO2* to2, int* busy)
{
    WOLFFDO_WGET* w = (WOLFFDO_WGET*)ctx;
    int ret = WOLFFDO_SUCCESS;
    int err = WOLFFDO_SUCCESS;
    int done = 0;
    int gotAny = 0;
    size_t round = 0u;
    size_t got;

    if (w->state == WG_START) {
        err = wg_start(w);
    }
    while ((err == WOLFFDO_SUCCESS) && !done &&
           ((w->state == WG_HEADER) || (w->state == WG_BODY)) &&
           (round < WOLFFDO_WGET_ROUND_SZ)) {
        got = 0u;
        if (w->state == WG_HEADER) {
            if (w->net->recv(w->netCtx, w->buf + w->have,
                             sizeof(w->buf) - w->have, &got,
                             WOLFFDO_WGET_RECV_MS) != 0) {
                break;
            }
            if (got == 0u) {
                err = wg_eof(w, &done);
                break;
            }
            w->have += got;
            err = wg_header(w, &done);
        }
        else {
            if (w->net->recv(w->netCtx, w->buf, sizeof(w->buf), &got,
                             WOLFFDO_WGET_RECV_MS) != 0) {
                break;
            }
            if (got == 0u) {
                err = wg_eof(w, &done);
                break;
            }
            err = wg_body(w, w->buf, got, &done);
        }
        gotAny = 1;
        round += got;
    }
    if ((err == WOLFFDO_SUCCESS) && !done && (w->state != WG_IDLE)) {
        w->idle = gotAny ? 0u : (w->idle + 1u);
        if (w->idle > WOLFFDO_WGET_IDLE_ROUNDS) {
            err = WG_TIMEOUT;
        }
    }
    if ((err == WOLFFDO_SUCCESS) && done) {
        err = wg_finish(w, to2);
    }
    if (err != WOLFFDO_SUCCESS) {
        ret = wg_fail(w, to2, err);
    }
    *busy = (w->state != WG_IDLE);
    return ret;
}

static int wg_recv(void* ctx, WOLFFDO_TO2* to2, const char* msg, size_t msgLen,
                   const uint8_t* val, size_t valLen)
{
    WOLFFDO_WGET* w = (WOLFFDO_WGET*)ctx;
    WOLFCOSE_CBOR_CTX dec;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    int flag = 0;
    int err;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&dec, val, valLen));
    if (ret != WOLFFDO_SUCCESS) {
        /* unreachable: val is a decoded item */
    }
    else if (wolfFDO_StrIs(msg, msgLen, "active")) {
        ret = wolfFDO_CborDecodeBool(&dec, &flag);
        wg_clear(w);
        if ((ret == WOLFFDO_SUCCESS) && flag) {
            ret = wolfFDO_To2QueueBool(to2, WG_MODULE ":active", 1);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "sha-384")) {
        ret = wolfFDO_CborDecodeFixedBstr(&dec, w->sha384, sizeof(w->sha384));
        w->haveSha = (ret == WOLFFDO_SUCCESS);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "name")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&dec, &p, &pLen));
        if ((ret == WOLFFDO_SUCCESS) && (pLen >= sizeof(w->name))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(w->name, p, pLen);
            w->name[pLen] = '\0';
            w->nameLen = pLen;
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "url")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&dec, &p, &pLen));
        if (ret == WOLFFDO_SUCCESS) {
            /* a new url replaces a fetch still running */
            wg_reset(w);
            err = (w->nameLen == 0u) ? WG_NONAME
                                     : wg_url(w, (const char*)p, pLen);
            if (err == WOLFFDO_SUCCESS) {
                w->state = WG_START;
            }
            else {
                ret = wg_fail(w, to2, err);
            }
        }
    }
    else {
        /* unknown message to a supported module: parse and ignore */
    }
    return ret;
}

/* a fetch still running when TO2 ends is abandoned */
static void wg_end(void* ctx)
{
    wg_clear((WOLFFDO_WGET*)ctx);
}

int wolfFDO_WgetInit(WOLFFDO_WGET* w, const WOLFFDO_NET_CB* net, void* netCtx,
                     const WOLFFDO_DL_SINK* sink, void* sinkCtx,
                     WOLFFDO_MODULE* mod)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((w != NULL) && (net != NULL) && (net->connect != NULL) &&
        (net->send != NULL) && (net->recv != NULL) && (net->close != NULL) &&
        (sink != NULL) && (mod != NULL)) {
        memset(w, 0, sizeof(*w));
        w->net = net;
        w->netCtx = netCtx;
        w->stream.sink = sink;
        w->stream.sinkCtx = sinkCtx;
        mod->name = WG_MODULE;
        mod->recv = wg_recv;
        mod->poll = wg_poll;
        mod->end = wg_end;
        mod->ctx = w;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

void wolfFDO_WgetSetAllow(WOLFFDO_WGET* w, WOLFFDO_WGET_ALLOW allow, void* ctx)
{
    if (w != NULL) {
        w->allow = allow;
        w->allowCtx = ctx;
    }
}

#endif /* !WOLFFDO_NO_WGET */
