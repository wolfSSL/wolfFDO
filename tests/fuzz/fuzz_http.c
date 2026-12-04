/* fuzz_http.c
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

/* libFuzzer harness for the HTTP client: the input is served as the
 * server's reply to one POST, in pieces whose sizes the first bytes pick,
 * so the status line, header and body parsers see every split. */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wolffdo/wolffdo.h>

typedef struct {
    const uint8_t* reply;
    size_t         replyLen;
    size_t         pos;
    uint8_t        chunk;
} FUZZ_NET;

static int fz_connect(void* ctx, const char* host, uint16_t port, int tls,
                      const WOLFFDO_HASH* svCertHash)
{
    (void)ctx; (void)host; (void)port; (void)svCertHash;
    return tls ? -1 : 0;
}

static int fz_send(void* ctx, const uint8_t* buf, size_t sz)
{
    (void)ctx; (void)buf; (void)sz;
    return 0;
}

static int fz_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                   uint32_t timeoutMs)
{
    FUZZ_NET* n = (FUZZ_NET*)ctx;
    size_t left = n->replyLen - n->pos;
    size_t take;

    (void)timeoutMs;
    take = (size_t)n->chunk + 1u;
    if (take > sz) {
        take = sz;
    }
    if (take > left) {
        take = left;
    }
    memcpy(buf, n->reply + n->pos, take);
    n->pos += take;
    *got = take;
    return 0;
}

static int fz_close(void* ctx)
{
    (void)ctx;
    return 0;
}

static const WOLFFDO_NET_CB fuzzNet = { fz_connect, fz_send, fz_recv,
                                        fz_close };

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static uint8_t buf[2048];
    FUZZ_NET net;
    WOLFFDO_HTTP http;
    WOLFFDO_ERRMSG em;
    WOLFCOSE_CBOR_CTX ctx;
    size_t respLen = 0u;
    uint8_t respType = 0u;
    size_t bufSz;

    if (size < 2u) {
        return 0;
    }
    net.chunk = data[0];
    bufSz = 64u + ((size_t)data[1] * 8u);
    if (bufSz > sizeof(buf)) {
        bufSz = sizeof(buf);
    }
    net.reply = data + 2;
    net.replyLen = size - 2u;
    net.pos = 0u;

    if (wolfFDO_HttpInit(&http, &fuzzNet, &net) != WOLFFDO_SUCCESS) {
        return 0;
    }
    (void)wolfFDO_HttpSetServer(&http, "fuzz", 80u, 0);
    /* a short request body, then whatever the fuzzer serves back */
    buf[0] = 0x80u;
    if (wolfFDO_HttpPost(&http, WOLFFDO_MSG_TO1_HELLO_RV, buf, bufSz, 1u,
                         &respLen, &respType) == WOLFFDO_SUCCESS) {
        if ((respType == WOLFFDO_MSG_ERROR) &&
            (wc_CBOR_DecoderInit(&ctx, buf, respLen) == WOLFCOSE_SUCCESS)) {
            (void)wolfFDO_ErrMsgDecode(&ctx, &em);
        }
        /* a second POST reuses the token captured from the first */
        net.pos = 0u;
        (void)wolfFDO_HttpPost(&http, WOLFFDO_MSG_TO1_PROVE_TO_RV, buf, bufSz,
                               1u, &respLen, &respType);
    }
    wolfFDO_HttpReset(&http);
    return 0;
}
