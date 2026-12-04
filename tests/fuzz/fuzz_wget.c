/* fuzz_wget.c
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

/* libFuzzer harness for fdo.wget: the module takes active, name and url as
 * the Owner sends them, then the input is served as the HTTP server's reply
 * on the module's own connection, in pieces whose size the first byte
 * picks, so the status line, header, chunked and body parsers see every
 * split. Flag bits in the second byte add a SHA-384 to check against and
 * take the URL from the input, up to its first newline. */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <wolffdo/wolffdo.h>

#define FZ_SHA     0x01u
#define FZ_URL     0x02u
#define FZ_STALL   0x04u    /* a receive that fails before the reply ends */
#define FZ_ROUNDS  200u     /* more than WOLFFDO_WGET_IDLE_ROUNDS */

typedef struct {
    const uint8_t* reply;
    size_t         replyLen;
    size_t         pos;
    uint8_t        chunk;
    uint8_t        stall;
    unsigned       calls;
} FUZZ_NET;

typedef struct {
    size_t   bytes;
    int      open;
} COUNT_SINK;

static int fz_connect(void* ctx, const char* host, uint16_t port, int tls,
                      const WOLFFDO_HASH* svCertHash)
{
    (void)ctx; (void)host; (void)port; (void)tls; (void)svCertHash;
    return 0;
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
    n->calls++;
    if (n->stall && ((n->calls % 3u) == 0u)) {
        return -1;
    }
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

static int cs_begin(void* ctx, const char* name, size_t nameLen,
                    uint32_t length)
{
    COUNT_SINK* c = (COUNT_SINK*)ctx;

    (void)name; (void)nameLen; (void)length;
    c->open = 1;
    c->bytes = 0u;
    return 0;
}

static int cs_write(void* ctx, const uint8_t* data, size_t len)
{
    COUNT_SINK* c = (COUNT_SINK*)ctx;

    (void)data;
    c->bytes += len;
    return 0;
}

static int cs_end(void* ctx, int ok)
{
    (void)ok;
    ((COUNT_SINK*)ctx)->open = 0;
    return 0;
}

static const WOLFFDO_DL_SINK countSink = { cs_begin, cs_write, cs_end };

/* a CBOR tstr or bstr head and its bytes into out */
static size_t fz_item(uint8_t* out, size_t outSz, uint8_t major,
                      const uint8_t* p, size_t len)
{
    size_t h;

    if (len < 24u) {
        h = 1u;
        out[0] = (uint8_t)(major | len);
    }
    else if (len < 256u) {
        h = 2u;
        out[0] = (uint8_t)(major | 24u);
        out[1] = (uint8_t)len;
    }
    else {
        return 0u;
    }
    if ((h + len) > outSz) {
        return 0u;
    }
    memcpy(out + h, p, len);
    return h + len;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static WOLFFDO_TO2 to2;
    static WOLFFDO_WGET wg;
    static const uint8_t yes = 0xF5u;
    static const char defUrl[] = "http://fuzz:8080/w.bin";
    uint8_t item[300];
    uint8_t sha[48];
    WOLFFDO_MODULE mod;
    FUZZ_NET net;
    COUNT_SINK sink;
    const uint8_t* url = (const uint8_t*)defUrl;
    size_t urlLen = sizeof(defUrl) - 1u;
    const uint8_t* nl;
    size_t n;
    unsigned i;
    int busy = 1;
    uint8_t flags;

    if (size < 2u) {
        return 0;
    }
    memset(&to2, 0, sizeof(to2));
    memset(&net, 0, sizeof(net));
    memset(&sink, 0, sizeof(sink));
    net.chunk = data[0];
    flags = data[1];
    net.stall = (uint8_t)((flags & FZ_STALL) != 0u);
    data += 2;
    size -= 2u;
    if ((flags & FZ_URL) != 0u) {
        nl = (const uint8_t*)memchr(data, '\n', size);
        if (nl == NULL) {
            return 0;
        }
        url = data;
        urlLen = (size_t)(nl - data);
        size -= urlLen + 1u;
        data = nl + 1;
    }
    net.reply = data;
    net.replyLen = size;

    if (wolfFDO_WgetInit(&wg, &fuzzNet, &net, &countSink, &sink, &mod) !=
        WOLFFDO_SUCCESS) {
        return 0;
    }
    (void)mod.recv(mod.ctx, &to2, "active", 6u, &yes, 1u);
    if ((flags & FZ_SHA) != 0u) {
        memset(sha, 0x5A, sizeof(sha));
        n = fz_item(item, sizeof(item), 0x40u, sha, sizeof(sha));
        (void)mod.recv(mod.ctx, &to2, "sha-384", 7u, item, n);
    }
    n = fz_item(item, sizeof(item), 0x60u, (const uint8_t*)"w.bin", 5u);
    (void)mod.recv(mod.ctx, &to2, "name", 4u, item, n);
    n = fz_item(item, sizeof(item), 0x60u, url, urlLen);
    if (n > 0u) {
        (void)mod.recv(mod.ctx, &to2, "url", 3u, item, n);
    }
    for (i = 0u; busy && (i < FZ_ROUNDS); i++) {
        if (mod.poll(mod.ctx, &to2, &busy) != WOLFFDO_SUCCESS) {
            break;
        }
    }
    mod.end(mod.ctx);
    if (sink.open) {
        /* the module must never leave the sink open after end */
        abort();
    }
    return 0;
}
