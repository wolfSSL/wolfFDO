/* fuzz_to2.c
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

/* libFuzzer harness for the whole device side: DI, TO1 and TO2 run
 * against the mock Owner through WOLFFDO_CTX, and the body of one reply
 * is the input. The first input byte picks which reply (counted from the
 * first message of DI), the second says whether the body is encrypted
 * with the session key before it is served, so the fuzzed bytes reach the
 * parsers behind the AES-GCM layer too; the rest is the body. */

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_sw.h>
#include "mock_owner.h"

typedef struct {
    MOCK_OWNER*    m;
    const uint8_t* body;
    size_t         bodyLen;
    unsigned       target;      /* the reply to replace */
    unsigned       replies;     /* replies built so far */
    int            encrypt;
} FUZZ_NET;

typedef struct {
    uint8_t slot[2][WOLFFDO_CRED_MAX_SZ];
    size_t  len[2];
} MEM_STORE;

static int mem_read(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len)
{
    MEM_STORE* s = (MEM_STORE*)ctx;
    size_t n = (s->len[slot] < sz) ? s->len[slot] : sz;
    memcpy(buf, s->slot[slot], n);
    *len = n;
    return 0;
}

static int mem_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    MEM_STORE* s = (MEM_STORE*)ctx;
    memcpy(s->slot[slot], buf, len);
    s->len[slot] = len;
    return 0;
}

static int mem_erase(void* ctx, int slot)
{
    ((MEM_STORE*)ctx)->len[slot] = 0u;
    return 0;
}

static const WOLFFDO_CRED_CB memCb = { mem_read, mem_write, mem_erase };

static int fz_connect(void* ctx, const char* host, uint16_t port, int tls,
                      const WOLFFDO_HASH* svCertHash)
{
    return mockNet.connect(((FUZZ_NET*)ctx)->m, host, port, tls, svCertHash);
}

/* the mock answers inside send; the chosen reply is then rewritten with
 * the input as its body, under the Message-Type the mock picked */
static int fz_send(void* ctx, const uint8_t* buf, size_t sz)
{
    FUZZ_NET* f = (FUZZ_NET*)ctx;
    MOCK_OWNER* m = f->m;
    static uint8_t enc[MOCK_MSG_SZ];
    const uint8_t* body = f->body;
    size_t bodyLen = f->bodyLen;
    const char* mt;
    unsigned type = 0u;
    int ret;
    int n;

    ret = mockNet.send(m, buf, sz);
    if ((ret != 0) || (m->respLen == 0u)) {
        return ret;
    }
    if (f->replies++ != f->target) {
        return 0;
    }
    mt = strstr((const char*)m->resp, "Message-Type: ");
    if (mt != NULL) {
        type = (unsigned)strtoul(mt + 14, NULL, 10);
    }
    if (f->encrypt && (bodyLen > 0u)) {
        if (mock_owner_encrypt(m, body, bodyLen, enc, sizeof(enc),
                               &bodyLen) != 0) {
            return 0;
        }
        body = enc;
    }
    if (bodyLen > (sizeof(m->resp) - 160u)) {
        bodyLen = sizeof(m->resp) - 160u;
    }
    n = snprintf((char*)m->resp, sizeof(m->resp),
                 "HTTP/1.1 200 OK\r\nContent-Type: application/cbor\r\n"
                 "Content-Length: %u\r\nMessage-Type: %u\r\n"
                 "Authorization: Bearer mock\r\n\r\n", (unsigned)bodyLen, type);
    memcpy(m->resp + n, body, bodyLen);
    m->respLen = (size_t)n + bodyLen;
    m->respPos = 0u;
    return 0;
}

static int fz_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                   uint32_t timeoutMs)
{
    return mockNet.recv(((FUZZ_NET*)ctx)->m, buf, sz, got, timeoutMs);
}

static int fz_close(void* ctx)
{
    return mockNet.close(((FUZZ_NET*)ctx)->m);
}

static const WOLFFDO_NET_CB fuzzNet = { fz_connect, fz_send, fz_recv,
                                        fz_close };

static int no_delay(void* ctx, uint32_t ms)
{
    (void)ctx; (void)ms;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static MOCK_OWNER m;
    static MOCK_OWNER fresh;    /* the mock right after init, keys made */
    static WC_RNG rng;
    static ecc_key devKey;
    static WOLFFDO_KEY_SW keySw;
    static MEM_STORE store;
    static WOLFFDO_DEVMOD devmod;
    static WOLFFDO_CONFIG cfg;
    static WOLFFDO_CTX ctx;
    static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
    static int keysReady;
    static const uint8_t capFlags[1] = { 0x04 };
    FUZZ_NET f;

    if (size < 2u) {
        return 0;
    }
    /* the keys are made once; every run starts from the same mock state
     * (the key structures hold no pointers outside the object) */
    if (!keysReady) {
        if ((wc_InitRng(&rng) != 0) || (wc_ecc_init(&devKey) != 0) ||
            (wc_ecc_make_key_ex(&rng, 32, &devKey, ECC_SECP256R1) != 0) ||
            (wolfFDO_KeySwInit(&keySw, &rng, &devKey) != 0) ||
            (mock_owner_init(&m) != 0)) {
            return 0;
        }
        memcpy(&fresh, &m, sizeof(fresh));
        keysReady = 1;
    }
    memcpy(&m, &fresh, sizeof(m));
    memset(&f, 0, sizeof(f));
    f.m = &m;
    f.target = data[0] & 0x1Fu;
    f.encrypt = data[1] & 0x01u;
    f.body = data + 2;
    f.bodyLen = size - 2u;
    if (data[1] & 0x02u) {
        m.resale = 1;
    }

    memset(&store, 0, sizeof(store));
    memset(&devmod, 0, sizeof(devmod));
    devmod.os = "fuzz";
    devmod.arch = "host";
    devmod.version = LIBWOLFFDO_VERSION_STRING;
    devmod.device = "fuzz-device";
    devmod.sep = ":";
    devmod.bin = "host";
    memset(&cfg, 0, sizeof(cfg));
    cfg.net = &fuzzNet;
    cfg.netCtx = &f;
    cfg.key = &wolfFDO_KeySw;
    cfg.keyCtx = &keySw;
    cfg.cred = &memCb;
    cfg.credCtx = &store;
    cfg.rng = &rng;
    cfg.buf = buf;
    cfg.bufSz = sizeof(buf);
    cfg.capFlags = capFlags;
    cfg.capFlagsLen = sizeof(capFlags);
    cfg.kexSuite = WOLFFDO_KEX_ECDH256;
    cfg.cipher = WOLFFDO_CIPHER_A128GCM;
    cfg.allowCredReuse = 1;
    cfg.devmod = &devmod;
    cfg.delayMs = no_delay;
    if (wolfFDO_Init(&ctx, &cfg) == WOLFFDO_SUCCESS) {
        if (wolfFDO_DI(&ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS) {
            (void)wolfFDO_Onboard(&ctx);
        }
        wolfFDO_Free(&ctx);
    }
    return 0;
}
