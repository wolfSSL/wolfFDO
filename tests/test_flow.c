/* test_flow.c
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

/* DI, TO1 and TO2 end to end against the mock Owner through WOLFFDO_CTX,
 * then each check the device makes, broken one at a time. */

#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/cmd_allow.h>
#include "test_suite.h"
#include "mock_owner.h"
#ifndef WOLFFDO_NO_DELEGATE
    #include "delegate_vectors.h"
#endif

typedef struct {
    uint8_t slot[2][WOLFFDO_CRED_MAX_SZ];
    size_t  len[2];
} MEM_STORE;

static int mem_read(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    size_t n = (m->len[slot] < sz) ? m->len[slot] : sz;
    memcpy(buf, m->slot[slot], n);
    *len = n;
    return 0;
}

static int mem_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    memcpy(m->slot[slot], buf, len);
    m->len[slot] = len;
    return 0;
}

static int mem_erase(void* ctx, int slot)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    m->len[slot] = 0u;
    return 0;
}

static const WOLFFDO_CRED_CB memCb = { mem_read, mem_write, mem_erase };

#ifndef WOLFFDO_NO_DOWNLOAD
typedef struct {
    size_t bytes;
    int    ended;
    int    ok;
    int    begins;
    int    failed;
} MEM_SINK;

static int sk_begin(void* ctx, const char* name, size_t nameLen, uint32_t length)
{
    (void)name; (void)nameLen; (void)length;
    ((MEM_SINK*)ctx)->begins++;
    ((MEM_SINK*)ctx)->bytes = 0u;
    return 0;
}

static int sk_write(void* ctx, const uint8_t* data, size_t len)
{
    (void)data;
    ((MEM_SINK*)ctx)->bytes += len;
    return 0;
}

static int sk_end(void* ctx, int ok)
{
    ((MEM_SINK*)ctx)->ended = 1;
    ((MEM_SINK*)ctx)->ok = ok;
    if (!ok) {
        ((MEM_SINK*)ctx)->failed++;
    }
    return 0;
}

static const WOLFFDO_DL_SINK memSink = { sk_begin, sk_write, sk_end };

static int sk_begin_fail(void* ctx, const char* name, size_t nameLen,
                         uint32_t length)
{
    (void)ctx; (void)name; (void)nameLen; (void)length;
    return -1;
}

static const WOLFFDO_DL_SINK failSink = { sk_begin_fail, sk_write, sk_end };

static const uint8_t firmware[300] = { 0x01 };
    #define CHECK_SINK(cond) CHECK(cond)
#else
    #define CHECK_SINK(cond) do { } while (0)
#endif

#ifndef WOLFFDO_NO_UPLOAD
/* fdo.upload source: serves ulFile as fw.bin and nothing else; ulFile
 * spans several chunks */
static uint8_t ulFile[2500];

typedef struct {
    const uint8_t* data;
    size_t len;
    size_t pos;
    int    opens;
    int    closes;
    int    readFail;
} MEM_SOURCE;

static int src_open(void* ctx, const char* name, size_t nameLen,
                    uint32_t* length)
{
    MEM_SOURCE* s = (MEM_SOURCE*)ctx;

    if ((nameLen != 6u) || (memcmp(name, "fw.bin", 6u) != 0)) {
        return -1;
    }
    s->opens++;
    s->pos = 0u;
    *length = (uint32_t)s->len;
    return 0;
}

static int src_read(void* ctx, uint8_t* buf, size_t sz, size_t* got)
{
    MEM_SOURCE* s = (MEM_SOURCE*)ctx;
    size_t n = s->len - s->pos;

    if (s->readFail) {
        return -1;
    }
    if (n > sz) {
        n = sz;
    }
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    *got = n;
    return 0;
}

static void src_close(void* ctx)
{
    ((MEM_SOURCE*)ctx)->closes++;
}

static const WOLFFDO_UL_SOURCE memSource = { src_open, src_read, src_close };
#endif

#ifndef WOLFFDO_NO_WGET
/* fdo.wget: an HTTP server scripted on the module's own connection, and a
 * sink that keeps the file */
typedef struct {
    char        host[64];
    uint16_t    port;
    int         tls;
    char        req[512];
    size_t      reqLen;
    uint8_t     resp[8192];
    size_t      respLen;
    size_t      pos;
    size_t      perRecv;            /* bytes per recv, 0: all it can take */
    size_t      stallAt;            /* recv fails at this offset... */
    unsigned    stallCalls;         /* ...this many times, 0: for good */
    unsigned    stalled;
    int         refuse;
    int         connects;
    int         closes;
} MOCK_HTTP;

static int wh_connect(void* ctx, const char* host, uint16_t port, int tls,
                      const WOLFFDO_HASH* svCertHash)
{
    MOCK_HTTP* h = (MOCK_HTTP*)ctx;

    (void)svCertHash;
    h->connects++;
    if (h->refuse || (strlen(host) >= sizeof(h->host))) {
        return -1;
    }
    strcpy(h->host, host);
    h->port = port;
    h->tls = tls;
    h->pos = 0u;
    h->reqLen = 0u;
    h->stalled = 0u;
    return 0;
}

static int wh_send(void* ctx, const uint8_t* buf, size_t sz)
{
    MOCK_HTTP* h = (MOCK_HTTP*)ctx;

    if (sz > (sizeof(h->req) - 1u - h->reqLen)) {
        return -1;
    }
    memcpy(h->req + h->reqLen, buf, sz);
    h->reqLen += sz;
    h->req[h->reqLen] = '\0';
    return 0;
}

static int wh_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                   uint32_t timeoutMs)
{
    MOCK_HTTP* h = (MOCK_HTTP*)ctx;
    size_t n = h->respLen - h->pos;

    (void)timeoutMs;
    if ((h->stallAt > 0u) && (h->pos == h->stallAt) &&
        ((h->stallCalls == 0u) || (h->stalled < h->stallCalls))) {
        h->stalled++;
        return -1;
    }
    if ((h->stallAt > h->pos) && (n > (h->stallAt - h->pos))) {
        n = h->stallAt - h->pos;
    }
    if ((h->perRecv > 0u) && (n > h->perRecv)) {
        n = h->perRecv;
    }
    if (n > sz) {
        n = sz;
    }
    memcpy(buf, h->resp + h->pos, n);
    h->pos += n;
    *got = n;
    return 0;
}

static int wh_close(void* ctx)
{
    ((MOCK_HTTP*)ctx)->closes++;
    return 0;
}

static const WOLFFDO_NET_CB mockHttpNet = { wh_connect, wh_send, wh_recv,
                                            wh_close };

typedef struct {
    char     name[32];
    uint32_t length;
    uint8_t  data[4096];
    size_t   len;
    int      begins;
    int      ended;
    int      ok;
} WG_SINK;

static int wk_begin(void* ctx, const char* name, size_t nameLen,
                    uint32_t length)
{
    WG_SINK* k = (WG_SINK*)ctx;

    if (nameLen >= sizeof(k->name)) {
        return -1;
    }
    memcpy(k->name, name, nameLen);
    k->name[nameLen] = '\0';
    k->length = length;
    k->len = 0u;
    k->begins++;
    return 0;
}

static int wk_write(void* ctx, const uint8_t* data, size_t len)
{
    WG_SINK* k = (WG_SINK*)ctx;

    if (len > (sizeof(k->data) - k->len)) {
        return -1;
    }
    memcpy(k->data + k->len, data, len);
    k->len += len;
    return 0;
}

static int wk_end(void* ctx, int ok)
{
    ((WG_SINK*)ctx)->ended = 1;
    ((WG_SINK*)ctx)->ok = ok;
    return 0;
}

static const WOLFFDO_DL_SINK wgSink = { wk_begin, wk_write, wk_end };

/* the file served, spread over several chunks and reads */
static uint8_t wgFile[3000];
#endif

/* the Owner serves a file through fdo.download, when the device has it */
static void serve_firmware(MOCK_OWNER* m)
{
#ifndef WOLFFDO_NO_DOWNLOAD
    m->download = firmware;
    m->downloadLen = sizeof(firmware);
#else
    (void)m;
#endif
}

/* a device: software key, memory credential store, fdo.download counted */
typedef struct {
    WC_RNG          rng;
    ecc_key         devKey;
    WOLFFDO_KEY_SW  keySw;
    MEM_STORE       store;
#ifndef WOLFFDO_NO_DOWNLOAD
    MEM_SINK        sink;
    WOLFFDO_DOWNLOAD dl;
#endif
#ifndef WOLFFDO_NO_UPLOAD
    MEM_SOURCE      source;
    WOLFFDO_UPLOAD  ul;
#endif
#ifndef WOLFFDO_NO_WGET
    MOCK_HTTP       http;
    WG_SINK         wsink;
    WOLFFDO_WGET    wg;
#endif
    WOLFFDO_MODULE  modules[3];
    WOLFFDO_DEVMOD  devmod;
    WOLFFDO_CONFIG  cfg;
    WOLFFDO_CTX     ctx;
    uint8_t         buf[WOLFFDO_MAX_MSG_SZ];
    uint8_t         devPub[96];     /* x || y for the mock to verify */
} DEVICE;

static const uint8_t capFlags[1] = { 0x04 };

/* what the Owner was told about a failure, when the device reports */
#ifndef WOLFFDO_NO_ERROR_REPORT
    #define CHECK_ERR(cond) CHECK(cond)
#else
    #define CHECK_ERR(cond) do { } while (0)
#endif

/* protocol version the device asks for at DI; the mock must match */
static uint16_t devProtVer;
/* a credential-store scratch of the device's own instead of the buffer */
static uint8_t ownScratch[2 * WOLFFDO_CRED_MAX_SZ];
static int useOwnScratch;
/* ES384 device profile: P-384 key, ES384 attestation, HMAC-SHA384 */
static int devEs384;

static int device_init(DEVICE* d, MOCK_OWNER* m)
{
    int ret;

    memset(d, 0, sizeof(*d));
    d->cfg.protVer = devProtVer;
    ret = wc_InitRng(&d->rng);
    if (ret == 0) {
        ret = wc_ecc_init(&d->devKey);
    }
    if (ret == 0) {
        ret = devEs384
                  ? wc_ecc_make_key_ex(&d->rng, 48, &d->devKey, ECC_SECP384R1)
                  : wc_ecc_make_key_ex(&d->rng, 32, &d->devKey, ECC_SECP256R1);
    }
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&d->keySw, &d->rng, &d->devKey);
    }
    /* the mock verifies every attestation token against this key */
    if (ret == 0) {
        word32 half = devEs384 ? 48u : 32u;
        word32 xLen = half;
        word32 yLen = half;
        ret = wc_ecc_export_public_raw(&d->devKey, d->devPub, &xLen,
                                       d->devPub + half, &yLen);
        m->devPub = d->devPub;
        m->devPubLen = 2u * half;
        m->devSgType = devEs384 ? WOLFFDO_SG_ES384 : WOLFFDO_SG_ES256;
    }
#ifndef WOLFFDO_NO_DOWNLOAD
    if (ret == 0) {
        ret = wolfFDO_DownloadInit(&d->dl, &memSink, &d->sink,
                                   &d->modules[d->cfg.moduleCount++]);
    }
#endif
#ifndef WOLFFDO_NO_UPLOAD
    if (ret == 0) {
        size_t i;
        for (i = 0u; i < sizeof(ulFile); i++) {
            ulFile[i] = (uint8_t)(i * 31u + 7u);
        }
        d->source.data = ulFile;
        d->source.len = sizeof(ulFile);
        ret = wolfFDO_UploadInit(&d->ul, &memSource, &d->source,
                                 &d->modules[d->cfg.moduleCount++]);
    }
#endif
#ifndef WOLFFDO_NO_WGET
    if (ret == 0) {
        ret = wolfFDO_WgetInit(&d->wg, &mockHttpNet, &d->http, &wgSink,
                               &d->wsink, &d->modules[d->cfg.moduleCount++]);
    }
#endif
    if (ret == 0) {
        d->devmod.os = "test";
        d->devmod.arch = "host";
        d->devmod.version = LIBWOLFFDO_VERSION_STRING;
        d->devmod.device = "mock-device";
        d->devmod.sep = ":";
        d->devmod.bin = "host";
        d->cfg.net = &mockNet;
        d->cfg.netCtx = m;
        d->cfg.key = &wolfFDO_KeySw;
        d->cfg.keyCtx = &d->keySw;
        d->cfg.cred = &memCb;
        d->cfg.credCtx = &d->store;
        d->cfg.rng = &d->rng;
        d->cfg.buf = d->buf;
        d->cfg.bufSz = sizeof(d->buf);
        if (useOwnScratch) {
            d->cfg.scratch = ownScratch;
            d->cfg.scratchSz = sizeof(ownScratch);
        }
        d->cfg.capFlags = capFlags;
        d->cfg.capFlagsLen = sizeof(capFlags);
        d->cfg.sgType = devEs384 ? WOLFFDO_SG_ES384 : WOLFFDO_SG_ES256;
        d->cfg.hmacType = devEs384 ? WOLFFDO_HMAC_SHA384 : WOLFFDO_HMAC_SHA256;
        d->cfg.kexSuite = WOLFFDO_KEX_ECDH256;
        d->cfg.cipher = WOLFFDO_CIPHER_A128GCM;
        d->cfg.allowCredReuse = 1;
        d->cfg.devmod = &d->devmod;
        d->cfg.modules = d->modules;
        d->cfg.protVer = devProtVer;
        ret = wolfFDO_Init(&d->ctx, &d->cfg);
    }
    return ret;
}

static void device_free(DEVICE* d)
{
    wolfFDO_Free(&d->ctx);
    wc_ecc_free(&d->devKey);
    wc_FreeRng(&d->rng);
}

/* DI against the mock, then onboard from the credential alone */
static int run_flow(DEVICE* d, MOCK_OWNER* m, int* diRet)
{
    int ret;

    ret = device_init(d, m);
    if (ret == 0) {
        *diRet = wolfFDO_DI(&d->ctx, "mock", 80u, 0, NULL, 0u);
        ret = (*diRet == 0) ? wolfFDO_Onboard(&d->ctx) : *diRet;
    }
    return ret;
}

static int test_flow_reuse(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int ret;

    CHECK(mock_owner_init(&m) == 0);
    serve_firmware(&m);
    ret = run_flow(&d, &m, &di);
    CHECK(di == WOLFFDO_SUCCESS);
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_CRED_REUSE);
    CHECK(wolfFDO_GetKexSuite(&d.ctx) == WOLFFDO_KEX_ECDH256);
    CHECK_SINK(d.sink.ended && d.sink.ok && (d.sink.bytes == sizeof(firmware)));
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 1u);
    CHECK(wolfFDO_GetCredential(&d.ctx)->hmacType == WOLFFDO_HMAC_SHA256);
    CHECK(memcmp(wolfFDO_GetCredential(&d.ctx)->guid, m.guid, 16u) == 0);
    CHECK(!m.gotError);
    /* TO1.ProveToRV and TO2.ProveDevice20 were both checked */
    CHECK(m.eatVerified == 2u);
    CHECK(m.devmodDone && !m.devmodOrderBad);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int test_flow_resale(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int own;

    /* once with the store working in the message buffer, once in a
     * scratch of its own */
    for (own = 0; own < 2; own++) {
        useOwnScratch = own;
        CHECK(mock_owner_init(&m) == 0);
        m.resale = 1;
        CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
        useOwnScratch = 0;
        CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
        CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
        CHECK(memcmp(wolfFDO_GetCredential(&d.ctx)->guid, m.guid, 16u) != 0);
        CHECK(d.store.len[0] > 0u && d.store.len[1] > 0u);
        /* and the stored one loads again */
        CHECK(wolfFDO_Init(&d.ctx, &d.cfg) == WOLFFDO_SUCCESS);
        CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
        device_free(&d);
        mock_owner_free(&m);
    }
    return 0;
}

#ifndef WOLFFDO_NO_PROTO_11
/* FDO 1.1: the credential carries 101, every path says 101, and the Owner
 * reuses or replaces the credential through TO2.SetupDevice */
static int test_flow_v11(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int ret;

    devProtVer = WOLFFDO_PROTVER_11;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER_11) == 0);
    serve_firmware(&m);
    ret = run_flow(&d, &m, &di);
    devProtVer = 0u;
    CHECK(di == WOLFFDO_SUCCESS);
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_CRED_REUSE);
    CHECK(wolfFDO_GetCredential(&d.ctx)->protVer == WOLFFDO_PROTVER_11);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 1u);
    CHECK_SINK(d.sink.ended && d.sink.ok && (d.sink.bytes == sizeof(firmware)));
    CHECK(m.pathVer == WOLFFDO_PROTVER_11);
    CHECK(!m.gotError);
    device_free(&d);
    mock_owner_free(&m);

    devProtVer = WOLFFDO_PROTVER_11;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER_11) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    m.resale = 1;
    ret = run_flow(&d, &m, &di);
    devProtVer = 0u;
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
    CHECK(wolfFDO_GetCredential(&d.ctx)->protVer == WOLFFDO_PROTVER_11);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
    CHECK(memcmp(wolfFDO_GetCredential(&d.ctx)->guid, m.guid, 16u) != 0);
    device_free(&d);
    mock_owner_free(&m);

    /* a 1.1 Owner whose nonce does not come back */
    devProtVer = WOLFFDO_PROTVER_11;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER_11) == 0);
    m.badNonceOv = 1;
    ret = run_flow(&d, &m, &di);
    devProtVer = 0u;
    CHECK(ret == WOLFFDO_E_PROTOCOL);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG11_TO2_PROVE_OVHDR));
    device_free(&d);
    mock_owner_free(&m);

    /* a 1.1 Owner that signs with a key the voucher does not name */
    devProtVer = WOLFFDO_PROTVER_11;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER_11) == 0);
    m.badOwnerSig = 1;
    ret = run_flow(&d, &m, &di);
    devProtVer = 0u;
    if (ret != WOLFFDO_E_CRYPTO) {
        printf("  got %d\n", ret);
    }
    CHECK(ret == WOLFFDO_E_CRYPTO);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG11_TO2_PROVE_OVHDR));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_PROTO_11 */

#ifndef WOLFFDO_NO_SHA384
/* ES384 device profile: P-384 attestation, HMAC-SHA384 over the header and
 * a SHA-384 entry chain */
static int test_flow_es384(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int ret;

    devEs384 = 1;
    CHECK(mock_owner_init(&m) == 0);
    serve_firmware(&m);
    ret = run_flow(&d, &m, &di);
    devEs384 = 0;
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.hmacType == WOLFFDO_HMAC_SHA384);
    CHECK(wolfFDO_GetCredential(&d.ctx)->pubKeyHash.type ==
          WOLFFDO_HASH_SHA384);
    CHECK_SINK(d.sink.ended && d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);

    devEs384 = 1;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain2(&m) == 0);
    m.resale = 1;
    ret = run_flow(&d, &m, &di);
    devEs384 = 0;
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_SHA384 */

#ifndef NO_RSA
/* RSA Owners: RS256 and PS256 over ProveOVHdr20, the rendezvous blob and
 * SetupDevice20, as the sole key, behind a manufacturer entry, and as the
 * replacement Owner at resale */
static int test_flow_rsa_owner(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int pss;

    for (pss = 0; pss < 2; pss++) {
        CHECK(mock_owner_init(&m) == 0);
        CHECK(mock_owner_set_rsa(&m, pss) == 0);
        serve_firmware(&m);
        CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
        CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_CRED_REUSE);
        CHECK(d.ctx.to2.signer.pkType == (pss ? WOLFFDO_PK_RSAPSS
                                             : WOLFFDO_PK_RSAPKCS));
        CHECK_SINK(d.sink.ended && d.sink.ok);
        device_free(&d);
        mock_owner_free(&m);
    }

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    CHECK(mock_owner_set_rsa(&m, 0) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_rsa(&m, 1) == 0);
    m.resale = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}
#endif

static int test_flow_chain(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);

    /* two entries: the intermediate key signs the one naming the Owner */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain2(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.numEntries == 2u);
    device_free(&d);
    mock_owner_free(&m);

    /* an entry the manufacturer did not sign */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    m.badEntrySig = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_VOUCHER);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_OVENTRY) &&
          (m.errorCode == WOLFFDO_EC_INVALID_OWNERSHIP_VOUCHER));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* each switch, the error it must produce and the message it stops after */
static int broken(int (*set)(MOCK_OWNER*), int want, uint8_t prevMsg)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int ret;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(set(&m) == 0);
    ret = run_flow(&d, &m, &di);
    if (ret != want) {
        printf("  got %d, wanted %d\n", ret, want);
    }
    CHECK(ret == want);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == prevMsg));
    CHECK(wolfFDO_GetDisposition(&d.ctx) == 0);
    if (want == WOLFFDO_E_VOUCHER) {
        CHECK_ERR(m.errorCode == WOLFFDO_EC_INVALID_OWNERSHIP_VOUCHER);
    }
    (void)prevMsg;
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int set_bad_hmac(MOCK_OWNER* m)      { m->badHmac = 1; return 0; }
static int set_bad_nonce(MOCK_OWNER* m)     { m->badNonceOv = 1; return 0; }
static int set_bad_hashprev(MOCK_OWNER* m)  { m->badHashPrev = 1; return 0; }
static int set_wrong_guid(MOCK_OWNER* m)    { m->wrongGuid = 1; return 0; }
static int set_bad_to1d(MOCK_OWNER* m)      { m->badTo1dKey = 1; return 0; }
static int set_bad_owner_sig(MOCK_OWNER* m) { m->badOwnerSig = 1; return 0; }
static int set_tiny_svcinfo(MOCK_OWNER* m)  { m->tinySvcInfo = 1; return 0; }

static int test_flow_broken(void)
{
    CHECK(broken(set_bad_hmac, WOLFFDO_E_VOUCHER,
                 WOLFFDO_MSG_TO2_PROVE_OVHDR) == 0);
    CHECK(broken(set_bad_nonce, WOLFFDO_E_PROTOCOL,
                 WOLFFDO_MSG_TO2_PROVE_OVHDR) == 0);
    CHECK(broken(set_bad_hashprev, WOLFFDO_E_PROTOCOL,
                 WOLFFDO_MSG_TO2_HELLO_ACK) == 0);
    CHECK(broken(set_wrong_guid, WOLFFDO_E_PROTOCOL,
                 WOLFFDO_MSG_TO2_HELLO_ACK) == 0);
    CHECK(broken(set_bad_to1d, WOLFFDO_E_CRYPTO,
                 WOLFFDO_MSG_TO2_PROVE_OVHDR) == 0);
    CHECK(broken(set_bad_owner_sig, WOLFFDO_E_CRYPTO,
                 WOLFFDO_MSG_TO2_PROVE_OVHDR) == 0);
    CHECK(broken(set_tiny_svcinfo, WOLFFDO_E_PROTOCOL,
                 WOLFFDO_MSG_TO2_SETUP_DEVICE) == 0);
    return 0;
}

#ifndef WOLFFDO_NO_DOWNLOAD
static int test_flow_download_no_hash(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    serve_firmware(&m);
    m.noDownloadSha = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK_SINK(d.sink.ended && !d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_DOWNLOAD */

static int test_flow_kex_policy(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    /* the configured suite is not offered: the device takes what is */
    CHECK(mock_owner_init(&m) == 0);
    m.kexOffer[0] = "ECDH384";
    m.kexOfferCount = 1u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetKexSuite(&d.ctx) == WOLFFDO_KEX_ECDH384);
    device_free(&d);
    mock_owner_free(&m);

    /* unless told not to */
    CHECK(mock_owner_init(&m) == 0);
    m.kexOffer[0] = "ECDH384";
    m.kexOfferCount = 1u;
    CHECK(device_init(&d, &m) == 0);
    d.cfg.requireKexSuite = 1;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_UNSUPPORTED);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_INVALID_MESSAGE_ERROR) &&
          (m.errorPrevMsg == WOLFFDO_MSG_TO2_HELLO_ACK));
    device_free(&d);
    mock_owner_free(&m);

    /* an offer with nothing usable */
    CHECK(mock_owner_init(&m) == 0);
    m.kexOffer[0] = "ECDH521";
    m.kexOfferCount = 1u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_UNSUPPORTED);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* the cipher counterpart: the device prefers A256GCM, the Owner has only
 * A128GCM */
static int test_flow_cipher_policy(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.cipherOffer[0] = WOLFFDO_CIPHER_A128GCM;
    m.cipherOfferCount = 1u;
    CHECK(device_init(&d, &m) == 0);
    d.cfg.cipher = WOLFFDO_CIPHER_A256GCM;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.cipher == WOLFFDO_CIPHER_A128GCM);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.cipherOffer[0] = WOLFFDO_CIPHER_A128GCM;
    m.cipherOfferCount = 1u;
    CHECK(device_init(&d, &m) == 0);
    d.cfg.cipher = WOLFFDO_CIPHER_A256GCM;
    d.cfg.requireCipher = 1;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_UNSUPPORTED);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_HELLO_ACK));
    device_free(&d);
    mock_owner_free(&m);

    /* the device prefers A256GCM and gets it */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    d.cfg.cipher = WOLFFDO_CIPHER_A256GCM;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.cipher == WOLFFDO_CIPHER_A256GCM);
    device_free(&d);
    mock_owner_free(&m);

    /* nothing usable */
    CHECK(mock_owner_init(&m) == 0);
    m.cipherOffer[0] = 99;
    m.cipherOfferCount = 1u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_UNSUPPORTED);
    device_free(&d);
    mock_owner_free(&m);
    (void)di;
    return 0;
}

/* devmod does not fit one message: the device splits it over rounds with
 * IsMoreServiceInfo and the Owner waits */
static int test_flow_svcinfo_split(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    static char longName[WOLFFDO_MAX_DEVINFO_SZ + 1];

    memset(longName, 'x', sizeof(longName) - 1u);
    CHECK(mock_owner_init(&m) == 0);
    m.svcInfoMax = 300u;
    serve_firmware(&m);
    CHECK(device_init(&d, &m) == 0);
    d.devmod.os = longName;
    d.devmod.arch = longName;
    d.devmod.version = longName;
    d.devmod.device = longName;
    d.devmod.sn = longName;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.devRounds > 1u);
    CHECK(m.devmodDone && !m.devmodOrderBad);
    CHECK_SINK(d.sink.ended && d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);

    /* one string past the bound is refused before anything is sent */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    d.devmod.device = "0123456789012345678901234567890123456789"
                      "0123456789012345678901234567890123456789";
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_LIMIT);
    CHECK(m.devRounds == 0u);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#ifndef WOLFFDO_NO_DOWNLOAD
/* the Owner spreads fdo.download over two messages, the first with
 * IsMoreServiceInfo set; the device waits with an empty reply */
static int test_flow_owner_more(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.splitDownload = 1;
    serve_firmware(&m);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(m.downloadPart == 2);
    CHECK_SINK(d.sink.ended && d.sink.ok && (d.sink.bytes == sizeof(firmware)));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a connection lost halfway through fdo.download: the sink is ended as
 * failed, and the retried TO2 writes the whole file again from byte 0 */
static int test_flow_download_restart(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.splitDownload = 2;
    m.cutDownload = 1;
    serve_firmware(&m);
    d.cfg.retries = 1u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.cutDownload == 0);
    CHECK_SINK(d.sink.begins == 2);
    CHECK_SINK(d.sink.failed == 1);
    CHECK_SINK(d.sink.ended && d.sink.ok && (d.sink.bytes == sizeof(firmware)));
    device_free(&d);
    mock_owner_free(&m);

    /* with no retry left the file is closed as failed when TO2 ends */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.splitDownload = 2;
    m.cutDownload = 1;
    serve_firmware(&m);
    d.cfg.retries = 0u;
    CHECK(wolfFDO_Onboard(&d.ctx) != WOLFFDO_SUCCESS);
    CHECK_SINK((d.sink.begins == 1) && (d.sink.failed == 1) && d.sink.ended &&
               !d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_DOWNLOAD */

#ifndef WOLFFDO_NO_UPLOAD
/* the Owner got the whole file, and its SHA-384 when it asked */
static int upload_ok(const MOCK_OWNER* m, int withSha)
{
    WOLFFDO_HASH h;

    CHECK(m->uploadActive);
    CHECK(m->uploadHaveLen && (m->uploadLen == sizeof(ulFile)));
    CHECK(m->uploadGot == sizeof(ulFile));
    CHECK(memcmp(m->upload, ulFile, sizeof(ulFile)) == 0);
    CHECK(m->uploadHaveSha == withSha);
    if (withSha) {
        CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, ulFile, sizeof(ulFile), &h) ==
              WOLFFDO_SUCCESS);
        CHECK(memcmp(m->uploadSha, h.val, sizeof(m->uploadSha)) == 0);
    }
    return 0;
}

/* fdo.upload as go-fdo asks for it, without need-sha, through a small
 * maxDeviceServiceInfoSz, for a name the source refuses and a source that
 * fails to read */
static int test_flow_upload(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.uploadName = "fw.bin";
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(upload_ok(&m, 1) == 0);
    CHECK((d.source.opens == 1) && (d.source.closes == 1));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.uploadName = "fw.bin";
    m.uploadNoSha = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(upload_ok(&m, 0) == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.uploadName = "fw.bin";
    m.svcInfoMax = 300u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(upload_ok(&m, 1) == 0);
    CHECK(m.devRounds > (sizeof(ulFile) / 300u));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.uploadName = "../etc/passwd";
    m.to1dAddrs = 2u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_NOT_FOUND);
    CHECK_ERR(m.gotError);
    CHECK(!m.uploadHaveLen);
    CHECK(m.svcInfoStarts == 1u);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.uploadName = "fw.bin";
    d.source.readFail = 1;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_STORAGE);
    CHECK_ERR(m.gotError);
    CHECK((d.source.opens == 1) && (d.source.closes == 1));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a connection lost partway through an upload: the retried TO2 opens the
 * file again and sends it whole; with no retry left the file is closed */
static int test_flow_upload_restart(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.uploadName = "fw.bin";
    m.cutUploadAt = 1u;
    d.cfg.retries = 1u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.cutUploadAt == 0u);
    CHECK(upload_ok(&m, 1) == 0);
    CHECK((d.source.opens == 2) && (d.source.closes == 2));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.uploadName = "fw.bin";
    m.cutUploadAt = 1u;
    d.cfg.retries = 0u;
    CHECK(wolfFDO_Onboard(&d.ctx) != WOLFFDO_SUCCESS);
    CHECK((d.source.opens == 1) && (d.source.closes == 1));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_UPLOAD */

#ifndef WOLFFDO_NO_WGET
static int wg_begin(DEVICE* d, MOCK_OWNER* m, const char* url)
{
    size_t i;

    for (i = 0u; i < sizeof(wgFile); i++) {
        wgFile[i] = (uint8_t)(i * 13u + 5u);
    }
    CHECK(mock_owner_init(m) == 0);
    CHECK(device_init(d, m) == 0);
    CHECK(wolfFDO_DI(&d->ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m->wgetUrl = url;
    m->wgetName = "w.bin";
    return 0;
}

/* the response: a header block, then the body as it is or chunked into
 * 700, 1, 1299 and 1000 bytes with an extension and a trailer */
static void wg_serve(MOCK_HTTP* h, const char* head, size_t bodyLen,
                     int chunked)
{
    static const size_t sizes[4] = { 700u, 1u, 1299u, 1000u };
    size_t n = strlen(head);
    size_t off = 0u;
    size_t i;

    memcpy(h->resp, head, n);
    if (!chunked) {
        memcpy(h->resp + n, wgFile, bodyLen);
        n += bodyLen;
    }
    else {
        for (i = 0u; i < 4u; i++) {
            n += (size_t)snprintf((char*)h->resp + n, sizeof(h->resp) - n,
                                  "%x%s\r\n", (unsigned)sizes[i],
                                  (i == 1u) ? ";x=y" : "");
            memcpy(h->resp + n, wgFile + off, sizes[i]);
            n += sizes[i];
            off += sizes[i];
            memcpy(h->resp + n, "\r\n", 2u);
            n += 2u;
        }
        n += (size_t)snprintf((char*)h->resp + n, sizeof(h->resp) - n,
                              "0\r\nX-Trailer: 1\r\n\r\n");
    }
    h->respLen = n;
}

static int wg_whole(const DEVICE* d, const MOCK_OWNER* m)
{
    CHECK(m->wgetActive && m->wgetDone && !m->wgetError);
    CHECK(m->wgetBytes == (int64_t)sizeof(wgFile));
    CHECK(d->wsink.ended && d->wsink.ok);
    CHECK(d->wsink.len == sizeof(wgFile));
    CHECK(memcmp(d->wsink.data, wgFile, sizeof(wgFile)) == 0);
    CHECK(strcmp(d->wsink.name, "w.bin") == 0);
    return 0;
}

static int wg_failed(const MOCK_OWNER* m, const char* reason)
{
    if (!m->wgetError || (strcmp(m->wgetReason, reason) != 0)) {
        printf("  wanted \"%s\", got %s \"%s\"\n", reason,
               m->wgetError ? "error" : "no error", m->wgetReason);
    }
    CHECK(m->wgetError && (strcmp(m->wgetReason, reason) == 0));
    CHECK(!m->wgetDone);
    return 0;
}

static int deny_all(void* ctx, const char* host, uint16_t port, int tls)
{
    (void)ctx; (void)host; (void)port; (void)tls;
    return -1;
}

/* fdo.wget bodies by Content-Length, to the close and chunked, over https
 * and IPv6, then each way a fetch fails: the failure goes back as error
 * and TO2 still ends well */
static int test_flow_wget(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    static const char* badUrls[] = {
        "ftp://h/x", "http://a b/x", "http://u@h/x", "http:///x",
        "http://h:0/x", "http://h:65536/x", "http://h/x\r\nX: y"
    };
    char head[96];
    WOLFFDO_HASH sha;
    uint8_t zeros[48];
    size_t i;

    CHECK(wg_begin(&d, &m, "http://files.example:8080/fw/w.bin?v=2#f") == 0);
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, wgFile, sizeof(wgFile), &sha) ==
          WOLFFDO_SUCCESS);
    m.wgetSha = sha.val;
    snprintf(head, sizeof(head),
             "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n",
             (unsigned)sizeof(wgFile));
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_whole(&d, &m) == 0);
    CHECK(d.wsink.length == sizeof(wgFile));
    CHECK((strcmp(d.http.host, "files.example") == 0) &&
          (d.http.port == 8080u) && !d.http.tls);
    CHECK(strncmp(d.http.req, "GET /fw/w.bin?v=2 HTTP/1.1\r\n"
                  "Host: files.example:8080\r\n", 54u) == 0);
    CHECK((d.http.connects == 1) && (d.http.closes == 1));
    device_free(&d);
    mock_owner_free(&m);

    /* a second url alone gets neither the earlier name nor its sha-384 */
    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    m.wgetSha = sha.val;
    m.wgetUrl2 = "http://h/w2.bin";
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK((m.wgetAnswers == 2u) && m.wgetDone);
    CHECK(m.wgetError && (strcmp(m.wgetReason, "name not sent") == 0));
    CHECK(d.http.connects == 1);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, "HTTP/1.0 200 OK\r\n\r\n", sizeof(wgFile), 0);
    d.http.perRecv = 100u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_whole(&d, &m) == 0);
    CHECK((d.wsink.length == 0u) && (d.http.port == 80u));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    m.wgetSha = sha.val;
    wg_serve(&d.http, "HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n"
             "Content-Length: 5\r\n\r\n", 0u, 1);
    d.http.perRecv = 7u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_whole(&d, &m) == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "https://[::1]:8443/w.bin") == 0);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_whole(&d, &m) == 0);
    CHECK((strcmp(d.http.host, "::1") == 0) && (d.http.port == 8443u) &&
          d.http.tls);
    CHECK(strstr(d.http.req, "\r\nHost: [::1]:8443\r\n") != NULL);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
             0u, 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "http status not 200") == 0);
    CHECK(d.wsink.begins == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    memset(zeros, 0, sizeof(zeros));
    m.wgetSha = zeros;
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "sha-384 mismatch") == 0);
    CHECK(d.wsink.ended && !d.wsink.ok);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wolfFDO_WgetSetAllow(&d.wg, deny_all, NULL);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "url refused") == 0);
    CHECK(d.http.connects == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    d.http.refuse = 1;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "connection failed") == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    d.http.stallAt = 10u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "timeout") == 0);
    CHECK((d.wsink.begins == 0) && (d.http.closes == 1));
    CHECK(m.devRounds > WOLFFDO_WGET_IDLE_ROUNDS);
    device_free(&d);
    mock_owner_free(&m);

    for (i = 0u; i < (sizeof(badUrls) / sizeof(badUrls[0])); i++) {
        CHECK(wg_begin(&d, &m, badUrls[i]) == 0);
        CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
        CHECK(wg_failed(&m, "unsupported url or body") == 0);
        CHECK(d.http.connects == 0);
        device_free(&d);
        mock_owner_free(&m);
    }

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
             "zz\r\n", 0u, 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "bad http response") == 0);
    CHECK(d.wsink.ended && !d.wsink.ok);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, head, 100u, 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "bad http response") == 0);
    CHECK(d.wsink.ended && !d.wsink.ok);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n",
             sizeof(wgFile), 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "bad http response") == 0);
    CHECK(d.wsink.len <= 100u);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
             10u, 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wg_failed(&m, "unsupported url or body") == 0);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* TO2 lost while a fetch waits on the server: with no retry the sink is
 * ended as failed and the connection closed; a retry fetches it whole */
static int test_flow_wget_restart(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    char head[96];

    snprintf(head, sizeof(head),
             "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\n",
             (unsigned)sizeof(wgFile));
    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    d.http.stallAt = 2000u;
    m.cutRound = 3u;
    d.cfg.retries = 0u;
    CHECK(wolfFDO_Onboard(&d.ctx) != WOLFFDO_SUCCESS);
    CHECK(m.cutRound == 0u);
    CHECK(d.wsink.ended && !d.wsink.ok);
    CHECK((d.http.connects == 1) && (d.http.closes == 1));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(wg_begin(&d, &m, "http://h/w.bin") == 0);
    wg_serve(&d.http, head, sizeof(wgFile), 0);
    d.http.stallAt = 2000u;
    d.http.stallCalls = 3u;
    m.cutRound = 3u;
    d.cfg.retries = 1u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.cutRound == 0u);
    CHECK(wg_whole(&d, &m) == 0);
    CHECK((d.wsink.begins == 2) && (d.http.connects == 2));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_WGET */

#ifndef NO_DH
/* DHKEXid14 end to end: the Owner derives the same session key */
static int test_flow_dhkex(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    m.kexOffer[0] = "DHKEXid14";
    m.kexOfferCount = 1u;
    serve_firmware(&m);
    CHECK(device_init(&d, &m) == 0);
    d.cfg.kexSuite = WOLFFDO_KEX_DHKEXID14;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetKexSuite(&d.ctx) == WOLFFDO_KEX_DHKEXID14);
    CHECK_SINK(d.sink.ended && d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}
#endif

/* transport failures: Onboard retries as configured, then gives up */
static int test_flow_retry(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.failConnects = 2;
    d.cfg.retries = 2u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.failConnects == 0);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.failConnects = 2;
    d.cfg.retries = 1u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_NET);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int hookCalls;
static int hookRet;

static int after_to1(void* ctx, struct WOLFFDO_CTX* fdo)
{
    (void)ctx;
    hookCalls++;
    /* TO1 is done: the rendezvous blob is in */
    return (fdo->to1dLen > 0u) ? hookRet : WOLFFDO_E_PROTOCOL;
}

/* afterTo1 runs between TO1 and TO2 on every attempt, and a failure there
 * ends the onboarding before TO2 */
static int test_flow_after_to1(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    unsigned before;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    d.cfg.afterTo1 = after_to1;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    hookCalls = 0;
    hookRet = 0;
    m.failConnects = 1;
    d.cfg.retries = 1u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(hookCalls == 1);

    hookCalls = 0;
    hookRet = WOLFFDO_E_STORAGE;
    before = m.requests;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_STORAGE);
    CHECK(hookCalls == 1);
    /* TO1 is two messages; nothing of TO2 went out */
    CHECK((m.requests - before) == 2u);

    /* a transport code from the hook ends it too, retries left or not */
    hookCalls = 0;
    hookRet = WOLFFDO_E_NET;
    before = m.requests;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_NET);
    CHECK(hookCalls == 1);
    CHECK((m.requests - before) == 2u);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a credential handed in by the application is bounds-checked and replaces
 * any rendezvous state */
static int test_flow_set_credential(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_CRED cred;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    memcpy(&cred, wolfFDO_GetCredential(&d.ctx), sizeof(cred));
    cred.rvInfoLen = WOLFFDO_MAX_RVINFO_SZ + 1u;
    CHECK(wolfFDO_SetCredential(&d.ctx, &cred) == WOLFFDO_E_INVALID_ARG);
    cred.rvInfoLen = wolfFDO_GetCredential(&d.ctx)->rvInfoLen;
    cred.hmacRefLen = WOLFFDO_MAX_HMACREF_SZ + 1u;
    CHECK(wolfFDO_SetCredential(&d.ctx, &cred) == WOLFFDO_E_INVALID_ARG);
    cred.hmacRefLen = wolfFDO_GetCredential(&d.ctx)->hmacRefLen;
    CHECK(wolfFDO_SetCredential(&d.ctx, &cred) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to1dLen == 0u);
    /* and onboarding works again from it */
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int test_flow_cred_reuse_refused(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    d.cfg.allowCredReuse = 0;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_CRED_REUSE);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_CRED_REUSE_ERROR));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int delays;

#ifndef WOLFFDO_NO_COMMAND
/* a command that takes a few rounds to finish and prints once at the end */
typedef struct {
    int code;
    int pollsLeft;
    int started;
    int stopped;
    int argc;       /* -1: take any argv and count it */
} STUB_CMD;

static int stub_start(void* ctx, const char* const* argv)
{
    STUB_CMD* c = (STUB_CMD*)ctx;
    int n = 0;

    while (argv[n] != NULL) {
        n++;
    }
    if (c->argc == -1) {
        c->argc = n;
    }
    else if (n != 2) {
        return -1;
    }
    c->started = 1;
    return 0;
}

static int stub_poll(void* ctx, uint8_t* out, size_t outSz, size_t* outLen,
                     uint8_t* err, size_t errSz, size_t* errLen, int* exitCode,
                     int* done)
{
    STUB_CMD* c = (STUB_CMD*)ctx;

    *outLen = 0u;
    *errLen = 0u;
    *done = 0;
    if (c->pollsLeft > 0) {
        c->pollsLeft--;
        return 0;
    }
    if ((out != NULL) && (outSz >= 6u)) {
        memcpy(out, "hello\n", 6u);
        *outLen = 6u;
    }
    if ((err != NULL) && (errSz >= 5u)) {
        memcpy(err, "oops\n", 5u);
        *errLen = 5u;
    }
    *exitCode = c->code;
    *done = 1;
    return 0;
}

static int stub_stop(void* ctx)
{
    ((STUB_CMD*)ctx)->stopped = 1;
    return 0;
}

static const WOLFFDO_CMD_RUNNER stubRunner = { stub_start, stub_poll,
                                               stub_stop };

static int count_delay(void* ctx, uint32_t ms)
{
    (void)ctx; (void)ms;
    delays++;
    return 0;
}

/* fdo.command: the Owner runs "echo hello"; the stub returns the exit code
 * it is told to */
/* the allow-list runner lets a listed command through and refuses the
 * rest with exit code 127 */
static int test_flow_command_allow(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    static const char* const onlyEcho[1] = { "echo" };
    static const char* const onlyLs[1] = { "ls" };
    WOLFFDO_COMMAND cmd;
    WOLFFDO_CMD_ALLOW allow;
    STUB_CMD stub;

    CHECK(mock_owner_init(&m) == 0);
    m.command = "echo";
    m.commandArg = "hello";
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    CHECK(wolfFDO_CmdAllowInit(&allow, &stubRunner, &stub, onlyEcho, 1u) == 0);
    CHECK(wolfFDO_CommandInit(&cmd, &wolfFDO_CmdAllow, &allow,
                              &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(stub.started && m.gotExitCode && (m.cmdExitCode == 0));
    device_free(&d);
    mock_owner_free(&m);

    /* not listed: refused, and with may_fail the exchange still completes */
    CHECK(mock_owner_init(&m) == 0);
    m.command = "echo";
    m.commandArg = "hello";
    m.commandMayFail = 1;
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    CHECK(wolfFDO_CmdAllowInit(&allow, &stubRunner, &stub, onlyLs, 1u) == 0);
    CHECK(wolfFDO_CommandInit(&cmd, &wolfFDO_CmdAllow, &allow,
                              &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(!stub.started && m.gotExitCode && (m.cmdExitCode == 127));
    device_free(&d);
    mock_owner_free(&m);

    /* without may_fail the refusal ends TO2 */
    CHECK(mock_owner_init(&m) == 0);
    m.command = "echo";
    m.commandArg = "hello";
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    CHECK(wolfFDO_CmdAllowInit(&allow, &stubRunner, &stub, onlyLs, 1u) == 0);
    CHECK(wolfFDO_CommandInit(&cmd, &wolfFDO_CmdAllow, &allow,
                              &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_PROTOCOL);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int test_flow_command(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_COMMAND cmd;
    STUB_CMD stub;
    unsigned before;

    CHECK(mock_owner_init(&m) == 0);
    m.command = "echo";
    m.commandArg = "hello";
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(stub.started && m.gotExitCode && (m.cmdExitCode == 0));
    CHECK(m.cmdStdoutLen == 6u && memcmp(m.cmdStdout, "hello\n", 6u) == 0);
    CHECK(m.cmdStderrLen == 0u);
    device_free(&d);
    mock_owner_free(&m);

    /* stderr wanted too, and the argument list arriving in two pieces */
    CHECK(mock_owner_init(&m) == 0);
    m.command = "echo";
    m.commandArg = "hello";
    m.commandStderr = 1;
    m.commandArgsSplit = 1;
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(stub.started && m.gotExitCode && (m.cmdExitCode == 0));
    CHECK(m.cmdStderrLen == 5u && memcmp(m.cmdStderr, "oops\n", 5u) == 0);
    device_free(&d);
    mock_owner_free(&m);

    /* a command that needs five more rounds: the exchange stays open and
     * the idle rounds are paced by the delay callback */
    CHECK(mock_owner_init(&m) == 0);
    m.command = "sleep";
    m.commandArg = "3";
    CHECK(device_init(&d, &m) == 0);
    d.cfg.delayMs = count_delay;
    delays = 0;
    memset(&stub, 0, sizeof(stub));
    stub.pollsLeft = 5;
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    before = m.requests;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.gotExitCode && (m.cmdExitCode == 0));
    CHECK((m.requests - before) >= 10u);
    CHECK(delays >= 2);
    CHECK(!stub.stopped);
    device_free(&d);
    mock_owner_free(&m);

    /* a failing command ends TO2 unless the Owner allows it */
    CHECK(mock_owner_init(&m) == 0);
    m.command = "false";
    m.commandArg = "x";
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    stub.code = 3;
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_PROTOCOL);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_OWNER_SVCINFO));
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.command = "false";
    m.commandArg = "x";
    m.commandMayFail = 1;
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    stub.code = 3;
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.gotExitCode && (m.cmdExitCode == 3));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_COMMAND */

#ifndef WOLFFDO_NO_DELEGATE
/* the Owner key and delegate chains come from go-fdo (delegate_vectors.h) */
static int delegated_owner(MOCK_OWNER* m)
{
    int ret;

    ret = mock_owner_init(m);
    if (ret == 0) {
        ret = mock_owner_set_key(m, dlgOwnerKey, sizeof(dlgOwnerKey));
    }
    return ret;
}

static int test_flow_delegate(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    const uint8_t* onb[1] = { dlgOnbCert0 };
    const size_t onbLen[1] = { sizeof(dlgOnbCert0) };
    const uint8_t* onb2[2] = { dlgOnb2Cert0, dlgOnb2Cert1 };
    const size_t onb2Len[2] = { sizeof(dlgOnb2Cert0), sizeof(dlgOnb2Cert1) };
    const uint8_t* rv[1] = { dlgRvCert0 };
    const size_t rvLen[1] = { sizeof(dlgRvCert0) };
    const uint8_t* reuse[1] = { dlgReuseCert0 };
    const size_t reuseLen[1] = { sizeof(dlgReuseCert0) };
    int di = -1;

    /* one certificate, onboarding with credential reuse */
    CHECK(delegated_owner(&m) == 0);
    CHECK(mock_owner_delegate(&m, onb, onbLen, 1u, dlgOnbKey, sizeof(dlgOnbKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.delegated && (d.ctx.to2.delegatePerms & WOLFFDO_DLG_ONBOARD_REUSE));
    device_free(&d);
    mock_owner_free(&m);

    /* two certificates, and the redirect delegate on the rendezvous blob */
    CHECK(delegated_owner(&m) == 0);
    CHECK(mock_owner_delegate(&m, onb2, onb2Len, 2u, dlgOnb2Key, sizeof(dlgOnb2Key)) == 0);
    CHECK(mock_owner_rv_delegate(&m, rv, rvLen, 1u, dlgRvKey, sizeof(dlgRvKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);

    /* a reuse-only delegate may onboard with reuse, but neither re-home
     * the device nor disable it */
    CHECK(delegated_owner(&m) == 0);
    CHECK(mock_owner_delegate(&m, reuse, reuseLen, 1u, dlgReuseKey, sizeof(dlgReuseKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);
    CHECK(delegated_owner(&m) == 0);
    m.resale = 1;
    CHECK(mock_owner_delegate(&m, reuse, reuseLen, 1u, dlgReuseKey, sizeof(dlgReuseKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_DELEGATE);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_DELEGATE_NOT_PERMITTED) &&
          (m.errorPrevMsg == WOLFFDO_MSG_TO2_SETUP_DEVICE));
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 1u);
    device_free(&d);
    mock_owner_free(&m);
    CHECK(delegated_owner(&m) == 0);
    m.disable = 1;
    CHECK(mock_owner_delegate(&m, reuse, reuseLen, 1u, dlgReuseKey, sizeof(dlgReuseKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_DELEGATE);
    CHECK(wolfFDO_GetCredential(&d.ctx)->active);
    device_free(&d);
    mock_owner_free(&m);

    /* a redirect-only delegate must not onboard */
    CHECK(delegated_owner(&m) == 0);
    CHECK(mock_owner_delegate(&m, rv, rvLen, 1u, dlgRvKey, sizeof(dlgRvKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_DELEGATE);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_DELEGATE_NOT_PERMITTED) &&
          (m.errorPrevMsg == WOLFFDO_MSG_TO2_PROVE_OVHDR));
    device_free(&d);
    mock_owner_free(&m);

    /* nor may an onboarding delegate sign the rendezvous blob */
    CHECK(delegated_owner(&m) == 0);
    CHECK(mock_owner_rv_delegate(&m, onb, onbLen, 1u, dlgOnbKey, sizeof(dlgOnbKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_DELEGATE);
    device_free(&d);
    mock_owner_free(&m);

    /* a chain the Owner did not sign */
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_delegate(&m, onb, onbLen, 1u, dlgOnbKey, sizeof(dlgOnbKey)) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_CRYPTO);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_DELEGATE */

static int test_flow_server_error(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    const WOLFFDO_ERRMSG* em;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.errorAt = WOLFFDO_MSG_TO2_PROVE_DEVICE;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_PEER);
    em = wolfFDO_GetPeerError(&d.ctx);
    CHECK(em->code == WOLFFDO_EC_INVALID_MESSAGE_ERROR);
    CHECK(em->prevMsg == WOLFFDO_MSG_TO2_PROVE_DEVICE);
    CHECK(!m.gotError);
    device_free(&d);
    mock_owner_free(&m);

    /* and during DI, before any credential exists */
    CHECK(mock_owner_init(&m) == 0);
    m.errorAt = WOLFFDO_MSG_DI_SETHMAC;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_PEER);
    CHECK(wolfFDO_GetCredential(&d.ctx) == NULL);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* DispDisable: the credential is stored inactive and nothing runs again
 * until it is re-initialized out of band */
#ifndef WOLFFDO_NO_DOWNLOAD
/* a sink that cannot open ends TO2 with the module's own code, reported
 * to the Owner as an internal error */
static int test_flow_sink_error(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    serve_firmware(&m);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DownloadInit(&d.dl, &failSink, &d.sink, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_STORAGE);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_INTERNAL_SERVER_ERROR) &&
          (m.errorPrevMsg == WOLFFDO_MSG_TO2_OWNER_SVCINFO));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_DOWNLOAD */

/* zero sgType and hmacType take the profile's defaults, and a 1.1
 * credential with a post-quantum suite preferred falls back to ECDH256 */
static int test_flow_defaults(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    /* the device key follows the profile the defaults name */
    devEs384 = (WOLFFDO_SG_TYPE == WOLFFDO_SG_ES384);
    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    devEs384 = 0;
    d.cfg.sgType = 0;
    d.cfg.hmacType = 0;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetCredential(&d.ctx)->hmacType == WOLFFDO_HMAC_TYPE);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.sgType == WOLFFDO_SG_TYPE);
    device_free(&d);
    mock_owner_free(&m);

#if !defined(WOLFFDO_NO_PROTO_11) && defined(WOLFFDO_HAVE_MLKEM)
    devProtVer = WOLFFDO_PROTVER_11;
    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER_11) == 0);
    CHECK(device_init(&d, &m) == 0);
    devProtVer = 0u;
    d.cfg.kexSuite = WOLFFDO_KEX_MLKEM768;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetKexSuite(&d.ctx) == WOLFFDO_KEX_ECDH256);
    d.cfg.requireKexSuite = 1;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_UNSUPPORTED);
    device_free(&d);
    mock_owner_free(&m);
#endif
    (void)di;
    return 0;
}

static int logCalls;

static void count_log(void* ctx, const char* where, int code, int ret)
{
    (void)ctx; (void)where; (void)code; (void)ret;
    logCalls++;
}

/* the log callback hears from a WOLFFDO_DEBUG library only */
static int test_flow_log(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    logCalls = 0;
    wolfFDO_SetLogCb(count_log, NULL);
    CHECK(mock_owner_init(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    wolfFDO_SetLogCb(NULL, NULL);
#ifdef WOLFFDO_DEBUG
    CHECK(logCalls > 10);
#else
    CHECK(logCalls == 0);
#endif
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a library and an application built with different options do not meet */
static int test_flow_build_id(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_Init_ex(&d.ctx, &d.cfg, sizeof(WOLFFDO_CTX) - 1u,
                          WOLFFDO_BUILD_ID) == WOLFFDO_E_BUILD);
    CHECK(wolfFDO_Init_ex(&d.ctx, &d.cfg, sizeof(WOLFFDO_CTX),
                          WOLFFDO_BUILD_ID ^ 1u) == WOLFFDO_E_BUILD);
    CHECK(wolfFDO_Init_ex(&d.ctx, &d.cfg, sizeof(WOLFFDO_CTX),
                          WOLFFDO_BUILD_ID) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static int test_flow_disable(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.disable = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_DISABLE);
    CHECK(!wolfFDO_GetCredential(&d.ctx)->active);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_INACTIVE);
    CHECK(wolfFDO_TO1(&d.ctx, NULL, 0u, 0) == WOLFFDO_E_INACTIVE);
    CHECK(wolfFDO_TO2(&d.ctx, "mock", 80u, 0) == WOLFFDO_E_INACTIVE);
    /* and so from the store on the next boot */
    CHECK(wolfFDO_Init(&d.ctx, &d.cfg) == WOLFFDO_SUCCESS);
    CHECK(!wolfFDO_GetCredential(&d.ctx)->active);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_INACTIVE);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a message larger than maxOwnerMessageSize is refused before it is sent */
static int test_flow_owner_msg_size(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
#ifndef WOLFFDO_NO_DOWNLOAD
    static const uint8_t big[WOLFFDO_MAX_MSG_SZ / 2u] = { 0x01 };
    int ret;
#endif
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.ownerMsgMax = 100u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_LIMIT);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_MESSAGE_BODY_ERROR) &&
          (m.errorPrevMsg == WOLFFDO_MSG_TO2_HELLO_ACK));
    device_free(&d);
    mock_owner_free(&m);

    /* 0 means the default and the device carries on */
    CHECK(mock_owner_init(&m) == 0);
    m.ownerMsgMax = 0u;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);

#ifndef WOLFFDO_NO_DOWNLOAD
    /* an Owner message past the maxOwnerServiceInfoSz the device gave */
    CHECK(mock_owner_init(&m) == 0);
    m.download = big;
    m.downloadLen = sizeof(big);
    ret = run_flow(&d, &m, &di);
    if (ret != WOLFFDO_E_LIMIT) {
        printf("  got %d, error code %u after %u\n", ret,
               (unsigned)m.errorCode, (unsigned)m.errorPrevMsg);
    }
    CHECK(ret == WOLFFDO_E_LIMIT);
    CHECK_ERR(m.gotError && (m.errorCode == WOLFFDO_EC_MESSAGE_BODY_ERROR));
    device_free(&d);
    mock_owner_free(&m);
#endif
    return 0;
}

/* the manufacturer must answer in the version that was asked for, and
 * the voucher must carry the HMAC type the credential was made with */
static int test_flow_versions(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_CRED cred;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.badProtVer = 1;
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_PROTOCOL);
    CHECK(di == WOLFFDO_E_PROTOCOL);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_DI_SETCRED));
    CHECK(wolfFDO_GetCredential(&d.ctx) == NULL);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    memcpy(&cred, wolfFDO_GetCredential(&d.ctx), sizeof(cred));
#ifndef WOLFFDO_NO_SHA384
    cred.hmacType = WOLFFDO_HMAC_SHA384;
    CHECK(wolfFDO_SetCredential(&d.ctx, &cred) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_VOUCHER);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_PROVE_OVHDR));
#endif
    cred.hmacType = 7;
    CHECK(wolfFDO_SetCredential(&d.ctx, &cred) == WOLFFDO_E_INVALID_ARG);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static uint32_t lastDelayMs;

static int note_delay(void* ctx, uint32_t ms)
{
    (void)ctx;
    delays++;
    lastDelayMs = ms;
    return 0;
}

/* RendezvousInfo handling: the IP address of a directive is tried when
 * its DNS name fails, RVDelaysec follows a failed directive, and the
 * next attempt waits the specification's 120 s give or take 30 */
static int test_flow_rendezvous(void)
{
    static DEVICE d;
    static MOCK_OWNER m;

    CHECK(mock_owner_init(&m) == 0);
    m.rvWithIp = 1;
    m.failHost = "localhost";
    m.failHostTimes = 1;
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER) == 0);
    CHECK(device_init(&d, &m) == 0);
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(m.hostFails == 1);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.rvDelay = 2u;
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER) == 0);
    CHECK(device_init(&d, &m) == 0);
    d.cfg.delayMs = note_delay;
    d.cfg.retries = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    m.failConnects = 1;
    delays = 0;
    lastDelayMs = 0u;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(delays == 2);
    CHECK((lastDelayMs >= 90000u) && (lastDelayMs <= 150000u));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* a reply that is not 2xx and carries no ErrorMessage is an HTTP failure */
static int test_flow_http_status(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    m.httpStatus = 404;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_HTTP);
    CHECK(di == WOLFFDO_E_HTTP);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#ifndef WOLFFDO_NO_COMMAND
/* a second execute while the command runs ends the exchange */
static int test_flow_command_twice(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_COMMAND cmd;
    STUB_CMD stub;

    CHECK(mock_owner_init(&m) == 0);
    m.command = "sleep";
    m.commandArg = "1";
    m.commandExecTwice = 1;
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    stub.pollsLeft = 2;
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_PROTOCOL);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_OWNER_SVCINFO));
    CHECK(stub.stopped);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#endif /* !WOLFFDO_NO_COMMAND */

#ifndef WOLFFDO_NO_COMMAND
/* an Owner that fails TO2 while the command still runs: the runner is
 * stopped with the exchange, so the next onboarding can start one */
static int test_flow_command_abandoned(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_COMMAND cmd;
    STUB_CMD stub;

    CHECK(mock_owner_init(&m) == 0);
    m.command = "sleep";
    m.commandArg = "60";
    m.commandAbandon = 1;
    CHECK(device_init(&d, &m) == 0);
    memset(&stub, 0, sizeof(stub));
    stub.pollsLeft = 1000;
    CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
    d.cfg.moduleCount = 1u;
    CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_PEER);
    CHECK(stub.started && stub.stopped && !m.gotExitCode);
    /* and again from the top, to completion this time */
    m.commandAbandon = 0;
    m.commandSent = 0;
    stub.started = 0;
    stub.stopped = 0;
    stub.pollsLeft = 2;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(stub.started && !stub.stopped && m.gotExitCode);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}
#endif

#ifndef NO_RSA
/* an RSA Owner whose protected header marks something critical */
static int test_flow_rsa_crit(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_rsa(&m, 0) == 0);
    m.rsaCrit = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_E_UNSUPPORTED);
    CHECK_ERR(m.gotError && (m.errorPrevMsg == WOLFFDO_MSG_TO2_PROVE_OVHDR));
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}
#endif

#ifdef WOLFFDO_HAVE_MLKEM
/* ML-KEM-768 alone and in the ECDH256 hybrid: the Owner encapsulates
 * against the device's key and both sides derive the same session key,
 * with reuse and with resale */
static int test_flow_mlkem(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    static const char* const names[2] = { "MLKEM768", "ECDH256MLKEM768" };
    static const int suites[2] = { WOLFFDO_KEX_MLKEM768,
                                   WOLFFDO_KEX_ECDH256_MLKEM768 };
    int i;
    int resale;

    for (i = 0; i < 2; i++) {
        for (resale = 0; resale < 2; resale++) {
            CHECK(mock_owner_init(&m) == 0);
            m.kexOffer[0] = names[i];
            m.kexOfferCount = 1u;
            m.resale = resale;
            serve_firmware(&m);
            CHECK(device_init(&d, &m) == 0);
            d.cfg.kexSuite = suites[i];
            d.cfg.cipher = WOLFFDO_CIPHER_A256GCM;
            CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) ==
                  WOLFFDO_SUCCESS);
            CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
            CHECK(wolfFDO_GetKexSuite(&d.ctx) == suites[i]);
            CHECK(d.ctx.to2.cipher == WOLFFDO_CIPHER_A256GCM);
            CHECK(wolfFDO_GetDisposition(&d.ctx) ==
                  (resale ? WOLFFDO_DISP_RESALE : WOLFFDO_DISP_CRED_REUSE));
            CHECK_SINK(d.sink.ended && d.sink.ok);
            device_free(&d);
            mock_owner_free(&m);
        }
    }
    return 0;
}
#endif

#ifndef WOLFFDO_NO_SHA384
/* a P-384 Owner signs ES384 while the device keeps its ES256 profile:
 * alone, behind a manufacturer entry, and as the Owner at resale */
static int test_flow_p384_owner(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_p384(&m) == 0);
    serve_firmware(&m);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(d.ctx.to2.signer.pkType == WOLFFDO_PK_SECP384R1);
    CHECK_SINK(d.sink.ended && d.sink.ok);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    CHECK(mock_owner_set_p384(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_set_p384(&m) == 0);
    m.resale = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#ifndef NO_RSA
/* RSA-3072 Owners signing RS384 and PS384 */
static int test_flow_rsa3072_owner(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int pss;

    for (pss = 0; pss < 2; pss++) {
        CHECK(mock_owner_init(&m) == 0);
        CHECK(mock_owner_set_rsa_ex(&m, pss, 3072, 1) == 0);
        serve_firmware(&m);
        CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
        CHECK(d.ctx.to2.signer.pkType == (pss ? WOLFFDO_PK_RSAPSS
                                             : WOLFFDO_PK_RSAPKCS));
        CHECK_SINK(d.sink.ended && d.sink.ok);
        device_free(&d);
        mock_owner_free(&m);
    }
    return 0;
}
#endif
#endif /* !WOLFFDO_NO_SHA384 */

/* after a resale the device onboards again from its replacement
 * credential, against the voucher the Owner issued for it, and is resold
 * once more */
static int test_flow_resale_again(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(mock_owner_chain(&m) == 0);
    m.resale = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_RESALE);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
    CHECK(mock_owner_adopt_resale(&m) == 0);
    CHECK(memcmp(wolfFDO_GetCredential(&d.ctx)->guid, m.guid, 16u) == 0);

    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&d.ctx) == WOLFFDO_DISP_CRED_REUSE);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 2u);
    CHECK(m.eatVerified == 4u);

    m.resale = 1;
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 3u);
    CHECK(mock_owner_adopt_resale(&m) == 0);
    CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetCredential(&d.ctx)->gen == 3u);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

/* replies the HTTP client and the parsers must refuse, in TO2 and during
 * DI: a connection that ends before the declared body is transport
 * trouble, bytes that are not the message are protocol trouble; and a
 * transport that delivers one byte at a time */
static int bent(void (*bend)(MOCK_OWNER*), int want)
{
    static DEVICE d;
    static MOCK_OWNER m;
    int di = -1;
    int ret;

    CHECK(mock_owner_init(&m) == 0);
    bend(&m);
    ret = run_flow(&d, &m, &di);
    if (ret != want) {
        printf("  got %d, wanted %d\n", ret, want);
    }
    CHECK(ret == want);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

static void bend_garbage(MOCK_OWNER* m)    { m->garbageAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_wrong_type(MOCK_OWNER* m) { m->wrongTypeAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_short_len(MOCK_OWNER* m)  { m->shortLenAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_long_len(MOCK_OWNER* m)   { m->longLenAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_cut(MOCK_OWNER* m)        { m->cutAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_no_body(MOCK_OWNER* m)    { m->noBodyAt = WOLFFDO_MSG_TO2_PROVE_DEVICE; }
static void bend_di_garbage(MOCK_OWNER* m) { m->garbageAt = WOLFFDO_MSG_DI_APPSTART; }
static void bend_di_cut(MOCK_OWNER* m)     { m->cutAt = WOLFFDO_MSG_DI_APPSTART; }
static void bend_one_byte(MOCK_OWNER* m)   { m->recvOneByte = 1; }
static void bend_disposition(MOCK_OWNER* m) { m->badDisposition = 1; }

static int test_flow_malformed(void)
{
    CHECK(bent(bend_garbage, WOLFFDO_E_CBOR) == 0);
    CHECK(bent(bend_wrong_type, WOLFFDO_E_PROTOCOL) == 0);
    CHECK(bent(bend_short_len, WOLFFDO_E_CBOR) == 0);
    CHECK(bent(bend_long_len, WOLFFDO_E_NET) == 0);
    CHECK(bent(bend_cut, WOLFFDO_E_NET) == 0);
    CHECK(bent(bend_no_body, WOLFFDO_E_HTTP) == 0);
    CHECK(bent(bend_di_garbage, WOLFFDO_E_CBOR) == 0);
    CHECK(bent(bend_di_cut, WOLFFDO_E_NET) == 0);
    CHECK(bent(bend_one_byte, WOLFFDO_SUCCESS) == 0);
    CHECK(bent(bend_disposition, WOLFFDO_E_UNSUPPORTED) == 0);
    return 0;
}

/* a server that closes each connection once its reply is out, without a
 * Connection: close header: every message after the first on a connection
 * finds it closed and goes again on a fresh one */
static int test_flow_server_closes(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    unsigned keptAlive;
    int di = -1;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    keptAlive = m.connects;
    device_free(&d);
    mock_owner_free(&m);

    CHECK(mock_owner_init(&m) == 0);
    m.closeAfterReply = 1;
    CHECK(run_flow(&d, &m, &di) == WOLFFDO_SUCCESS);
    CHECK(di == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
    CHECK(m.connects > keptAlive);
    CHECK(!m.gotError);
    device_free(&d);
    mock_owner_free(&m);
    return 0;
}

#ifndef WOLFFDO_NO_COMMAND
/* the argument list is bounded: WOLFFDO_MAX_CMD_ARGC go through, one more
 * ends the exchange with the module's own code */
static int test_flow_command_argc(void)
{
    static DEVICE d;
    static MOCK_OWNER m;
    WOLFFDO_COMMAND cmd;
    STUB_CMD stub;
    unsigned n;

    for (n = WOLFFDO_MAX_CMD_ARGC; n <= WOLFFDO_MAX_CMD_ARGC + 1u; n++) {
        CHECK(mock_owner_init(&m) == 0);
        m.command = "echo";
        m.commandArg = "a";
        m.commandArgc = n;
        CHECK(device_init(&d, &m) == 0);
        memset(&stub, 0, sizeof(stub));
        stub.argc = -1;
        CHECK(wolfFDO_CommandInit(&cmd, &stubRunner, &stub, &d.modules[0]) == 0);
        d.cfg.moduleCount = 1u;
        CHECK(wolfFDO_DI(&d.ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
        if (n == WOLFFDO_MAX_CMD_ARGC) {
            CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_SUCCESS);
            CHECK(stub.argc == (int)n + 1);
        }
        else {
            CHECK(wolfFDO_Onboard(&d.ctx) == WOLFFDO_E_LIMIT);
            CHECK(!stub.started);
        }
        device_free(&d);
        mock_owner_free(&m);
    }
    return 0;
}
#endif

int test_flow(void)
{
    int failures = 0;

    printf("--- Protocol flows against the mock Owner ---\n");
    RUN(test_flow_reuse);
    RUN(test_flow_resale);
    RUN(test_flow_resale_again);
#ifndef WOLFFDO_NO_PROTO_11
    RUN(test_flow_v11);
#endif
#ifndef WOLFFDO_NO_SHA384
    RUN(test_flow_es384);
    RUN(test_flow_p384_owner);
#ifndef NO_RSA
    RUN(test_flow_rsa3072_owner);
#endif
#endif
#ifndef NO_RSA
    RUN(test_flow_rsa_owner);
#endif
    RUN(test_flow_chain);
    RUN(test_flow_broken);
    RUN(test_flow_malformed);
    RUN(test_flow_server_closes);
#ifndef WOLFFDO_NO_DOWNLOAD
    RUN(test_flow_download_no_hash);
#endif
    RUN(test_flow_kex_policy);
    RUN(test_flow_cipher_policy);
    RUN(test_flow_svcinfo_split);
#ifndef WOLFFDO_NO_DOWNLOAD
    RUN(test_flow_owner_more);
#endif
#ifndef WOLFFDO_NO_COMMAND
    RUN(test_flow_command_allow);
#endif
#ifndef NO_DH
    RUN(test_flow_dhkex);
#endif
#ifdef WOLFFDO_HAVE_MLKEM
    RUN(test_flow_mlkem);
#endif
    RUN(test_flow_retry);
#ifndef WOLFFDO_NO_DOWNLOAD
    RUN(test_flow_download_restart);
#endif
#ifndef WOLFFDO_NO_UPLOAD
    RUN(test_flow_upload);
    RUN(test_flow_upload_restart);
#endif
#ifndef WOLFFDO_NO_WGET
    RUN(test_flow_wget);
    RUN(test_flow_wget_restart);
#endif
    RUN(test_flow_after_to1);
    RUN(test_flow_set_credential);
    RUN(test_flow_cred_reuse_refused);
    RUN(test_flow_server_error);
#ifndef WOLFFDO_NO_COMMAND
    RUN(test_flow_command);
    RUN(test_flow_command_argc);
#endif
#ifndef WOLFFDO_NO_DELEGATE
    RUN(test_flow_delegate);
#endif
    RUN(test_flow_build_id);
#ifndef WOLFFDO_NO_DOWNLOAD
    RUN(test_flow_sink_error);
#endif
    RUN(test_flow_defaults);
    RUN(test_flow_log);
    RUN(test_flow_disable);
    RUN(test_flow_owner_msg_size);
    RUN(test_flow_versions);
    RUN(test_flow_rendezvous);
    RUN(test_flow_http_status);
#ifndef WOLFFDO_NO_COMMAND
    RUN(test_flow_command_twice);
    RUN(test_flow_command_abandoned);
#endif
#ifndef NO_RSA
    RUN(test_flow_rsa_crit);
#endif
    return failures;
}
