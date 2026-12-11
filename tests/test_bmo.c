/* test_bmo.c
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

/* fdo.bmo device module, driven message by message: inline transfers,
 * channel and artifact authority, scope and set. */

#include "test_suite.h"
#include "delegate_vectors.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>

#ifdef WOLFFDO_HAVE_BMO

#define CT_BEGIN "application/cbor+fdo.bmo.image-begin"
#define CT_SET   "application/cbor+fdo.bmo.set"

typedef struct BMO_SINK {
    int      begun;
    int      ended;
    int      ok;
    uint32_t length;
    size_t   len;
    uint8_t  data[512];
} BMO_SINK;

typedef struct BEGIN_ARGS {
    int64_t        size;       /* -1: none */
    const char*    alg;
    int            ack;
    int64_t        mode;       /* -1: none */
    int64_t        aliasMode;  /* -1: none */
    const uint8_t* hash;
    size_t         hashLen;
    const char*    type;
    const char*    args;
} BEGIN_ARGS;

static WOLFFDO_TO2 to2;
static WOLFFDO_CRED cred;
static WOLFFDO_BMO bmo;
static WOLFFDO_MODULE mod;
static BMO_SINK sink;
static WC_RNG rng;
static ecc_key ownerKey;
static ecc_key onbKey;
static ecc_key provKey;
static uint8_t ownerSpki[128];
static uint8_t image[300];
static int acceptCode;
static int setStatus;
static int clockOk;
static uint64_t clockNow;
static int sawImage;

static int sink_begin(void* ctx, const char* name, size_t nameLen,
                      uint32_t length)
{
    BMO_SINK* s = (BMO_SINK*)ctx;
    (void)name;
    (void)nameLen;
    s->begun = 1;
    s->length = length;
    s->len = 0u;
    return 0;
}

static int sink_write(void* ctx, const uint8_t* data, size_t len)
{
    BMO_SINK* s = (BMO_SINK*)ctx;
    if ((s->len + len) > sizeof(s->data)) {
        return -1;
    }
    memcpy(s->data + s->len, data, len);
    s->len += len;
    return 0;
}

static int sink_end(void* ctx, int ok)
{
    BMO_SINK* s = (BMO_SINK*)ctx;
    s->ended = 1;
    s->ok = ok;
    return 0;
}

static const WOLFFDO_DL_SINK bmoSink = { sink_begin, sink_write, sink_end };

static int cb_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    (void)ctx;
    sawImage = (strcmp(img->type, "application/efi") == 0);
    return acceptCode;
}

static int cb_set(void* ctx, const uint8_t* params, size_t len, char* msg,
                  size_t msgSz)
{
    (void)ctx;
    (void)params;
    (void)len;
    if (msgSz > 8u) {
        memcpy(msg, "applied", 8u);
    }
    return setStatus;
}

static int cb_now(void* ctx, uint64_t* sec)
{
    (void)ctx;
    *sec = clockNow;
    return clockOk ? 0 : -1;
}

static const WOLFFDO_BMO_CB bmoCb = { cb_accept, cb_set, cb_now };
static const WOLFFDO_BMO_CB bmoCbNoSet = { cb_accept, NULL, NULL };

/* a fresh module and session: Owner-direct peer, empty queue */
static int setup(const WOLFFDO_BMO_CB* cb)
{
    int len;

    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
    memset(&cred, 0, sizeof(cred));
    memset(cred.guid, 0x11, sizeof(cred.guid));
    to2.cred = &cred;
    len = wc_EccPublicKeyToDer(&ownerKey, ownerSpki,
                               (word32)sizeof(ownerSpki), 1);
    CHECK(len > 0);
    to2.owner.pkType = WOLFFDO_PK_SECP256R1;
    to2.owner.pkEnc = WOLFFDO_PKENC_X509;
    to2.owner.body = ownerSpki;
    to2.owner.bodyLen = (size_t)len;
    acceptCode = 0;
    setStatus = 0;
    clockOk = 0;
    sawImage = 0;
    CHECK(wolfFDO_BmoInit(&bmo, cb, NULL, &bmoSink, &sink, &mod) ==
          WOLFFDO_SUCCESS);
    CHECK(strcmp(mod.name, "fdo.bmo") == 0);
    return 0;
}

static void clear_out(void)
{
    to2.outLen = 0u;
    to2.outCount = 0u;
}

static int feed(const char* msg, const uint8_t* val, size_t valLen)
{
    return mod.recv(mod.ctx, &to2, msg, strlen(msg), val, valLen);
}

/* the key and value of the last message queued */
static int last_out(const char* want, const uint8_t** val, size_t* valLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* key = NULL;
    size_t keyLen = 0u;
    size_t i;

    CHECK(to2.outCount > 0u);
    CHECK(wc_CBOR_DecoderInit(&ctx, to2.out, to2.outLen) == WOLFCOSE_SUCCESS);
    for (i = 0u; i < to2.outCount; i++) {
        CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
        CHECK(wc_CBOR_DecodeTstr(&ctx, &key, &keyLen) == WOLFCOSE_SUCCESS);
        CHECK(wc_CBOR_DecodeBstr(&ctx, val, valLen) == WOLFCOSE_SUCCESS);
    }
    CHECK(keyLen == strlen(want) && memcmp(key, want, keyLen) == 0);
    return 0;
}

/* the last message is fdo.bmo:error {0: code, ...} */
static int expect_error(int64_t code)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* v = NULL;
    size_t vLen = 0u;
    size_t n = 0u;
    uint64_t k = 0u;
    int64_t got = 0;

    CHECK(last_out("fdo.bmo:error", &v, &vLen) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, v, vLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeMapStart(&ctx, &n) == WOLFCOSE_SUCCESS && n == 2u);
    CHECK(wc_CBOR_DecodeUint(&ctx, &k) == WOLFCOSE_SUCCESS && k == 0u);
    CHECK(wc_CBOR_DecodeInt(&ctx, &got) == WOLFCOSE_SUCCESS);
    CHECK(got == code);
    return 0;
}

/* the last message is image-ack [accepted, ? code] */
static int expect_ack(int accepted, uint64_t code)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* v = NULL;
    size_t vLen = 0u;
    size_t n = 0u;
    uint64_t got = 0u;
    int flag = -1;

    CHECK(last_out("fdo.bmo:image-ack", &v, &vLen) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, v, vLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &n) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &flag) == WOLFFDO_SUCCESS);
    CHECK(flag == accepted);
    CHECK(n == (accepted ? 1u : 2u));
    if (!accepted) {
        CHECK(wc_CBOR_DecodeUint(&ctx, &got) == WOLFCOSE_SUCCESS);
        CHECK(got == code);
    }
    return 0;
}

/* the last message is key [status, ...] */
static int expect_status(const char* key, int64_t status)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* v = NULL;
    size_t vLen = 0u;
    size_t n = 0u;
    int64_t got = -1;

    CHECK(last_out(key, &v, &vLen) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, v, vLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &n) == WOLFCOSE_SUCCESS && n >= 1u);
    CHECK(wc_CBOR_DecodeInt(&ctx, &got) == WOLFCOSE_SUCCESS);
    CHECK(got == status);
    return 0;
}

static void begin_defaults(BEGIN_ARGS* a)
{
    memset(a, 0, sizeof(*a));
    a->size = -1;
    a->mode = -1;
    a->aliasMode = -1;
    a->type = "application/efi";
}

static int enc_tstr(WOLFCOSE_CBOR_CTX* c, const char* s)
{
    return wc_CBOR_EncodeTstr(c, (const uint8_t*)s, strlen(s));
}

static size_t build_begin(const BEGIN_ARGS* a, uint8_t* out, size_t outSz)
{
    WOLFCOSE_CBOR_CTX c;
    size_t n = 0u;

    n += (a->size >= 0) ? 1u : 0u;
    n += (a->alg != NULL) ? 1u : 0u;
    n += a->ack ? 1u : 0u;
    n += (a->mode >= 0) ? 1u : 0u;
    n += (a->aliasMode >= 0) ? 1u : 0u;
    n += (a->hash != NULL) ? 1u : 0u;
    n += (a->type != NULL) ? 1u : 0u;
    n += (a->args != NULL) ? 1u : 0u;
    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, n) != 0)) {
        return 0u;
    }
    if ((a->size >= 0) && ((wc_CBOR_EncodeUint(&c, 0u) != 0) ||
                           (wc_CBOR_EncodeUint(&c, (uint64_t)a->size) != 0))) {
        return 0u;
    }
    if ((a->alg != NULL) && ((wc_CBOR_EncodeUint(&c, 1u) != 0) ||
                             (enc_tstr(&c, a->alg) != 0))) {
        return 0u;
    }
    if (a->ack && ((wc_CBOR_EncodeUint(&c, 3u) != 0) ||
                   (wc_CBOR_EncodeTrue(&c) != 0))) {
        return 0u;
    }
    if ((a->mode >= 0) && ((wc_CBOR_EncodeUint(&c, 5u) != 0) ||
                           (wc_CBOR_EncodeUint(&c, (uint64_t)a->mode) != 0))) {
        return 0u;
    }
    if ((a->aliasMode >= 0) &&
        ((wc_CBOR_EncodeInt(&c, -6) != 0) ||
         (wc_CBOR_EncodeUint(&c, (uint64_t)a->aliasMode) != 0))) {
        return 0u;
    }
    if ((a->hash != NULL) && ((wc_CBOR_EncodeUint(&c, 8u) != 0) ||
                              (wc_CBOR_EncodeBstr(&c, a->hash,
                                                  a->hashLen) != 0))) {
        return 0u;
    }
    if ((a->type != NULL) && ((wc_CBOR_EncodeInt(&c, -1) != 0) ||
                              (enc_tstr(&c, a->type) != 0))) {
        return 0u;
    }
    if ((a->args != NULL) && ((wc_CBOR_EncodeInt(&c, -2) != 0) ||
                              (enc_tstr(&c, a->args) != 0))) {
        return 0u;
    }
    return c.idx;
}

/* #6.18([{1: ES256, 3: ctype, ? label: scope}, {? 33: x5}, payload, sig])
 * signed by key over the fdo.bmo domain tag */
static size_t sign_artifact(ecc_key* key, const char* ctype,
                            const char* scopeLabel, const uint8_t* scope,
                            size_t scopeLen, int bothLabels,
                            const uint8_t* x5, size_t x5Len,
                            const uint8_t* payload, size_t payloadLen,
                            uint8_t* out, size_t outSz)
{
    WOLFCOSE_CBOR_CTX c;
    uint8_t prot[160];
    size_t protLen;
    uint8_t aad[32];
    size_t aadLen = 0u;
    uint8_t digest[32];
    size_t digestLen = 0u;
    uint8_t der[80];
    word32 derLen = (word32)sizeof(der);
    uint8_t sig[64];
    word32 rLen = 32u;
    word32 sLen = 32u;
    size_t n = 2u + ((scope != NULL) ? 1u : 0u) + (bothLabels ? 1u : 0u);

    if ((wc_CBOR_EncoderInit(&c, prot, sizeof(prot)) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, n) != 0) ||
        (wc_CBOR_EncodeUint(&c, 1u) != 0) || (wc_CBOR_EncodeInt(&c, -7) != 0) ||
        (wc_CBOR_EncodeUint(&c, 3u) != 0) || (enc_tstr(&c, ctype) != 0)) {
        return 0u;
    }
    if ((scope != NULL) && ((enc_tstr(&c, scopeLabel) != 0) ||
                            (wolfFDO_CborEncodeRaw(&c, scope, scopeLen) != 0))) {
        return 0u;
    }
    if (bothLabels && ((enc_tstr(&c, "fdo.bmo.scope") != 0) ||
                       (wolfFDO_CborEncodeRaw(&c, scope, scopeLen) != 0))) {
        return 0u;
    }
    protLen = c.idx;
    if ((wolfFDO_DomainAadEncode("FDO-FSIM-BmoProvision-v1", aad, sizeof(aad),
                                 &aadLen) != 0) ||
        (wolfFDO_SigStructureHash(WOLFFDO_HASH_SHA256, prot, protLen, aad,
                                  aadLen, payload, payloadLen, digest,
                                  sizeof(digest), &digestLen) != 0) ||
        (wc_ecc_sign_hash(digest, (word32)digestLen, der, &derLen, &rng,
                          key) != 0)) {
        return 0u;
    }
    memset(sig, 0, sizeof(sig));
    if (wc_ecc_sig_to_rs(der, derLen, sig, &rLen, sig + 32, &sLen) != 0) {
        return 0u;
    }
    if ((rLen < 32u) || (sLen < 32u)) {
        /* left-pad short r or s */
        uint8_t r[32];
        uint8_t s[32];
        rLen = 32u;
        sLen = 32u;
        memset(r, 0, sizeof(r));
        memset(s, 0, sizeof(s));
        if (wc_ecc_sig_to_rs(der, derLen, r, &rLen, s, &sLen) != 0) {
            return 0u;
        }
        memset(sig, 0, sizeof(sig));
        memcpy(sig + 32u - rLen, r, rLen);
        memcpy(sig + 64u - sLen, s, sLen);
    }
    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeTag(&c, 18u) != 0) ||
        (wc_CBOR_EncodeArrayStart(&c, 4u) != 0) ||
        (wc_CBOR_EncodeBstr(&c, prot, protLen) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, (x5 != NULL) ? 1u : 0u) != 0)) {
        return 0u;
    }
    if ((x5 != NULL) && ((wc_CBOR_EncodeUint(&c, 33u) != 0) ||
                         (wolfFDO_CborEncodeRaw(&c, x5, x5Len) != 0))) {
        return 0u;
    }
    if ((wc_CBOR_EncodeBstr(&c, payload, payloadLen) != 0) ||
        (wc_CBOR_EncodeBstr(&c, sig, sizeof(sig)) != 0)) {
        return 0u;
    }
    return c.idx;
}

static size_t enc_bstr(const uint8_t* p, size_t len, uint8_t* out,
                       size_t outSz)
{
    WOLFCOSE_CBOR_CTX c;

    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeBstr(&c, p, len) != 0)) {
        return 0u;
    }
    return c.idx;
}

/* image-end, with hash_value when hash is set */
static size_t enc_end(const uint8_t* hash, size_t hashLen, uint8_t* out,
                      size_t outSz)
{
    WOLFCOSE_CBOR_CTX c;

    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, (hash != NULL) ? 1u : 0u) != 0)) {
        return 0u;
    }
    if ((hash != NULL) && ((wc_CBOR_EncodeUint(&c, 1u) != 0) ||
                           (wc_CBOR_EncodeBstr(&c, hash, hashLen) != 0))) {
        return 0u;
    }
    return c.idx;
}

/* image-data-0 and -1 carrying the first len bytes of image */
static int send_data(size_t len)
{
    uint8_t buf[320];
    size_t half = len / 2u;
    size_t n;

    n = enc_bstr(image, half, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-data-0", buf, n) == WOLFFDO_SUCCESS);
    n = enc_bstr(image + half, len - half, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-data-1", buf, n) == WOLFFDO_SUCCESS);
    return 0;
}

static int test_bmo_inline(void)
{
    BEGIN_ARGS a;
    const WOLFFDO_BMO_IMAGE* img = NULL;
    const uint8_t* v = NULL;
    size_t vLen = 0u;
    uint8_t h[32];
    uint8_t h384[48];
    uint8_t buf[256];
    size_t n;

    /* sha256 expected_hash, ack gate, total_size */
    CHECK(setup(&bmoCb) == 0);
    CHECK(feed("active", (const uint8_t*)"\xF5", 1u) == WOLFFDO_SUCCESS);
    CHECK(last_out("fdo.bmo:active", &v, &vLen) == 0);
    CHECK(vLen == 1u && v[0] == 0xF5u);
    clear_out();
    CHECK(wc_Sha256Hash(image, 200u, h) == 0);
    begin_defaults(&a);
    a.size = 200;
    a.alg = "sha256";
    a.ack = 1;
    a.hash = h;
    a.hashLen = sizeof(h);
    a.args = "console=ttyS0";
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(sawImage && expect_ack(1, 0u) == 0);
    CHECK(sink.begun && sink.length == 200u);
    CHECK(send_data(200u) == 0);
    CHECK(wolfFDO_BmoResult(&bmo, NULL) == 0);
    n = enc_end(NULL, 0u, buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_status("fdo.bmo:image-result", 0) == 0);
    CHECK(sink.ended && sink.ok && sink.len == 200u);
    CHECK(memcmp(sink.data, image, 200u) == 0);
    CHECK(wolfFDO_BmoResult(&bmo, &img) == WOLFFDO_BMO_IMAGE_READY);
    CHECK(img != NULL && strcmp(img->bootArgs, "console=ttyS0") == 0);
    CHECK(!img->artifact && img->hashType == WOLFFDO_HASH_SHA256);
    /* the first image ends the phase */
    clear_out();
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(5) == 0);
    /* a new session (a retried TO2) starts over */
    clear_out();
    CHECK(feed("active", (const uint8_t*)"\xF5", 1u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_BmoResult(&bmo, NULL) == 0);
    clear_out();
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(1, 0u) == 0);

    /* sha384 in image-end only, no ack, no total_size */
    CHECK(setup(&bmoCb) == 0);
    CHECK(wc_Sha384Hash(image, 150u, h384) == 0);
    begin_defaults(&a);
    a.alg = "sha384";
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
#ifdef WOLFFDO_NO_SHA384
    CHECK(expect_error(2) == 0);
#else
    CHECK(to2.outCount == 0u);
    CHECK(send_data(150u) == 0);
    n = enc_end(h384, sizeof(h384), buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_status("fdo.bmo:image-result", 0) == 0);
    CHECK(wolfFDO_BmoResult(&bmo, &img) == WOLFFDO_BMO_IMAGE_READY);
    CHECK(img->hashType == WOLFFDO_HASH_SHA384 && !img->haveSize);
#endif
    return 0;
}

static int test_bmo_transfer_errors(void)
{
    BEGIN_ARGS a;
    uint8_t h[32];
    uint8_t buf[320];
    size_t n;

    /* wrong hash: a protocol error, the sink ends the image as failed */
    CHECK(setup(&bmoCb) == 0);
    CHECK(wc_Sha256Hash(image, 100u, h) == 0);
    h[0] ^= 1u;
    begin_defaults(&a);
    a.size = 100;
    a.hash = h;
    a.hashLen = sizeof(h);
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(send_data(100u) == 0);
    n = enc_end(NULL, 0u, buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_E_PROTOCOL);
    CHECK(sink.ended && !sink.ok && wolfFDO_BmoResult(&bmo, NULL) == 0);

    /* no hash in image-begin or image-end: refused, not ready */
    CHECK(setup(&bmoCb) == 0);
    begin_defaults(&a);
    a.size = 100;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(send_data(100u) == 0);
    n = enc_end(NULL, 0u, buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_status("fdo.bmo:image-result", 2) == 0);
    CHECK(sink.ended && !sink.ok && wolfFDO_BmoResult(&bmo, NULL) == 0);

    /* more than total_size */
    CHECK(setup(&bmoCb) == 0);
    begin_defaults(&a);
    a.size = 10;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    n = enc_bstr(image, 11u, buf, sizeof(buf));
    CHECK(feed("image-data-0", buf, n) == WOLFFDO_E_PROTOCOL);
    CHECK(sink.ended && !sink.ok);

    /* fewer than total_size at the end */
    CHECK(setup(&bmoCb) == 0);
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    n = enc_bstr(image, 9u, buf, sizeof(buf));
    CHECK(feed("image-data-0", buf, n) == WOLFFDO_SUCCESS);
    n = enc_end(NULL, 0u, buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_E_PROTOCOL);

    /* a chunk out of order */
    CHECK(setup(&bmoCb) == 0);
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    n = enc_bstr(image, 5u, buf, sizeof(buf));
    CHECK(feed("image-data-1", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(5) == 0 && sink.ended && !sink.ok);
    /* names that are not image-data-<n> are ignored */
    CHECK(feed("image-data-", buf, n) == WOLFFDO_SUCCESS);
    CHECK(feed("image-data-x", buf, n) == WOLFFDO_SUCCESS);

    /* hash_value and expected_hash disagree */
    CHECK(setup(&bmoCb) == 0);
    CHECK(wc_Sha256Hash(image, 10u, h) == 0);
    a.hash = h;
    a.hashLen = sizeof(h);
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    n = enc_bstr(image, 10u, buf, sizeof(buf));
    CHECK(feed("image-data-0", buf, n) == WOLFFDO_SUCCESS);
    h[1] ^= 1u;
    n = enc_end(h, sizeof(h), buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_E_PROTOCOL);
    return 0;
}

static int test_bmo_refuse(void)
{
    BEGIN_ARGS a;
    uint8_t buf[256];
    size_t n;

    /* refused with the ack gate, then another offer taken */
    CHECK(setup(&bmoCb) == 0);
    begin_defaults(&a);
    a.ack = 1;
    acceptCode = 1;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 1u) == 0 && !sink.begun);
    acceptCode = 0;
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(1, 0u) == 0 && sink.begun);

    /* refused without the gate: error, and the chunks that follow dropped */
    CHECK(setup(&bmoCb) == 0);
    begin_defaults(&a);
    acceptCode = 3;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(3) == 0);
    n = enc_bstr(image, 5u, buf, sizeof(buf));
    CHECK(feed("image-data-0", buf, n) == WOLFFDO_SUCCESS && !sink.begun);

    /* URL delivery is not supported; the legacy alias counts too */
    CHECK(setup(&bmoCb) == 0);
    begin_defaults(&a);
    a.ack = 1;
    a.mode = 1;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 14u) == 0);
    a.mode = -1;
    a.aliasMode = 2;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 14u) == 0);
    /* a generic key and its alias that disagree */
    a.mode = 0;
    a.aliasMode = 1;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 15u) == 0);

    /* no image_type, an unknown hash */
    begin_defaults(&a);
    a.ack = 1;
    a.type = NULL;
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 2u) == 0);
    begin_defaults(&a);
    a.ack = 1;
    a.alg = "md5";
    n = build_begin(&a, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 2u) == 0);
    /* neither a map nor a COSE_Sign1 */
    CHECK(feed("image-begin", (const uint8_t*)"\x01", 1u) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    return 0;
}

static int test_bmo_channel(void)
{
    BEGIN_ARGS a;
    uint8_t buf[256];
    size_t n;

    begin_defaults(&a);
    a.ack = 1;
    n = build_begin(&a, buf, sizeof(buf));

    /* an onboarding delegate may not provision on the channel... */
    CHECK(setup(&bmoCb) == 0);
    to2.delegated = 1;
    to2.delegatePerms = WOLFFDO_DLG_ONBOARD_NEW_CRED;
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0 && !sink.begun);
    /* ...one whose chain grants PERM.7 may */
    to2.delegatePerms |= WOLFFDO_DLG_PROVISION;
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(1, 0u) == 0);

#ifndef WOLFFDO_NO_DELEGATE
    {
        /* the permission the chain grants is what load_signer records */
        WOLFFDO_DELEGATE_CHAIN ch;
        WOLFFDO_PUBKEY leaf;
        uint8_t spki[WOLFFDO_MAX_PUBKEY_SZ];
        uint32_t perms = 0u;

        memset(&ch, 0, sizeof(ch));
        ch.der[0] = dlgProvCert0;
        ch.len[0] = sizeof(dlgProvCert0);
        ch.count = 1u;
        CHECK(wolfFDO_DelegateChainVerify(&ch, &to2.owner, &perms, &leaf,
                                          spki, sizeof(spki)) ==
              WOLFFDO_SUCCESS);
        CHECK(perms == WOLFFDO_DLG_PROVISION);
        ch.der[0] = dlgOnbCert0;
        ch.len[0] = sizeof(dlgOnbCert0);
        CHECK(wolfFDO_DelegateChainVerify(&ch, &to2.owner, &perms, &leaf,
                                          spki, sizeof(spki)) ==
              WOLFFDO_SUCCESS);
        CHECK((perms & WOLFFDO_DLG_PROVISION) == 0u);
    }
#endif

    /* strict policy wants an artifact even from the Owner */
    CHECK(setup(&bmoCb) == 0);
    wolfFDO_BmoSetStrict(&bmo, 1);
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    return 0;
}

static int test_bmo_artifact(void)
{
    BEGIN_ARGS a;
    const WOLFFDO_BMO_IMAGE* img = NULL;
    uint8_t h[32];
    uint8_t inner[256];
    uint8_t buf[600];
    uint8_t x5[480];
    WOLFCOSE_CBOR_CTX c;
    size_t innerLen;
    size_t n;

    CHECK(wc_Sha256Hash(image, 64u, h) == 0);
    begin_defaults(&a);
    a.size = 64;
    a.ack = 1;
    a.hash = h;
    a.hashLen = sizeof(h);
    innerLen = build_begin(&a, inner, sizeof(inner));
    CHECK(innerLen > 0u);

    /* Owner-signed, accepted even though the channel could not provision */
    CHECK(setup(&bmoCb) == 0);
    to2.delegated = 1;
    to2.delegatePerms = WOLFFDO_DLG_ONBOARD_NEW_CRED;
    n = sign_artifact(&ownerKey, CT_BEGIN, NULL, NULL, 0u, 0, NULL, 0u,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(1, 0u) == 0);
    n = enc_bstr(image, 64u, buf, sizeof(buf));
    CHECK(feed("image-data-0", buf, n) == WOLFFDO_SUCCESS);
    n = enc_end(NULL, 0u, buf, sizeof(buf));
    CHECK(feed("image-end", buf, n) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_BmoResult(&bmo, &img) == WOLFFDO_BMO_IMAGE_READY);
    CHECK(img->artifact);

    /* a bad signature is refused, never taken as unsigned (no downgrade) */
    CHECK(setup(&bmoCb) == 0);
    n = sign_artifact(&ownerKey, CT_BEGIN, NULL, NULL, 0u, 0, NULL, 0u,
                      inner, innerLen, buf, sizeof(buf));
    buf[n - 1u] ^= 1u;
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0 && !sink.begun);
    /* signed by a key other than the Owner's */
    n = sign_artifact(&onbKey, CT_BEGIN, NULL, NULL, 0u, 0, NULL, 0u,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    /* the set content type on an image-begin */
    n = sign_artifact(&ownerKey, CT_SET, NULL, NULL, 0u, 0, NULL, 0u,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    /* a delegate chain without PERM.7 */
    CHECK(wc_CBOR_EncoderInit(&c, x5, sizeof(x5)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&c, dlgOnbCert0, sizeof(dlgOnbCert0)) == 0);
    n = sign_artifact(&onbKey, CT_BEGIN, NULL, NULL, 0u, 0, x5, c.idx,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    /* the go-fdo provisioning delegate, as an x5chain array of one */
    CHECK(wc_CBOR_EncoderInit(&c, x5, sizeof(x5)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&c, 1u) == 0);
    CHECK(wc_CBOR_EncodeBstr(&c, dlgProvCert0, sizeof(dlgProvCert0)) == 0);
    n = sign_artifact(&provKey, CT_BEGIN, NULL, NULL, 0u, 0, x5, c.idx,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(n > 0u && feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
#ifdef WOLFFDO_NO_DELEGATE
    CHECK(expect_error(15) == 0);
#else
    CHECK(expect_ack(1, 0u) == 0 && sink.begun);
#endif
    sink.begun = 0;

    /* signed but without expected_hash: it would authorize no content */
    a.hash = NULL;
    innerLen = build_begin(&a, inner, sizeof(inner));
    n = sign_artifact(&ownerKey, CT_BEGIN, NULL, NULL, 0u, 0, NULL, 0u,
                      inner, innerLen, buf, sizeof(buf));
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_ack(0, 15u) == 0);
    CHECK(!sink.begun);
    return 0;
}

/* a scope map with one entry, key: guid bstr or uint */
static size_t enc_scope1(const char* key, const uint8_t* guid, uint64_t v,
                         uint8_t* out, size_t outSz)
{
    WOLFCOSE_CBOR_CTX c;

    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, 1u) != 0) || (enc_tstr(&c, key) != 0)) {
        return 0u;
    }
    if (((guid != NULL) ? wc_CBOR_EncodeBstr(&c, guid, WOLFFDO_GUID_SZ)
                        : wc_CBOR_EncodeUint(&c, v)) != 0) {
        return 0u;
    }
    return c.idx;
}

static int scoped_begin(const char* label, const uint8_t* scope,
                        size_t scopeLen, int both)
{
    BEGIN_ARGS a;
    uint8_t h[32];
    uint8_t inner[256];
    uint8_t buf[600];
    size_t innerLen;
    size_t n;

    CHECK(wc_Sha256Hash(image, 8u, h) == 0);
    begin_defaults(&a);
    a.ack = 1;
    a.hash = h;
    a.hashLen = sizeof(h);
    innerLen = build_begin(&a, inner, sizeof(inner));
    n = sign_artifact(&ownerKey, CT_BEGIN, label, scope, scopeLen, both,
                      NULL, 0u, inner, innerLen, buf, sizeof(buf));
    CHECK(n > 0u);
    clear_out();
    CHECK(feed("image-begin", buf, n) == WOLFFDO_SUCCESS);
    return 0;
}

static int test_bmo_scope(void)
{
    uint8_t guid[WOLFFDO_GUID_SZ];
    uint8_t sc[64];
    size_t n;

    CHECK(setup(&bmoCb) == 0);
    memset(guid, 0x11, sizeof(guid));
    n = enc_scope1("guid", guid, 0u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_ack(1, 0u) == 0);
    CHECK(scoped_begin("fdo.bmo.scope", sc, n, 0) == 0);
    CHECK(expect_ack(1, 0u) == 0);
    CHECK(scoped_begin("fdo.scope", sc, n, 1) == 0 && expect_error(15) == 0);
    guid[0] = 0x22u;
    n = enc_scope1("guid", guid, 0u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(16) == 0);

    /* a validity window needs a trusted clock */
    n = enc_scope1("not_after", NULL, 2000000000u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(17) == 0);
    clockOk = 1;
    clockNow = 1900000000u;
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_ack(1, 0u) == 0);
    clockNow = 2100000000u;
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(17) == 0);
    n = enc_scope1("not_before", NULL, 2000000000u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_ack(1, 0u) == 0);
    clockNow = 1900000000u;
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(17) == 0);

    /* no rollback-protected counter; an unknown constraint */
    n = enc_scope1("generation", NULL, 3u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(18) == 0);
    n = enc_scope1("region", NULL, 3u, sc, sizeof(sc));
    CHECK(scoped_begin("fdo.scope", sc, n, 0) == 0 && expect_error(15) == 0);
    return 0;
}

static int test_bmo_set(void)
{
    WOLFCOSE_CBOR_CTX c;
    uint8_t inner[64];
    uint8_t buf[400];
    size_t n;

    /* [["secure-boot", true]] */
    CHECK(wc_CBOR_EncoderInit(&c, inner, sizeof(inner)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&c, 1u) == 0);
    CHECK(wc_CBOR_EncodeArrayStart(&c, 2u) == 0);
    CHECK(enc_tstr(&c, "secure-boot") == 0 && wc_CBOR_EncodeTrue(&c) == 0);

    /* unsigned: refused even from the Owner */
    CHECK(setup(&bmoCb) == 0);
    CHECK(feed("set", inner, c.idx) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);
    /* signed: applied */
    n = sign_artifact(&ownerKey, CT_SET, NULL, NULL, 0u, 0, NULL, 0u, inner,
                      c.idx, buf, sizeof(buf));
    CHECK(feed("set", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_status("fdo.bmo:response", 0) == 0);
    CHECK(wolfFDO_BmoResult(&bmo, NULL) == WOLFFDO_BMO_SET_APPLIED);
    /* the image-begin content type on a set */
    n = sign_artifact(&ownerKey, CT_BEGIN, NULL, NULL, 0u, 0, NULL, 0u, inner,
                      c.idx, buf, sizeof(buf));
    CHECK(feed("set", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0);

    /* signed but empty: refused, nothing applied */
    CHECK(setup(&bmoCb) == 0);
    n = sign_artifact(&ownerKey, CT_SET, NULL, NULL, 0u, 0, NULL, 0u,
                      (const uint8_t*)"\x80", 1u, buf, sizeof(buf));
    CHECK(feed("set", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0 && wolfFDO_BmoResult(&bmo, NULL) == 0);

    /* no set callback: status 2, nothing applied */
    CHECK(setup(&bmoCbNoSet) == 0);
    n = sign_artifact(&ownerKey, CT_SET, NULL, NULL, 0u, 0, NULL, 0u, inner,
                      c.idx, buf, sizeof(buf));
    CHECK(feed("set", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_status("fdo.bmo:response", 2) == 0);
    CHECK(wolfFDO_BmoResult(&bmo, NULL) == 0);

    /* a pair that is not [tstr, value] */
    CHECK(setup(&bmoCb) == 0);
    CHECK(wc_CBOR_EncoderInit(&c, inner, sizeof(inner)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&c, 1u) == 0);
    CHECK(wc_CBOR_EncodeArrayStart(&c, 1u) == 0);
    CHECK(enc_tstr(&c, "secure-boot") == 0);
    n = sign_artifact(&ownerKey, CT_SET, NULL, NULL, 0u, 0, NULL, 0u, inner,
                      c.idx, buf, sizeof(buf));
    CHECK(feed("set", buf, n) == WOLFFDO_SUCCESS);
    CHECK(expect_error(15) == 0 && wolfFDO_BmoResult(&bmo, NULL) == 0);
    return 0;
}

static int bmo_keys(void)
{
    word32 idx = 0u;
    size_t i;

    for (i = 0u; i < sizeof(image); i++) {
        image[i] = (uint8_t)(i * 7u + 3u);
    }
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_ecc_init(&ownerKey) == 0 && wc_ecc_init(&onbKey) == 0);
    CHECK(wc_ecc_init(&provKey) == 0);
    CHECK(wc_EccPrivateKeyDecode(dlgOwnerKey, &idx, &ownerKey,
                                 (word32)sizeof(dlgOwnerKey)) == 0);
    idx = 0u;
    CHECK(wc_EccPrivateKeyDecode(dlgOnbKey, &idx, &onbKey,
                                 (word32)sizeof(dlgOnbKey)) == 0);
    idx = 0u;
    CHECK(wc_EccPrivateKeyDecode(dlgProvKey, &idx, &provKey,
                                 (word32)sizeof(dlgProvKey)) == 0);
    return 0;
}

int test_bmo(void)
{
    int failures = 0;

    printf("--- fdo.bmo ---\n");
    if (bmo_keys() != 0) {
        return 1;
    }
    RUN(test_bmo_inline);
    RUN(test_bmo_transfer_errors);
    RUN(test_bmo_refuse);
    RUN(test_bmo_channel);
    RUN(test_bmo_artifact);
    RUN(test_bmo_scope);
    RUN(test_bmo_set);
    wc_ecc_free(&ownerKey);
    wc_ecc_free(&onbKey);
    wc_ecc_free(&provKey);
    wc_FreeRng(&rng);
    return failures;
}

#else

int test_bmo(void)
{
    return 0;
}

#endif /* WOLFFDO_HAVE_BMO */
