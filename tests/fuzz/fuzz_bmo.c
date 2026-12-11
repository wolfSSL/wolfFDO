/* fuzz_bmo.c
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

/* libFuzzer harness for the fdo.bmo Owner-signed artifact path: the input
 * is a flags byte, a scope label byte, a scope length byte, that many
 * bytes of scope and then the payload. The harness signs it as a
 * COSE_Sign1 with the Owner key of the session, so the protected header,
 * the scope map and the inner image-begin or set are parsed past the
 * signature check that fuzz_svcinfo never gets through.
 *
 * flags: 1 set instead of image-begin, 2 strict, 4 a trusted clock,
 *        8 a data chunk and image-end after image-begin
 * label: 0 no scope, 1 "fdo.scope", 2 "fdo.bmo.scope", 3 both */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wolffdo/wolffdo.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>

#define CT_BEGIN "application/cbor+fdo.bmo.image-begin"
#define CT_SET   "application/cbor+fdo.bmo.set"

static int null_begin(void* ctx, const char* name, size_t nameLen,
                     uint32_t length)
{
    (void)ctx; (void)name; (void)nameLen; (void)length;
    return 0;
}

static int null_write(void* ctx, const uint8_t* data, size_t len)
{
    (void)ctx; (void)data; (void)len;
    return 0;
}

static int null_end(void* ctx, int ok)
{
    (void)ctx; (void)ok;
    return 0;
}

static const WOLFFDO_DL_SINK nullSink = { null_begin, null_write, null_end };

static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    (void)ctx; (void)img;
    return 0;
}

static int bmo_set(void* ctx, const uint8_t* params, size_t len, char* msg,
                   size_t msgSz)
{
    (void)ctx; (void)params; (void)msg; (void)msgSz;
    return (int)(len % 3u);
}

static int clockOk;

static int bmo_now(void* ctx, uint64_t* sec)
{
    (void)ctx;
    *sec = 1900000000u;
    return clockOk ? 0 : -1;
}

static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, bmo_set, bmo_now };

static WC_RNG rng;
static ecc_key ownerKey;
static uint8_t ownerSpki[128];
static int ownerSpkiLen;

static int owner_init(void)
{
    if ((wc_InitRng(&rng) != 0) || (wc_ecc_init(&ownerKey) != 0) ||
        (wc_ecc_make_key_ex(&rng, 32, &ownerKey, ECC_SECP256R1) != 0)) {
        return -1;
    }
    ownerSpkiLen = wc_EccPublicKeyToDer(&ownerKey, ownerSpki,
                                        (word32)sizeof(ownerSpki), 1);
    return (ownerSpkiLen > 0) ? 0 : -1;
}

static int enc_tstr(WOLFCOSE_CBOR_CTX* c, const char* s)
{
    return wc_CBOR_EncodeTstr(c, (const uint8_t*)s, strlen(s));
}

/* #6.18([{1: ES256, 3: ctype, ? label: scope}, {}, payload, sig]) by the
 * Owner key over the fdo.bmo domain tag; 0 when it does not fit */
static size_t sign_artifact(const char* ctype, int label,
                            const uint8_t* scope, size_t scopeLen,
                            const uint8_t* payload, size_t payloadLen,
                            uint8_t* out, size_t outSz)
{
    static uint8_t prot[384];
    WOLFCOSE_CBOR_CTX c;
    uint8_t aad[32];
    size_t aadLen = 0u;
    uint8_t digest[32];
    size_t digestLen = 0u;
    uint8_t der[80];
    word32 derLen = (word32)sizeof(der);
    uint8_t r[32];
    uint8_t s[32];
    word32 rLen = (word32)sizeof(r);
    word32 sLen = (word32)sizeof(s);
    uint8_t sig[64];
    size_t n = 2u + (size_t)(label & 1) + (size_t)((label >> 1) & 1);

    if ((wc_CBOR_EncoderInit(&c, prot, sizeof(prot)) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, n) != 0) ||
        (wc_CBOR_EncodeUint(&c, 1u) != 0) || (wc_CBOR_EncodeInt(&c, -7) != 0) ||
        (wc_CBOR_EncodeUint(&c, 3u) != 0) || (enc_tstr(&c, ctype) != 0)) {
        return 0u;
    }
    if ((label & 1) && ((enc_tstr(&c, "fdo.scope") != 0) ||
                        (wolfFDO_CborEncodeRaw(&c, scope, scopeLen) != 0))) {
        return 0u;
    }
    if ((label & 2) && ((enc_tstr(&c, "fdo.bmo.scope") != 0) ||
                        (wolfFDO_CborEncodeRaw(&c, scope, scopeLen) != 0))) {
        return 0u;
    }
    memset(r, 0, sizeof(r));
    memset(s, 0, sizeof(s));
    if ((wolfFDO_DomainAadEncode("FDO-FSIM-BmoProvision-v1", aad, sizeof(aad),
                                 &aadLen) != 0) ||
        (wolfFDO_SigStructureHash(WOLFFDO_HASH_SHA256, prot, c.idx, aad,
                                  aadLen, payload, payloadLen, digest,
                                  sizeof(digest), &digestLen) != 0) ||
        (wc_ecc_sign_hash(digest, (word32)digestLen, der, &derLen, &rng,
                          &ownerKey) != 0) ||
        (wc_ecc_sig_to_rs(der, derLen, r, &rLen, s, &sLen) != 0)) {
        return 0u;
    }
    /* r and s left-padded to the curve size */
    memset(sig, 0, sizeof(sig));
    memcpy(sig + sizeof(r) - rLen, r, rLen);
    memcpy(sig + sizeof(sig) - sLen, s, sLen);
    n = c.idx;
    if ((wc_CBOR_EncoderInit(&c, out, outSz) != 0) ||
        (wc_CBOR_EncodeTag(&c, 18u) != 0) ||
        (wc_CBOR_EncodeArrayStart(&c, 4u) != 0) ||
        (wc_CBOR_EncodeBstr(&c, prot, n) != 0) ||
        (wc_CBOR_EncodeMapStart(&c, 0u) != 0) ||
        (wc_CBOR_EncodeBstr(&c, payload, payloadLen) != 0) ||
        (wc_CBOR_EncodeBstr(&c, sig, sizeof(sig)) != 0)) {
        return 0u;
    }
    return c.idx;
}

static int feed(WOLFFDO_MODULE* mod, WOLFFDO_TO2* to2, const char* msg,
                const uint8_t* val, size_t valLen)
{
    to2->outLen = 0u;
    to2->outCount = 0u;
    return mod->recv(mod->ctx, to2, msg, strlen(msg), val, valLen);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static int ready;
    static WOLFFDO_TO2 to2;
    static WOLFFDO_CRED cred;
    static WOLFFDO_BMO bmo;
    static uint8_t art[4096 + 512];
    static const uint8_t chunk[] = { 0x45, 'h', 'e', 'l', 'l', 'o' };
    static const uint8_t noHash[] = { 0xa0 };
    WOLFFDO_MODULE mod;
    uint8_t flags;
    int label;
    size_t scopeLen;
    size_t artLen;
    int ret;

    if (!ready) {
        if (owner_init() != 0) {
            return 0;
        }
        ready = 1;
    }
    if (size < 3u) {
        return 0;
    }
    flags = data[0];
    label = data[1] & 3;
    scopeLen = data[2];
    data += 3;
    size -= 3u;
    if (scopeLen > size) {
        return 0;
    }
    artLen = sign_artifact((flags & 1u) ? CT_SET : CT_BEGIN, label, data,
                           scopeLen, data + scopeLen, size - scopeLen, art,
                           sizeof(art));
    if (artLen == 0u) {
        return 0;
    }

    memset(&to2, 0, sizeof(to2));
    memset(&cred, 0, sizeof(cred));
    memset(cred.guid, 0x11, sizeof(cred.guid));
    to2.cred = &cred;
    to2.owner.pkType = WOLFFDO_PK_SECP256R1;
    to2.owner.pkEnc = WOLFFDO_PKENC_X509;
    to2.owner.body = ownerSpki;
    to2.owner.bodyLen = (size_t)ownerSpkiLen;
    clockOk = (flags & 4u) ? 1 : 0;
    if (wolfFDO_BmoInit(&bmo, &bmoCb, NULL, &nullSink, NULL, &mod) !=
        WOLFFDO_SUCCESS) {
        return 0;
    }
    if (flags & 2u) {
        wolfFDO_BmoSetStrict(&bmo, 1);
    }
    if (flags & 1u) {
        (void)feed(&mod, &to2, "set", art, artLen);
    }
    else {
        ret = feed(&mod, &to2, "image-begin", art, artLen);
        if ((ret == 0) && (flags & 8u)) {
            ret = feed(&mod, &to2, "image-data-0", chunk, sizeof(chunk));
            if (ret == 0) {
                (void)feed(&mod, &to2, "image-end", noHash, sizeof(noHash));
            }
        }
    }
    if (mod.end != NULL) {
        mod.end(mod.ctx);
    }
    return 0;
}
