/* fdo_to2.c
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

/* Transfer Ownership 2, device side: TO2.HelloDeviceProbe through
 * TO2.ProveDevice20 and the run loop; the later steps live in
 * fdo_to2_ovhdr.c, fdo_to2_svcinfo.c and fdo_to2_setup.c. */

#include <string.h>
#include "fdo_to2_internal.h"

/* the hash types offered in TO2.HelloDeviceProbe, strongest first */
#ifndef WOLFFDO_NO_SHA384
static const int32_t to2HashTypes[2] = { WOLFFDO_HASH_SHA384,
                                         WOLFFDO_HASH_SHA256 };
#else
static const int32_t to2HashTypes[1] = { WOLFFDO_HASH_SHA256 };
#endif

const WOLFFDO_TO2_PROTO wolfFDO_To2Proto20 = {
    WOLFFDO_MSG_TO2_GET_OVENTRY, WOLFFDO_MSG_TO2_OVENTRY,
    WOLFFDO_MSG_TO2_DEV_SVCINFO, WOLFFDO_MSG_TO2_OWNER_SVCINFO,
    0u, 3u, WOLFFDO_AAD_OVENTRY
};

/* in the order taken when the Owner does not offer the configured suite */
static const struct {
    int         id;
    const char* name;
} to2Suites[] = {
    { WOLFFDO_KEX_ECDH256,         "ECDH256" },
    { WOLFFDO_KEX_ECDH384,         "ECDH384" },
    { WOLFFDO_KEX_DHKEXID14,       "DHKEXid14" },
    { WOLFFDO_KEX_DHKEXID15,       "DHKEXid15" },
    { WOLFFDO_KEX_MLKEM768,        "MLKEM768" },
    { WOLFFDO_KEX_ECDH256_MLKEM768, "ECDH256MLKEM768" },
};
#define TO2_SUITE_COUNT (sizeof(to2Suites) / sizeof(to2Suites[0]))

static int suite_supported(int id)
{
    int ret = 0;

    switch (id) {
        case WOLFFDO_KEX_ECDH256:
        case WOLFFDO_KEX_ECDH384:
            ret = 1;
            break;
#ifndef NO_DH
        case WOLFFDO_KEX_DHKEXID14:
        case WOLFFDO_KEX_DHKEXID15:
            ret = 1;
            break;
#endif
#ifdef WOLFFDO_HAVE_MLKEM
        case WOLFFDO_KEX_MLKEM768:
        case WOLFFDO_KEX_ECDH256_MLKEM768:
            ret = 1;
            break;
#endif
        default:
            break;
    }
    return ret;
}

const char* wolfFDO_To2SuiteName(int suite)
{
    size_t i;

    for (i = 0u; i < TO2_SUITE_COUNT; i++) {
        if (to2Suites[i].id == suite) {
            return to2Suites[i].name;
        }
    }
    return NULL;
}

int wolfFDO_To2EncodeHelloDeviceProbe(WOLFCOSE_CBOR_CTX* ctx,
                                      const WOLFFDO_HELLO_PROBE* p)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t i;

    if ((ctx != NULL) && (p != NULL) && (p->guid != NULL) &&
        (p->sugar != NULL) && (p->hashTypes != NULL) &&
        (p->hashTypesCount > 0u)) {
        ret = wc_CBOR_EncodeArrayStart(ctx, 6u);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = (wolfFDO_PutCapFlags(ctx, p->capFlags, p->capFlagsLen) ==
                   WOLFFDO_SUCCESS) ? WOLFCOSE_SUCCESS : WOLFCOSE_E_BUFFER_TOO_SMALL;
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, p->guid, WOLFFDO_GUID_SZ);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, p->maxDeviceMessageSize);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeArrayStart(ctx, p->hashTypesCount);
        }
        for (i = 0u; (ret == WOLFCOSE_SUCCESS) && (i < p->hashTypesCount);
             i++) {
            ret = wc_CBOR_EncodeInt(ctx, p->hashTypes[i]);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, p->sugar, WOLFFDO_NONCE_SZ);
        }
        ret = wolfFDO_CborErr(ret);
    }
    return ret;
}

int wolfFDO_To2Post(WOLFFDO_TO2* t, uint8_t type, size_t len, uint8_t want,
                    size_t* respLen)
{
    int ret = WOLFFDO_SUCCESS;

    /* maxOwnerMessageSize: what the Owner said it can receive */
    if ((t->maxOwnerMsgSz > 0u) && (len > t->maxOwnerMsgSz)) {
        ret = WOLFFDO_E_LIMIT;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_PostExpect(t->http, type, t->buf, t->bufSz, len, want,
                                 respLen, t->em, &t->lastRecv);
    }
    return ret;
}

int wolfFDO_To2PostEnc(WOLFFDO_TO2* t, uint8_t type, size_t plainLen,
                       uint8_t want, size_t* respPlainLen)
{
    int ret = WOLFFDO_SUCCESS;
    uint8_t iv[12];
    size_t outLen = 0u;

    if (wc_RNG_GenerateBlock(t->rng, iv, (word32)sizeof(iv)) != 0) {
        ret = WOLFFDO_E_CRYPTO;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (wc_CoseEncrypt0_Encrypt(&t->sekKey, t->cipher, iv, sizeof(iv),
                                    t->buf + t->half, plainLen, NULL, 0u,
                                    NULL, NULL, 0u, t->scratch,
                                    sizeof(t->scratch), t->buf, t->half,
                                    &outLen) != WOLFCOSE_SUCCESS) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostDecrypt(t, type, outLen, want, respPlainLen);
    }
    return ret;
}

int wolfFDO_To2PostDecrypt(WOLFFDO_TO2* t, uint8_t type, size_t len,
                           uint8_t want, size_t* respPlainLen)
{
    int ret;
    int rc;
    WOLFCOSE_HDR hdr;
    size_t respLen = 0u;

    ret = wolfFDO_To2Post(t, type, len, want, &respLen);
    if (ret == WOLFFDO_SUCCESS) {
        rc = wc_CoseEncrypt0_Decrypt(&t->sekKey, t->buf, respLen, NULL, 0u,
                                     NULL, 0u, t->scratch, sizeof(t->scratch),
                                     &hdr, t->buf + t->half, t->half,
                                     respPlainLen);
        if (rc == WOLFCOSE_E_BUFFER_TOO_SMALL) {
            /* larger than the maxOwnerServiceInfoSz the Device gave */
            ret = WOLFFDO_E_LIMIT;
        }
        else if (rc != WOLFCOSE_SUCCESS) {
            ret = WOLFFDO_E_CRYPTO;
        }
        else if (hdr.alg != t->cipher) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    return ret;
}

int wolfFDO_To2Verify(WOLFFDO_TO2* t, WOLFFDO_VERIFY_KEY* vk, const char* tag,
                      const uint8_t* in, size_t inLen)
{
    return wolfFDO_Sign1VerifyKey(vk, in, inLen, tag, t->scratch,
                                  sizeof(t->scratch));
}

int wolfFDO_To2KexKind(int suite)
{
    int kind = TO2_KEX_ECDH;

    if ((suite == WOLFFDO_KEX_DHKEXID14) || (suite == WOLFFDO_KEX_DHKEXID15)) {
        kind = TO2_KEX_DH;
    }
    else if ((suite == WOLFFDO_KEX_MLKEM768) ||
             (suite == WOLFFDO_KEX_ECDH256_MLKEM768)) {
        kind = TO2_KEX_MLKEM;
    }
    return kind;
}

void wolfFDO_To2KexFree(WOLFFDO_TO2* t)
{
    switch (wolfFDO_To2KexKind(t->kexSuite)) {
#ifndef NO_DH
        case TO2_KEX_DH:
            wolfFDO_KexDhFree(&t->kex.dh);
            break;
#endif
#ifdef WOLFFDO_HAVE_MLKEM
        case TO2_KEX_MLKEM:
            wolfFDO_KexMlKemFree(&t->kex.mlkem);
            break;
#endif
        default:
            wolfFDO_KexEcdhFree(&t->kex.ecdh);
            break;
    }
}

int wolfFDO_To2HelloHashes(WOLFFDO_TO2* t, size_t len)
{
    int ret;
    WOLFFDO_HASH h;

    ret = wolfFDO_Hash(WOLFFDO_HASH_SHA256, t->buf, len, &h);
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->probeHash256, h.val, sizeof(t->probeHash256));
    }
#ifndef WOLFFDO_NO_SHA384
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash(WOLFFDO_HASH_SHA384, t->buf, len, &h);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->probeHash384, h.val, sizeof(t->probeHash384));
    }
#endif
    return ret;
}

int wolfFDO_To2CheckHelloHash(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx,
                              int32_t* type)
{
    int ret;
    WOLFFDO_HASH h;
    const uint8_t* mine = NULL;

    ret = wolfFDO_HashDecode(ctx, &h);
    if ((ret == WOLFFDO_SUCCESS) && (type != NULL)) {
        *type = h.type;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (h.type == WOLFFDO_HASH_SHA256) {
            mine = t->probeHash256;
        }
#ifndef WOLFFDO_NO_SHA384
        else if (h.type == WOLFFDO_HASH_SHA384) {
            mine = t->probeHash384;
        }
#endif
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && !wolfFDO_CtEqual(h.val, mine, h.len)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    return ret;
}

/* ----- TO2.HelloDeviceProbe / TO2.HelloDeviceAck20 ----- */

/* Both hashes of the probe are kept until the Owner says which type it
 * used for hashPrev. */
static int send_probe(WOLFFDO_TO2* t, size_t* respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HELLO_PROBE probe;
    uint8_t sugar[WOLFFDO_NONCE_SZ];

    ret = (wc_RNG_GenerateBlock(t->rng, sugar, (word32)sizeof(sugar)) == 0)
              ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    if (ret == WOLFFDO_SUCCESS) {
        memset(&probe, 0, sizeof(probe));
        probe.capFlags = t->cfg->capFlags;
        probe.capFlagsLen = t->cfg->capFlagsLen;
        probe.guid = t->cred->guid;
        /* encrypted replies are decrypted into the upper half, so that is
         * the largest message the Device can take */
        probe.maxDeviceMessageSize = (uint16_t)((t->half > TO2_MAX_U16)
                                                    ? TO2_MAX_U16 : t->half);
        probe.hashTypes = to2HashTypes;
        probe.hashTypesCount = sizeof(to2HashTypes) / sizeof(to2HashTypes[0]);
        probe.sugar = sugar;
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf, t->bufSz));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2EncodeHelloDeviceProbe(&ctx, &probe);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2HelloHashes(t, ctx.idx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Post(t, WOLFFDO_MSG_TO2_HELLO_PROBE, ctx.idx,
                              WOLFFDO_MSG_TO2_HELLO_ACK, respLen);
    }
    return ret;
}

/* The Owner offers what its key type allows: the configured suite when it
 * is in the offer, otherwise the first offered one implemented here unless
 * the configuration insists. */
static int select_kex(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx)
{
    int ret;
    int offered[TO2_SUITE_COUNT] = { 0, 0, 0, 0, 0, 0 };
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    size_t count = 0u;
    size_t i;
    size_t j;

    ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &count));
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(ctx, &s, &sLen));
        for (j = 0u; (ret == WOLFFDO_SUCCESS) && (j < TO2_SUITE_COUNT); j++) {
            if ((sLen == strlen(to2Suites[j].name)) &&
                (memcmp(s, to2Suites[j].name, sLen) == 0) &&
                suite_supported(to2Suites[j].id)) {
                offered[j] = 1;
            }
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        t->kexSuite = 0;
        for (j = 0u; j < TO2_SUITE_COUNT; j++) {
            if (offered[j] && (to2Suites[j].id == t->cfg->kexSuite)) {
                t->kexSuite = to2Suites[j].id;
            }
        }
        for (j = 0u; (t->kexSuite == 0) && !t->cfg->requireKexSuite &&
                     (j < TO2_SUITE_COUNT); j++) {
            if (offered[j]) {
                t->kexSuite = to2Suites[j].id;
            }
        }
        if (t->kexSuite == 0) {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    return ret;
}

static int select_cipher(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx)
{
    int ret;
    int sel = 0;
    int64_t c = 0;
    size_t count = 0u;
    size_t i;

    ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &count));
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(ctx, &c));
        if (ret == WOLFFDO_SUCCESS) {
            if (c == t->cfg->cipher) {
                sel = (int)c;
            }
            else if ((sel == 0) && !t->cfg->requireCipher &&
                     ((c == WOLFFDO_CIPHER_A128GCM) ||
                      (c == WOLFFDO_CIPHER_A256GCM))) {
                sel = (int)c;
            }
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (sel == 0)) {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    if (ret == WOLFFDO_SUCCESS) {
        t->cipher = sel;
        t->sekLen = (sel == WOLFFDO_CIPHER_A256GCM) ? 32u : 16u;
    }
    return ret;
}

/* TO2.HelloDeviceAck20 = [CapabilityFlags, VendorCapFlags, Guid,
 * maxOwnerMessageSize, kex, ciphers, NonceTO2ProveDV_Prep, hashPrev];
 * hashPrev2 covers the ack as received, with the Owner's hash type. */
static int parse_hello_ack(WOLFFDO_TO2* t, size_t respLen,
                           WOLFFDO_HASH* hashPrev2)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t guid[WOLFFDO_GUID_SZ];
    uint64_t v = 0u;
    int32_t hashType = 0;

    ret = wolfFDO_OpenReply(&ctx, t->buf, respLen, 8u, 1);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, guid, sizeof(guid));
        if ((ret == WOLFFDO_SUCCESS) &&
            (memcmp(guid, t->cred->guid, sizeof(guid)) != 0)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
        t->maxOwnerMsgSz = (size_t)v;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = select_kex(t, &ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = select_cipher(t, &ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, t->nonceProveDv,
                                          sizeof(t->nonceProveDv));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2CheckHelloHash(t, &ctx, &hashType);
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != respLen)) {
        ret = WOLFFDO_E_CBOR;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash(hashType, t->buf, respLen, hashPrev2);
    }
    return ret;
}

static int to2_hello(WOLFFDO_TO2* t, WOLFFDO_HASH* hashPrev2)
{
    int ret;
    size_t respLen = 0u;

    ret = send_probe(t, &respLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = parse_hello_ack(t, respLen, hashPrev2);
    }
    return ret;
}

/* ----- TO2.ProveDevice20 ----- */

/* The Device half of the negotiated key exchange. */
int wolfFDO_To2KexInit(WOLFFDO_TO2* t, uint8_t* xA, size_t xASz, size_t* xALen)
{
    int ret;

    switch (wolfFDO_To2KexKind(t->kexSuite)) {
#ifndef NO_DH
        case TO2_KEX_DH:
            ret = wolfFDO_KexDhInit(&t->kex.dh, t->kexSuite, t->rng, xA, xASz,
                                    xALen);
            break;
#endif
#ifdef WOLFFDO_HAVE_MLKEM
        case TO2_KEX_MLKEM:
            ret = wolfFDO_KexMlKemInit(&t->kex.mlkem, t->kexSuite, t->rng, xA,
                                       xASz, xALen);
            break;
#endif
        default:
            ret = wolfFDO_KexEcdhInit(&t->kex.ecdh, t->kexSuite, t->rng);
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_KexEcdhGetParam(&t->kex.ecdh, xA, xASz, xALen);
            }
            break;
    }
    return ret;
}

/* TO2ProveDevicePayload20 = [kexSuiteName, cipherSuiteName, xAKeyExchange,
 * NonceTO2ProveOV_Prep, hashPrev2], built in the upper half of the message
 * buffer with the EAT claims behind it; the signed token goes in the lower
 * half. */
static int to2_prove_device(WOLFFDO_TO2* t, const WOLFFDO_HASH* hashPrev2,
                            size_t* respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_EAT_CLAIMS claims;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t xALen = 0u;
    size_t aadLen = 0u;
    size_t msgLen = 0u;
    size_t fdoLen = 0u;
    size_t mark = 0u;
    uint8_t* fdo = t->buf + t->half;
    const char* suite = wolfFDO_To2SuiteName(t->kexSuite);

    ret = (suite != NULL) ? WOLFFDO_SUCCESS : WOLFFDO_E_UNSUPPORTED;
    if ((ret == WOLFFDO_SUCCESS) &&
        (wc_RNG_GenerateBlock(t->rng, t->nonceProveOv,
                              (word32)sizeof(t->nonceProveOv)) != 0)) {
        ret = WOLFFDO_E_CRYPTO;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, fdo, t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 5u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)suite,
                                                 strlen(suite)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx, t->cipher));
    }
    /* the key exchange parameter is written straight into its byte
     * string */
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapBegin(&ctx, &mark);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KexInit(t, fdo + ctx.idx, t->half - ctx.idx, &xALen);
        ctx.idx += xALen;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapEnd(&ctx, mark);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceProveOv,
                                                 sizeof(t->nonceProveOv)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashEncode(&ctx, hashPrev2);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_DEVICE, aad,
                                      sizeof(aad), &aadLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        fdoLen = ctx.idx;
        memset(&claims, 0, sizeof(claims));
        claims.nonce = t->nonceProveDv;
        claims.guid = t->cred->guid;
        claims.fdoPayload = fdo;
        claims.fdoPayloadLen = fdoLen;
        ret = wolfFDO_EatSign(t->devKey, t->sgType, &claims, aad,
                              aadLen, fdo + fdoLen, t->half - fdoLen, NULL,
                              0u, t->buf, t->half, &msgLen, t->rng);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Post(t, WOLFFDO_MSG_TO2_PROVE_DEVICE, msgLen,
                              WOLFFDO_MSG_TO2_PROVE_OVHDR, respLen);
    }
    return ret;
}

/* ----- public ----- */

/* devmod needs every string, and a module its name and receiver */
static int params_ok(const WOLFFDO_CONFIG* p)
{
    const WOLFFDO_DEVMOD* d = p->devmod;
    size_t i;
    int ok;

    ok = (d != NULL) && (d->os != NULL) && (d->arch != NULL) &&
         (d->version != NULL) && (d->device != NULL) && (d->sep != NULL) &&
         (d->bin != NULL) && ((p->moduleCount == 0u) || (p->modules != NULL));
    for (i = 0u; ok && (i < p->moduleCount); i++) {
        ok = (p->modules[i].name != NULL) && (p->modules[i].recv != NULL);
    }
    return ok;
}

int wolfFDO_To2Init(WOLFFDO_TO2* t, WOLFFDO_HTTP* http,
                    const WOLFFDO_CONFIG* cfg, WOLFCOSE_KEY* devKey,
                    const WOLFFDO_CRED* cred, const uint8_t* to1d,
                    size_t to1dLen, WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((t != NULL) && (http != NULL) && (cfg != NULL) && params_ok(cfg) &&
        (cfg->key != NULL) && (cfg->key->hmac != NULL) &&
        (cfg->key->hmacGen != NULL) && (cfg->key->sign != NULL) &&
        (devKey != NULL) && (cred != NULL) && (cfg->rng != NULL) &&
        (cfg->buf != NULL) && (cfg->bufSz >= 1024u)) {
        memset(t, 0, sizeof(*t));
        t->http = http;
        t->cfg = cfg;
        t->key = cfg->key;
        t->keyCtx = cfg->keyCtx;
        t->cred = cred;
        t->rng = cfg->rng;
        t->buf = cfg->buf;
        t->bufSz = cfg->bufSz;
        t->half = cfg->bufSz / 2u;
        t->to1d = to1d;
        t->to1dLen = to1dLen;
        t->sgType = (cfg->sgType != 0) ? cfg->sgType : WOLFFDO_SG_TYPE;
        t->em = em;
        if (em != NULL) {
            memset(em, 0, sizeof(*em));
        }
        t->maxDevSvcInfoSz = WOLFFDO_SVCINFO_DEFAULT_SZ;
        t->maxOwnerSvcInfoSz = t->half - TO2_ENC_OVERHEAD;
        if (t->maxOwnerSvcInfoSz > TO2_MAX_U16) {
            t->maxOwnerSvcInfoSz = TO2_MAX_U16;
        }
        t->proto = &wolfFDO_To2Proto20;
#ifndef WOLFFDO_NO_PROTO_11
        if (cred->protVer == WOLFFDO_PROTVER_11) {
            t->proto = &wolfFDO_To2Proto11;
        }
#else
        if (cred->protVer == WOLFFDO_PROTVER_11) {
            return WOLFFDO_E_UNSUPPORTED;
        }
#endif
        wolfFDO_HttpSetProtVer(http, (cred->protVer == WOLFFDO_PROTVER_11)
                                         ? WOLFFDO_PROTVER_11
                                         : WOLFFDO_PROTVER);
        t->devKey = devKey;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

int wolfFDO_To2Run(WOLFFDO_TO2* t)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFFDO_HASH hashPrev2;
    size_t respLen = 0u;

#ifndef WOLFFDO_NO_PROTO_11
    if ((t != NULL) && (t->http != NULL) &&
        (t->proto == &wolfFDO_To2Proto11)) {
        return wolfFDO_To2Run11(t);
    }
#endif
    if ((t != NULL) && (t->http != NULL)) {
        ret = to2_hello(t, &hashPrev2);
        if (ret == WOLFFDO_SUCCESS) {
            ret = to2_prove_device(t, &hashPrev2, &respLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2ProveOvHdr(t, respLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2Entries(t);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2SetupDevice(t);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2SvcInfo(t);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2Done(t);
        }
        /* EMPrevMsgID is the last reply received */
        if (ret != WOLFFDO_SUCCESS) {
            WOLFFDO_LOG("to2", t->lastRecv, ret);
            wolfFDO_SendError(t->http, ret, t->lastRecv, t->buf, t->bufSz);
        }
    }
    return ret;
}

/* the modules hear that the exchange is over, finished or not */
void wolfFDO_To2ModulesEnd(WOLFFDO_TO2* t)
{
    size_t i;

    if ((t != NULL) && (t->cfg != NULL)) {
        for (i = 0u; i < t->cfg->moduleCount; i++) {
            if (t->cfg->modules[i].end != NULL) {
                t->cfg->modules[i].end(t->cfg->modules[i].ctx);
            }
        }
    }
}

void wolfFDO_To2Free(WOLFFDO_TO2* t)
{
    if (t != NULL) {
        wolfFDO_To2KexFree(t);
        wolfFDO_VerifyKeyFree(&t->vk);
        wc_CoseKey_Free(&t->sekKey);
        wolfFDO_Zero(t->sek, sizeof(t->sek));
        wolfFDO_Zero(t->newCred.hmacRef, sizeof(t->newCred.hmacRef));
        wolfFDO_Zero(t->scratch, sizeof(t->scratch));
    }
}
