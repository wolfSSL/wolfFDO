/* fdo_sim_bmo.c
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

/* fdo.bmo device module (bare metal onboarding, fdo-sim fdo.bmo.md and
 * chunking-strategy.md). The Owner offers a boot image with image-begin,
 * sends it in image-data-<n> chunks and closes it with image-end; the
 * device answers image-ack when asked, image-result once the image checked,
 * and error for an offer it refuses. set carries BIOS settings, answered by
 * one response. image-begin and set are authorized either by the TO2
 * channel or by a COSE_Sign1 artifact from the Owner key or a delegate
 * holding the provision permission. Only inline delivery is supported. */

#include <string.h>
#include "fdo_to2_internal.h"

#ifdef WOLFFDO_HAVE_BMO

#define BMO_MODULE    "fdo.bmo"
#define BMO_AAD_TAG   "FDO-FSIM-BmoProvision-v1"
#define BMO_CT_BEGIN  "application/cbor+fdo.bmo.image-begin"
#define BMO_CT_SET    "application/cbor+fdo.bmo.set"
#define BMO_DATA      "image-data-"

/* reason codes, fdo.bmo.md and chunking-strategy.md Transfer Error Codes */
#define BMO_E_FORMAT      2
#define BMO_E_SIZE        3
#define BMO_E_TRANSFER    5
#define BMO_E_MODE        14
#define BMO_E_AUTH        15
#define BMO_E_SCOPE       16
#define BMO_E_VALIDITY    17
#define BMO_E_SUPERSEDED  18

#define BMO_SET_MSG_SZ    64

/* COSE_Sign1 header labels */
#define COSE_LABEL_CRIT     2
#define COSE_LABEL_CTYPE    3
#define COSE_LABEL_X5CHAIN  33

typedef struct BMO_SIGN1 {
    const uint8_t* prot;
    size_t         protLen;
    const uint8_t* payload;
    size_t         payloadLen;
} BMO_SIGN1;

static int enc_tstr(WOLFCOSE_CBOR_CTX* ctx, const char* s)
{
    return wolfFDO_CborErr(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)s,
                                              strlen(s)));
}

/* [status, ? message], the shape of image-result and response */
static int queue_status(WOLFFDO_TO2* to2, const char* key, int status,
                        const char* text)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t enc[16 + BMO_SET_MSG_SZ];
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, enc, sizeof(enc)));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx,
                                  ((text != NULL) && (text[0] != '\0'))
                                      ? 2u : 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx, status));
    }
    if ((ret == WOLFFDO_SUCCESS) && (text != NULL) && (text[0] != '\0')) {
        ret = enc_tstr(&ctx, text);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2QueueKv(to2, key, enc, ctx.idx);
    }
    return ret;
}

/* image-ack = [accepted, ? reason_code] */
static int queue_ack(WOLFFDO_TO2* to2, int code)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t enc[16];
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, enc, sizeof(enc)));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx,
                                                       (code == 0) ? 1u : 2u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr((code == 0) ? wc_CBOR_EncodeTrue(&ctx)
                                          : wc_CBOR_EncodeFalse(&ctx));
    }
    if ((ret == WOLFFDO_SUCCESS) && (code != 0)) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, (uint64_t)code));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2QueueKv(to2, BMO_MODULE ":image-ack", enc, ctx.idx);
    }
    return ret;
}

/* error = {0: code, 1: message}, the form go-fdo's Owner reads */
static int queue_error(WOLFFDO_TO2* to2, int code, const char* text)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t enc[80];
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, enc, sizeof(enc)));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeMapStart(&ctx, 2u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, 0u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, (uint64_t)code));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = enc_tstr(&ctx, text);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2QueueKv(to2, BMO_MODULE ":error", enc, ctx.idx);
    }
    return ret;
}

static void bmo_abort(WOLFFDO_BMO* b)
{
    wolfFDO_DlStreamAbort(&b->stream);
    b->receiving = 0;
}

/* Channel authority, fixed by how ProveOVHdr verified: the Owner itself, or
 * a delegate whose chain grants the provision permission. */
static int peer_provisions(const WOLFFDO_TO2* to2)
{
    return !to2->delegated ||
           ((to2->delegatePerms & WOLFFDO_DLG_PROVISION) != 0u);
}

/* #6.18([protected, unprotected, payload, signature]) */
static int sign1_split(const uint8_t* in, size_t inLen, BMO_SIGN1* s)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint64_t tag = 0u;
    size_t n = 0u;
    const uint8_t* sig = NULL;
    size_t sigLen = 0u;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, in, inLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTag(&ctx, &tag));
    }
    if ((ret == WOLFFDO_SUCCESS) && (tag != 18u)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &n));
    }
    if ((ret == WOLFFDO_SUCCESS) && (n != 4u)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &s->prot,
                                                 &s->protLen));
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        (wc_CBOR_PeekType(&ctx) != WOLFCOSE_CBOR_MAP)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &s->payload,
                                                 &s->payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &sig, &sigLen));
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != inLen)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    return ret;
}

/* The protected header must name ctype; scope gets the signed scope map,
 * under the label of the generic spec or the fdo.bmo one but not both. */
static int prot_check(const BMO_SIGN1* s, const char* ctype,
                      const uint8_t** scope, size_t* scopeLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_LABEL label;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    size_t n = 0u;
    size_t i;
    int haveCt = 0;
    int ret;

    *scope = NULL;
    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, s->prot, s->protLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeMapStart(&ctx, &n));
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < n); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeLabel(&ctx, &label));
        if (ret != WOLFFDO_SUCCESS) {
            break;
        }
        if (wc_CBOR_LabelIsInt(&label, COSE_LABEL_CTYPE)) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&ctx, &p, &pLen));
            if ((ret == WOLFFDO_SUCCESS) &&
                ((pLen != strlen(ctype)) || (memcmp(p, ctype, pLen) != 0))) {
                ret = WOLFFDO_E_PROTOCOL;
            }
            haveCt = 1;
        }
        else if (wc_CBOR_LabelIsInt(&label, COSE_LABEL_CRIT)) {
            /* no critical header is understood here */
            ret = WOLFFDO_E_PROTOCOL;
        }
        else if (wc_CBOR_LabelIsText(&label, (const uint8_t*)"fdo.scope", 9u) ||
                 wc_CBOR_LabelIsText(&label, (const uint8_t*)"fdo.bmo.scope",
                                     13u)) {
            ret = (*scope == NULL) ? WOLFFDO_SUCCESS : WOLFFDO_E_PROTOCOL;
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_CborErr(wc_CBOR_SkipItem(&ctx, scope,
                                                       scopeLen));
            }
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && ((ctx.idx != s->protLen) || !haveCt)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    return ret;
}

#ifndef WOLFFDO_NO_DELEGATE
/* x5chain = bstr / [+ bstr], leaf first, the top issued by the Owner key;
 * the whole chain must grant the provision permission. */
static int load_delegate(WOLFFDO_TO2* to2, const uint8_t* x5, size_t x5Len)
{
    WOLFFDO_DELEGATE_CHAIN c;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_PUBKEY leaf;
    uint8_t leafSpki[WOLFFDO_MAX_PUBKEY_SZ];
    uint32_t perms = 0u;
    int ret;

    memset(&c, 0, sizeof(c));
    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, x5, x5Len));
    if ((ret == WOLFFDO_SUCCESS) &&
        (wc_CBOR_PeekType(&ctx) == WOLFCOSE_CBOR_BSTR)) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &c.der[0], &c.len[0]));
        c.count = 1u;
    }
    else if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_DelegateChainDecode(&ctx, &c);
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != x5Len)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_DelegateChainVerify(&c, &to2->owner, &perms, &leaf,
                                          leafSpki, sizeof(leafSpki));
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        ((perms & WOLFFDO_DLG_PROVISION) == 0u)) {
        ret = WOLFFDO_E_DELEGATE;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_VerifyKeyLoad(&leaf, &to2->vk);
    }
    return ret;
}
#endif

/* The signature, by the Owner key TO2 proved or by an x5chain delegate,
 * under the fdo.bmo domain tag. */
static int artifact_verify(WOLFFDO_TO2* to2, const uint8_t* in, size_t inLen)
{
    const uint8_t* x5 = NULL;
    size_t x5Len = 0u;
    int ret;

    ret = wolfFDO_Sign1Unprotected(in, inLen, COSE_LABEL_X5CHAIN, &x5,
                                   &x5Len);
    if (ret == WOLFFDO_E_NOT_FOUND) {
        ret = wolfFDO_VerifyKeyLoad(&to2->owner, &to2->vk);
    }
    else if (ret == WOLFFDO_SUCCESS) {
#ifdef WOLFFDO_NO_DELEGATE
        ret = WOLFFDO_E_UNSUPPORTED;
#else
        ret = load_delegate(to2, x5, x5Len);
#endif
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Sign1VerifyKey(&to2->vk, in, inLen, BMO_AAD_TAG,
                                     to2->scratch, sizeof(to2->scratch));
    }
    return ret;
}

/* Scope = {? "guid", ? "not_before", ? "not_after", ? "generation"}: 0
 * when every constraint holds, else the reason code. A constraint that
 * cannot be evaluated fails. */
static int scope_check(WOLFFDO_BMO* b, const WOLFFDO_TO2* to2,
                       const uint8_t* sc, size_t scLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_LABEL label;
    const uint8_t* g = NULL;
    size_t gLen = 0u;
    size_t n = 0u;
    size_t count;
    size_t i;
    size_t j;
    uint64_t t = 0u;
    uint64_t now = 0u;
    int isArray;
    int match;
    int code = 0;

    if ((wc_CBOR_DecoderInit(&ctx, sc, scLen) != 0) ||
        (wc_CBOR_DecodeMapStart(&ctx, &n) != 0)) {
        code = BMO_E_AUTH;
    }
    for (i = 0u; (code == 0) && (i < n); i++) {
        if ((wc_CBOR_DecodeLabel(&ctx, &label) != 0) || !label.isText) {
            code = BMO_E_AUTH;
        }
        else if (wc_CBOR_LabelIsText(&label, (const uint8_t*)"guid", 4u)) {
            isArray = (wc_CBOR_PeekType(&ctx) == WOLFCOSE_CBOR_ARRAY);
            count = 1u;
            if (isArray && ((wc_CBOR_DecodeArrayStart(&ctx, &count) != 0) ||
                            (count == 0u))) {
                code = BMO_E_AUTH;
            }
            match = 0;
            for (j = 0u; (code == 0) && (j < count); j++) {
                if ((wc_CBOR_DecodeBstr(&ctx, &g, &gLen) != 0) ||
                    (gLen != WOLFFDO_GUID_SZ)) {
                    code = BMO_E_AUTH;
                }
                else if (memcmp(g, to2->cred->guid, WOLFFDO_GUID_SZ) == 0) {
                    match = 1;
                }
            }
            if ((code == 0) && !match) {
                code = BMO_E_SCOPE;
            }
        }
        else if (wc_CBOR_LabelIsText(&label, (const uint8_t*)"not_before",
                                     10u) ||
                 wc_CBOR_LabelIsText(&label, (const uint8_t*)"not_after",
                                     9u)) {
            if (wc_CBOR_DecodeUint(&ctx, &t) != 0) {
                code = BMO_E_AUTH;
            }
            else if ((b->cb->now == NULL) ||
                     (b->cb->now(b->cbCtx, &now) != 0)) {
                code = BMO_E_VALIDITY;
            }
            else if ((label.textLen == 10u) ? (now < t) : (now > t)) {
                code = BMO_E_VALIDITY;
            }
        }
        else if (wc_CBOR_LabelIsText(&label, (const uint8_t*)"generation",
                                     10u)) {
            /* no rollback-protected counter to compare it with */
            code = BMO_E_SUPERSEDED;
        }
        else {
            code = BMO_E_AUTH;
        }
    }
    if ((code == 0) && (ctx.idx != scLen)) {
        code = BMO_E_AUTH;
    }
    return code;
}

/* Chunking-strategy Verification Algorithm: 0 with the inner payload, or
 * the reason code. A tagged COSE_Sign1 is checked as an artifact and never
 * falls back to the channel; anything else is taken on the channel's
 * authority when channel is set and policy and the peer allow it. */
static int bmo_authorize(WOLFFDO_BMO* b, WOLFFDO_TO2* to2,
                         const uint8_t* val, size_t valLen, const char* ctype,
                         uint8_t major, int channel, const uint8_t** inner,
                         size_t* innerLen, int* artifact)
{
    BMO_SIGN1 s;
    const uint8_t* scope = NULL;
    size_t scopeLen = 0u;
    int code = BMO_E_AUTH;

    *artifact = 0;
    if (valLen == 0u) {
        /* nothing to authorize */
    }
    else if (val[0] == 0xD2u) {
        *artifact = 1;
        memset(&s, 0, sizeof(s));
        if ((sign1_split(val, valLen, &s) == WOLFFDO_SUCCESS) &&
            (prot_check(&s, ctype, &scope, &scopeLen) == WOLFFDO_SUCCESS) &&
            (artifact_verify(to2, val, valLen) == WOLFFDO_SUCCESS)) {
            code = (scope != NULL) ? scope_check(b, to2, scope, scopeLen) : 0;
        }
        if ((code == 0) &&
            ((s.payloadLen == 0u) || ((s.payload[0] >> 5) != major))) {
            code = BMO_E_AUTH;
        }
        if (code == 0) {
            *inner = s.payload;
            *innerLen = s.payloadLen;
        }
    }
    else if (((val[0] >> 5) == major) && channel && !b->strict &&
             peer_provisions(to2)) {
        *inner = val;
        *innerLen = valLen;
        code = 0;
    }
    return code;
}

/* Copy a tstr into dst; a value too long fails unless cut is set. */
static int copy_tstr(WOLFCOSE_CBOR_CTX* ctx, char* dst, size_t dstSz, int cut)
{
    const uint8_t* p = NULL;
    size_t len = 0u;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(ctx, &p, &len));
    if ((ret == WOLFFDO_SUCCESS) && (len >= dstSz)) {
        if (cut) {
            len = dstSz - 1u;
        }
        else {
            ret = WOLFFDO_E_LIMIT;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(dst, p, len);
        dst[len] = '\0';
    }
    return ret;
}

/* ImageBegin: 0 when the offer can be taken, else the reason code; ack
 * says whether require_ack was set, as far as the map was read. */
static int begin_parse(WOLFFDO_BMO* b, const uint8_t* in, size_t inLen,
                       int artifact, int* ack)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_LABEL label;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    const uint8_t* hash = NULL;
    size_t hashLen = 0u;
    size_t n = 0u;
    size_t i;
    uint64_t v = 0u;
    uint64_t mode = 0u;
    uint64_t modeAlias = 0u;
    int haveMode = 0;
    int haveModeAlias = 0;
    int haveType = 0;
    int tooBig = 0;
    int badAlg = 0;
    int ret;
    int code = 0;

    memset(&b->img, 0, sizeof(b->img));
    b->img.hashType = WOLFFDO_HASH_SHA256;
    b->img.artifact = artifact;
    b->haveExpected = 0;
    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, in, inLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeMapStart(&ctx, &n));
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < n); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeLabel(&ctx, &label));
        if (ret != WOLFFDO_SUCCESS) {
            break;
        }
        if (label.isText) {
            ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
            continue;
        }
        switch (label.val) {
            case 0:     /* total_size */
                ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
                if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFFFFFu)) {
                    tooBig = 1;
                }
                b->img.haveSize = 1;
                b->img.size = (uint32_t)v;
                break;
            case 1:     /* hash_alg */
                ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&ctx, &p, &pLen));
                if ((pLen == 6u) && (memcmp(p, "sha256", 6u) == 0)) {
                    b->img.hashType = WOLFFDO_HASH_SHA256;
                }
#ifndef WOLFFDO_NO_SHA384
                else if ((pLen == 6u) && (memcmp(p, "sha384", 6u) == 0)) {
                    b->img.hashType = WOLFFDO_HASH_SHA384;
                }
#endif
                else {
                    badAlg = 1;
                }
                break;
            case 3:     /* require_ack */
                ret = wolfFDO_CborDecodeBool(&ctx, ack);
                break;
            case 5:     /* delivery_mode */
                ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &mode));
                haveMode = 1;
                break;
            case -6:    /* its legacy alias */
                ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &modeAlias));
                haveModeAlias = 1;
                break;
            case 8:     /* expected_hash */
            case -9:
                ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &p, &pLen));
                if ((ret == WOLFFDO_SUCCESS) && (hash != NULL) &&
                    ((pLen != hashLen) || (memcmp(p, hash, pLen) != 0))) {
                    ret = WOLFFDO_E_PROTOCOL;
                }
                hash = p;
                hashLen = pLen;
                break;
            case -1:    /* image_type */
                ret = copy_tstr(&ctx, b->img.type, sizeof(b->img.type), 0);
                haveType = 1;
                break;
            case -2:    /* boot_args */
                ret = copy_tstr(&ctx, b->img.bootArgs,
                                sizeof(b->img.bootArgs), 0);
                break;
            case -3:    /* name */
                ret = copy_tstr(&ctx, b->img.name, sizeof(b->img.name), 1);
                break;
            case -4:    /* version */
                ret = copy_tstr(&ctx, b->img.version,
                                sizeof(b->img.version), 1);
                break;
            default:    /* fields of the URL modes and informational ones */
                ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
                break;
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != inLen)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (haveModeAlias) {
        if (haveMode && (mode != modeAlias)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        mode = modeAlias;
    }
    if (ret == WOLFFDO_E_LIMIT) {
        code = BMO_E_FORMAT;
    }
    else if (ret != WOLFFDO_SUCCESS) {
        code = BMO_E_AUTH;
    }
    /* the hash binds a signed offer to its content */
    else if (artifact && (hash == NULL)) {
        code = BMO_E_AUTH;
    }
    else if (mode != 0u) {
        code = BMO_E_MODE;
    }
    else if (!haveType || badAlg) {
        code = BMO_E_FORMAT;
    }
    else if (tooBig) {
        code = BMO_E_SIZE;
    }
    else if (hash != NULL) {
        if (hashLen != ((b->img.hashType == WOLFFDO_HASH_SHA256) ? 32u
                                                                  : 48u)) {
            code = BMO_E_FORMAT;
        }
        else {
            memcpy(b->expected, hash, hashLen);
            b->haveExpected = 1;
        }
    }
    return code;
}

static int bmo_begin(WOLFFDO_BMO* b, WOLFFDO_TO2* to2, const uint8_t* val,
                     size_t valLen)
{
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    const char* name;
    int artifact = 0;
    int ack = 0;
    int code;
    int ret = WOLFFDO_SUCCESS;

    bmo_abort(b);
    if ((b->result & WOLFFDO_BMO_IMAGE_READY) != 0) {
        code = BMO_E_TRANSFER;
    }
    else {
        code = bmo_authorize(b, to2, val, valLen, BMO_CT_BEGIN,
                             WOLFCOSE_CBOR_MAP, 1, &p, &pLen, &artifact);
    }
    if (code == 0) {
        code = begin_parse(b, p, pLen, artifact, &ack);
    }
    if (code == 0) {
        code = b->cb->accept(b->cbCtx, &b->img);
        if ((code < 0) || (code > 255)) {
            code = BMO_E_FORMAT;
        }
    }
    if (code == 0) {
        name = (b->img.name[0] != '\0') ? b->img.name : b->img.type;
        ret = wolfFDO_DlStreamBegin(&b->stream, name, strlen(name),
                                    b->img.haveSize ? b->img.size : 0u,
                                    b->img.hashType);
        if (ret == WOLFFDO_E_STORAGE) {
            code = BMO_E_SIZE;
            ret = WOLFFDO_SUCCESS;
        }
    }
    if (ret != WOLFFDO_SUCCESS) {
        /* the hash could not start */
    }
    else if (code == 0) {
        b->receiving = 1;
        b->nextChunk = 0u;
        if (ack) {
            ret = queue_ack(to2, 0);
        }
    }
    else if (ack) {
        ret = queue_ack(to2, code);
    }
    else {
        ret = queue_error(to2, code, "image refused");
    }
    return ret;
}

/* The decimal <n> of image-data-<n>; -1 when it is not one. */
static int64_t data_index(const char* msg, size_t msgLen)
{
    size_t pre = sizeof(BMO_DATA) - 1u;
    size_t i;
    int64_t n = 0;

    if ((msgLen <= pre) || (msgLen > pre + 9u) ||
        (memcmp(msg, BMO_DATA, pre) != 0)) {
        return -1;
    }
    for (i = pre; i < msgLen; i++) {
        if ((msg[i] < '0') || (msg[i] > '9')) {
            return -1;
        }
        n = (n * 10) + (msg[i] - '0');
    }
    return n;
}

static int bmo_data(WOLFFDO_BMO* b, WOLFFDO_TO2* to2, int64_t idx,
                    WOLFCOSE_CBOR_CTX* dec)
{
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    uint32_t room;
    int ret;

    /* chunks of a refused offer are dropped */
    if (!b->receiving) {
        return WOLFFDO_SUCCESS;
    }
    ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(dec, &p, &pLen));
    if (ret != WOLFFDO_SUCCESS) {
        bmo_abort(b);
        return ret;
    }
    /* chunks go straight to the sink, so they must come in order */
    if ((uint64_t)idx != b->nextChunk) {
        bmo_abort(b);
        return queue_error(to2, BMO_E_TRANSFER, "chunk out of order");
    }
    room = b->img.haveSize ? (b->img.size - b->stream.written)
                           : (0xFFFFFFFFu - b->stream.written);
    if (pLen > room) {
        /* more than total_size: a protocol error, not a result */
        bmo_abort(b);
        return WOLFFDO_E_PROTOCOL;
    }
    ret = wolfFDO_DlStreamWrite(&b->stream, p, pLen);
    if (ret == WOLFFDO_E_STORAGE) {
        bmo_abort(b);
        ret = queue_error(to2, BMO_E_TRANSFER, "image not stored");
    }
    else if (ret != WOLFFDO_SUCCESS) {
        bmo_abort(b);
    }
    else {
        b->nextChunk++;
    }
    return ret;
}

/* image-end = {? 0: status, ? 1: hash_value, ? 2: message}, or nothing */
static int bmo_end(WOLFFDO_BMO* b, WOLFFDO_TO2* to2, WOLFCOSE_CBOR_CTX* dec)
{
    WOLFCOSE_CBOR_LABEL label;
    const uint8_t* hv = NULL;
    size_t hvLen = 0u;
    const uint8_t* expect;
    size_t n = 0u;
    size_t i;
    int64_t status = 0;
    int ok = 1;
    int ret = WOLFFDO_SUCCESS;

    if (!b->receiving) {
        return WOLFFDO_SUCCESS;
    }
    if (wc_CBOR_PeekType(dec) == WOLFCOSE_CBOR_MAP) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeMapStart(dec, &n));
        for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < n); i++) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeLabel(dec, &label));
            if (ret != WOLFFDO_SUCCESS) {
                break;
            }
            if (wc_CBOR_LabelIsInt(&label, 0)) {
                ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(dec, &status));
            }
            else if (wc_CBOR_LabelIsInt(&label, 1)) {
                ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(dec, &hv, &hvLen));
            }
            else {
                ret = wolfFDO_CborErr(wc_CBOR_Skip(dec));
            }
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (status != 0)) {
        /* the Owner abandoned the transfer */
        bmo_abort(b);
        return WOLFFDO_SUCCESS;
    }
    /* a hash or length that does not match ends the exchange */
    if ((ret == WOLFFDO_SUCCESS) && (hv != NULL) &&
        ((hvLen != ((b->img.hashType == WOLFFDO_HASH_SHA256) ? 32u : 48u)) ||
         (b->haveExpected && (memcmp(hv, b->expected, hvLen) != 0)))) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if ((ret == WOLFFDO_SUCCESS) && b->img.haveSize &&
        (b->stream.written != b->img.size)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret != WOLFFDO_SUCCESS) {
        bmo_abort(b);
        return ret;
    }
    expect = b->haveExpected ? b->expected : hv;
    if (expect == NULL) {
        /* an image is never ready unchecked */
        bmo_abort(b);
        return queue_status(to2, BMO_MODULE ":image-result", 2,
                            "no image hash");
    }
    ret = wolfFDO_DlStreamEnd(&b->stream, expect, &ok);
    b->receiving = 0;
    if (ret == WOLFFDO_E_STORAGE) {
        ret = queue_status(to2, BMO_MODULE ":image-result", 2,
                           "image not stored");
    }
    else if ((ret == WOLFFDO_SUCCESS) && !ok) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    else if (ret == WOLFFDO_SUCCESS) {
        b->result |= WOLFFDO_BMO_IMAGE_READY;
        ret = queue_status(to2, BMO_MODULE ":image-result", 0,
                           "image received");
    }
    return ret;
}

/* BiosParam = [+ [tstr, any]] */
static int params_ok(const uint8_t* p, size_t len)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    size_t n = 0u;
    size_t pair = 0u;
    size_t i;
    int ok;

    ok = (wc_CBOR_DecoderInit(&ctx, p, len) == 0) &&
         (wc_CBOR_DecodeArrayStart(&ctx, &n) == 0) && (n > 0u);
    for (i = 0u; ok && (i < n); i++) {
        ok = (wc_CBOR_DecodeArrayStart(&ctx, &pair) == 0) && (pair == 2u) &&
             (wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == 0) &&
             (wc_CBOR_Skip(&ctx) == 0);
    }
    return ok && (ctx.idx == len);
}

/* A set must be a signed artifact (fdo.bmo.md, BiosParam). */
static int bmo_set(WOLFFDO_BMO* b, WOLFFDO_TO2* to2, const uint8_t* val,
                   size_t valLen)
{
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    char msg[BMO_SET_MSG_SZ];
    int artifact = 0;
    int status;
    int code;

    code = bmo_authorize(b, to2, val, valLen, BMO_CT_SET, WOLFCOSE_CBOR_ARRAY,
                         0, &p, &pLen, &artifact);
    if ((code == 0) && !params_ok(p, pLen)) {
        code = BMO_E_AUTH;
    }
    if (code != 0) {
        return queue_error(to2, code, "set refused");
    }
    msg[0] = '\0';
    if (b->cb->set == NULL) {
        status = 2;
        memcpy(msg, "not supported", sizeof("not supported"));
    }
    else {
        status = b->cb->set(b->cbCtx, p, pLen, msg, sizeof(msg));
        msg[sizeof(msg) - 1u] = '\0';
        if ((status < 0) || (status > 2)) {
            status = 2;
        }
    }
    if (status != 2) {
        b->result |= WOLFFDO_BMO_SET_APPLIED;
    }
    return queue_status(to2, BMO_MODULE ":response", status, msg);
}

static int bmo_recv(void* ctx, WOLFFDO_TO2* to2, const char* msg,
                    size_t msgLen, const uint8_t* val, size_t valLen)
{
    WOLFFDO_BMO* b = (WOLFFDO_BMO*)ctx;
    WOLFCOSE_CBOR_CTX dec;
    int64_t idx;
    int flag = 0;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&dec, val, valLen));
    if (ret != WOLFFDO_SUCCESS) {
        /* unreachable: val is a decoded item */
    }
    else if (wolfFDO_StrIs(msg, msgLen, "active")) {
        ret = wolfFDO_CborDecodeBool(&dec, &flag);
        bmo_abort(b);
        b->result = 0;
        if ((ret == WOLFFDO_SUCCESS) && flag) {
            ret = wolfFDO_To2QueueBool(to2, BMO_MODULE ":active", 1);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "image-begin")) {
        ret = bmo_begin(b, to2, val, valLen);
    }
    else if ((idx = data_index(msg, msgLen)) >= 0) {
        ret = bmo_data(b, to2, idx, &dec);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "image-end")) {
        ret = bmo_end(b, to2, &dec);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "set")) {
        ret = bmo_set(b, to2, val, valLen);
    }
    else {
        /* unknown message to a supported module: parse and ignore */
    }
    return ret;
}

/* an image still open when TO2 ends is closed as failed */
static void bmo_mod_end(void* ctx)
{
    bmo_abort((WOLFFDO_BMO*)ctx);
}

int wolfFDO_BmoInit(WOLFFDO_BMO* b, const WOLFFDO_BMO_CB* cb, void* cbCtx,
                    const WOLFFDO_DL_SINK* sink, void* sinkCtx,
                    WOLFFDO_MODULE* mod)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((b != NULL) && (cb != NULL) && (cb->accept != NULL) &&
        (sink != NULL) && (mod != NULL)) {
        memset(b, 0, sizeof(*b));
        b->cb = cb;
        b->cbCtx = cbCtx;
        b->stream.sink = sink;
        b->stream.sinkCtx = sinkCtx;
        mod->name = BMO_MODULE;
        mod->recv = bmo_recv;
        mod->poll = NULL;
        mod->end = bmo_mod_end;
        mod->ctx = b;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

void wolfFDO_BmoSetStrict(WOLFFDO_BMO* b, int on)
{
    if (b != NULL) {
        b->strict = on;
    }
}

int wolfFDO_BmoResult(const WOLFFDO_BMO* b, const WOLFFDO_BMO_IMAGE** img)
{
    int ret = 0;

    if (b != NULL) {
        ret = b->result;
        if (img != NULL) {
            *img = ((ret & WOLFFDO_BMO_IMAGE_READY) != 0) ? &b->img : NULL;
        }
    }
    return ret;
}

#endif /* WOLFFDO_HAVE_BMO */
