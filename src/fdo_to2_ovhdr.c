/* fdo_to2_ovhdr.c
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

/* TO2.ProveOVHdr20 and the ownership voucher entry chain: the Owner key,
 * the voucher header and every entry are verified before the session key
 * is derived and used. */

#include <string.h>
#include "fdo_to2_internal.h"

#define OVHDR_VIEW WOLFFDO_OVHDR_VIEW

static int sha256_raw(const uint8_t* data, size_t len, uint8_t* out)
{
    return wolfFDO_HashInto(WOLFFDO_HASH_SHA256, data, len, out, 32u, NULL);
}

/* TO2ProveOVHdrPayload20 = [bstr OVHeader, NumOVEntries, HMac,
 * NonceTO2ProveOV, xBKeyExchange, maxOwnerMessageSize, OwnerPubKey,
 * DelegateChain]. */
int wolfFDO_To2OvHdrPrefix(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx,
                           OVHDR_VIEW* v)
{
    int ret;
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    uint64_t u = 0u;
    size_t mark;

    ret = wolfFDO_CborOpenBstr(ctx, &v->hdrCtx);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_OvHeaderDecode(&v->hdrCtx, &v->hdr);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &u));
        if ((ret == WOLFFDO_SUCCESS) && (u > 255u)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        t->numEntries = (uint8_t)u;
    }
    if (ret == WOLFFDO_SUCCESS) {
        mark = ctx->idx;
        ret = wolfFDO_HashDecode(ctx, &v->hmac);
        v->hmacRaw = ctx->cbuf + mark;
        v->hmacRawLen = ctx->idx - mark;
        if ((ret == WOLFFDO_SUCCESS) &&
            (v->hmac.type != WOLFFDO_HMAC_SHA256) &&
            (v->hmac.type != WOLFFDO_HMAC_SHA384)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(ctx, nonce, sizeof(nonce));
        if ((ret == WOLFFDO_SUCCESS) &&
            !wolfFDO_CtEqual(nonce, t->nonceProveOv, sizeof(nonce))) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    return ret;
}

static int parse_ovhdr(WOLFFDO_TO2* t, const uint8_t* payload,
                       size_t payloadLen, OVHDR_VIEW* v)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    uint64_t u = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 8u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2OvHdrPrefix(t, &ctx, v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &v->xB, &v->xBLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &u));
        t->maxOwnerMsgSz = (size_t)u;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_PubKeyDecodeRaw(&ctx, &v->ownerPk, &v->ownerRaw,
                                      &v->ownerRawLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (wolfFDO_CborIsNull(&ctx)) {
            ret = wolfFDO_CborDecodeNull(&ctx);
        }
        else {
            ret = wolfFDO_DelegateChainDecode(&ctx, &v->chain);
            v->haveChain = (ret == WOLFFDO_SUCCESS);
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != payloadLen)) {
        ret = WOLFFDO_E_CBOR;
    }
    return ret;
}

/* Keep pk as the signer of ProveOVHdr20 (it signs SetupDevice20 for a
 * reuse or a disable too) and load it for checking. */
static int set_signer(WOLFFDO_TO2* t, const WOLFFDO_PUBKEY* pk)
{
    int ret = WOLFFDO_E_LIMIT;

    if (pk->bodyLen <= sizeof(t->signerSpki)) {
        memcpy(t->signerSpki, pk->body, pk->bodyLen);
        t->signer = *pk;
        t->signer.body = t->signerSpki;
        ret = wolfFDO_VerifyKeyLoad(&t->signer, &t->vk);
    }
    return ret;
}

#ifdef WOLFFDO_HAVE_BMO
int wolfFDO_To2KeepOwner(WOLFFDO_TO2* t, const WOLFFDO_PUBKEY* pk)
{
    int ret = WOLFFDO_E_LIMIT;

    if (pk->bodyLen <= sizeof(t->ownerSpki)) {
        memcpy(t->ownerSpki, pk->body, pk->bodyLen);
        t->owner = *pk;
        t->owner.body = t->ownerSpki;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
#endif

/* The Owner signed in person, or a delegate whose chain leads to the Owner
 * key and grants an onboard permission signed in its place. */
static int load_signer(WOLFFDO_TO2* t, const OVHDR_VIEW* v)
{
    WOLFFDO_PUBKEY leaf;
    uint8_t leafSpki[WOLFFDO_MAX_PUBKEY_SZ];
    uint32_t perms = 0u;
    int ret = WOLFFDO_SUCCESS;

    t->delegated = 0;
    if (v->haveChain) {
        ret = wolfFDO_DelegateChainVerify(&v->chain, &v->ownerPk, &perms, &leaf,
                                          leafSpki, sizeof(leafSpki));
        if ((ret == WOLFFDO_SUCCESS) &&
            ((perms & WOLFFDO_DLG_ONBOARD_ANY) == 0u)) {
            ret = WOLFFDO_E_DELEGATE;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = set_signer(t, &leaf);
        }
        if (ret == WOLFFDO_SUCCESS) {
            t->delegated = 1;
            t->delegatePerms = perms;
        }
    }
    else {
        ret = set_signer(t, &v->ownerPk);
    }
#ifdef WOLFFDO_HAVE_BMO
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KeepOwner(t, &v->ownerPk);
    }
#endif
    return ret;
}

/* The rendezvous blob is signed by the Owner, or by a delegate whose chain
 * the blob carries and which grants the redirect permission. */
static int verify_to1d(WOLFFDO_TO2* t, const OVHDR_VIEW* v)
{
    WOLFFDO_TO1D blob;
    WOLFFDO_PUBKEY leaf;
    uint8_t leafSpki[WOLFFDO_MAX_PUBKEY_SZ];
    uint32_t perms = 0u;
    int ret;

    ret = wolfFDO_To1dDecode(t->to1d, t->to1dLen, &blob);
    if ((ret == WOLFFDO_SUCCESS) && !blob.haveDelegate) {
        ret = wolfFDO_VerifyKeyLoad(&v->ownerPk, &t->vk);
    }
    else if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_DelegateChainVerify(&blob.delegate, &v->ownerPk, &perms,
                                          &leaf, leafSpki, sizeof(leafSpki));
        if ((ret == WOLFFDO_SUCCESS) &&
            ((perms & WOLFFDO_DLG_REDIRECT) == 0u)) {
            ret = WOLFFDO_E_DELEGATE;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_VerifyKeyLoad(&leaf, &t->vk);
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Verify(t, &t->vk, WOLFFDO_AAD_OWNER_SIGN, t->to1d,
                                t->to1dLen);
    }
    return ret;
}

/* The header must describe this device in the credential's protocol
 * version, carry an HMAC of the credential's type under the DI secret and
 * the manufacturer key the credential hashes. */
int wolfFDO_To2CheckHeader(WOLFFDO_TO2* t, const OVHDR_VIEW* v)
{
    int ret = WOLFFDO_SUCCESS;
    WOLFFDO_HASH calc;
    const WOLFFDO_OVHEADER* h = &v->hdr;

    if ((h->protVer != t->cred->protVer) ||
        (v->hmac.type != t->cred->hmacType) ||
        (memcmp(h->guid, t->cred->guid, WOLFFDO_GUID_SZ) != 0) ||
        (h->deviceInfoLen != t->cred->deviceInfoLen) ||
        (memcmp(h->deviceInfo, t->cred->deviceInfo, h->deviceInfoLen) != 0)) {
        ret = WOLFFDO_E_VOUCHER;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (t->key->hmac(t->keyCtx, v->hmac.type, t->cred->hmacRef,
                         t->cred->hmacRefLen, v->hdrCtx.cbuf, v->hdrCtx.bufSz,
                         &calc) != 0) {
            ret = WOLFFDO_E_CRYPTO;
        }
        else if ((calc.len != v->hmac.len) ||
                 !wolfFDO_CtEqual(calc.val, v->hmac.val, v->hmac.len)) {
            ret = WOLFFDO_E_VOUCHER;
        }
        t->hmacType = v->hmac.type;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash(t->cred->pubKeyHash.type, h->pubKeyRaw,
                           h->pubKeyRawLen, &calc);
        if ((ret == WOLFFDO_SUCCESS) &&
            ((calc.len != t->cred->pubKeyHash.len) ||
             !wolfFDO_CtEqual(calc.val, t->cred->pubKeyHash.val, calc.len))) {
            ret = WOLFFDO_E_VOUCHER;
        }
    }
    return ret;
}

/* The Owner key, or a delegate it certified, signs this message; the Owner
 * key must close the entry chain and the rendezvous blob must lead back to
 * it. The manufacturer key opens the chain. */
static int verify_owner(WOLFFDO_TO2* t, const OVHDR_VIEW* v, size_t respLen)
{
    int ret = WOLFFDO_SUCCESS;

    if (t->to1d != NULL) {
        ret = verify_to1d(t, v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = load_signer(t, v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Verify(t, &t->vk, WOLFFDO_AAD_PROVE_OVHDR,
                                t->buf, respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2OwnerAnchors(t, v);
    }
    return ret;
}

int wolfFDO_To2OwnerAnchors(WOLFFDO_TO2* t, const OVHDR_VIEW* v)
{
    int ret;

    ret = sha256_raw(v->ownerRaw, v->ownerRawLen, t->ownerKeyHash);
    if (ret == WOLFFDO_SUCCESS) {
        ret = sha256_raw(v->hdr.pubKeyRaw, v->hdr.pubKeyRawLen, t->mfgKeyHash);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_VerifyKeyLoad(&v->hdr.pubKey, &t->vk);
    }
    if (ret == WOLFFDO_SUCCESS) {
        t->haveCertChainHash = v->hdr.haveCertChainHash;
        t->certChainHash = v->hdr.certChainHash;
    }
    return ret;
}

/* HashPrevEntry of the first entry is H[OVHeader || HMac] and HashHdrInfo
 * is H[Guid || DeviceInfo]; the first entry's hash type decides which. */
int wolfFDO_To2ChainAnchors(WOLFFDO_TO2* t, const OVHDR_VIEW* v)
{
    int ret;
    WOLFFDO_HASH h;

    ret = wolfFDO_Hash2(WOLFFDO_HASH_SHA256, v->hdrCtx.cbuf, v->hdrCtx.bufSz,
                        v->hmacRaw, v->hmacRawLen, &h);
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->prevHash256, h.val, sizeof(t->prevHash256));
        ret = wolfFDO_Hash2(WOLFFDO_HASH_SHA256, v->hdr.guid, WOLFFDO_GUID_SZ,
                            v->hdr.deviceInfo, v->hdr.deviceInfoLen, &h);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->hdrInfoHash256, h.val, sizeof(t->hdrInfoHash256));
    }
#ifndef WOLFFDO_NO_SHA384
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash2(WOLFFDO_HASH_SHA384, v->hdrCtx.cbuf,
                            v->hdrCtx.bufSz, v->hmacRaw, v->hmacRawLen, &h);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->prevHash384, h.val, sizeof(t->prevHash384));
        ret = wolfFDO_Hash2(WOLFFDO_HASH_SHA384, v->hdr.guid, WOLFFDO_GUID_SZ,
                            v->hdr.deviceInfo, v->hdr.deviceInfoLen, &h);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->hdrInfoHash384, h.val, sizeof(t->hdrInfoHash384));
    }
#endif
    return ret;
}

/* Finish the key exchange: SEK from the SP 800-108 KDF over ShSe. */
int wolfFDO_To2KexDerive(WOLFFDO_TO2* t, const uint8_t* xB, size_t xBLen,
                         int order)
{
    int ret;
    uint8_t shSe[WOLFFDO_KEX_MAX_SHSE_SZ];
    size_t shSeLen = 0u;

    switch (wolfFDO_To2KexKind(t->kexSuite)) {
#ifndef NO_DH
        case TO2_KEX_DH:
            ret = wolfFDO_KexDhDerive(&t->kex.dh, xB, xBLen, shSe,
                                      sizeof(shSe), &shSeLen);
            break;
#endif
#ifdef WOLFFDO_HAVE_MLKEM
        case TO2_KEX_MLKEM:
            ret = wolfFDO_KexMlKemDerive(&t->kex.mlkem, xB, xBLen, shSe,
                                         sizeof(shSe), &shSeLen);
            break;
#endif
        default:
            ret = wolfFDO_KexEcdhDerive(&t->kex.ecdh, order, xB, xBLen, shSe,
                                        sizeof(shSe), &shSeLen);
            break;
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* HMAC-SHA256 for both AES-GCM suites, as go-fdo's cipher table
         * has it; only the AES-256 CTR and CBC suites use HMAC-SHA384 */
        ret = wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, shSe, shSeLen, NULL, 0u,
                          t->sek, t->sekLen);
    }
    wolfFDO_To2KexFree(t);
    wolfFDO_Zero(shSe, sizeof(shSe));
    if (ret == WOLFFDO_SUCCESS) {
        if ((wc_CoseKey_Init(&t->sekKey) != WOLFCOSE_SUCCESS) ||
            (wc_CoseKey_SetSymmetric(&t->sekKey, t->sek, t->sekLen) !=
                 WOLFCOSE_SUCCESS)) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    return ret;
}

int wolfFDO_To2ProveOvHdr(WOLFFDO_TO2* t, size_t respLen)
{
    int ret;
    OVHDR_VIEW v;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;

    memset(&v, 0, sizeof(v));
    ret = wolfFDO_Sign1Payload(t->buf, respLen, &payload, &payloadLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = parse_ovhdr(t, payload, payloadLen, &v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2CheckHeader(t, &v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = verify_owner(t, &v, respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2ChainAnchors(t, &v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KexDerive(t, v.xB, v.xBLen, WOLFFDO_KEX20_ORDER);
    }
    return ret;
}

/* ----- TO2.GetOVNextEntry20 / TO2.OVNextEntry20 ----- */

/* Running state of the chain walk. */
typedef struct {
    int32_t        alg;
    const uint8_t* expectPrev;
    const uint8_t* expectHdr;
    uint8_t        running[WOLFFDO_MAX_HASH_SZ];
} CHAIN;

/* TO2.GetOVNextEntry20 = [OVEntryNum]; TO2.OVNextEntry20 = [OVEntryNum,
 * bstr OVEntry]. */
static int fetch_entry(WOLFFDO_TO2* t, unsigned i, const uint8_t** entry,
                       size_t* entryLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    size_t respLen = 0u;
    uint64_t v = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf, t->bufSz));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, i));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Post(t, t->proto->msgGetEntry, ctx.idx,
                              t->proto->msgEntry, &respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, t->buf, respLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 2u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
        if ((ret == WOLFFDO_SUCCESS) && (v != i)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* FDO 1.1 carries the entry inline, 2.0 wraps it in a bstr */
        ret = t->proto->entryInline
                  ? wolfFDO_CborErr(wc_CBOR_SkipItem(&ctx, entry, entryLen))
                  : wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, entry, entryLen));
    }
    return ret;
}

/* OVEntryPayload = [OVEHashPrevEntry, OVEHashHdrInfo, OVEExtra, OVEPubKey]:
 * the hashes must match what came before, the signature the previous
 * owner, and the key becomes the next signer, or must be the Owner for the
 * last entry. */
static int check_entry(WOLFFDO_TO2* t, unsigned i, const uint8_t* entry,
                       size_t entryLen, CHAIN* c)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH prev;
    WOLFFDO_HASH hdrInfo;
    WOLFFDO_PUBKEY pk;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* pkRaw = NULL;
    size_t pkRawLen = 0u;
    uint8_t keyHash[32];

    ret = wolfFDO_Sign1Payload(entry, entryLen, &payload, &payloadLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 4u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashDecode(&ctx, &prev);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashDecode(&ctx, &hdrInfo);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_PubKeyDecodeRaw(&ctx, &pk, &pkRaw, &pkRawLen);
    }
    if ((ret == WOLFFDO_SUCCESS) && (i == 0u)) {
        c->alg = prev.type;
        if (c->alg == WOLFFDO_HASH_SHA256) {
            c->expectPrev = t->prevHash256;
            c->expectHdr = t->hdrInfoHash256;
        }
#ifndef WOLFFDO_NO_SHA384
        else if (c->alg == WOLFFDO_HASH_SHA384) {
            c->expectPrev = t->prevHash384;
            c->expectHdr = t->hdrInfoHash384;
        }
#endif
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        ((prev.type != c->alg) || (hdrInfo.type != c->alg) ||
         !wolfFDO_CtEqual(prev.val, c->expectPrev, prev.len) ||
         !wolfFDO_CtEqual(hdrInfo.val, c->expectHdr, hdrInfo.len))) {
        ret = WOLFFDO_E_VOUCHER;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Verify(t, &t->vk, t->proto->entryAad, entry,
                                entryLen);
        if (ret == WOLFFDO_E_CRYPTO) {
            ret = WOLFFDO_E_VOUCHER;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashInto(c->alg, entry, entryLen, c->running,
                               sizeof(c->running), NULL);
        c->expectPrev = c->running;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (i == (unsigned)(t->numEntries - 1u)) {
            ret = sha256_raw(pkRaw, pkRawLen, keyHash);
            if ((ret == WOLFFDO_SUCCESS) &&
                !wolfFDO_CtEqual(keyHash, t->ownerKeyHash, sizeof(keyHash))) {
                ret = WOLFFDO_E_VOUCHER;
            }
        }
        else {
            ret = wolfFDO_VerifyKeyLoad(&pk, &t->vk);
        }
    }
    return ret;
}

int wolfFDO_To2Entries(WOLFFDO_TO2* t)
{
    int ret = WOLFFDO_SUCCESS;
    CHAIN c;
    const uint8_t* entry = NULL;
    size_t entryLen = 0u;
    unsigned i;

    memset(&c, 0, sizeof(c));
    if (t->numEntries == 0u) {
        /* never extended: the manufacturer is the Owner */
        if (!wolfFDO_CtEqual(t->mfgKeyHash, t->ownerKeyHash, 32u)) {
            ret = WOLFFDO_E_VOUCHER;
        }
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < t->numEntries); i++) {
        ret = fetch_entry(t, i, &entry, &entryLen);
        if (ret == WOLFFDO_SUCCESS) {
            ret = check_entry(t, i, entry, entryLen, &c);
        }
    }
    return ret;
}
