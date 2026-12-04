/* fdo_to2_setup.c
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

/* TO2.DeviceServiceInfoRdy20 through TO2.SetupDevice20, and TO2.Done20 with
 * the replacement credential and its HMAC. */

#include <string.h>
#include "fdo_to2_internal.h"

/* TO2.DeviceServiceInfoRdy20 = [ReplacementHMac (null, sent in Done20),
 * maxOwnerServiceInfoSz, NonceTO2SetupDV_Prep] */
static int send_svcinfo_rdy(WOLFFDO_TO2* t, size_t* respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;

    ret = (wc_RNG_GenerateBlock(t->rng, t->nonceSetupDv,
                                (word32)sizeof(t->nonceSetupDv)) == 0)
              ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half,
                                                  t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 3u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, t->maxOwnerSvcInfoSz));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceSetupDv,
                                                 sizeof(t->nonceSetupDv)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostEnc(t, WOLFFDO_MSG_TO2_DEV_SVCINFO_RDY, ctx.idx,
                                 WOLFFDO_MSG_TO2_SETUP_DEVICE, respLen);
    }
    return ret;
}

/* ReplacementCred = [RendezvousInfo, Guid, NonceTO2SetupDv, Owner2PubKey],
 * and the message is signed by Owner2. */
int wolfFDO_To2ParseNewCred(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx,
                            const char* tag, size_t respLen,
                            const uint8_t** rv, size_t* rvLen,
                            const uint8_t** pkRaw, size_t* pkRawLen)
{
    int ret;
    WOLFFDO_PUBKEY pk;
    uint8_t nonce[WOLFFDO_NONCE_SZ];

    ret = wolfFDO_CborExpectArray(ctx, 4u);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_SkipItem(ctx, rv, rvLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(ctx, t->newCred.guid,
                                          WOLFFDO_GUID_SZ);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(ctx, nonce, sizeof(nonce));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_PubKeyDecodeRaw(ctx, &pk, pkRaw, pkRawLen);
    }
    if ((ret == WOLFFDO_SUCCESS) && ((*rvLen > WOLFFDO_MAX_RVINFO_SZ) ||
                                     (*pkRawLen > WOLFFDO_MAX_PUBKEY_SZ))) {
        ret = WOLFFDO_E_LIMIT;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_VerifyKeyLoad(&pk, &t->vk);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Verify(t, &t->vk, tag, t->buf + t->half, respLen);
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        !wolfFDO_CtEqual(nonce, t->nonceSetupDv, sizeof(nonce))) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    return ret;
}

int wolfFDO_To2ReadMaxSvcInfo(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx)
{
    int ret;
    uint64_t v = WOLFFDO_SVCINFO_DEFAULT_SZ;

    if (wolfFDO_CborIsNull(ctx)) {
        ret = wolfFDO_CborDecodeNull(ctx);
    }
    else {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &v));
    }
    if ((ret == WOLFFDO_SUCCESS) && (v < TO2_SVCINFO_MIN_SZ)) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        t->maxDevSvcInfoSz = (size_t)v;
        if (t->maxDevSvcInfoSz > (t->half - TO2_ENC_OVERHEAD)) {
            t->maxDevSvcInfoSz = t->half - TO2_ENC_OVERHEAD;
        }
    }
    return ret;
}

int wolfFDO_To2DoneAck(WOLFFDO_TO2* t, size_t respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t nonce[WOLFFDO_NONCE_SZ];

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, t->buf + t->half,
                                              respLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 1u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce));
        if ((ret == WOLFFDO_SUCCESS) &&
            !wolfFDO_CtEqual(nonce, t->nonceSetupDv, sizeof(nonce))) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    return ret;
}

static int parse_resale(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx, size_t respLen)
{
    int ret;
    const uint8_t* rv = NULL;
    size_t rvLen = 0u;
    const uint8_t* pkRaw = NULL;
    size_t pkRawLen = 0u;

    /* the delegate that signed ProveOVHdr20 must be allowed to re-home */
    if (t->delegated &&
        ((t->delegatePerms & WOLFFDO_DLG_ONBOARD_NEW_CRED) == 0u)) {
        return WOLFFDO_E_DELEGATE;
    }
    ret = wolfFDO_To2ParseNewCred(t, ctx, WOLFFDO_AAD_SETUP_DEVICE, respLen,
                                  &rv, &rvLen, &pkRaw, &pkRawLen);
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(t->newCred.rvInfo, rv, rvLen);
        t->newCred.rvInfoLen = rvLen;
        memcpy(t->owner2Raw, pkRaw, pkRawLen);
        t->owner2RawLen = pkRawLen;
    }
    return ret;
}

/* TO2SetupDevicePayload = [DispositionCode, ReplacementCred / null,
 * maxDeviceServiceInfoSz] */
static int parse_setup(WOLFFDO_TO2* t, size_t respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    uint64_t v = 0u;

    ret = wolfFDO_Sign1Payload(t->buf + t->half, respLen, &payload,
                               &payloadLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 3u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
        t->disposition = (int)v;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (t->disposition == WOLFFDO_DISP_RESALE) {
            ret = parse_resale(t, &ctx, respLen);
        }
        else if ((t->disposition == WOLFFDO_DISP_CRED_REUSE) ||
                 (t->disposition == WOLFFDO_DISP_DISABLE)) {
            /* signed by whoever signed ProveOVHdr20; a delegate needs the
             * matching permission */
            uint32_t need = (t->disposition == WOLFFDO_DISP_DISABLE)
                                ? WOLFFDO_DLG_ONBOARD_DISABLE
                                : WOLFFDO_DLG_ONBOARD_REUSE;
            ret = wolfFDO_CborDecodeNull(&ctx);
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_VerifyKeyLoad(&t->signer, &t->vk);
            }
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_To2Verify(t, &t->vk, WOLFFDO_AAD_SETUP_DEVICE,
                                        t->buf + t->half, respLen);
            }
            if ((ret == WOLFFDO_SUCCESS) && t->delegated &&
                ((t->delegatePerms & need) == 0u)) {
                ret = WOLFFDO_E_DELEGATE;
            }
            if ((ret == WOLFFDO_SUCCESS) &&
                (t->disposition == WOLFFDO_DISP_CRED_REUSE) &&
                !t->cfg->allowCredReuse) {
                ret = WOLFFDO_E_CRED_REUSE;
            }
        }
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2ReadMaxSvcInfo(t, &ctx);
    }
    return ret;
}

int wolfFDO_To2SetupDevice(WOLFFDO_TO2* t)
{
    int ret;
    size_t respLen = 0u;

    ret = send_svcinfo_rdy(t, &respLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = parse_setup(t, respLen);
    }
    return ret;
}

/* HMAC with the new secret over the replacement OVHeader the Owner will
 * build from the new credential: [OVHProtVer, OVGuid, OVRVInfo,
 * OVDeviceInfo, OVPubKey, OVDevCertChainHash]. */
static int replacement_hmac(WOLFFDO_TO2* t, WOLFFDO_HASH* out)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    const WOLFFDO_CRED* c = t->cred;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half, t->half));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 6u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, c->protVer));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->newCred.guid,
                                                 WOLFFDO_GUID_SZ));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborEncodeRaw(&ctx, t->newCred.rvInfo,
                                    t->newCred.rvInfoLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx,
                                                 (const uint8_t*)c->deviceInfo,
                                                 c->deviceInfoLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborEncodeRaw(&ctx, t->owner2Raw, t->owner2RawLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (t->haveCertChainHash) {
            ret = wolfFDO_HashEncode(&ctx, &t->certChainHash);
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (t->key->hmac(t->keyCtx, t->hmacType, t->newCred.hmacRef,
                         t->newCred.hmacRefLen, t->buf + t->half, ctx.idx,
                         out) != 0) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    return ret;
}

/* The replacement credential: GUID, RendezvousInfo and Owner from
 * SetupDevice20, a fresh HMAC secret so the old voucher stops verifying
 * on this device, the rest carried over. */
int wolfFDO_To2BuildNewCred(WOLFFDO_TO2* t, WOLFFDO_HASH* hmac)
{
    int ret = WOLFFDO_SUCCESS;
    const WOLFFDO_CRED* c = t->cred;

    t->newCred.active = 1;
    t->newCred.gen = c->gen;
    t->newCred.protVer = c->protVer;
    t->newCred.hmacType = c->hmacType;
    t->newCred.deviceInfoLen = c->deviceInfoLen;
    memcpy(t->newCred.deviceInfo, c->deviceInfo, c->deviceInfoLen);
    if (t->key->hmacGen(t->keyCtx, t->hmacType, c->hmacRef, c->hmacRefLen,
                        t->newCred.hmacRef, sizeof(t->newCred.hmacRef),
                        &t->newCred.hmacRefLen) != 0) {
        ret = WOLFFDO_E_CRYPTO;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash(c->pubKeyHash.type, t->owner2Raw, t->owner2RawLen,
                           &t->newCred.pubKeyHash);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = replacement_hmac(t, hmac);
    }
    return ret;
}

/* TO2.Done20 = [NonceTO2ProveDv, ReplacementHMac / null];
 * TO2.DoneAck20 = [NonceTO2SetupDv] */
int wolfFDO_To2Done(WOLFFDO_TO2* t)
{
    int ret = WOLFFDO_SUCCESS;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH hmac;
    size_t respLen = 0u;

    if (t->disposition == WOLFFDO_DISP_RESALE) {
        ret = wolfFDO_To2BuildNewCred(t, &hmac);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half,
                                                  t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 2u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceProveDv,
                                                 sizeof(t->nonceProveDv)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (t->disposition == WOLFFDO_DISP_RESALE) {
            ret = wolfFDO_HashEncode(&ctx, &hmac);
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostEnc(t, WOLFFDO_MSG_TO2_DONE, ctx.idx,
                                 WOLFFDO_MSG_TO2_DONE_ACK, &respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2DoneAck(t, respLen);
    }
    return ret;
}
