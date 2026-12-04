/* fuzz_decode.c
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

/* libFuzzer harness for the message decoders. The first input byte selects
 * the decoder, the rest is the CBOR it is given. Every decoder must reject
 * or accept the bytes without reading outside them. */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wolffdo/wolffdo.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include "delegate_vectors.h"

enum {
    FZ_OVHEADER = 0,
    FZ_RVINFO,
    FZ_ERRMSG,
    FZ_TO1D,
    FZ_SIGN1,
    FZ_CRED,
    FZ_HASH,
    FZ_PUBKEY,
    FZ_SIGINFO,
    FZ_PROBE_ROUNDTRIP,
    FZ_DELEGATE,
    FZ_SIGN1_UNPROT,
    FZ_COUNT
};

/* the Owner the go-fdo delegate vectors chain up to, so valid seeds walk
 * the whole chain */
static uint8_t ownerSpki[128];
static WOLFFDO_PUBKEY ownerPk;

int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    ecc_key key;
    word32 idx = 0u;
    int len;

    (void)argc;
    (void)argv;
    if ((wc_ecc_init(&key) == 0) &&
        (wc_EccPrivateKeyDecode(dlgOwnerKey, &idx, &key,
                                (word32)sizeof(dlgOwnerKey)) == 0)) {
        len = wc_EccPublicKeyToDer(&key, ownerSpki, (word32)sizeof(ownerSpki),
                                   1);
        if (len > 0) {
            ownerPk.pkType = WOLFFDO_PK_SECP256R1;
            ownerPk.pkEnc = WOLFFDO_PKENC_X509;
            ownerPk.body = ownerSpki;
            ownerPk.bodyLen = (size_t)len;
        }
    }
    wc_ecc_free(&key);
    return 0;
}

static void use_rv_targets(const uint8_t* rv, size_t len)
{
    WOLFFDO_RV_TARGET t;
    char host[WOLFFDO_RV_HOST_SZ];
    size_t idx = 0u;
    int guard = 0;

    while ((wolfFDO_RvInfoNext(rv, len, &idx, &t) == WOLFFDO_SUCCESS) &&
           (guard++ < 16)) {
        (void)wolfFDO_RvTargetHost(&t, host, sizeof(host));
        (void)wolfFDO_RvTargetIsTls(&t);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_OVHEADER hdr;
    WOLFFDO_RVINFO rv;
    WOLFFDO_ERRMSG em;
    WOLFFDO_TO1D to1d;
    WOLFFDO_CRED cred;
    WOLFFDO_HASH h;
    WOLFFDO_PUBKEY pk;
    WOLFFDO_SIGINFO si;
    WOLFFDO_HELLO_PROBE probe;
    WOLFFDO_DELEGATE_CHAIN chain;
    uint8_t out[1024];
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    size_t outLen = 0u;
    int sel;

    if (size < 1u) {
        return 0;
    }
    sel = data[0] % FZ_COUNT;
    data++;
    size--;
    if (wc_CBOR_DecoderInit(&ctx, data, size) != WOLFCOSE_SUCCESS) {
        return 0;
    }

    switch (sel) {
        case FZ_OVHEADER:
            if (wolfFDO_OvHeaderDecode(&ctx, &hdr) == WOLFFDO_SUCCESS) {
                /* the fields the DI and TO2 flows copy out */
                if ((hdr.rvInfoLen <= WOLFFDO_MAX_RVINFO_SZ) &&
                    (hdr.deviceInfoLen <= WOLFFDO_MAX_DEVINFO_SZ)) {
                    use_rv_targets(hdr.rvInfo, hdr.rvInfoLen);
                    (void)wolfFDO_Hash(WOLFFDO_HASH_SHA256, hdr.pubKeyRaw,
                                       hdr.pubKeyRawLen, &h);
                }
            }
            break;
        case FZ_RVINFO:
            if (wolfFDO_RvInfoDecode(&ctx, &rv) == WOLFFDO_SUCCESS) {
                WOLFCOSE_CBOR_CTX enc;
                if (wc_CBOR_EncoderInit(&enc, out, sizeof(out)) ==
                        WOLFCOSE_SUCCESS) {
                    (void)wolfFDO_RvInfoEncode(&enc, &rv);
                }
                use_rv_targets(data, size);
            }
            break;
        case FZ_ERRMSG:
            if (wolfFDO_ErrMsgDecode(&ctx, &em) == WOLFFDO_SUCCESS) {
                WOLFCOSE_CBOR_CTX enc;
                if (wc_CBOR_EncoderInit(&enc, out, sizeof(out)) ==
                        WOLFCOSE_SUCCESS) {
                    (void)wolfFDO_ErrMsgEncode(&enc, &em);
                }
            }
            break;
        case FZ_TO1D:
            if (wolfFDO_To1dDecode(data, size, &to1d) == WOLFFDO_SUCCESS) {
                char host[WOLFFDO_RV_HOST_SZ];
                if (to1d.count > 0u) {
                    WOLFFDO_RV_TARGET t;
                    memset(&t, 0, sizeof(t));
                    t.dns = to1d.addr[0].dns;
                    t.dnsLen = to1d.addr[0].dnsLen;
                    t.ip = to1d.addr[0].ip;
                    t.ipLen = to1d.addr[0].ipLen;
                    (void)wolfFDO_RvTargetHost(&t, host, sizeof(host));
                }
            }
            break;
        case FZ_SIGN1:
            (void)wolfFDO_Sign1Payload(data, size, &payload, &payloadLen);
            break;
        case FZ_CRED:
            if (wolfFDO_CredParse(data, size, &cred) == WOLFFDO_SUCCESS) {
                (void)wolfFDO_CredSerialize(&cred, out, sizeof(out), &outLen);
            }
            break;
        case FZ_HASH:
            (void)wolfFDO_HashDecode(&ctx, &h);
            break;
        case FZ_PUBKEY:
            (void)wolfFDO_PubKeyDecode(&ctx, &pk);
            break;
        case FZ_SIGINFO:
            (void)wolfFDO_SigInfoDecode(&ctx, &si);
            break;
        case FZ_DELEGATE:
            if ((ownerPk.body != NULL) &&
                (wolfFDO_DelegateChainDecode(&ctx, &chain) == WOLFFDO_SUCCESS)) {
                uint32_t perms = 0u;
                (void)wolfFDO_DelegateChainVerify(&chain, &ownerPk, &perms,
                                                  &pk, out, sizeof(out));
            }
            break;
        case FZ_SIGN1_UNPROT:
            (void)wolfFDO_Sign1Unprotected(data, size, 256, &payload,
                                           &payloadLen);
            (void)wolfFDO_Sign1Unprotected(data, size, -259, &payload,
                                           &payloadLen);
            break;
        case FZ_PROBE_ROUNDTRIP:
        default:
            /* encoder bounds: a probe into a buffer sized from the input */
            if (size >= 32u) {
                static const int32_t types[2] = { WOLFFDO_HASH_SHA384,
                                                  WOLFFDO_HASH_SHA256 };
                WOLFCOSE_CBOR_CTX enc;
                memset(&probe, 0, sizeof(probe));
                probe.capFlags = data;
                probe.capFlagsLen = data[0] % 8u;
                probe.guid = data;
                probe.maxDeviceMessageSize = (uint16_t)(data[1] | (data[2] << 8));
                probe.hashTypes = types;
                probe.hashTypesCount = 1u + (data[3] % 2u);
                probe.sugar = data + 16;
                if (wc_CBOR_EncoderInit(&enc, out, 1u + (data[4] % 80u)) ==
                        WOLFCOSE_SUCCESS) {
                    (void)wolfFDO_To2EncodeHelloDeviceProbe(&enc, &probe);
                }
            }
            break;
    }
    return 0;
}
