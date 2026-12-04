/* test_to1.c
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

#include "test_suite.h"
#include "to_vectors.h"
#include <wolfssl/wolfcrypt/asn_public.h>

/* Owner key from the TO2.ProveOVHdr20 transcript: PublicKey body is the
 * SubjectPublicKeyInfo DER of the go-fdo owner P-256 key. */
static const uint8_t ownerSpki[91] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04, 0xcf, 0xed, 0x17, 0x2a, 0x4a, 0xeb, 0x4a, 0xf7, 0x0a,
    0x04, 0x03, 0x7d, 0xd0, 0x99, 0xc9, 0x8d, 0x0e, 0x06, 0x94, 0x6c, 0x4e,
    0x3b, 0xaa, 0xec, 0x3a, 0x84, 0xeb, 0x0e, 0x5f, 0xdf, 0x74, 0xc0, 0x55,
    0x98, 0x72, 0xae, 0x9e, 0x49, 0x16, 0x9d, 0x43, 0x60, 0xb7, 0x9a, 0x00,
    0x46, 0x26, 0xb7, 0x42, 0xa1, 0x35, 0xa4, 0x9f, 0xee, 0xb5, 0x13, 0xf2,
    0xae, 0xaa, 0x1d, 0xae, 0xbf, 0x9b, 0xd8
};

static int test_domain_aad(void)
{
    static const uint8_t expect[] = {
        0x81, 0x74, 'F', 'D', 'O', '-', 'T', 'O', '1', '-', 'P', 'r', 'o',
        'v', 'e', 'T', 'o', 'R', 'V', '-', 'v', '1'
    };
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;

    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_TO_RV, aad, sizeof(aad),
                                  &aadLen) == WOLFFDO_SUCCESS);
    CHECK(aadLen == sizeof(expect) && memcmp(aad, expect, aadLen) == 0);
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_SETUP_DEVICE, aad, sizeof(aad),
                                  &aadLen) == WOLFFDO_SUCCESS);
    CHECK(aadLen <= WOLFFDO_MAX_AAD_SZ);
    return 0;
}

/* TO1.HelloRVAck from the transcript: [h'86', ["com.example.test"], nonce] */
static int test_hello_rv_ack_shape(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t nonce[WOLFFDO_NONCE_SZ];

    CHECK(wc_CBOR_DecoderInit(&ctx, to1HelloRvAck31, sizeof(to1HelloRvAck31)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    /* VendorCapFlags carries one tstr: must be skipped as a whole item */
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce)) == WOLFFDO_SUCCESS);
    CHECK(nonce[0] == 0x1Du && nonce[15] == 0x28u);
    CHECK(ctx.idx == ctx.bufSz);
    return 0;
}

/* The go-fdo ProveToRV EAT: tagged COSE_Sign1 with ES256 and the claims
 * wolfFDO_EatEncodeClaims produces. */
static int test_prove_to_rv_payload(void)
{
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;

    CHECK(to1ProveToRv32[0] == 0xD2u);
    CHECK(wolfFDO_Sign1Payload(to1ProveToRv32, sizeof(to1ProveToRv32),
                               &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(payloadLen == 40u && payload[0] == 0xA2u && payload[1] == 0x0Au);
    return 0;
}

static int test_rv_redirect_to1d(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_TO1D blob;
    uint64_t v = 0u;
    size_t count = 0u;
    const uint8_t* to1d = NULL;
    size_t to1dLen = 0u;

    CHECK(wc_CBOR_DecoderInit(&ctx, to1RvRedirect33, sizeof(to1RvRedirect33)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 1u);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 0u);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 1u);
    CHECK(wc_CBOR_SkipItem(&ctx, &to1d, &to1dLen) == WOLFCOSE_SUCCESS);
    CHECK(ctx.idx == ctx.bufSz);
    CHECK(to1d[0] == 0xD2u && to1dLen == 131u);

    CHECK(wolfFDO_To1dDecode(to1d, to1dLen, &blob) == WOLFFDO_SUCCESS);
    CHECK(blob.count == 1u);
    CHECK(blob.addr[0].ip == NULL);
    CHECK(blob.addr[0].dnsLen == 9u && memcmp(blob.addr[0].dns, "127.0.0.1", 9u) == 0);
    CHECK(blob.addr[0].port == 9998u && blob.addr[0].protocol == WOLFFDO_PROT_HTTP);
    CHECK(blob.to0dHash.type == WOLFFDO_HASH_SHA256 && blob.to0dHash.len == 32u);
    CHECK(blob.haveDelegate == 0);
    return 0;
}

/* The to1d signature verifies with the Owner key and the TO0.OwnerSign
 * domain tag, and fails without the tag. */
static int test_to1d_signature(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_KEY key;
    WOLFCOSE_HDR hdr;
    ecc_key ecc;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t scratch[512];
    size_t aadLen = 0u;
    word32 idx = 0u;
    const uint8_t* to1d = NULL;
    size_t to1dLen = 0u;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    int ret;

    CHECK(wc_CBOR_DecoderInit(&ctx, to1RvRedirect33, sizeof(to1RvRedirect33)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 1u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_SkipItem(&ctx, &to1d, &to1dLen) == WOLFCOSE_SUCCESS);

    CHECK(wc_ecc_init(&ecc) == 0);
    CHECK(wc_EccPublicKeyDecode(ownerSpki, &idx, &ecc, sizeof(ownerSpki)) == 0);
    CHECK(wc_CoseKey_Init(&key) == WOLFCOSE_SUCCESS);
    CHECK(wc_CoseKey_SetEcc(&key, WOLFCOSE_CRV_P256, &ecc) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_OWNER_SIGN, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);

    ret = wc_CoseSign1_Verify(&key, to1d, to1dLen, NULL, 0u, aad, aadLen,
                              scratch, sizeof(scratch), &hdr, &payload,
                              &payloadLen);
    CHECK(ret == WOLFCOSE_SUCCESS);
    CHECK(hdr.alg == WOLFFDO_SG_ES256 && payloadLen == 56u);

    ret = wc_CoseSign1_Verify(&key, to1d, to1dLen, NULL, 0u, NULL, 0u,
                              scratch, sizeof(scratch), &hdr, &payload,
                              &payloadLen);
    CHECK(ret != WOLFCOSE_SUCCESS);

    wc_CoseKey_Free(&key);
    wc_ecc_free(&ecc);
    return 0;
}

int test_to1(void)
{
    int failures = 0;

    printf("--- Transfer Ownership 1 ---\n");
    RUN(test_domain_aad);
    RUN(test_hello_rv_ack_shape);
    RUN(test_prove_to_rv_payload);
    RUN(test_rv_redirect_to1d);
    RUN(test_to1d_signature);
    return failures;
}
