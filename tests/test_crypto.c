/* test_crypto.c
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
#include "kdf_vectors.h"

/* SHA-256("abc") */
static const uint8_t shaAbc[32] = {
    0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE,
    0x5D, 0xAE, 0x22, 0x23, 0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
    0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD
};

static int test_hash_sha256(void)
{
    WOLFFDO_HASH h;

    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA256, (const uint8_t*)"abc", 3u, &h) == WOLFFDO_SUCCESS);
    CHECK(h.type == WOLFFDO_HASH_SHA256 && h.len == 32u);
    CHECK(memcmp(h.val, shaAbc, 32u) == 0);
#ifndef WOLFFDO_NO_SHA384
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, (const uint8_t*)"abc", 3u, &h) == WOLFFDO_SUCCESS);
    CHECK(h.len == 48u);
#else
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, (const uint8_t*)"abc", 3u, &h) == WOLFFDO_E_UNSUPPORTED);
#endif
    CHECK(wolfFDO_Hash(99, (const uint8_t*)"abc", 3u, &h) == WOLFFDO_E_UNSUPPORTED);
    return 0;
}

/* a rejected type leaves the context unusable instead of defaulting */
static int test_hash_ctx_misuse(void)
{
    WOLFFDO_HASH_CTX ctx;
    WOLFFDO_HASH h;
    static uint8_t big[255u * 32u + 1u];

    memset(&ctx, 0, sizeof(ctx));
    CHECK(wolfFDO_HashInit(&ctx, WOLFFDO_HMAC_SHA256) == WOLFFDO_E_UNSUPPORTED);
    CHECK(ctx.type == 0);
    CHECK(wolfFDO_HashUpdate(&ctx, (const uint8_t*)"abc", 3u) == WOLFFDO_E_CRYPTO);
    CHECK(wolfFDO_HashFinal(&ctx, &h) == WOLFFDO_E_CRYPTO);
    CHECK(wolfFDO_HashInit(&ctx, WOLFFDO_HASH_SHA256) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashUpdate(&ctx, (const uint8_t*)"abc", 3u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashFinal(&ctx, &h) == WOLFFDO_SUCCESS);
    CHECK(memcmp(h.val, shaAbc, 32u) == 0);
    /* the KDF counter is one byte */
    CHECK(wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, hmacKey16, sizeof(hmacKey16), NULL, 0u,
                      big, sizeof(big)) == WOLFFDO_E_LIMIT);
    CHECK(wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, hmacKey16, sizeof(hmacKey16), NULL, 0u,
                      big, sizeof(big) - 1u) == WOLFFDO_SUCCESS);
    return 0;
}

static int test_hmac(void)
{
    WOLFFDO_HASH h;

    CHECK(wolfFDO_Hmac(WOLFFDO_HMAC_SHA256, hmacKey16, sizeof(hmacKey16),
                       (const uint8_t*)"FDO", 3u, &h) == WOLFFDO_SUCCESS);
    CHECK(h.type == WOLFFDO_HMAC_SHA256 && h.len == 32u);
    CHECK(memcmp(h.val, hmacOutFdo, 32u) == 0);
    return 0;
}

static int test_kdf_sha256_sevk(void)
{
    uint8_t out[16];

    CHECK(wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, kdfShSe256, sizeof(kdfShSe256),
                      kdfCr256, sizeof(kdfCr256), out, sizeof(out)) == WOLFFDO_SUCCESS);
    CHECK(memcmp(out, kdfOut256_16, sizeof(out)) == 0);
    return 0;
}

/* SVK (32) plus SEK (16) spans two HMAC-SHA256 blocks */
static int test_kdf_sha256_etm(void)
{
    uint8_t out[48];

    CHECK(wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, kdfShSe256, sizeof(kdfShSe256),
                      kdfCr256, sizeof(kdfCr256), out, sizeof(out)) == WOLFFDO_SUCCESS);
    CHECK(memcmp(out, kdfOut256_48, sizeof(out)) == 0);
    return 0;
}

#ifndef WOLFFDO_NO_SHA384
/* SVK (64) plus SEK (32) spans two HMAC-SHA384 blocks */
static int test_kdf_sha384_etm(void)
{
    uint8_t out[96];

    CHECK(wolfFDO_Kdf(WOLFFDO_HMAC_SHA384, kdfShSe384, sizeof(kdfShSe384),
                      kdfCr384, sizeof(kdfCr384), out, sizeof(out)) == WOLFFDO_SUCCESS);
    CHECK(memcmp(out, kdfOut384_96, sizeof(out)) == 0);
    return 0;
}
#endif

int test_crypto(void)
{
    int failures = 0;

    printf("--- Crypto ---\n");
    RUN(test_hash_sha256);
    RUN(test_hash_ctx_misuse);
    RUN(test_hmac);
    RUN(test_kdf_sha256_sevk);
    RUN(test_kdf_sha256_etm);
#ifndef WOLFFDO_NO_SHA384
    RUN(test_kdf_sha384_etm);
#endif
    return failures;
}
