/* test_kex.c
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

/* Device and Owner sides both run the module; the Owner's ShSe is
 * Shx || DeviceRandom || OwnerRandom as well, so the Owner side has to
 * place the peer random before its own. */
static int exchange(int suite, size_t coord, size_t randLen)
{
    WC_RNG rng;
    WOLFFDO_KEX_ECDH dev;
    WOLFFDO_KEX_ECDH own;
    uint8_t xA[WOLFFDO_KEX_MAX_PARAM_SZ];
    uint8_t xB[WOLFFDO_KEX_MAX_PARAM_SZ];
    uint8_t shDev[WOLFFDO_KEX_MAX_SHSE_SZ];
    uint8_t shOwn[WOLFFDO_KEX_MAX_SHSE_SZ];
    size_t xALen = 0u;
    size_t xBLen = 0u;
    size_t shDevLen = 0u;
    size_t shOwnLen = 0u;

    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfFDO_KexEcdhInit(&dev, suite, &rng) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexEcdhInit(&own, suite, &rng) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexEcdhGetParam(&dev, xA, sizeof(xA), &xALen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexEcdhGetParam(&own, xB, sizeof(xB), &xBLen) == WOLFFDO_SUCCESS);
    CHECK(xALen == 6u + 2u * coord + randLen);
    CHECK(xA[0] == 0u && xA[1] == coord);
    CHECK(xA[4u + 2u * coord] == 0u && xA[5u + 2u * coord] == randLen);

    CHECK(wolfFDO_KexEcdhDerive(&dev, WOLFFDO_KEX20_ORDER, xB, xBLen, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexEcdhDerive(&own, WOLFFDO_KEX20_OWNER_ORDER, xA, xALen, shOwn, sizeof(shOwn), &shOwnLen) == WOLFFDO_SUCCESS);
    CHECK(shDevLen == coord + 2u * randLen && shOwnLen == shDevLen);
    CHECK(memcmp(shDev, shOwn, shDevLen) == 0);
#ifdef WOLFFDO_KEX20_DEVICE_RAND_FIRST
    /* both sides agree on ShSe = Shx || DeviceRandom || OwnerRandom */
    CHECK(memcmp(shDev + coord, dev.rand, randLen) == 0);
    CHECK(memcmp(shDev + coord + randLen, own.rand, randLen) == 0);
#else
    /* both sides agree on ShSe = Shx || OwnerRandom || DeviceRandom */
    CHECK(memcmp(shDev + coord, own.rand, randLen) == 0);
    CHECK(memcmp(shDev + coord + randLen, dev.rand, randLen) == 0);
#endif

    /* truncated or wrong-size parameters are rejected */
    CHECK(wolfFDO_KexEcdhDerive(&dev, WOLFFDO_KEX20_ORDER, xB, xBLen - 1u, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_E_PROTOCOL);
    xB[1] = (uint8_t)(coord - 1u);
    CHECK(wolfFDO_KexEcdhDerive(&dev, WOLFFDO_KEX20_ORDER, xB, xBLen, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_E_PROTOCOL);

    wolfFDO_KexEcdhFree(&dev);
    wolfFDO_KexEcdhFree(&own);
    CHECK(dev.keyInit == 0);
    wc_FreeRng(&rng);
    return 0;
}

static int test_ecdh256(void)
{
    return exchange(WOLFFDO_KEX_ECDH256, 32u, 16u);
}

static int test_ecdh384(void)
{
    return exchange(WOLFFDO_KEX_ECDH384, 48u, 48u);
}

static int test_bad_suite(void)
{
    WC_RNG rng;
    WOLFFDO_KEX_ECDH kex;

    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfFDO_KexEcdhInit(&kex, 521, &rng) == WOLFFDO_E_UNSUPPORTED);
    wc_FreeRng(&rng);
    return 0;
}

#ifndef NO_DH
/* both sides derive the same modulus-length secret */
static int dh_exchange(int suite, size_t pSz)
{
    WC_RNG rng;
    WOLFFDO_KEX_DH dev;
    WOLFFDO_KEX_DH own;
    uint8_t xA[WOLFFDO_DH_MAX_SZ];
    uint8_t xB[WOLFFDO_DH_MAX_SZ];
    uint8_t shDev[WOLFFDO_DH_MAX_SZ];
    uint8_t shOwn[WOLFFDO_DH_MAX_SZ];
    size_t xALen = 0u;
    size_t xBLen = 0u;
    size_t shDevLen = 0u;
    size_t shOwnLen = 0u;

    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfFDO_KexDhInit(&dev, suite, &rng, xA, sizeof(xA), &xALen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexDhInit(&own, suite, &rng, xB, sizeof(xB), &xBLen) == WOLFFDO_SUCCESS);
    CHECK(xALen <= pSz && xALen >= pSz - 2u && xA[0] != 0u);
    CHECK(wolfFDO_KexDhDerive(&dev, xB, xBLen, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_KexDhDerive(&own, xA, xALen, shOwn, sizeof(shOwn), &shOwnLen) == WOLFFDO_SUCCESS);
    CHECK(shDevLen == pSz && shOwnLen == pSz);
    CHECK(memcmp(shDev, shOwn, pSz) == 0);
    /* a peer value outside the group is refused */
    xB[0] = 0u;
    xBLen = 1u;
    CHECK(wolfFDO_KexDhDerive(&dev, xB, xBLen, shDev, sizeof(shDev), &shDevLen) != WOLFFDO_SUCCESS);
    xB[0] = 1u;
    CHECK(wolfFDO_KexDhDerive(&dev, xB, xBLen, shDev, sizeof(shDev), &shDevLen) != WOLFFDO_SUCCESS);
    /* and so is p-1, the only element of order 2 */
    {
        word32 pLen = (word32)sizeof(xB);
        word32 qLen = (word32)sizeof(shOwn);
        word32 gLen = (word32)sizeof(shDev);
        CHECK(wc_DhExportParamsRaw(&dev.key, xB, &pLen, shOwn, &qLen, shDev,
                                   &gLen) == 0);
        CHECK(pLen == pSz && (xB[pSz - 1u] & 1u) == 1u);
        xB[pSz - 1u] &= 0xFEu;
        CHECK(wolfFDO_KexDhDerive(&dev, xB, pSz, shDev, sizeof(shDev), &shDevLen) != WOLFFDO_SUCCESS);
    }
    wolfFDO_KexDhFree(&dev);
    wolfFDO_KexDhFree(&own);
    wc_FreeRng(&rng);
    return 0;
}

static int test_dhkex14(void)
{
    return dh_exchange(WOLFFDO_KEX_DHKEXID14, 256u);
}

static int test_dhkex15(void)
{
    return dh_exchange(WOLFFDO_KEX_DHKEXID15, 384u);
}
#endif

#ifdef WOLFFDO_HAVE_MLKEM
/* the Owner encapsulates against the Device parameter; both derive ShSe */
static int mlkem_exchange(int suite)
{
    WC_RNG rng;
    WOLFFDO_KEX_MLKEM dev;
    WOLFFDO_KEX_ECDH ownEcdh;
    MlKemKey ownEk;
    uint8_t xA[WOLFFDO_KEX_MAX_PARAM_SZ];
    uint8_t xB[WOLFFDO_KEX_MAX_PARAM_SZ];
    uint8_t shDev[WOLFFDO_KEX_MAX_SHSE_SZ];
    uint8_t shOwn[WOLFFDO_KEX_MAX_SHSE_SZ];
    size_t xALen = 0u;
    size_t xBLen = 0u;
    size_t shDevLen = 0u;
    size_t shOwnLen = 0u;
    size_t off = 0u;
    int hybrid = (suite == WOLFFDO_KEX_ECDH256_MLKEM768);

    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wolfFDO_KexMlKemInit(&dev, suite, &rng, xA, sizeof(xA), &xALen) == WOLFFDO_SUCCESS);
    CHECK(xALen == (hybrid ? WOLFFDO_ECDH256_PARAM_SZ : 0u) + WOLFFDO_MLKEM768_EK_SZ);
    if (hybrid) {
        CHECK(wolfFDO_KexEcdhInit(&ownEcdh, WOLFFDO_KEX_ECDH256, &rng) == WOLFFDO_SUCCESS);
        CHECK(wolfFDO_KexEcdhGetParam(&ownEcdh, xB, sizeof(xB), &xBLen) == WOLFFDO_SUCCESS);
        CHECK(wolfFDO_KexEcdhDerive(&ownEcdh, WOLFFDO_KEX20_OWNER_ORDER, xA, WOLFFDO_ECDH256_PARAM_SZ, shOwn, sizeof(shOwn), &shOwnLen) == WOLFFDO_SUCCESS);
        off = WOLFFDO_ECDH256_PARAM_SZ;
        wolfFDO_KexEcdhFree(&ownEcdh);
    }
    CHECK(wc_MlKemKey_Init(&ownEk, WC_ML_KEM_768, NULL, INVALID_DEVID) == 0);
    CHECK(wc_MlKemKey_DecodePublicKey(&ownEk, xA + off, WOLFFDO_MLKEM768_EK_SZ) == 0);
    CHECK(wc_MlKemKey_Encapsulate(&ownEk, xB + xBLen, shOwn + shOwnLen, &rng) == 0);
    xBLen += WOLFFDO_MLKEM768_CT_SZ;
    shOwnLen += WOLFFDO_MLKEM_SS_SZ;
    wc_MlKemKey_Free(&ownEk);

    CHECK(wolfFDO_KexMlKemDerive(&dev, xB, xBLen, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_SUCCESS);
    CHECK(shDevLen == shOwnLen && memcmp(shDev, shOwn, shDevLen) == 0);
    /* a ciphertext of the wrong length is refused */
    CHECK(wolfFDO_KexMlKemDerive(&dev, xB, xBLen - 1u, shDev, sizeof(shDev), &shDevLen) == WOLFFDO_E_PROTOCOL);
    wolfFDO_KexMlKemFree(&dev);
    wc_FreeRng(&rng);
    return 0;
}

static int test_mlkem768(void)
{
    return mlkem_exchange(WOLFFDO_KEX_MLKEM768);
}

static int test_ecdh256_mlkem768(void)
{
    return mlkem_exchange(WOLFFDO_KEX_ECDH256_MLKEM768);
}
#endif

int test_kex(void)
{
    int failures = 0;

    printf("--- Key exchange ---\n");
    RUN(test_ecdh256);
    RUN(test_ecdh384);
    RUN(test_bad_suite);
#ifndef NO_DH
    RUN(test_dhkex14);
    RUN(test_dhkex15);
#endif
#ifdef WOLFFDO_HAVE_MLKEM
    RUN(test_mlkem768);
    RUN(test_ecdh256_mlkem768);
#endif
    return failures;
}
