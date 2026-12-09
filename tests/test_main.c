/* test_main.c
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

#include <stdlib.h>
#include "test_suite.h"
#include <wolfssl/wolfcrypt/random.h>

const char* testOnly;

#ifdef WC_RNG_SEED_CB
/* FDO_TEST_SEED=<n> makes every key and nonce of a run follow from n, so
 * a failure can be replayed; the DRBG then runs from this xorshift */
static uint64_t seedState;

static int seed_cb(OS_Seed* os, byte* seed, word32 sz)
{
    word32 i;

    (void)os;
    for (i = 0u; i < sz; i++) {
        seedState ^= seedState << 13;
        seedState ^= seedState >> 7;
        seedState ^= seedState << 17;
        seed[i] = (byte)seedState;
    }
    return 0;
}
#endif

int main(int argc, char** argv)
{
    const char* seed = getenv("FDO_TEST_SEED");
    int failures = 0;

    testOnly = (argc > 1) ? argv[1] : NULL;
    if (seed != NULL) {
#ifdef WC_RNG_SEED_CB
        seedState = strtoull(seed, NULL, 0) | 1u;
        (void)wc_SetSeed_Cb(seed_cb);
        printf("RNG seeded from FDO_TEST_SEED=%s\n", seed);
#else
        printf("FDO_TEST_SEED ignored: wolfSSL built without WC_RNG_SEED_CB\n");
#endif
    }
    printf("=== wolfFDO Test Suite ===\n");
    failures += test_cbor();
    failures += test_types();
    failures += test_crypto();
    failures += test_cred();
    failures += test_eat();
    failures += test_kex();
    failures += test_di();
    failures += test_to1();
    failures += test_to2();
    failures += test_rv();
    failures += test_rsa();
    failures += test_flow();
    failures += test_net_tls();
    failures += test_port();
    failures += test_bmo();
    printf("=== Results: %s ===\n", (failures == 0) ? "ALL PASSED" : "FAILURES");
    return (failures == 0) ? 0 : 1;
}
