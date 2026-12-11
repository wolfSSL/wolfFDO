/* test_suite.h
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

#ifndef WOLFFDO_TEST_SUITE_H
#define WOLFFDO_TEST_SUITE_H

#include <stdio.h>
#include <string.h>
#include <wolffdo/wolffdo.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

/* a substring of a test name given on the command line runs that test
 * alone */
extern const char* testOnly;

#define RUN(fn) do { \
    if ((testOnly == NULL) || (strstr(#fn, testOnly) != NULL)) { \
        int r = fn(); \
        printf("  %-40s %s\n", #fn, (r == 0) ? "ok" : "FAILED"); \
        failures += r; \
    } \
} while (0)

int test_cbor(void);
int test_types(void);
int test_crypto(void);
int test_cred(void);
int test_eat(void);
int test_kex(void);
int test_di(void);
int test_to1(void);
int test_to2(void);
int test_rv(void);
int test_rsa(void);
int test_flow(void);
int test_net_tls(void);
int test_port(void);
int test_bmo(void);

#endif /* WOLFFDO_TEST_SUITE_H */
