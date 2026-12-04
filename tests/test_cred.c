/* test_cred.c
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

/* In-memory two-slot backend with a fault switch for torn writes. */
typedef struct {
    uint8_t slot[2][WOLFFDO_CRED_MAX_SZ];
    size_t  len[2];
    int     truncateNext;
} MEM_STORE;

static int mem_read(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    size_t n = (m->len[slot] < sz) ? m->len[slot] : sz;
    memcpy(buf, m->slot[slot], n);
    *len = n;
    return 0;
}

static int mem_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    if (m->truncateNext) {
        len = len / 2u;
        m->truncateNext = 0;
    }
    memcpy(m->slot[slot], buf, len);
    m->len[slot] = len;
    return 0;
}

static int mem_erase(void* ctx, int slot)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    memset(m->slot[slot], 0xFF, sizeof(m->slot[slot]));
    m->len[slot] = sizeof(m->slot[slot]);
    return 0;
}

static const WOLFFDO_CRED_CB memCb = { mem_read, mem_write, mem_erase };

static void fill_cred(WOLFFDO_CRED* c, uint8_t seed)
{
    size_t i;
    static const uint8_t rv[] = { 0x81, 0x81, 0x82, 0x0C, 0x41, 0x01 };

    memset(c, 0, sizeof(*c));
    c->active = 1;
    c->protVer = WOLFFDO_PROTVER;
    c->hmacType = WOLFFDO_HMAC_SHA256;
    c->deviceInfoLen = 7u;
    memcpy(c->deviceInfo, "wolfFDO", 7u);
    for (i = 0u; i < WOLFFDO_GUID_SZ; i++) {
        c->guid[i] = (uint8_t)(seed + i);
    }
    memcpy(c->rvInfo, rv, sizeof(rv));
    c->rvInfoLen = sizeof(rv);
    c->pubKeyHash.type = WOLFFDO_HASH_SHA256;
    c->pubKeyHash.len = 32u;
    memset(c->pubKeyHash.val, seed, 32u);
    c->hmacRefLen = 16u;
    memset(c->hmacRef, (int)(seed ^ 0xFFu), 16u);
}

static int test_crc32(void)
{
    /* CRC-32 of "123456789" */
    CHECK(wolfFDO_Crc32(0u, (const uint8_t*)"123456789", 9u) == 0xCBF43926u);
    return 0;
}

static int test_cred_roundtrip(void)
{
    WOLFFDO_CRED c;
    WOLFFDO_CRED d;
    uint8_t img[WOLFFDO_CRED_MAX_SZ];
    size_t len = 0u;

    fill_cred(&c, 0x10u);
    c.gen = 5u;
    CHECK(wolfFDO_CredSerialize(&c, img, sizeof(img), &len) == WOLFFDO_SUCCESS);
    CHECK(memcmp(img, "WFDO", 4u) == 0 && img[4] == 2u && img[8] == 5u);
    CHECK(wolfFDO_CredParse(img, len, &d) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 5u && d.active == 1 && d.protVer == WOLFFDO_PROTVER);
    CHECK(d.hmacType == WOLFFDO_HMAC_SHA256);
    CHECK(d.deviceInfoLen == 7u && memcmp(d.deviceInfo, "wolfFDO", 7u) == 0);
    CHECK(memcmp(d.guid, c.guid, WOLFFDO_GUID_SZ) == 0);
    CHECK(d.rvInfoLen == c.rvInfoLen && memcmp(d.rvInfo, c.rvInfo, c.rvInfoLen) == 0);
    CHECK(d.pubKeyHash.type == WOLFFDO_HASH_SHA256 && memcmp(d.pubKeyHash.val, c.pubKeyHash.val, 32u) == 0);
    CHECK(d.hmacRefLen == 16u && memcmp(d.hmacRef, c.hmacRef, 16u) == 0);

    /* an image of the previous format does not load */
    img[4] = 1u;
    CHECK(wolfFDO_CredParse(img, len, &d) == WOLFFDO_E_CBOR);
    img[4] = 2u;
    /* any flipped bit fails the CRC */
    img[len - 1u] ^= 0x01u;
    CHECK(wolfFDO_CredParse(img, len, &d) == WOLFFDO_E_CBOR);
    img[len - 1u] ^= 0x01u;
    img[6] ^= 0x01u;
    CHECK(wolfFDO_CredParse(img, len, &d) == WOLFFDO_E_CBOR);
    img[6] ^= 0x01u;
    CHECK(wolfFDO_CredParse(img, len - 1u, &d) == WOLFFDO_E_CBOR);
    CHECK(wolfFDO_CredParse(img, len, &d) == WOLFFDO_SUCCESS);
    return 0;
}

static int test_cred_slots(void)
{
    MEM_STORE m;
    WOLFFDO_CRED c;
    WOLFFDO_CRED d;
    uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];

    memset(&m, 0, sizeof(m));
    CHECK(wolfFDO_CredErase(&memCb, &m) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_E_NOT_FOUND);

    fill_cred(&c, 0x20u);
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(c.gen == 1u);
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 1u && d.guid[0] == 0x20u);

    /* second store lands in the other slot with gen 2 */
    c.guid[0] = 0x21u;
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(c.gen == 2u);
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 2u && d.guid[0] == 0x21u);

    /* a torn write of gen 3 is detected and gen 2 stays current */
    c.guid[0] = 0x22u;
    m.truncateNext = 1;
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_E_STORAGE);
    CHECK(c.gen == 2u);
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 2u && d.guid[0] == 0x21u);

    /* the retry overwrites the torn slot */
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(c.gen == 3u);
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 3u && d.guid[0] == 0x22u);

    /* corrupting the newest slot falls back to the previous generation */
    m.slot[0][20] ^= 0x55u;
    m.slot[1][20] ^= 0x55u;
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_E_NOT_FOUND);
    m.slot[1][20] ^= 0x55u;
    m.slot[0][20] ^= 0x55u;
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 3u);
    return 0;
}

/* a newest slot whose header checks but whose body does not decode is
 * passed over for the other one */
static int test_cred_bad_body(void)
{
    MEM_STORE m;
    WOLFFDO_CRED c;
    WOLFFDO_CRED d;
    uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];
    uint8_t* img;
    size_t len;
    uint32_t crc;

    memset(&m, 0, sizeof(m));
    fill_cred(&c, 0x40u);
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    c.guid[0] = 0x41u;
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(c.gen == 2u && m.len[1] > 0u);
    /* one item fewer in the body, with the CRC made to match */
    img = m.slot[1];
    len = m.len[1];
    CHECK(img[WOLFFDO_CRED_HDR_SZ] == 0x88u);
    img[WOLFFDO_CRED_HDR_SZ] = 0x87u;
    crc = wolfFDO_Crc32(0u, img + 4, 7u);
    crc = wolfFDO_Crc32(crc, img + WOLFFDO_CRED_HDR_SZ, len - WOLFFDO_CRED_HDR_SZ);
    img[11] = (uint8_t)(crc >> 24);
    img[12] = (uint8_t)(crc >> 16);
    img[13] = (uint8_t)(crc >> 8);
    img[14] = (uint8_t)crc;
    CHECK(wolfFDO_CredLoad(&memCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 1u && d.guid[0] == 0x40u);
    return 0;
}

/* a scratch buffer that holds the image but not the read-back copy fails
 * before anything is written */
static int fail_read(void* ctx, int slot, uint8_t* buf, size_t sz,
                     size_t* len)
{
    MEM_STORE* m = (MEM_STORE*)ctx;
    if (slot == 1) {
        return -1;
    }
    return mem_read(m, slot, buf, sz, len);
}

static const WOLFFDO_CRED_CB failCb = { fail_read, mem_write, mem_erase };

/* A slot that cannot be read is a storage error, not an empty device; a
 * valid image in the other slot still loads. */
static int test_cred_read_error(void)
{
    MEM_STORE m;
    WOLFFDO_CRED c;
    WOLFFDO_CRED d;
    uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];

    memset(&m, 0, sizeof(m));
    CHECK(wolfFDO_CredLoad(&failCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_E_STORAGE);
    fill_cred(&c, 0x30u);
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CredLoad(&failCb, &m, &d, scratch, sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 1u);
    return 0;
}

static int test_cred_store_scratch(void)
{
    MEM_STORE m;
    WOLFFDO_CRED c;
    uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];
    size_t len = 0u;

    memset(&m, 0, sizeof(m));
    fill_cred(&c, 0x30u);
    CHECK(wolfFDO_CredSerialize(&c, scratch, sizeof(scratch), &len) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, len + 8u) == WOLFFDO_E_BUFFER_SMALL);
    CHECK(c.gen == 0u && m.len[0] == 0u && m.len[1] == 0u);
    CHECK(wolfFDO_CredStore(&memCb, &m, &c, scratch, 2u * len) == WOLFFDO_SUCCESS);
    CHECK(c.gen == 1u && m.len[0] == len);
    return 0;
}

int test_cred(void)
{
    int failures = 0;

    printf("--- Device credential ---\n");
    RUN(test_crc32);
    RUN(test_cred_roundtrip);
    RUN(test_cred_slots);
    RUN(test_cred_bad_body);
    RUN(test_cred_read_error);
    RUN(test_cred_store_scratch);
    return failures;
}
