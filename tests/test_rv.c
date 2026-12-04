/* test_rv.c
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
#include "di_vectors.h"

/* RendezvousInfo from the go-fdo OVHeader: [[RVDelaysec 0]] then
 * [[RVProtocol http], [RVIPAddress ::ffff:127.0.0.1], [RVDevPort 9998]] */
static int test_rv_gofdo(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_OVHEADER hdr;
    WOLFFDO_RV_TARGET t;
    char host[WOLFFDO_RV_HOST_SZ];
    size_t idx = 0u;

    CHECK(wc_CBOR_DecoderInit(&ctx, diOvHeader, sizeof(diOvHeader)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_OvHeaderDecode(&ctx, &hdr) == WOLFFDO_SUCCESS);
    /* the delay-only directive with a zero delay is not a target */
    CHECK(wolfFDO_RvInfoNext(hdr.rvInfo, hdr.rvInfoLen, &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(idx == 2u);
    CHECK(t.dns == NULL && t.ip != NULL && t.ipLen == 16u);
    CHECK(t.port == 9998u && t.protocol == WOLFFDO_RVPROT_HTTP && !t.bypass);
    CHECK(wolfFDO_RvTargetIsTls(&t) == 0);
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_SUCCESS);
    CHECK(strcmp(host, "127.0.0.1") == 0);
    CHECK(wolfFDO_RvInfoNext(hdr.rvInfo, hdr.rvInfoLen, &idx, &t) == WOLFFDO_E_NOT_FOUND);
    return 0;
}

/* [[RVOwnerOnly, RVDns "o"], [RVDns "rv.example", RVBypass],
 *  [RVIPAddress 192.0.2.24, RVDelaysec 30], [RVDelaysec 60]] */
static int test_rv_directives(void)
{
    static const uint8_t rvInfo[] = {
        0x84,
        0x82, 0x81, 0x01, 0x82, 0x05, 0x42, 0x61, 0x6f,
        0x82, 0x82, 0x05, 0x4b, 0x6a, 'r', 'v', '.', 'e', 'x', 'a', 'm', 'p',
                                        'l', 'e', 0x81, 0x0e,
        0x82, 0x82, 0x02, 0x45, 0x44, 0xc0, 0x00, 0x02, 0x18, 0x82, 0x0d,
              0x42, 0x18, 0x1e,
        0x81, 0x82, 0x0d, 0x42, 0x18, 0x3c
    };
    WOLFFDO_RV_TARGET t;
    char host[WOLFFDO_RV_HOST_SZ];
    size_t idx = 0u;

    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(idx == 2u && t.dnsLen == 10u && t.bypass == 1);
    CHECK(t.port == 443u && wolfFDO_RvTargetIsTls(&t));
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_SUCCESS);
    CHECK(strcmp(host, "rv.example") == 0);
    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(idx == 3u && t.ipLen == 4u && t.delaySec == 30u && t.port == 443u);
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_SUCCESS);
    CHECK(strcmp(host, "192.0.2.24") == 0);
    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(idx == 4u && t.dns == NULL && t.ip == NULL && t.delaySec == 60u);
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_E_NOT_FOUND);
    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_E_NOT_FOUND);
    return 0;
}

static int test_rv_ipv6(void)
{
    static const uint8_t rvInfo[] = {
        0x81, 0x81, 0x82, 0x02, 0x51, 0x50,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
    };
    WOLFFDO_RV_TARGET t;
    char host[WOLFFDO_RV_HOST_SZ];
    size_t idx = 0u;

    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(t.ipLen == 16u && t.dns == NULL);
    CHECK(wolfFDO_RvTargetHost(&t, host, 39u) == WOLFFDO_E_BUFFER_SMALL);
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_SUCCESS);
    CHECK(strcmp(host, "2001:0db8:0000:0000:0000:0000:0000:0001") == 0);
    return 0;
}

/* [[ [RVDns, "rv"], [RVProtocol, https], [RVSvCertHash, Hash] ]] */
static int test_rv_cert_hash(void)
{
    static const uint8_t rvInfo[] = {
        0x81, 0x83,
        0x82, 0x05, 0x43, 0x62, 'r', 'v',
        0x82, 0x0c, 0x41, 0x02,
        0x82, 0x06, 0x58, 0x24, 0x82, 0x2f, 0x58, 0x20,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f
    };
    WOLFFDO_RV_TARGET t;
    size_t idx = 0u;

    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(t.dnsLen == 2u && wolfFDO_RvTargetIsTls(&t) && t.port == 443u);
    CHECK(t.haveSvCertHash && t.svCertHash.type == WOLFFDO_HASH_SHA256);
    CHECK(t.svCertHash.len == 32u && t.svCertHash.val[31] == 0x1fu);
    return 0;
}

/* [[RVIPAddress <5 bytes>], [RVDns "a", RVProtocol coap-udp],
 *  [RVDns "ok", RVIPAddress 10.0.0.1]]: the first does not decode, the
 * second names a protocol the device does not speak, the third carries
 * both a name and an address */
static int test_rv_skipped(void)
{
    static const uint8_t rvInfo[] = {
        0x83,
        0x81, 0x82, 0x02, 0x46, 0x45, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x82, 0x82, 0x05, 0x42, 0x61, 'a', 0x82, 0x0c, 0x41, 0x06,
        0x82, 0x82, 0x05, 0x43, 0x62, 'o', 'k',
              0x82, 0x02, 0x45, 0x44, 0x0a, 0x00, 0x00, 0x01
    };
    WOLFFDO_RV_TARGET t;
    char host[WOLFFDO_RV_HOST_SZ];
    size_t idx = 0u;

    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_SUCCESS);
    CHECK(idx == 3u && t.dnsLen == 2u && t.ipLen == 4u);
    CHECK(wolfFDO_RvTargetHost(&t, host, sizeof(host)) == WOLFFDO_SUCCESS);
    CHECK(strcmp(host, "ok") == 0);
    CHECK(wolfFDO_RvInfoNext(rvInfo, sizeof(rvInfo), &idx, &t) == WOLFFDO_E_NOT_FOUND);
    return 0;
}

int test_rv(void)
{
    int failures = 0;

    printf("--- RendezvousInfo ---\n");
    RUN(test_rv_gofdo);
    RUN(test_rv_directives);
    RUN(test_rv_ipv6);
    RUN(test_rv_cert_hash);
    RUN(test_rv_skipped);
    return failures;
}
