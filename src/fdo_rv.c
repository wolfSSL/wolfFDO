/* fdo_rv.c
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

/* RendezvousInfo interpretation for the Device, section 3.8: each
 * directive is one way to reach a Rendezvous Server. Variables the Device
 * does not implement (Wi-Fi, medium, the client certificate hash, the
 * Owner port) are ignored as the specification allows; a directive that
 * cannot be decoded or names a protocol the transport does not speak is
 * skipped rather than ending the list. */

#include <string.h>
#include "fdo_internal.h"

static int decode_uint_item(const uint8_t* val, size_t valLen, uint64_t* out)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, val, valLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, out));
    }
    return ret;
}

static int decode_str_item(const uint8_t* val, size_t valLen, int text,
                           const uint8_t** s, size_t* sLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, val, valLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(text ? wc_CBOR_DecodeTstr(&ctx, s, sLen)
                                   : wc_CBOR_DecodeBstr(&ctx, s, sLen));
    }
    return ret;
}

static int decode_hash_item(const uint8_t* val, size_t valLen,
                            WOLFFDO_HASH* out)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, val, valLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashDecode(&ctx, out);
    }
    return ret;
}

static int apply_instr(const WOLFFDO_RVINSTR* in, WOLFFDO_RV_TARGET* t,
                       int* skip)
{
    int ret = WOLFFDO_SUCCESS;
    uint64_t v = 0u;

    switch (in->var) {
        case WOLFFDO_RV_OWNERONLY:
        case WOLFFDO_RV_USERINPUT:
            *skip = 1;
            break;
        case WOLFFDO_RV_IPADDRESS:
            ret = decode_str_item(in->val, in->valLen, 0, &t->ip, &t->ipLen);
            if ((ret == WOLFFDO_SUCCESS) && (t->ipLen != 4u) &&
                (t->ipLen != 16u)) {
                ret = WOLFFDO_E_CBOR;
            }
            break;
        case WOLFFDO_RV_DNS:
            ret = decode_str_item(in->val, in->valLen, 1,
                                  (const uint8_t**)&t->dns, &t->dnsLen);
            break;
        case WOLFFDO_RV_DEVPORT:
            ret = decode_uint_item(in->val, in->valLen, &v);
            if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFu)) {
                ret = WOLFFDO_E_CBOR;
            }
            t->port = (uint16_t)v;
            break;
        case WOLFFDO_RV_PROTOCOL:
            ret = decode_uint_item(in->val, in->valLen, &v);
            if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFu)) {
                ret = WOLFFDO_E_CBOR;
            }
            t->protocol = (uint8_t)v;
            break;
        case WOLFFDO_RV_DELAYSEC:
            ret = decode_uint_item(in->val, in->valLen, &v);
            if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFFFFFu)) {
                ret = WOLFFDO_E_CBOR;
            }
            t->delaySec = (uint32_t)v;
            break;
        case WOLFFDO_RV_BYPASS:
            t->bypass = 1;
            break;
        case WOLFFDO_RV_SVCERTHASH:
            ret = decode_hash_item(in->val, in->valLen, &t->svCertHash);
            t->haveSvCertHash = (ret == WOLFFDO_SUCCESS);
            break;
        default:
            /* RVDevOnly, Wi-Fi, medium, client certificate hash, owner port */
            break;
    }
    return ret;
}

int wolfFDO_RvInfoNext(const uint8_t* rvInfo, size_t rvInfoLen, size_t* idx,
                       WOLFFDO_RV_TARGET* t)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_RVINFO rv;
    size_t d;
    size_t i;
    int skip;
    int found = 0;

    if ((rvInfo != NULL) && (idx != NULL) && (t != NULL)) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, rvInfo, rvInfoLen));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_RvInfoDecode(&ctx, &rv);
        }
        for (d = *idx; (ret == WOLFFDO_SUCCESS) && !found && (d < rv.count);
             d++) {
            memset(t, 0, sizeof(*t));
            t->protocol = WOLFFDO_RVPROT_TLS;
            skip = 0;
            for (i = 0u; !skip && (i < rv.dir[d].count); i++) {
                /* a directive that does not decode is left out */
                if (apply_instr(&rv.dir[d].instr[i], t, &skip) !=
                        WOLFFDO_SUCCESS) {
                    skip = 1;
                }
            }
            /* only HTTP and HTTPS are spoken */
            if ((t->protocol != WOLFFDO_RVPROT_REST) &&
                (t->protocol != WOLFFDO_RVPROT_HTTP) &&
                (t->protocol != WOLFFDO_RVPROT_HTTPS) &&
                (t->protocol != WOLFFDO_RVPROT_TLS)) {
                skip = 1;
            }
            if (!skip &&
                ((t->dns != NULL) || (t->ip != NULL) || (t->delaySec > 0u))) {
                found = 1;
                *idx = d + 1u;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (!found) {
                *idx = rv.count;
                ret = WOLFFDO_E_NOT_FOUND;
            }
            else if (t->port == 0u) {
                t->port = ((t->protocol == WOLFFDO_RVPROT_HTTPS) ||
                           (t->protocol == WOLFFDO_RVPROT_TLS)) ? 443u : 80u;
            }
        }
    }
    return ret;
}

int wolfFDO_RvTargetIsTls(const WOLFFDO_RV_TARGET* t)
{
    return (t != NULL) && ((t->protocol == WOLFFDO_RVPROT_HTTPS) ||
                           (t->protocol == WOLFFDO_RVPROT_TLS));
}

static char hex_digit(unsigned v)
{
    return (char)((v < 10u) ? ('0' + v) : ('a' + v - 10u));
}

static int format_host(const char* dns, size_t dnsLen, const uint8_t* ip,
                       size_t ipLen, char* host, size_t hostSz)
{
    int ret;
    size_t n = 0u;
    size_t i;
    unsigned v;

    if (dns != NULL) {
        ret = (dnsLen < hostSz) ? WOLFFDO_SUCCESS : WOLFFDO_E_BUFFER_SMALL;
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(host, dns, dnsLen);
            host[dnsLen] = '\0';
        }
    }
    else if (ip != NULL) {
        const uint8_t* p = ip;
        /* an IPv4-mapped IPv6 address is written as IPv4 */
        if ((ipLen == 16u) && (memcmp(ip, "\0\0\0\0\0\0\0\0\0\0\xff\xff",
                                      12u) == 0)) {
            p += 12;
        }
        if ((ipLen == 4u) || (p != ip)) {
            ret = (hostSz >= 16u) ? WOLFFDO_SUCCESS : WOLFFDO_E_BUFFER_SMALL;
            for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < 4u); i++) {
                v = p[i];
                if (v >= 100u) {
                    host[n++] = (char)('0' + (v / 100u));
                }
                if (v >= 10u) {
                    host[n++] = (char)('0' + ((v / 10u) % 10u));
                }
                host[n++] = (char)('0' + (v % 10u));
                host[n++] = (i < 3u) ? '.' : '\0';
            }
        }
        else if (ipLen == 16u) {
            /* full IPv6 form, eight groups of four hex digits */
            ret = (hostSz >= 40u) ? WOLFFDO_SUCCESS : WOLFFDO_E_BUFFER_SMALL;
            for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < 16u); i += 2u) {
                host[n++] = hex_digit(p[i] >> 4);
                host[n++] = hex_digit(p[i] & 0x0Fu);
                host[n++] = hex_digit(p[i + 1u] >> 4);
                host[n++] = hex_digit(p[i + 1u] & 0x0Fu);
                host[n++] = (i < 14u) ? ':' : '\0';
            }
        }
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    else {
        ret = WOLFFDO_E_NOT_FOUND;
    }
    return ret;
}

int wolfFDO_RvTargetHost(const WOLFFDO_RV_TARGET* t, char* host, size_t hostSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((t != NULL) && (host != NULL) && (hostSz > 0u)) {
        ret = format_host(t->dns, t->dnsLen, t->ip, t->ipLen, host, hostSz);
    }
    return ret;
}

int wolfFDO_RvTo2AddrHost(const WOLFFDO_RVTO2ADDR* a, char* host,
                          size_t hostSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((a != NULL) && (host != NULL) && (hostSz > 0u)) {
        ret = format_host((const char*)a->dns, a->dnsLen, a->ip, a->ipLen,
                          host, hostSz);
    }
    return ret;
}
