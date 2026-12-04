/* common.c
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

#define _POSIX_C_SOURCE 200112L
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <wolffdo/port/cred_file.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include "common.h"

#if defined(__aarch64__)
    #define EX_ARCH "aarch64"
#elif defined(__x86_64__)
    #define EX_ARCH "x86_64"
#elif defined(__arm__)
    #define EX_ARCH "arm"
#else
    #define EX_ARCH "unknown"
#endif

const uint8_t exCapFlags[1] = { 0x04 };

static int sink_begin(void* ctx, const char* name, size_t nameLen,
                      uint32_t length)
{
    EX_FILE_SINK* s = (EX_FILE_SINK*)ctx;
    char path[WOLFFDO_MAX_DL_NAME_SZ + 64];
    const char* base = name;
    size_t i;

    (void)length;
    /* the Owner may send a full path; keep only the file name */
    for (i = 0u; i < nameLen; i++) {
        if (name[i] == '/') {
            base = name + i + 1;
        }
    }
    if (base[0] == '\0') {
        base = "download.bin";
    }
    if (snprintf(path, sizeof(path), "%s/%s", s->dir, base) >=
            (int)sizeof(path)) {
        return -1;
    }
    s->fp = fopen(path, "wb");
    printf("fdo.download: %s (%u bytes)\n", path, (unsigned)length);
    return (s->fp != NULL) ? 0 : -1;
}

static int sink_write(void* ctx, const uint8_t* data, size_t len)
{
    EX_FILE_SINK* s = (EX_FILE_SINK*)ctx;
    return (fwrite(data, 1u, len, s->fp) == len) ? 0 : -1;
}

static int sink_end(void* ctx, int ok)
{
    EX_FILE_SINK* s = (EX_FILE_SINK*)ctx;
    if (s->fp != NULL) {
        fclose(s->fp);
        s->fp = NULL;
    }
    printf("fdo.download: %s\n", ok ? "complete, SHA-384 verified"
                                     : "failed");
    return 0;
}

const WOLFFDO_DL_SINK exFileSink = { sink_begin, sink_write, sink_end };

/* The Owner names the file: only a plain name in dir is served, never a
 * path, "." or "..". */
static int source_open(void* ctx, const char* name, size_t nameLen,
                       uint32_t* length)
{
    EX_FILE_SOURCE* s = (EX_FILE_SOURCE*)ctx;
    char path[WOLFFDO_MAX_DL_NAME_SZ + 64];
    long end;
    size_t i;

    if ((nameLen == 0u) || (nameLen >= WOLFFDO_MAX_DL_NAME_SZ) ||
        ((nameLen <= 2u) && (memcmp(name, "..", nameLen) == 0))) {
        return -1;
    }
    for (i = 0u; i < nameLen; i++) {
        if ((name[i] == '/') || (name[i] == '\\') || (name[i] == '\0')) {
            return -1;
        }
    }
    if (snprintf(path, sizeof(path), "%s/%.*s", s->dir, (int)nameLen, name) >=
            (int)sizeof(path)) {
        return -1;
    }
    s->fp = fopen(path, "rb");
    if (s->fp == NULL) {
        printf("fdo.upload: %s refused\n", path);
        return -1;
    }
    if ((fseek(s->fp, 0L, SEEK_END) != 0) || ((end = ftell(s->fp)) < 0) ||
        ((unsigned long)end > 0xFFFFFFFFul) ||
        (fseek(s->fp, 0L, SEEK_SET) != 0)) {
        fclose(s->fp);
        s->fp = NULL;
        return -1;
    }
    *length = (uint32_t)end;
    printf("fdo.upload: %s (%u bytes)\n", path, (unsigned)*length);
    return 0;
}

static int source_read(void* ctx, uint8_t* buf, size_t sz, size_t* got)
{
    EX_FILE_SOURCE* s = (EX_FILE_SOURCE*)ctx;

    *got = fread(buf, 1u, sz, s->fp);
    return ferror(s->fp) ? -1 : 0;
}

static void source_close(void* ctx)
{
    EX_FILE_SOURCE* s = (EX_FILE_SOURCE*)ctx;

    if (s->fp != NULL) {
        fclose(s->fp);
        s->fp = NULL;
    }
}

const WOLFFDO_UL_SOURCE exFileSource = { source_open, source_read,
                                         source_close };

int ex_load_key(ecc_key* key, const char* base)
{
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    uint8_t der[256];
    size_t len;
    word32 idx = 0u;
    FILE* fp;
    int ret = -1;

    if (snprintf(path, sizeof(path), "%s.key", base) < (int)sizeof(path)) {
        fp = fopen(path, "rb");
        if (fp != NULL) {
            len = fread(der, 1u, sizeof(der), fp);
            fclose(fp);
            if (len > 0u) {
                ret = wc_EccPrivateKeyDecode(der, &idx, key, (word32)len);
            }
        }
    }
    wolfFDO_Zero(der, sizeof(der));
    return ret;
}

int ex_save_key(ecc_key* key, const char* base)
{
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    uint8_t der[256];
    int len;
    FILE* fp;
    int ret = -1;

    len = wc_EccKeyToDer(key, der, (word32)sizeof(der));
    if ((len > 0) &&
        (snprintf(path, sizeof(path), "%s.key", base) < (int)sizeof(path))) {
        fp = fopen(path, "wb");
        if (fp != NULL) {
            ret = (fwrite(der, 1u, (size_t)len, fp) == (size_t)len) ? 0 : -1;
            fclose(fp);
        }
    }
    wolfFDO_Zero(der, sizeof(der));
    return ret;
}

int ex_make_csr(ecc_key* key, WC_RNG* rng, uint8_t* der, size_t derSz,
                size_t* derLen)
{
    Cert req;
    int ret;

    ret = wc_InitCert(&req);
    if (ret == 0) {
        strncpy(req.subject.commonName, "device.wolffdo", CTC_NAME_SIZE - 1);
        req.sigType = CTC_SHA256wECDSA;
        ret = wc_MakeCertReq(&req, der, (word32)derSz, NULL, key);
    }
    if (ret > 0) {
        ret = wc_SignCert(req.bodySz, req.sigType, der, (word32)derSz, NULL,
                          key, rng);
    }
    if (ret > 0) {
        *derLen = (size_t)ret;
        ret = 0;
    }
    return ret;
}

int ex_mfg_info(uint64_t pkType, const char* serial, const char* model,
                const uint8_t* csr, size_t csrLen, uint8_t* out, size_t outSz,
                size_t* outLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = wc_CBOR_EncoderInit(&ctx, out, outSz);
    if (ret == 0) {
        ret = wc_CBOR_EncodeArrayStart(&ctx, 5u);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeUint(&ctx, pkType);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeUint(&ctx, WOLFFDO_PKENC_X509);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)serial, strlen(serial));
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)model, strlen(model));
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeBstr(&ctx, csr, csrLen);
    }
    if (ret == 0) {
        *outLen = ctx.idx;
    }
    return ret;
}

void ex_devmod(WOLFFDO_DEVMOD* d, const char* device, const char* suffix)
{
    static char version[64];

    snprintf(version, sizeof(version), "wolfFDO %s%s",
             LIBWOLFFDO_VERSION_STRING, suffix);
    memset(d, 0, sizeof(*d));
    d->os = "Linux";
    d->arch = EX_ARCH;
    d->version = version;
    d->device = device;
    d->sep = ":";
    d->bin = EX_ARCH;
}

int ex_kex_from_env(int preferred)
{
    const char* k = getenv("FDO_KEX");

    if (k != NULL) {
        if (strcmp(k, "mlkem768") == 0) {
            preferred = WOLFFDO_KEX_MLKEM768;
        }
        else if (strcmp(k, "ecdh256mlkem768") == 0) {
            preferred = WOLFFDO_KEX_ECDH256_MLKEM768;
        }
        else if (strcmp(k, "ecdh384") == 0) {
            preferred = WOLFFDO_KEX_ECDH384;
        }
    }
    return preferred;
}

int ex_report(const char* stage, int ret, const WOLFFDO_CTX* ctx)
{
    const WOLFFDO_ERRMSG* em;

    if (ret == WOLFFDO_SUCCESS) {
        printf("%s OK\n", stage);
    }
    else if ((ret == WOLFFDO_E_PEER) && (ctx != NULL)) {
        em = wolfFDO_GetPeerError(ctx);
        printf("%s FAILED: server error %u after message %u: %.*s\n", stage,
               (unsigned)em->code, (unsigned)em->prevMsg, (int)em->strLen,
               (em->str != NULL) ? em->str : "");
    }
    else {
        printf("%s FAILED: %s (%d)\n", stage, wolfFDO_ErrorString(ret), ret);
    }
    return ret;
}

void ex_print_cred(const WOLFFDO_CRED* cred)
{
    printf("credential: guid %02x%02x%02x%02x..., gen %u, protver %u, "
           "deviceinfo \"%.*s\", rvinfo %u bytes\n", cred->guid[0],
           cred->guid[1], cred->guid[2], cred->guid[3], (unsigned)cred->gen,
           (unsigned)cred->protVer, (int)cred->deviceInfoLen,
           cred->deviceInfo, (unsigned)cred->rvInfoLen);
}

const char* ex_host_arg(const char* arg)
{
    return ((arg == NULL) || (strcmp(arg, "-") == 0)) ? NULL : arg;
}

static int hex_nibble(char c)
{
    if ((c >= '0') && (c <= '9')) {
        return c - '0';
    }
    if ((c >= 'a') && (c <= 'f')) {
        return c - 'a' + 10;
    }
    if ((c >= 'A') && (c <= 'F')) {
        return c - 'A' + 10;
    }
    return -1;
}

/* FDO_DEBUG=1 prints the library's debug log, which a library built with
 * WOLFFDO_DEBUG emits */
static void log_cb(void* ctx, const char* where, int code, int ret)
{
    (void)ctx;
    fprintf(stderr, "wolffdo: %s %d -> %d\n", where, code, ret);
}

void ex_log_from_env(void)
{
    if (getenv("FDO_DEBUG") != NULL) {
        wolfFDO_SetLogCb(log_cb, NULL);
    }
}

int ex_delay_ms(void* ctx, uint32_t ms)
{
    struct timespec ts;

    (void)ctx;
    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&ts, NULL);
    return 0;
}

int ex_net_init(EX_NET* n)
{
    const char* pinHex = getenv("FDO_TLS_PIN");
    const char* caPath = getenv("FDO_TLS_CA");
    const char* insecure = getenv("FDO_TLS_INSECURE");
    WOLFFDO_HASH pin;
    size_t i;
    int hi;
    int lo;
    int ret = 0;

    memset(n, 0, sizeof(*n));
    n->explicitTls = (getenv("FDO_TLS") != NULL);
    n->useTls = (pinHex != NULL) || (caPath != NULL) || (insecure != NULL);
    if (!n->useTls) {
        wolfFDO_NetPosixInit(&n->posix);
        n->cb = &wolfFDO_NetPosix;
        n->ctx = &n->posix;
        return 0;
    }
    wolfFDO_NetPosixInit(&n->posix);
    ret = wolfFDO_NetTlsInit(&n->tls, &wolfFDO_NetPosix, &n->posix);
    if ((ret == 0) && (pinHex != NULL)) {
        memset(&pin, 0, sizeof(pin));
        pin.type = WOLFFDO_HASH_SHA256;
        pin.len = 32u;
        for (i = 0u; (ret == 0) && (i < 32u); i++) {
            hi = hex_nibble(pinHex[2u * i]);
            lo = (hi >= 0) ? hex_nibble(pinHex[2u * i + 1u]) : -1;
            if (lo < 0) {
                ret = -1;
            }
            else {
                pin.val[i] = (uint8_t)((hi << 4) | lo);
            }
        }
        if (ret == 0) {
            ret = wolfFDO_NetTlsSetPin(&n->tls, &pin);
        }
    }
    if ((ret == 0) && (caPath != NULL)) {
        FILE* fp = fopen(caPath, "rb");
        size_t len = 0u;
        if (fp != NULL) {
            len = fread(n->ca, 1u, sizeof(n->ca), fp);
            fclose(fp);
        }
        ret = (len > 0u) ? wolfFDO_NetTlsSetCa(&n->tls, n->ca, len,
                                               WOLFSSL_FILETYPE_PEM) : -1;
    }
    if (ret == 0) {
        n->tls.allowUnverified = (insecure != NULL);
        n->cb = &wolfFDO_NetTls;
        n->ctx = &n->tls;
    }
    return ret;
}

void ex_net_free(EX_NET* n)
{
    if (n->useTls) {
        wolfFDO_NetTlsFree(&n->tls);
    }
}
