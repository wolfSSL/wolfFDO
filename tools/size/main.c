/* main.c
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

/* Footprint reference application: the whole device agent (DI, TO1, TO2
 * with devmod and fdo.download through WOLFFDO_CTX) linked against stub
 * transport, credential and sink callbacks so --gc-sections keeps exactly
 * what a port needs. WOLFFDO_SIZE_CSR adds the DeviceMfgInfo with a
 * certificate request that the manufacturer examples send, and
 * WOLFFDO_HAVE_BMO the fdo.bmo module into the same sink. The sizeof_*
 * symbols expose the context sizes to arm-none-eabi-nm. */

#include <string.h>
#include <wolffdo/wolffdo.h>
#ifdef WOLFFDO_SIZE_CSR
    #include <wolfssl/wolfcrypt/asn_public.h>
#endif

static const uint8_t capFlags[1] = { 0x04 };

static int net_connect(void* ctx, const char* host, uint16_t port, int tls,
                       const WOLFFDO_HASH* svCertHash)
{
    (void)ctx; (void)host; (void)port; (void)tls; (void)svCertHash;
    return -1;
}
static int net_send(void* ctx, const uint8_t* buf, size_t sz)
{
    (void)ctx; (void)buf; (void)sz;
    return -1;
}
static int net_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                    uint32_t timeoutMs)
{
    (void)ctx; (void)buf; (void)sz; (void)got; (void)timeoutMs;
    return -1;
}
static int net_close(void* ctx)
{
    (void)ctx;
    return 0;
}
static const WOLFFDO_NET_CB net = { net_connect, net_send, net_recv,
                                    net_close };

static int cred_read(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len)
{
    (void)ctx; (void)slot; (void)buf; (void)sz; (void)len;
    return -1;
}
static int cred_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    (void)ctx; (void)slot; (void)buf; (void)len;
    return -1;
}
static int cred_erase(void* ctx, int slot)
{
    (void)ctx; (void)slot;
    return -1;
}
static const WOLFFDO_CRED_CB credCb = { cred_read, cred_write, cred_erase };

static int key_hmac_gen(void* ctx, int32_t type, const uint8_t* oldRef,
                        size_t oldRefLen, uint8_t* ref, size_t refSz,
                        size_t* refLen)
{
    (void)ctx; (void)type; (void)oldRef; (void)oldRefLen; (void)ref;
    (void)refSz; (void)refLen;
    return -1;
}
static int key_hmac(void* ctx, int32_t type, const uint8_t* ref,
                    size_t refLen, const uint8_t* data, size_t len,
                    WOLFFDO_HASH* out)
{
    (void)ctx;
    return (wolfFDO_Hmac(type, ref, refLen, data, len, out) ==
            WOLFFDO_SUCCESS) ? 0 : -1;
}
static int key_sign(void* ctx, int32_t alg, const uint8_t* tbs, size_t tbsSz,
                    uint8_t* sig, size_t sigSz, size_t* sigLen)
{
    (void)ctx; (void)alg; (void)tbs; (void)tbsSz; (void)sig; (void)sigSz;
    (void)sigLen;
    return -1;
}
static const WOLFFDO_KEY_CB keyCb = { key_hmac_gen, key_hmac, key_sign };

#if !defined(WOLFFDO_NO_DOWNLOAD) || defined(WOLFFDO_HAVE_BMO)
static int sink_begin(void* ctx, const char* name, size_t nameLen,
                      uint32_t length)
{
    (void)ctx; (void)name; (void)nameLen; (void)length;
    return 0;
}
static int sink_write(void* ctx, const uint8_t* data, size_t len)
{
    (void)ctx; (void)data; (void)len;
    return 0;
}
static int sink_end(void* ctx, int ok)
{
    (void)ctx; (void)ok;
    return 0;
}
static const WOLFFDO_DL_SINK sink = { sink_begin, sink_write, sink_end };
#endif
#ifndef WOLFFDO_NO_DOWNLOAD
    #define DL_COUNT 1u
#else
    #define DL_COUNT 0u
#endif
#ifdef WOLFFDO_HAVE_BMO
static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    (void)ctx; (void)img;
    return 0;
}
static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, NULL, NULL };
    #define MODULE_COUNT (DL_COUNT + 1u)
#else
    #define MODULE_COUNT DL_COUNT
#endif

int wolffdo_size_seed(unsigned char* out, unsigned int sz)
{
    memset(out, 0x5A, sz);
    return 0;
}

#ifdef WOLFFDO_SIZE_CSR
/* [pkType, pkEnc, serial, model, bstr CSR] as go-fdo's manufacturer reads
 * it, the CSR signed by a fresh P-256 key */
static uint8_t csr[512];
static uint8_t mfg[640];
static ecc_key csrKey;

static int make_mfg_info(WC_RNG* r, size_t* mfgLen)
{
    WOLFCOSE_CBOR_CTX c;
    Cert req;
    size_t csrLen = 0u;
    int ret;

    ret = wc_ecc_init(&csrKey);
    if (ret == 0) {
        ret = wc_ecc_make_key_ex(r, WOLFFDO_ECC_KEY_SZ, &csrKey,
                                 WOLFFDO_ECC_CURVE);
    }
    if (ret == 0) {
        ret = wc_InitCert(&req);
    }
    if (ret == 0) {
        strncpy(req.subject.commonName, "device.wolffdo", CTC_NAME_SIZE - 1);
        req.sigType = CTC_SHA256wECDSA;
        ret = wc_MakeCertReq(&req, csr, (word32)sizeof(csr), NULL, &csrKey);
    }
    if (ret > 0) {
        ret = wc_SignCert(req.bodySz, req.sigType, csr, (word32)sizeof(csr),
                          NULL, &csrKey, r);
    }
    if (ret > 0) {
        csrLen = (size_t)ret;
        ret = wc_CBOR_EncoderInit(&c, mfg, sizeof(mfg));
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeArrayStart(&c, 5u);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeUint(&c, WOLFFDO_PK_SECP256R1);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeUint(&c, WOLFFDO_PKENC_X509);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeTstr(&c, (const uint8_t*)"0001", 4u);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeTstr(&c, (const uint8_t*)"size-ref", 8u);
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeBstr(&c, csr, csrLen);
    }
    if (ret == 0) {
        *mfgLen = c.idx;
    }
    wc_ecc_free(&csrKey);
    return ret;
}
#endif

static uint8_t msgBuf[WOLFFDO_MAX_MSG_SZ];
static WOLFFDO_CTX ctx;
#ifndef WOLFFDO_NO_DOWNLOAD
static WOLFFDO_DOWNLOAD dl;
#endif
#ifdef WOLFFDO_HAVE_BMO
static WOLFFDO_BMO bmo;
#endif
static WOLFFDO_MODULE modules[(MODULE_COUNT > 1u) ? MODULE_COUNT : 1u];
static WOLFFDO_DEVMOD devmod;
static WOLFFDO_CONFIG cfg;
static WC_RNG rng;

const char sizeof_WOLFFDO_CTX[sizeof(WOLFFDO_CTX)] __attribute__((used));
const char sizeof_WOLFFDO_TO2[sizeof(WOLFFDO_TO2)] __attribute__((used));
const char sizeof_WOLFFDO_CRED[sizeof(WOLFFDO_CRED)] __attribute__((used));
const char sizeof_WOLFFDO_HTTP[sizeof(WOLFFDO_HTTP)] __attribute__((used));
const char sizeof_WOLFFDO_VERIFY_KEY[sizeof(WOLFFDO_VERIFY_KEY)]
    __attribute__((used));
const char sizeof_WOLFFDO_DOWNLOAD[sizeof(WOLFFDO_DOWNLOAD)]
    __attribute__((used));
const char sizeof_ecc_key[sizeof(ecc_key)] __attribute__((used));
const char sizeof_WC_RNG[sizeof(WC_RNG)] __attribute__((used));

int main(void)
{
    int ret;

    ret = wc_InitRng(&rng);
#ifndef WOLFFDO_NO_DOWNLOAD
    if (ret == 0) {
        ret = wolfFDO_DownloadInit(&dl, &sink, NULL, &modules[0]);
    }
#endif
#ifdef WOLFFDO_HAVE_BMO
    if (ret == 0) {
        ret = wolfFDO_BmoInit(&bmo, &bmoCb, NULL, &sink, NULL,
                              &modules[DL_COUNT]);
    }
#endif
    if (ret == 0) {
        devmod.os = "bare";
        devmod.arch = "armv8m";
        devmod.version = LIBWOLFFDO_VERSION_STRING;
        devmod.device = "size-ref";
        devmod.sep = ":";
        devmod.bin = "armv8m";
        cfg.net = &net;
        cfg.key = &keyCb;
        cfg.cred = &credCb;
        cfg.rng = &rng;
        cfg.buf = msgBuf;
        cfg.bufSz = sizeof(msgBuf);
        cfg.capFlags = capFlags;
        cfg.capFlagsLen = sizeof(capFlags);
        cfg.sgType = WOLFFDO_SG_TYPE;
        cfg.hmacType = WOLFFDO_HMAC_TYPE;
        cfg.kexSuite = WOLFFDO_KEX_ECDH256;
        cfg.cipher = WOLFFDO_CIPHER_A128GCM;
        cfg.allowCredReuse = 1;
        cfg.devmod = &devmod;
        cfg.modules = modules;
        cfg.moduleCount = MODULE_COUNT;
        ret = wolfFDO_Init(&ctx, &cfg);
    }
    if ((ret == 0) && (wolfFDO_GetCredential(&ctx) == NULL)) {
#ifdef WOLFFDO_SIZE_CSR
        size_t mfgLen = 0u;
        ret = make_mfg_info(&rng, &mfgLen);
        if (ret == 0) {
            ret = wolfFDO_DI(&ctx, "mfg.example", 80u, 0, mfg, mfgLen);
        }
#else
        ret = wolfFDO_DI(&ctx, "mfg.example", 80u, 0, NULL, 0u);
#endif
    }
    if (ret == 0) {
        ret = wolfFDO_Onboard(&ctx);
    }
    wolfFDO_Free(&ctx);
    wc_FreeRng(&rng);
    return ret;
}
