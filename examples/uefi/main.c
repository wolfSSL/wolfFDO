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

/* wolfFDO device agent as a UEFI application: DI against the manufacturer
 * when the device has no credential, then one onboarding (TO1, TO2)
 * against the Owner at WOLFFDO_SERVER_HOST, over EFI_TCP4. The P-256
 * device key and the two credential slots live in non-volatile UEFI
 * variables, so later boots skip DI. An image the Owner delivers through
 * fdo.bmo (application/efi with a size up to WOLFFDO_EFI_IMAGE_MAX) is
 * loaded from memory and started once onboarding has finished. The keys
 * in UEFI variables are for development: any UEFI application can read
 * them. WOLFFDO_EFI_POWEROFF powers the machine off at the end instead of
 * returning to the boot manager, for the QEMU test. */

#include <string.h>
#include <cpuid.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/memory.h>
#include <wolfcose/wolfcose.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/net_efi_tcp4.h>
#include <wolffdo/port/cred_efivar.h>
#include <wolffdo/port/sink_efi_image.h>
#include <efi.h>
#include <efilib.h>

#ifndef WOLFFDO_SERVER_HOST
#define WOLFFDO_SERVER_HOST "10.0.2.2"
#endif
#ifndef WOLFFDO_SERVER_PORT
#define WOLFFDO_SERVER_PORT 9997
#endif
#ifndef WOLFFDO_DEVICE_INFO
#define WOLFFDO_DEVICE_INFO "wolffdo-uefi"
#endif
#ifndef WOLFFDO_DEVICE_SERIAL
#define WOLFFDO_DEVICE_SERIAL "uefi-0001"
#endif
/* the FDO version DI asks for: 101, or 200 for an Owner that uses the FDO
 * 2.0 key exchange order this build has */
#ifndef WOLFFDO_EFI_PROTVER
#define WOLFFDO_EFI_PROTVER 101
#endif
#ifndef WOLFFDO_EFI_IMAGE_MAX
#define WOLFFDO_EFI_IMAGE_MAX (64u * 1024u * 1024u)
#endif
#define RETRIES        1u
#define RETRY_DELAY_MS 2000u
/* UEFI 2.10 Section 7.5.1 reserves codes up to 0xFFFF for firmware */
#define WDT_CODE 0x10000u
#define KEY_DER_MAX    256u
#define KEY_ATTR       (EFI_VARIABLE_NON_VOLATILE | \
                        EFI_VARIABLE_BOOTSERVICE_ACCESS)
#define RDRAND_TRIES   10

/* vendor GUID of the wolfFDO variables */
static EFI_GUID fdoVendor = { 0x5f0d3a1e, 0x8c2b, 0x4e7a,
    { 0x9b, 0x61, 0x2d, 0x47, 0xa0, 0x13, 0xc5, 0x8e } };
static EFI_GUID rngGuid = EFI_RNG_PROTOCOL_GUID;
static CHAR16 keyVar[] = L"WolfFdoDevKey";

static EFI_RNG_PROTOCOL* rngProto;
static int haveRdrand;

static int rdrand64(uint64_t* v)
{
    unsigned char ok;
    int i;

    for (i = 0; i < RDRAND_TRIES; i++) {
        __asm__ volatile ("rdrand %0; setc %1" : "=r"(*v), "=qm"(ok));
        if (ok) {
            return 0;
        }
    }
    return -1;
}

/* the DRBG seed: the firmware's RNG with its default algorithm, else
 * RDRAND, else nothing (wolfCrypt then fails to make a DRBG) */
int uefi_rand_seed(unsigned char* out, unsigned int sz)
{
    uint64_t v;
    unsigned int i;
    unsigned int n;

    if ((rngProto != NULL) &&
        !EFI_ERROR(rngProto->GetRNG(rngProto, NULL, sz, out))) {
        return 0;
    }
    if (!haveRdrand) {
        return -1;
    }
    for (i = 0u; i < sz; i += n) {
        if (rdrand64(&v) != 0) {
            return -1;
        }
        n = ((sz - i) < sizeof(v)) ? (sz - i) : (unsigned int)sizeof(v);
        memcpy(out + i, &v, n);
    }
    wc_ForceZero(&v, sizeof(v));
    return 0;
}

static void connect_all(void)
{
    EFI_HANDLE* handles = NULL;
    UINTN count = 0u;
    UINTN i;

    if (!EFI_ERROR(BS->LocateHandleBuffer(AllHandles, NULL, NULL, &count,
                                          &handles))) {
        for (i = 0u; i < count; i++) {
            (void)BS->ConnectController(handles[i], NULL, NULL, TRUE);
        }
        (void)BS->FreePool(handles);
    }
}

static void entropy_init(void)
{
    unsigned int a, b, c, d;
    EFI_STATUS st;

    st = BS->LocateProtocol(&rngGuid, NULL, (void**)&rngProto);
    if (EFI_ERROR(st)) {
        /* the RNG driver publishes its protocol only once its controller
         * is connected, which the boot manager may not have done */
        connect_all();
        st = BS->LocateProtocol(&rngGuid, NULL, (void**)&rngProto);
    }
    if (EFI_ERROR(st)) {
        rngProto = NULL;
    }
    haveRdrand = (__get_cpuid(1u, &a, &b, &c, &d) != 0) &&
                 ((c & bit_RDRND) != 0u);
    Print(L"entropy: %a%a\n",
          (rngProto != NULL) ? "EFI_RNG_PROTOCOL" : "no EFI_RNG_PROTOCOL",
          haveRdrand ? ", RDRAND" : "");
}

/* 0 loaded, 1 none stored, -1 unreadable */
static int key_load(ecc_key* key)
{
    uint8_t der[KEY_DER_MAX];
    UINTN n = sizeof(der);
    UINT32 attr = 0u;
    word32 idx = 0u;
    EFI_STATUS st;
    int ret;

    st = RT->GetVariable(keyVar, &fdoVendor, &attr, &n, der);
    if (st == EFI_NOT_FOUND) {
        return 1;
    }
    if (EFI_ERROR(st) || (attr != KEY_ATTR)) {
        ret = -1;
    }
    else {
        ret = wc_EccPrivateKeyDecode(der, &idx, key, (word32)n);
    }
    wc_ForceZero(der, sizeof(der));
    return (ret == 0) ? 0 : -1;
}

static int key_store(ecc_key* key)
{
    uint8_t der[KEY_DER_MAX];
    EFI_STATUS st;
    int n;

    n = wc_EccKeyToDer(key, der, sizeof(der));
    st = (n > 0) ? RT->SetVariable(keyVar, &fdoVendor, KEY_ATTR, (UINTN)n,
                                   der)
                 : EFI_INVALID_PARAMETER;
    wc_ForceZero(der, sizeof(der));
    return EFI_ERROR(st) ? -1 : 0;
}

static int make_csr(ecc_key* key, WC_RNG* rng, uint8_t* der, size_t derSz,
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

/* DeviceMfgInfo as go-fdo's manufacturer reads it:
 * [pkType, pkEnc, serial, model, csr] */
static int mfg_info(const uint8_t* csr, size_t csrLen, uint8_t* out,
                    size_t outSz, size_t* outLen)
{
    WOLFCOSE_CBOR_CTX c;
    int ret;

    ret = wc_CBOR_EncoderInit(&c, out, outSz);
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
        ret = wc_CBOR_EncodeTstr(&c, (const uint8_t*)WOLFFDO_DEVICE_SERIAL,
                                 strlen(WOLFFDO_DEVICE_SERIAL));
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeTstr(&c, (const uint8_t*)WOLFFDO_DEVICE_INFO,
                                 strlen(WOLFFDO_DEVICE_INFO));
    }
    if (ret == 0) {
        ret = wc_CBOR_EncodeBstr(&c, csr, csrLen);
    }
    if (ret == 0) {
        *outLen = c.idx;
    }
    return ret;
}

static int delay_ms(void* ctx, uint32_t ms)
{
    (void)ctx;
    (void)BS->Stall((UINTN)ms * 1000u);
    return 0;
}

static void report(const char* stage, int ret, const WOLFFDO_CTX* ctx)
{
    const WOLFFDO_ERRMSG* em;

    if (ret == WOLFFDO_SUCCESS) {
        Print(L"%a OK\n", stage);
        return;
    }
    Print(L"%a FAILED: %d", stage, ret);
    em = (ctx != NULL) ? wolfFDO_GetPeerError(ctx) : NULL;
    if ((em != NULL) && (em->code != 0u)) {
        Print(L" server error %d after message %d", (int)em->code,
              (int)em->prevMsg);
    }
    Print(L"\n");
}

static void print_cred(const WOLFFDO_CRED* cred)
{
    Print(L"credential: guid %02x%02x%02x%02x..., gen %d, protver %d\n",
          cred->guid[0], cred->guid[1], cred->guid[2], cred->guid[3],
          (int)cred->gen, (int)cred->protVer);
}

static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    const WOLFFDO_SINK_EFI_IMAGE* s = (const WOLFFDO_SINK_EFI_IMAGE*)ctx;

    Print(L"fdo.bmo offer: %a %a, %d bytes%a\n", img->type, img->name,
          img->haveSize ? (int)img->size : -1,
          img->artifact ? " (signed)" : "");
    if (strcmp(img->type, "application/efi") != 0) {
        return 1;                       /* unknown type */
    }
    if (!img->haveSize || (img->size == 0u) || (img->size > s->maxSz)) {
        return 3;                       /* too large, or of unknown size */
    }
    if (img->bootArgs[0] != '\0') {
        return 2;                       /* no LoadOptions passed */
    }
    return 0;
}

static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, NULL, NULL };

static uint8_t msgBuf[WOLFFDO_MAX_MSG_SZ];
static uint8_t csr[512];
static uint8_t mfg[640];
static WOLFFDO_CTX ctx;
static WOLFFDO_BMO bmo;
static WOLFFDO_MODULE modules[1];
static WOLFFDO_DEVMOD devmod;
static WOLFFDO_CONFIG cfg;
static WOLFFDO_NET_EFI_TCP4 net;
static WOLFFDO_KEY_SW keySw;
static WOLFFDO_CRED_EFIVAR cred;
static WOLFFDO_SINK_EFI_IMAGE sink;
static WC_RNG rng;
static ecc_key devKey;
static const uint8_t capFlags[1] = { 0x04 };

static void (*bmoEnd)(void* ctx);
static int imageReady;
static EFI_STATUS imageLoadStatus;
static char imageName[WOLFFDO_MAX_DL_NAME_SZ];

/* runs at the end of every TO2 session, retries and Owner address fallbacks
 * included: an image belongs to the session that delivered it, so what
 * that session left is recorded and fdo.bmo starts the next one empty.
 * Only the record of the last session, the one onboarding ended with, is
 * acted on. */
static void bmo_session_end(void* c)
{
    const WOLFFDO_BMO_IMAGE* img = NULL;

    bmoEnd(c);
    imageReady = ((wolfFDO_BmoResult(&bmo, &img) &
                   WOLFFDO_BMO_IMAGE_READY) != 0) && (img != NULL) &&
                 (sink.loaded != NULL);
    imageLoadStatus = sink.lastStatus;
    sink.lastStatus = EFI_SUCCESS;
    if (imageReady) {
        memcpy(imageName, img->name, sizeof(imageName));
    }
    else {
        wolfFDO_SinkEfiImageFree(&sink);
    }
    (void)wolfFDO_BmoInit(&bmo, &bmoCb, &sink, &wolfFDO_SinkEfiImage, &sink,
                          &modules[0]);
    modules[0].end = bmo_session_end;
}

static int agent(EFI_HANDLE image)
{
    EFI_STATUS st = EFI_SUCCESS;
    size_t csrLen = 0u;
    size_t mfgLen = 0u;
    int freshKey = 0;
    int ret;

    /* every network wait has its own timeout, and an image transfer or a
     * retry wait can outlast the boot manager's five minute watchdog: off
     * while onboarding, armed again for the delivered image */
    (void)BS->SetWatchdogTimer(0u, WDT_CODE, 0u, NULL);
    entropy_init();
    ret = wc_InitRng(&rng);
    if (ret == 0) {
        ret = wc_ecc_init(&devKey);
    }
    if (ret == 0) {
        ret = key_load(&devKey);
        if (ret == 1) {
            ret = wc_ecc_make_key_ex(&rng, 32, &devKey, ECC_SECP256R1);
            freshKey = (ret == 0);
        }
        Print(L"device key: P-256 %a\n", (ret != 0) ? "FAILED" :
              freshKey ? "generated" : "loaded from UEFI variable");
    }
    if (ret == 0) {
        ret = wolfFDO_NetEfiTcp4Init(&net, image, BS);
    }
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&keySw, &rng, &devKey);
    }
    if (ret == 0) {
        ret = wolfFDO_CredEfiVarInit(&cred, RT, &fdoVendor);
    }
    if (ret == 0) {
        ret = wolfFDO_SinkEfiImageInit(&sink, image, BS,
                                       WOLFFDO_EFI_IMAGE_MAX);
    }
    if (ret == 0) {
        ret = wolfFDO_BmoInit(&bmo, &bmoCb, &sink, &wolfFDO_SinkEfiImage,
                              &sink, &modules[0]);
    }
    if (ret == 0) {
        bmoEnd = modules[0].end;
        modules[0].end = bmo_session_end;
    }
    if (ret == 0) {
        memset(&devmod, 0, sizeof(devmod));
        devmod.os = "uefi";
        devmod.arch = "x86_64";
        devmod.version = "wolfFDO " LIBWOLFFDO_VERSION_STRING;
        devmod.device = WOLFFDO_DEVICE_INFO;
        devmod.sep = ";";
        devmod.bin = "x86_64";
        memset(&cfg, 0, sizeof(cfg));
        cfg.net = &wolfFDO_NetEfiTcp4;
        cfg.netCtx = &net;
        cfg.key = &wolfFDO_KeySw;
        cfg.keyCtx = &keySw;
        cfg.cred = &wolfFDO_CredEfiVar;
        cfg.credCtx = &cred;
        cfg.rng = &rng;
        cfg.buf = msgBuf;
        cfg.bufSz = sizeof(msgBuf);
        cfg.capFlags = capFlags;
        cfg.capFlagsLen = sizeof(capFlags);
        cfg.sgType = WOLFFDO_SG_ES256;
        cfg.hmacType = WOLFFDO_HMAC_SHA256;
        cfg.kexSuite = WOLFFDO_KEX_ECDH256;
        cfg.cipher = WOLFFDO_CIPHER_A128GCM;
        cfg.allowCredReuse = 1;
        cfg.devmod = &devmod;
        cfg.modules = modules;
        cfg.moduleCount = 1u;
        cfg.delayMs = delay_ms;
        cfg.retries = RETRIES;
        cfg.retryDelayMs = RETRY_DELAY_MS;
        cfg.protVer = WOLFFDO_EFI_PROTVER;
        ret = wolfFDO_Init(&ctx, &cfg);
    }
    if ((ret == 0) && (wolfFDO_GetCredential(&ctx) != NULL) && freshKey) {
        /* a credential is bound to the key that made it: never pair it
         * with a new one */
        Print(L"credential present but no device key\n");
        ret = WOLFFDO_E_STORAGE;
    }
    if ((ret == 0) && (wolfFDO_GetCredential(&ctx) == NULL)) {
        if (freshKey) {
            ret = key_store(&devKey);
            Print(L"device key %a\n", (ret == 0) ? "stored" : "NOT stored");
        }
        if (ret == 0) {
            Print(L"no credential, DI against %a:%d\n", WOLFFDO_SERVER_HOST,
                  WOLFFDO_SERVER_PORT);
            ret = make_csr(&devKey, &rng, csr, sizeof(csr), &csrLen);
        }
        if (ret == 0) {
            ret = mfg_info(csr, csrLen, mfg, sizeof(mfg), &mfgLen);
        }
        if (ret == 0) {
            ret = wolfFDO_DI(&ctx, WOLFFDO_SERVER_HOST, WOLFFDO_SERVER_PORT,
                             0, mfg, mfgLen);
            report("DI", ret, &ctx);
        }
    }
    if (ret == 0) {
        print_cred(wolfFDO_GetCredential(&ctx));
        ret = wolfFDO_Onboard(&ctx);
        report("onboarding", ret, &ctx);
    }
    if (ret == 0) {
        Print(L"%a\n", (wolfFDO_GetDisposition(&ctx) ==
                        WOLFFDO_DISP_CRED_REUSE) ? "credential reuse"
                                                 : "new credential stored");
    }
    /* wiped before the image runs: an OS loader never returns, and after
     * ExitBootServices this memory is the OS's */
    wolfFDO_Free(&ctx);
    wc_ecc_free(&devKey);
    (void)wc_FreeRng(&rng);
    if (ret == 0) {
        if (wolfFDO_NetEfiTcp4Busy(&net)) {
            /* never hand over with a request still pending: reset below */
            ret = WOLFFDO_E_NET;
        }
        else if (imageReady) {
            Print(L"fdo.bmo image ready: %a, starting it\n", imageName);
            st = BS->SetWatchdogTimer(300u, WDT_CODE, 0u, NULL);
            if (EFI_ERROR(st) && (st != EFI_UNSUPPORTED)) {
                Print(L"watchdog not armed: %r\n", st);
            }
            ret = wolfFDO_SinkEfiImageStart(&sink, &st);
            (void)BS->SetWatchdogTimer(0u, WDT_CODE, 0u, NULL);
            Print(L"image returned %r\n", st);
            if ((ret == 0) && EFI_ERROR(st)) {
                ret = WOLFFDO_E_STORAGE;
            }
        }
        else if (imageLoadStatus != EFI_SUCCESS) {
            /* an image was accepted and did not load */
            sink.lastStatus = imageLoadStatus;
            ret = WOLFFDO_E_STORAGE;
        }
    }
    wolfFDO_SinkEfiImageFree(&sink);
    if (ret != 0) {
        Print(L"net: last op %d status %r\n", net.lastOp, net.lastStatus);
        if (sink.lastStatus != EFI_SUCCESS) {
            Print(L"image: status %r\n", sink.lastStatus);
        }
    }
    if (wolfFDO_NetEfiTcp4Busy(&net)) {
        /* the firmware still holds a request into this image's memory */
        Print(L"=== FDO agent FAILED, network request pending: reset ===\n");
        RT->ResetSystem(EfiResetCold, EFI_ABORTED, 0, NULL);
    }
    return ret;
}

EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* st)
{
    int ret;

    InitializeLib(image, st);
    Print(L"\n=== wolfFDO " LIBWOLFFDO_VERSION_STRING
          " device agent, UEFI (%s) ===\n", st->FirmwareVendor);
    ret = agent(image);
    Print(L"%a\n", (ret == 0) ? "=== FDO agent done ==="
                              : "=== FDO agent FAILED ===");
#ifdef WOLFFDO_EFI_POWEROFF
    RT->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
#endif
    return (ret == 0) ? EFI_SUCCESS : EFI_LOAD_ERROR;
}
