/* main.c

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

/* wolfFDO device agent on the NUCLEO-H563ZI as the non-secure image
 * launched by wolfBoot (TZEN=1): DHCP over the on-board Ethernet with
 * wolfIP, DI against the manufacturer on the first boot, then one
 * onboarding (TO1, TO2) per boot against the Owner at WOLFFDO_SERVER_HOST.
 * The P-256 device key and the credential live in the non-secure flash
 * sectors above the wolfBoot partitions, so later boots skip DI. A firmware
 * image delivered through fdo.download goes into the update partition
 * through wolfBoot's secure gateway and the board reboots into it; the new
 * image confirms itself once it has onboarded. WOLFFDO_NO_CONFIRM builds an
 * image that never confirms, for the rollback test. BMO=1 also takes a
 * firmware image (application/vnd.fdo.firmware-image) through fdo.bmo into
 * the same partition; the board reboots once TO2 has finished. The TLS=1 build
 * reaches the servers over TLS (net_tls.c over the wolfIP transport), the
 * server certificate pinned by the RendezvousInfo hash or WOLFFDO_TLS_PIN;
 * WOLFFDO_SERVER_TLS runs DI over TLS too. */

#include <string.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfcose/wolfcose.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/net_wolfip.h>
#ifdef WOLFFDO_CORTEXM_TLS
    #include <malloc.h>
    #include <wolffdo/port/net_tls.h>
#endif
#include <wolffdo/port/cred_flash.h>
#include <wolffdo/port/sink_wolfboot.h>
#include <wolfboot/wolfboot.h>
#include "config.h"
#include "h5_board.h"
#include "h5_flash.h"

#ifndef WOLFFDO_SERVER_HOST
#define WOLFFDO_SERVER_HOST "192.168.1.100"
#endif
#ifndef WOLFFDO_SERVER_PORT
#define WOLFFDO_SERVER_PORT 9995
#endif
#ifndef WOLFFDO_DEVICE_INFO
#define WOLFFDO_DEVICE_INFO "wolffdo-h563"
#endif
#ifdef WOLFFDO_SERVER_TLS
#define SERVER_TLS 1
#else
#define SERVER_TLS 0
#endif
#define DHCP_WAIT_MS 15000u
#define RETRIES        3u
#define RETRY_DELAY_MS 20000u

/* non-secure flash above the swap sector: two credential slots and the
 * device key, 8 KB sectors (SECWM2_END 0x50, wolfBoot's NS data window) */
#define CRED_SLOT_A  0x081A2000u
#define CRED_SLOT_B  0x081A4000u
#define KEY_BLOB     0x081A6000u
#define FLASH_SECTOR 0x2000u
#define KEY_MAGIC    0x4B4F4446u          /* "FDOK" */
#define KEY_DER_MAX  256u

#define SCB_AIRCR    (*(volatile uint32_t*)0xE000ED0Cu)

/* [magic, len, crc32, reserved][DER private key] */
static int key_load(ecc_key* key)
{
    const uint32_t* hdr = (const uint32_t*)KEY_BLOB;
    const uint8_t* der = (const uint8_t*)(KEY_BLOB + 16u);
    word32 idx = 0u;

    if ((hdr[0] != KEY_MAGIC) || (hdr[1] == 0u) || (hdr[1] > KEY_DER_MAX)) {
        return -1;
    }
    if (wolfFDO_Crc32(0u, der, hdr[1]) != hdr[2]) {
        return -1;
    }
    return (wc_EccPrivateKeyDecode(der, &idx, key, hdr[1]) == 0) ? 0 : -1;
}

static int key_store(ecc_key* key)
{
    uint8_t blob[16u + KEY_DER_MAX];
    uint32_t* hdr = (uint32_t*)(void*)blob;
    int n;

    memset(blob, 0xFF, sizeof(blob));
    n = wc_EccKeyToDer(key, blob + 16u, KEY_DER_MAX);
    if (n <= 0) {
        return -1;
    }
    hdr[0] = KEY_MAGIC;
    hdr[1] = (uint32_t)n;
    hdr[2] = wolfFDO_Crc32(0u, blob + 16u, (size_t)n);
    if (h5_flash_erase(KEY_BLOB, FLASH_SECTOR) != 0) {
        return -1;
    }
    return h5_flash_write(KEY_BLOB, blob, 16u + (size_t)n);
}

/* the first run of a new image reaches the rendezvous with a signed token,
 * which proves it boots, talks and signs: confirm it before TO2 may stage
 * another image. WOLFFDO_NO_CONFIRM builds the image for the rollback
 * test, which never confirms. */
static int confirm_after_to1(void* ctx, struct WOLFFDO_CTX* fdo)
{
    uint8_t* state = (uint8_t*)ctx;

    (void)fdo;
    if (*state == IMG_STATE_TESTING) {
#ifndef WOLFFDO_NO_CONFIRM
        wolfBoot_nsc_success();
        board_puts("firmware confirmed\n");
#else
        board_puts("firmware NOT confirmed (rollback test)\n");
#endif
        *state = IMG_STATE_SUCCESS;
    }
    return 0;
}

#ifdef WOLFFDO_HAVE_BMO
#define BMO_FIRMWARE_TYPE "application/vnd.fdo.firmware-image"

/* only a firmware image; the wolfBoot sink refuses data that does not start
 * with a wolfBoot header and triggers only a newer version, whose signature
 * wolfBoot checks before installing it */
static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    (void)ctx;
    board_puts("fdo.bmo offer: ");
    board_puts(img->type);
    board_puts(img->artifact ? " (signed)\n" : " (channel)\n");
    return (strcmp(img->type, BMO_FIRMWARE_TYPE) == 0) ? 0 : 1;
}

static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, NULL, NULL };
#endif

static void reboot(void)
{
    board_delay_ms(300u);
    __asm volatile ("dsb");
    SCB_AIRCR = 0x05FA0004u;
    for (;;) {
    }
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
    const char* serial = "h563-0001";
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
        ret = wc_CBOR_EncodeTstr(&c, (const uint8_t*)serial, strlen(serial));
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
    board_delay_ms(ms);
    return 0;
}

static void report(const char* stage, int ret, const WOLFFDO_CTX* ctx)
{
    board_puts(stage);
    if (ret == WOLFFDO_SUCCESS) {
        board_puts(" OK\n");
    }
    else {
        board_puts(" FAILED: ");
        board_puts(wolfFDO_ErrorString(ret));
        board_puts(" (");
        board_putdec((uint32_t)(-ret));
        board_puts(")");
        if (ctx != NULL) {
            const WOLFFDO_ERRMSG* em = wolfFDO_GetPeerError(ctx);
            if ((em != NULL) && (em->code != 0u)) {
                board_puts(" server error ");
                board_putdec((uint32_t)em->code);
                board_puts(" after message ");
                board_putdec((uint32_t)em->prevMsg);
            }
        }
        board_puts("\n");
    }
}

static void print_cred(const WOLFFDO_CRED* cred)
{
    int i;

    board_puts("credential: guid ");
    for (i = 0; i < 4; i++) {
        static const char hex[] = "0123456789abcdef";
        char b[3];
        b[0] = hex[cred->guid[i] >> 4];
        b[1] = hex[cred->guid[i] & 0xFu];
        b[2] = '\0';
        board_puts(b);
    }
    board_puts("..., gen ");
    board_putdec(cred->gen);
    board_puts(", protver ");
    board_putdec(cred->protVer);
    board_puts(", rvinfo ");
    board_putdec((uint32_t)cred->rvInfoLen);
    board_puts(" bytes\n");
}

static uint8_t msgBuf[WOLFFDO_MAX_MSG_SZ];
static uint8_t csr[512];
static uint8_t mfg[640];
static WOLFFDO_CTX ctx;
static WOLFFDO_DOWNLOAD dl;
#ifdef WOLFFDO_HAVE_BMO
static WOLFFDO_BMO bmo;
static WOLFFDO_MODULE modules[2];
#else
static WOLFFDO_MODULE modules[1];
#endif
static WOLFFDO_DEVMOD devmod;
static WOLFFDO_CONFIG cfg;
static WOLFFDO_NET_WOLFIP net;
static WOLFFDO_KEY_SW keySw;
static WOLFFDO_CRED_FLASH credFlash;
static WOLFFDO_SINK_WOLFBOOT sink;
static WC_RNG rng;
static ecc_key devKey;
static struct wolfIP* stack;
static const uint8_t capFlags[1] = { 0x04 };

#ifdef WOLFFDO_CORTEXM_TLS
static WOLFFDO_NET_TLS tlsNet;
extern uint32_t _heap_limit;
#define STACK_FILL 0xA5A5A5A5u

/* fill the free stack below the current frame, to read its high-water
 * mark after the TLS handshakes */
static void stack_paint(void)
{
    volatile uint32_t* p = &_heap_limit;
    uint32_t* sp = (uint32_t*)__builtin_frame_address(0);

    while (p < (sp - 64)) {
        *p++ = STACK_FILL;
    }
}

static void memory_report(void)
{
    const volatile uint32_t* p = &_heap_limit;
    struct mallinfo mi = mallinfo();

    while (*p == STACK_FILL) {
        p++;
    }
    board_puts("heap peak ");
    board_putdec((uint32_t)mi.arena);
    board_puts(", stack used ");
    board_putdec((uint32_t)(0x4000u - (uint32_t)((uintptr_t)p -
                                                 (uintptr_t)&_heap_limit)));
    board_puts(" of 16384\n");
}

#ifdef WOLFFDO_TLS_PIN
static int hex_val(char c)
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
#endif

/* TLS over the wolfIP transport, pinned to WOLFFDO_TLS_PIN (SHA-256 of the
 * DER server certificate, hex) when there is one */
static int tls_up(void)
{
#ifdef WOLFFDO_TLS_PIN
    static const char pinHex[] = WOLFFDO_TLS_PIN;
    WOLFFDO_HASH pin;
    size_t i;
    int hi;
    int lo;
#endif
    int ret;

    ret = wolfFDO_NetTlsInit(&tlsNet, &wolfFDO_NetWolfIP, &net);
#ifdef WOLFFDO_TLS_PIN
    if ((ret == 0) && (sizeof(pinHex) != 65u)) {
        ret = WOLFFDO_E_INVALID_ARG;
    }
    if (ret == 0) {
        memset(&pin, 0, sizeof(pin));
        pin.type = WOLFFDO_HASH_SHA256;
        pin.len = 32u;
        for (i = 0u; (ret == 0) && (i < 32u); i++) {
            hi = hex_val(pinHex[2u * i]);
            lo = hex_val(pinHex[2u * i + 1u]);
            if ((hi < 0) || (lo < 0)) {
                ret = WOLFFDO_E_INVALID_ARG;
            }
            else {
                pin.val[i] = (uint8_t)((hi << 4) | lo);
            }
        }
    }
    if (ret == 0) {
        ret = wolfFDO_NetTlsSetPin(&tlsNet, &pin);
    }
    board_puts((ret == 0) ? "TLS: server certificate pinned\n"
                          : "TLS: bad WOLFFDO_TLS_PIN\n");
#else
    board_puts("TLS: RendezvousInfo certificate hash only\n");
#endif
    return ret;
}
#endif

static int network_up(void)
{
    static const char hexDigits[] = "0123456789abcdef";
    uint32_t start;
    ip4 ip = 0u, nm = 0u, gw = 0u, dns = 0u;
    const uint8_t* mac;
    char hx[4];
    uint32_t i;
    int ret;

    board_puts("Ethernet: ");
    ret = board_eth_init(stack);
    if (ret < 0) {
        board_puts("init failed ");
        board_puthex((uint32_t)ret);
        board_puts("\n");
        return -1;
    }
    board_puts((ret & 0x100) ? "link up\n" : "link down\n");
    board_puts("MAC ");
    mac = wolfIP_getdev(stack)->mac;
    for (i = 0u; i < 6u; i++) {
        hx[0] = hexDigits[mac[i] >> 4];
        hx[1] = hexDigits[mac[i] & 0xFu];
        hx[2] = (i < 5u) ? ':' : '\n';
        hx[3] = '\0';
        board_puts(hx);
    }
    board_puts("SYSCLK ");
    board_putdec(board_sysclk_hz() / 1000000u);
    board_puts(" MHz\n");
    board_puts("DHCP: ");
    if (dhcp_client_init(stack) < 0) {
        board_puts("init failed\n");
        return -1;
    }
    start = board_ms();
    while (!dhcp_bound(stack) && ((board_ms() - start) < DHCP_WAIT_MS)) {
        (void)wolfIP_poll(stack, (uint64_t)board_ms());
    }
    if (!dhcp_bound(stack)) {
        board_puts("no lease, static fallback\n");
        wolfIP_ipconfig_set(stack, atoip4(WOLFIP_IP), atoip4(WOLFIP_NETMASK),
                            atoip4(WOLFIP_GW));
    }
    wolfIP_ipconfig_get(stack, &ip, &nm, &gw);
    (void)wolfIP_dns_server_get(stack, &dns);
    board_puts("IP ");
    board_putip4(ip);
    board_puts(" gw ");
    board_putip4(gw);
    board_puts(" dns ");
    board_putip4(dns);
    board_puts("\n");
    return 0;
}

int main(void)
{
    size_t csrLen = 0u;
    size_t mfgLen = 0u;
    uint8_t state = IMG_STATE_NEW;
    int ret;

    board_init();
#ifdef WOLFFDO_CORTEXM_TLS
    stack_paint();
#endif
    board_puts("\n\n=== wolfFDO " LIBWOLFFDO_VERSION_STRING
               " device agent, NUCLEO-H563ZI ===\n");
    board_puts("firmware version ");
    board_putdec(wolfBoot_nsc_current_firmware_version());
    if (wolfBoot_nsc_get_partition_state(PART_BOOT, &state) != 0) {
        state = IMG_STATE_NEW;
    }
    board_puts((state == IMG_STATE_TESTING) ? ", TESTING\n"
               : (state == IMG_STATE_SUCCESS) ? ", CONFIRMED\n"
               : (state == IMG_STATE_NEW) ? ", no trailer\n" : ", state ");
    if ((state != IMG_STATE_TESTING) && (state != IMG_STATE_SUCCESS) &&
        (state != IMG_STATE_NEW)) {
        board_puthex(state);
        board_puts("\n");
    }
    wolfIP_init_static(&stack);
    ret = network_up();
    if (ret == 0) {
        ret = wc_InitRng(&rng);
    }
    if (ret == 0) {
        ret = wc_ecc_init(&devKey);
    }
    if (ret == 0) {
        board_puts("device key: P-256 ");
        if (key_load(&devKey) == 0) {
            board_puts("loaded from flash\n");
        }
        else {
            ret = wc_ecc_make_key_ex(&rng, 32, &devKey, ECC_SECP256R1);
            if (ret == 0) {
                ret = key_store(&devKey);
            }
            board_puts((ret == 0) ? "generated and stored\n" : "FAILED\n");
        }
    }
    if (ret == 0) {
        ret = wolfFDO_NetWolfIPInit(&net, stack, board_ms);
    }
#ifdef WOLFFDO_CORTEXM_TLS
    if (ret == 0) {
        ret = tls_up();
    }
#endif
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&keySw, &rng, &devKey);
    }
    if (ret == 0) {
        ret = wolfFDO_CredFlashInit(&credFlash, &h5FlashOps, CRED_SLOT_A,
                                    CRED_SLOT_B, FLASH_SECTOR);
    }
    if (ret == 0) {
        ret = wolfFDO_SinkWolfBootInit(&sink);
    }
    if (ret == 0) {
        ret = wolfFDO_DownloadInit(&dl, &wolfFDO_SinkWolfBoot, &sink,
                                   &modules[0]);
    }
#ifdef WOLFFDO_HAVE_BMO
    if (ret == 0) {
        ret = wolfFDO_BmoInit(&bmo, &bmoCb, NULL, &wolfFDO_SinkWolfBoot, &sink,
                              &modules[1]);
    }
#endif
    if (ret == 0) {
        memset(&devmod, 0, sizeof(devmod));
        devmod.os = "bare";
        devmod.arch = "armv8m";
        devmod.version = "wolfFDO " LIBWOLFFDO_VERSION_STRING;
        devmod.device = "NUCLEO-H563ZI";
        devmod.sep = ":";
        devmod.bin = "armv8m";
        memset(&cfg, 0, sizeof(cfg));
#ifdef WOLFFDO_CORTEXM_TLS
        cfg.net = &wolfFDO_NetTls;
        cfg.netCtx = &tlsNet;
#else
        cfg.net = &wolfFDO_NetWolfIP;
        cfg.netCtx = &net;
#endif
        cfg.key = &wolfFDO_KeySw;
        cfg.keyCtx = &keySw;
        cfg.cred = &wolfFDO_CredFlash;
        cfg.credCtx = &credFlash;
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
        cfg.moduleCount = sizeof(modules) / sizeof(modules[0]);
        cfg.delayMs = delay_ms;
        cfg.afterTo1 = confirm_after_to1;
        cfg.afterTo1Ctx = &state;
        /* a transport failure is tried again after RETRY_DELAY_MS, up to
         * RETRIES times; 0 would take the specification's 120 s pause */
        cfg.retries = RETRIES;
        cfg.retryDelayMs = RETRY_DELAY_MS;
        ret = wolfFDO_Init(&ctx, &cfg);
    }
    if ((ret == 0) && (wolfFDO_GetCredential(&ctx) == NULL)) {
        board_puts("no credential, DI against " WOLFFDO_SERVER_HOST "\n");
        ret = make_csr(&devKey, &rng, csr, sizeof(csr), &csrLen);
        if (ret == 0) {
            ret = mfg_info(csr, csrLen, mfg, sizeof(mfg), &mfgLen);
        }
        if (ret == 0) {
            ret = wolfFDO_DI(&ctx, WOLFFDO_SERVER_HOST, WOLFFDO_SERVER_PORT,
                             SERVER_TLS, mfg, mfgLen);
            report("DI", ret, &ctx);
        }
    }
    if (ret == 0) {
        print_cred(wolfFDO_GetCredential(&ctx));
        ret = wolfFDO_Onboard(&ctx);
        report("onboarding", ret, &ctx);
#ifdef WOLFFDO_CORTEXM_TLS
        memory_report();
#endif
#ifdef WOLFFDO_HAVE_BMO
        if ((ret == 0) &&
            (wolfFDO_BmoResult(&bmo, NULL) & WOLFFDO_BMO_IMAGE_READY)) {
            board_puts("fdo.bmo: firmware image received and checked\n");
        }
#endif
        if (sink.unconfirmed) {
            board_puts("update refused: running image not confirmed\n");
        }
    }
    if (ret == 0) {
        board_puts((wolfFDO_GetDisposition(&ctx) == WOLFFDO_DISP_CRED_REUSE)
                   ? "credential reuse\n" : "new credential stored\n");
        if (sink.triggered) {
            board_puts("update staged: version ");
            board_putdec(sink.stagedVersion);
            board_puts(", rebooting into wolfBoot\n");
            reboot();
        }
        else if (sink.stagedVersion != 0u) {
            board_puts("delivered image version ");
            board_putdec(sink.stagedVersion);
            board_puts(" is not newer, no update\n");
        }
    }
    if (ret != 0) {
        board_puts("net: last op ");
        board_putdec((uint32_t)net.lastOp);
        board_puts(" rc ");
        board_putdec((uint32_t)(-net.lastRc));
        board_puts("\n");
    }
    board_puts((ret == 0) ? "=== FDO agent done ===\n" : "=== FDO agent FAILED ===\n");
    for (;;) {
        (void)wolfIP_poll(stack, (uint64_t)board_ms());
        board_led((board_ms() / ((ret == 0) ? 500u : 100u)) & 1u);
    }
    return 0;
}
