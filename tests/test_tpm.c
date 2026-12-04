/* test_tpm.c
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

/* The TPM backend against the mock Owner on a machine with a TPM: DI, TO1
 * and TO2 with the device key and HMAC in the TPM, the Owner verifying the
 * attestation tokens, for the ES256 profile and the Hash-ML-DSA-65 profile
 * (`make check-tpm`). Uses the same handles as examples/fdo_tpm. */

#include <string.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_tpm.h>
#include <wolffdo/port/cred_tpm.h>
#include <hal/tpm_io.h>
#include "test_suite.h"
#include "mock_owner.h"

#define SRK_HANDLE      0x81000210u
#define DEVKEY_HANDLE   0x81000300u
#define HMAC_HANDLE     0x81000301u
#define CRED_NV_A       0x01800100u
#define CRED_NV_B       0x01800101u

static WOLFTPM2_DEV dev;
static WOLFTPM2_KEY srk;
static WC_RNG rng;
static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
static uint8_t devPub[2048];
static MOCK_OWNER m;
static WOLFFDO_CTX ctx;

static int open_srk(void)
{
    int rc;

    memset(&srk, 0, sizeof(srk));
    rc = wolfTPM2_ReadPublicKey(&dev, &srk, SRK_HANDLE);
    if (rc != 0) {
        rc = wolfTPM2_CreateSRK(&dev, &srk, TPM_ALG_ECC, NULL, 0);
        if (rc == 0) {
            rc = wolfTPM2_NVStoreKey(&dev, TPM_RH_OWNER, &srk, SRK_HANDLE);
        }
    }
    return rc;
}

/* DI then onboarding twice with every secret in the TPM; the Owner checks
 * both attestation tokens of each onboarding against the device key */
static int run_profile(int32_t sgType, int32_t hmacType, int kex, int cipher)
{
    WOLFFDO_KEY_TPM keyTpm;
    WOLFFDO_CRED_TPM credTpm;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_CONFIG cfg;
    const WOLFFDO_CRED* cred;
    size_t pubLen = 0u;
    int ret;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(wolfFDO_CredTpmInit(&credTpm, &dev, CRED_NV_A, CRED_NV_B) == 0);
    ret = wolfFDO_KeyTpmInit(&keyTpm, &dev, &srk, DEVKEY_HANDLE, HMAC_HANDLE);
    CHECK((ret == 0) || (ret == WOLFFDO_E_NOT_FOUND));
    /* start clean: the persistent ECC key first, then the credential */
    if (keyTpm.devKey.handle.hndl != 0u) {
        (void)wolfTPM2_NVDeleteKey(&dev, TPM_RH_OWNER, &keyTpm.devKey);
        memset(&keyTpm.devKey, 0, sizeof(keyTpm.devKey));
    }
    ret = wolfFDO_CredErase(&wolfFDO_CredTpm, &credTpm);
    if (ret != 0) {
        printf("  credential erase %d: %s (0x%x)\n", ret,
               TPM2_GetRCString(credTpm.lastRc), (unsigned)credTpm.lastRc);
    }
    CHECK(ret == 0);
    ret = wolfFDO_KeyTpmProvision(&keyTpm, sgType);
    if (ret != 0) {
        printf("  provisioning: %s (0x%x)\n", TPM2_GetRCString(keyTpm.lastRc),
               (unsigned)keyTpm.lastRc);
    }
    CHECK(ret == 0);
    CHECK(wolfFDO_KeyTpmPublicRaw(&keyTpm, devPub, sizeof(devPub),
                                  &pubLen) == 0);
    printf("  device public key %u bytes\n", (unsigned)pubLen);
    m.devPub = devPub;
    m.devPubLen = pubLen;
    m.devSgType = sgType;

    memset(&devmod, 0, sizeof(devmod));
    devmod.os = "test";
    devmod.arch = "tpm";
    devmod.version = LIBWOLFFDO_VERSION_STRING;
    devmod.device = "tpm-device";
    devmod.sep = ":";
    devmod.bin = "tpm";
    memset(&cfg, 0, sizeof(cfg));
    cfg.net = &mockNet;
    cfg.netCtx = &m;
    cfg.key = &wolfFDO_KeyTpm;
    cfg.keyCtx = &keyTpm;
    cfg.cred = &wolfFDO_CredTpm;
    cfg.credCtx = &credTpm;
    cfg.rng = &rng;
    cfg.buf = buf;
    cfg.bufSz = sizeof(buf);
    cfg.sgType = sgType;
    cfg.hmacType = hmacType;
    cfg.kexSuite = kex;
    cfg.cipher = cipher;
    cfg.allowCredReuse = 1;
    cfg.devmod = &devmod;
    CHECK(wolfFDO_Init(&ctx, &cfg) == 0);
    CHECK(wolfFDO_GetCredential(&ctx) == NULL);
    CHECK(wolfFDO_DI(&ctx, "mock", 80u, 0, NULL, 0u) == WOLFFDO_SUCCESS);
    cred = wolfFDO_GetCredential(&ctx);
    CHECK((cred != NULL) && (cred->hmacRefLen == 4u));
    ret = wolfFDO_Onboard(&ctx);
    if (ret != 0) {
        printf("  onboard %d, mock error %d prev %u code %u, verified %u, "
               "tpm rc %s (0x%x)\n", ret, m.gotError, m.errorPrevMsg,
               m.errorCode, m.eatVerified, TPM2_GetRCString(keyTpm.lastRc),
               (unsigned)keyTpm.lastRc);
    }
    CHECK(ret == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetDisposition(&ctx) == WOLFFDO_DISP_CRED_REUSE);
    CHECK(m.eatVerified == 2u);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 4u);
    /* a transient primary is unloaded with the connection; flush it now so
     * the next profile starts with the object slots free */
    if ((keyTpm.devKey.handle.hndl & 0xFF000000u) == TRANSIENT_FIRST) {
        (void)wolfTPM2_UnloadHandle(&dev, &keyTpm.devKey.handle);
    }
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    return 0;
}

static int test_tpm_es256(void)
{
    return run_profile(WOLFFDO_SG_ES256, WOLFFDO_HMAC_SHA256,
                       WOLFFDO_KEX_ECDH256, WOLFFDO_CIPHER_A128GCM);
}

static int test_tpm_es384(void)
{
    return run_profile(WOLFFDO_SG_ES384, WOLFFDO_HMAC_SHA384,
                       WOLFFDO_KEX_ECDH384, WOLFFDO_CIPHER_A256GCM);
}

/* the software TPM has no TPM 2.0 v1.85 post-quantum algorithms */
#if defined(WOLFFDO_HAVE_MLDSA) && !defined(WOLFTPM_SWTPM)
static int test_tpm_hmldsa65(void)
{
    return run_profile(WOLFFDO_SG_HMLDSA65, WOLFFDO_HMAC_SHA256,
                       WOLFFDO_KEX_ECDH256, WOLFFDO_CIPHER_A128GCM);
}
#endif

const char* testOnly;

int main(int argc, char** argv)
{
    int failures = 0;
    int rc;

    testOnly = (argc > 1) ? argv[1] : NULL;

    if (wc_InitRng(&rng) != 0) {
        printf("RNG init failed\n");
        return 1;
    }
    rc = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
    if (rc != 0) {
        printf("TPM init failed: %s (0x%x)\n", TPM2_GetRCString(rc),
               (unsigned)rc);
        return 1;
    }
    rc = open_srk();
    if (rc != 0) {
        printf("storage key: %s (0x%x)\n", TPM2_GetRCString(rc), (unsigned)rc);
        wolfTPM2_Cleanup(&dev);
        return 1;
    }
    printf("--- TPM backend against the mock Owner ---\n");
    RUN(test_tpm_es256);
    RUN(test_tpm_es384);
#if defined(WOLFFDO_HAVE_MLDSA) && !defined(WOLFTPM_SWTPM)
    RUN(test_tpm_hmldsa65);
#endif
    wolfTPM2_Cleanup(&dev);
    wc_FreeRng(&rng);
    printf("=== Results: %s ===\n", (failures == 0) ? "ALL PASSED" : "FAILURES");
    return (failures == 0) ? 0 : 1;
}
