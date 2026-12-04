/* fdo_tpm.c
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

/* FDO device agent with every secret in a TPM 2.0 (wolfTPM over the
 * platform SPI or I2C driver): the attestation key and the DI HMAC secret
 * are TPM resident objects at persistent handles and the credential lives
 * in two NV indices. Without a credential the agent runs DI against the
 * manufacturer at <host>:<port>, otherwise TO1 at that address and TO2 at
 * the Owner the rendezvous blob names.
 *   fdo_tpm <host|-> <port> [download-dir] [device-info]
 * With a credential present a host of "-" takes the Rendezvous Server
 * from the credential.
 *   fdo_tpm reset            (erase the credential and TPM objects)
 *   fdo_tpm handles          (list the persistent handles in the TPM)
 *   fdo_tpm clear            (TPM2_Clear: every persistent object and owner
 *                             NV index goes, the storage keys are recreated
 *                             on the next run)
 * Environment: FDO_PROTVER=101 runs DI as FDO 1.1; FDO_ES384=1
 * provisions a P-384 key with the ES384 profile; FDO_PQ=1 provisions a
 * Hash-ML-DSA-65 key for the WOLFFDO_SG_HMLDSA65 private profile, with the
 * raw public key in the CSR field of DeviceMfgInfo since the key has no
 * X.509 form; FDO_OWNER_PK=<pkType> asks the manufacturer for that kind
 * of ownership voucher (10 SECP256R1, 11 SECP384R1, 1 RSA2048RESTR, 5
 * RSAPKCS, 6 RSAPSS); FDO_KEX as in the onboard example;
 * FDO_TPM_SESSION=1 runs the TPM traffic in a salted session with
 * parameter encryption (where the part supports it); FDO_TLS* as in
 * the other examples. */

#include <stdlib.h>
#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_tpm.h>
#include <wolffdo/port/cred_tpm.h>
#include <wolffdo/port/cmd_posix.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include <hal/tpm_io.h>
#include "common.h"

#define SRK_HANDLE      0x81000210u
#define DEVKEY_HANDLE   0x81000300u
#define HMAC_HANDLE     0x81000301u
#define CRED_NV_A       0x01800100u
#define CRED_NV_B       0x01800101u
#ifdef WOLFTPM_HASH_MLDSA
#define DI_KEY_SZ       2048u   /* a raw Hash-ML-DSA-65 public key */
#else
#define DI_KEY_SZ       512u    /* an ECDSA CSR */
#endif

static int open_srk(WOLFTPM2_DEV* dev, WOLFTPM2_KEY* srk)
{
    int rc;

    memset(srk, 0, sizeof(*srk));
    rc = wolfTPM2_ReadPublicKey(dev, srk, SRK_HANDLE);
    if (rc != 0) {
        rc = wolfTPM2_CreateSRK(dev, srk, TPM_ALG_ECC, NULL, 0);
        if (rc == 0) {
            rc = wolfTPM2_NVStoreKey(dev, TPM_RH_OWNER, srk, SRK_HANDLE);
        }
    }
    return rc;
}

static int list_handles(WOLFTPM2_DEV* dev)
{
    GetCapability_In in;
    GetCapability_Out out;
    TPML_HANDLE* h;
    UINT32 i;
    int rc;

    (void)dev;
    memset(&in, 0, sizeof(in));
    in.capability = TPM_CAP_HANDLES;
    in.property = PERSISTENT_FIRST;
    in.propertyCount = 32;
    rc = TPM2_GetCapability(&in, &out);
    if (rc == 0) {
        h = &out.capabilityData.data.handles;
        printf("%u persistent handles\n", (unsigned)h->count);
        for (i = 0; i < h->count; i++) {
            printf("  0x%08x\n", (unsigned)h->handle[i]);
        }
    }
    else {
        printf("GetCapability: %s (0x%x)\n", TPM2_GetRCString(rc), (unsigned)rc);
    }
    return rc;
}

/* Evict a persistent object if it is there; a missing one is fine. */
static void evict(WOLFTPM2_DEV* dev, uint32_t handle)
{
    WOLFTPM2_KEY key;

    memset(&key, 0, sizeof(key));
    key.handle.hndl = handle;
    (void)wolfTPM2_NVDeleteKey(dev, TPM_RH_OWNER, &key);
}

static void print_tpm_rc(const WOLFFDO_KEY_TPM* keyTpm, int ret)
{
    if ((ret == WOLFFDO_E_CRYPTO) && (keyTpm->lastRc != 0)) {
        printf("TPM operation failed: %s (0x%x)\n",
               TPM2_GetRCString(keyTpm->lastRc), (unsigned)keyTpm->lastRc);
    }
}

/* DI with a TPM key: the CSR is signed inside the TPM. */
static int run_di(WOLFFDO_CTX* ctx, WOLFFDO_KEY_TPM* keyTpm, const char* host,
                  uint16_t port, const char* devInfo, int32_t sgType)
{
    uint8_t csr[DI_KEY_SZ];
    uint8_t mfg[DI_KEY_SZ + 160u];
    size_t mfgLen = 0u;
    size_t csrLen = 0u;
    int n;
    int es384 = (sgType == WOLFFDO_SG_ES384);
    uint64_t pkType = es384 ? WOLFFDO_PK_SECP384R1 : WOLFFDO_PK_SECP256R1;
    int ret;

    if (getenv("FDO_OWNER_PK") != NULL) {
        pkType = (uint64_t)atoi(getenv("FDO_OWNER_PK"));
    }
    ret = wolfFDO_KeyTpmProvision(keyTpm, sgType);
    if (ret != 0) {
        printf("device key provisioning failed: %s (0x%x)\n",
               TPM2_GetRCString(keyTpm->lastRc), (unsigned)keyTpm->lastRc);
    }
    if (ret == 0) {
        printf("device key provisioned in the TPM\n");
        if (sgType == WOLFFDO_SG_HMLDSA65) {
            ret = wolfFDO_KeyTpmPublicRaw(keyTpm, csr, sizeof(csr), &csrLen);
        }
        else {
            n = wolfTPM2_CSR_Generate_ex(keyTpm->dev, &keyTpm->devKey,
                                         "/CN=device.wolffdo", NULL,
                                         ENCODING_TYPE_ASN1, csr,
                                         (int)sizeof(csr),
                                         es384 ? CTC_SHA384wECDSA
                                               : CTC_SHA256wECDSA,
                                         0, INVALID_DEVID);
            csrLen = (n > 0) ? (size_t)n : 0u;
            ret = (n > 0) ? 0 : -1;
        }
    }
    if (ret == 0) {
        ret = ex_mfg_info(pkType, "tpm-0001", devInfo, csr, csrLen, mfg,
                          sizeof(mfg), &mfgLen);
    }
    if (ret == 0) {
        ret = ex_report("DI", wolfFDO_DI(ctx, host, port, getenv("FDO_TLS") != NULL, mfg, mfgLen),
                        ctx);
        print_tpm_rc(keyTpm, ret);
    }
    if (ret == 0) {
        ex_print_cred(wolfFDO_GetCredential(ctx));
        printf("credential stored in TPM NV; run again to onboard\n");
    }
    return ret;
}

int main(int argc, char** argv)
{
    static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
    static WOLFFDO_CTX ctx;
    static WOLFTPM2_DEV dev;
    WOLFTPM2_KEY srk;
    WOLFFDO_KEY_TPM keyTpm;
    WOLFFDO_CRED_TPM credTpm;
    WC_RNG rng;
    EX_NET net;
    WOLFFDO_CONFIG cfg;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE modules[2];
    unsigned int moduleCount = 0u;
#ifndef WOLFFDO_NO_DOWNLOAD
    WOLFFDO_DOWNLOAD dl;
#endif
#ifndef WOLFFDO_NO_COMMAND
    WOLFFDO_COMMAND cmd;
    WOLFFDO_CMD_POSIX cmdRunner;
#endif
    EX_FILE_SINK sink;
    WOLFFDO_CRED oldCred;
    const WOLFFDO_CRED* cred;
    const char* host = (argc > 1) ? argv[1] : "127.0.0.1";
    uint16_t port = (uint16_t)((argc > 2) ? atoi(argv[2]) : 9998);
    const char* devInfo = (argc > 4) ? argv[4] : "wolffdo-tpm";
    int reset = (argc > 1) && (strcmp(argv[1], "reset") == 0);
    int handles = (argc > 1) && (strcmp(argv[1], "handles") == 0);
    int clear = (argc > 1) && (strcmp(argv[1], "clear") == 0);
    int es384 = (getenv("FDO_ES384") != NULL);
    int pq = (getenv("FDO_PQ") != NULL);
    int tpmOpen = 0;
    int ret;

#ifndef WOLFTPM_HASH_MLDSA
    if (pq) {
        printf("this build has no post-quantum TPM support\n");
        return 1;
    }
#endif
    memset(&sink, 0, sizeof(sink));
    memset(&net, 0, sizeof(net));
    sink.dir = (argc > 3) ? argv[3] : ".";

    ex_log_from_env();
    ret = wc_InitRng(&rng);
    if (ret == 0) {
        ret = wolfTPM2_Init(&dev, TPM2_IoCb, NULL);
        tpmOpen = (ret == 0);
    }
    if ((ret == 0) && clear) {
        ret = wolfTPM2_Clear(&dev);
        printf("TPM2_Clear: %s (0x%x)\n", TPM2_GetRCString(ret), (unsigned)ret);
        wolfTPM2_Cleanup(&dev);
        wc_FreeRng(&rng);
        return (ret == 0) ? 0 : 1;
    }
    if ((ret == 0) && handles) {
        ret = list_handles(&dev);
        wolfTPM2_Cleanup(&dev);
        wc_FreeRng(&rng);
        return (ret == 0) ? 0 : 1;
    }
    if (ret == 0) {
        ret = open_srk(&dev, &srk);
        if (ret != 0) {
            printf("storage key: %s (0x%x)\n", TPM2_GetRCString(ret),
                   (unsigned)ret);
        }
    }
    if (ret == 0) {
        ret = wolfFDO_CredTpmInit(&credTpm, &dev, CRED_NV_A, CRED_NV_B);
    }
    if (ret == 0) {
        ret = wolfFDO_KeyTpmInit(&keyTpm, &dev, &srk, DEVKEY_HANDLE,
                                 HMAC_HANDLE);
        if (ret == WOLFFDO_E_NOT_FOUND) {
            ret = 0;
        }
    }
    if ((ret == 0) && (getenv("FDO_TPM_SESSION") != NULL)) {
        /* "1": salted session with AES-CFB parameter encryption; the words
         * nosalt, xor and noenc vary it */
        const char* v = getenv("FDO_TPM_SESSION");
        int salted = (strstr(v, "nosalt") == NULL);
        int enc = TPM_ALG_CFB;
        if (strstr(v, "xor") != NULL) {
            enc = TPM_ALG_XOR;
        }
        else if (strstr(v, "noenc") != NULL) {
            enc = TPM_ALG_NULL;
        }
        ret = wolfFDO_KeyTpmSessionStart(&keyTpm, salted, enc);
        if (ret != 0) {
            printf("TPM session: %s (0x%x)\n", TPM2_GetRCString(keyTpm.lastRc),
                   (unsigned)keyTpm.lastRc);
        }
        else {
            printf("TPM session with parameter encryption\n");
        }
    }
    if (ret == 0) {
        ret = ex_net_init(&net);
    }
#ifndef WOLFFDO_NO_DOWNLOAD
    if (ret == 0) {
        ret = wolfFDO_DownloadInit(&dl, &exFileSink, &sink,
                                   &modules[moduleCount++]);
    }
#endif
#ifndef WOLFFDO_NO_COMMAND
    if (ret == 0) {
        wolfFDO_CmdPosixInit(&cmdRunner);
        ret = wolfFDO_CommandInit(&cmd, &wolfFDO_CmdPosix, &cmdRunner,
                                  &modules[moduleCount++]);
    }
#endif
    if (ret == 0) {
        ex_devmod(&devmod, "wolffdo-tpm", " tpm");
        memset(&cfg, 0, sizeof(cfg));
        cfg.net = net.cb;
        cfg.netCtx = net.ctx;
        cfg.key = &wolfFDO_KeyTpm;
        cfg.keyCtx = &keyTpm;
        cfg.cred = &wolfFDO_CredTpm;
        cfg.credCtx = &credTpm;
        cfg.rng = &rng;
        cfg.buf = buf;
        cfg.bufSz = sizeof(buf);
        cfg.capFlags = exCapFlags;
        cfg.capFlagsLen = sizeof(exCapFlags);
        cfg.sgType = pq ? WOLFFDO_SG_HMLDSA65
                        : es384 ? WOLFFDO_SG_ES384 : WOLFFDO_SG_ES256;
        cfg.hmacType = es384 ? WOLFFDO_HMAC_SHA384 : WOLFFDO_HMAC_SHA256;
        cfg.kexSuite = ex_kex_from_env(es384 ? WOLFFDO_KEX_ECDH384
                                             : WOLFFDO_KEX_ECDH256);
        cfg.cipher = es384 ? WOLFFDO_CIPHER_A256GCM : WOLFFDO_CIPHER_A128GCM;
        cfg.allowCredReuse = 1;
        cfg.devmod = &devmod;
        cfg.modules = modules;
        cfg.moduleCount = moduleCount;
        if (getenv("FDO_PROTVER") != NULL) {
            cfg.protVer = (uint16_t)atoi(getenv("FDO_PROTVER"));
        }
        ret = wolfFDO_Init(&ctx, &cfg);
        if (ret == WOLFFDO_E_STORAGE) {
            printf("credential store unreadable: %s (0x%x)\n",
                   TPM2_GetRCString(credTpm.lastRc),
                   (unsigned)credTpm.lastRc);
        }
    }
    if (ret == 0) {
        cred = wolfFDO_GetCredential(&ctx);
        if (reset) {
            /* objects first: a large persistent key can leave the TPM
             * without the NV room an index operation needs */
            if (cred != NULL) {
                (void)wolfFDO_KeyTpmEraseHmac(&keyTpm, cred->hmacRef,
                                              cred->hmacRefLen);
            }
            evict(&dev, DEVKEY_HANDLE);
            evict(&dev, HMAC_HANDLE);
            evict(&dev, HMAC_HANDLE + 1u);
            ret = wolfFDO_CredErase(&wolfFDO_CredTpm, &credTpm);
            if (ret != 0) {
                printf("credential erase: %s (0x%x)\n",
                       TPM2_GetRCString(credTpm.lastRc),
                       (unsigned)credTpm.lastRc);
            }
            else {
                printf("credential and TPM objects erased\n");
            }
        }
        else if (cred == NULL) {
            printf("no credential in the TPM, running DI\n");
            ret = run_di(&ctx, &keyTpm, host, port, devInfo, cfg.sgType);
        }
        else {
            ex_print_cred(cred);
            memcpy(&oldCred, cred, sizeof(oldCred));
            ret = ex_report("TO1", wolfFDO_TO1(&ctx, ex_host_arg(host), port,
                                               net.explicitTls), &ctx);
            print_tpm_rc(&keyTpm, ret);
            if (ret == 0) {
                ret = ex_report("TO2", wolfFDO_TO2(&ctx, NULL, 0u, 0), &ctx);
                print_tpm_rc(&keyTpm, ret);
            }
            if (ret == 0) {
                cred = wolfFDO_GetCredential(&ctx);
                if (wolfFDO_GetDisposition(&ctx) == WOLFFDO_DISP_RESALE) {
                    printf("new credential stored in TPM NV\n");
                    /* the old HMAC object is no longer referenced */
                    if ((cred->hmacRefLen != oldCred.hmacRefLen) ||
                        (memcmp(cred->hmacRef, oldCred.hmacRef,
                                oldCred.hmacRefLen) != 0)) {
                        (void)wolfFDO_KeyTpmEraseHmac(&keyTpm, oldCred.hmacRef,
                                                      oldCred.hmacRefLen);
                    }
                }
                else {
                    printf("credential reuse\n");
                }
            }
        }
    }
    wolfFDO_Free(&ctx);
    ex_net_free(&net);
    if (tpmOpen) {
        wolfFDO_KeyTpmSessionStop(&keyTpm);
        wolfTPM2_Cleanup(&dev);
    }
    wc_FreeRng(&rng);
    printf("%s (%d)\n", (ret == 0) ? "FDO TPM OK" : "FDO TPM FAILED", ret);
    return (ret == 0) ? 0 : 1;
}
