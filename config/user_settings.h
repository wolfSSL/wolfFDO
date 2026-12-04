/* user_settings.h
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

/* wolfSSL, wolfCOSE and wolfTPM configuration for the host build from the
 * submodules in lib/: everything the agent, the examples, the tests and
 * the fuzz harnesses use on Linux and macOS. Constrained targets carry
 * their own file (tools/size/user_settings.h is the Cortex-M profile). */

#ifndef WOLFFDO_USER_SETTINGS_H
#define WOLFFDO_USER_SETTINGS_H

/* platform */
#define SINGLE_THREADED
#define NO_MAIN_DRIVER
#define WOLFSSL_IGNORE_FILE_WARN
#define HAVE_HASHDRBG
#define WC_RNG_SEED_CB
#define WOLFSSL_PUBLIC_MP
#define WOLF_CRYPTO_CB

/* math: multi-precision single precision library, 4096-bit for RSA 3072,
 * DHKEXid15 and the TLS FFDHE group */
#define WOLFSSL_SP_MATH_ALL
#define SP_INT_BITS 4096
#define TFM_TIMING_RESISTANT
#define ECC_TIMING_RESISTANT
#define WC_RSA_BLINDING

/* hashes, HMAC, KDF */
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define WOLFSSL_SHA3
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256
#define HAVE_HKDF
#define NO_MD4
#define NO_MD5

/* AES-GCM for the TO2 session, AES-CCM for wolfCOSE, AES-CFB for TPM
 * session parameter encryption */
#define HAVE_AESGCM
#define HAVE_AESCCM
#define WOLFSSL_AES_CFB
#define GCM_TABLE_4BIT
#define WOLFSSL_AES_DIRECT

/* ECC P-256 and P-384 with key generation, certificate requests for DI */
#define HAVE_ECC
#define HAVE_ECC384
#define ECC_SHAMIR
#define WOLFSSL_KEY_GEN
#define WOLFSSL_CERT_GEN
#define WOLFSSL_CERT_REQ
#define WOLFSSL_CERT_EXT
#define WOLFSSL_ASN_TEMPLATE

/* RSA Owners (RS256, RS384, PS256, PS384) and the DHKEX suites */
#define WC_RSA_PSS
#define WOLFSSL_PSS_LONG_SALT
#define HAVE_DH
#define HAVE_FFDHE_2048
#define HAVE_DH_DEFAULT_PARAMS

/* post-quantum extension: ML-KEM-768 key exchange, ML-DSA-65 attestation;
 * the TPM attestation pre-hashes with SHA-256, below the FIPS 204 strength
 * for ML-DSA-65, which the verifier must be allowed to accept */
#define WOLFSSL_EXPERIMENTAL_SETTINGS
#define WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_HAVE_MLDSA
#define WOLFSSL_WC_DILITHIUM

/* TLS 1.3 client for the transport (src/port/net_tls.c) */
#define WOLFSSL_TLS13
#define WOLFSSL_NO_TLS12
#define NO_OLD_TLS
#define HAVE_TLS_EXTENSIONS
#define HAVE_SNI
#define WOLFSSL_IP_ALT_NAME
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define NO_SESSION_CACHE
#define NO_PSK
#define NO_RC4
#define NO_DES3
#define NO_DSA
#define NO_PKCS12
#define NO_PWDBASED

/* wolfTPM, when the TPM backend is built: an Infineon SPI TPM on the Linux
 * SPI device (chip select 1) through the wolfTPM example HAL; no vendor
 * autodetection, which probes the part with other vendors' quirks */
#ifdef WOLFFDO_TPM
    #ifdef WOLFFDO_TPM_SWTPM
        /* a TPM simulator on localhost:2321 (swtpm, ibmswtpm2, fwTPM) */
        #define WOLFTPM_SWTPM
        #define HAVE_UNISTD_H
    #else
        #define WOLFTPM_EXAMPLE_HAL
        #define WOLFTPM_SLB9672
        #define WOLFTPM_INCLUDE_IO_FILE
    #endif
    /* TPM 2.0 v1.85 post-quantum: Hash-ML-DSA device keys */
    #ifndef WOLFFDO_NO_TPM_PQC
        #define WOLFTPM_PQC
    #endif
#endif

#endif /* WOLFFDO_USER_SETTINGS_H */
