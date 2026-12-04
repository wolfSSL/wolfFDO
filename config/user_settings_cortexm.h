/* user_settings_cortexm.h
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

/* wolfCrypt, wolfCOSE and wolfFDO configuration for a Cortex-M device
 * agent: the algorithm set the FDO 2.0 device needs with the ES256
 * profile and nothing else. A target's user_settings.h defines what it
 * wants before including this file:
 *   CUSTOM_RAND_GENERATE_SEED  the entropy function (required)
 *   WOLFFDO_CORTEXM_CSR        DI sends an X.509 certificate request
 *   WOLFFDO_CORTEXM_DELEGATE   delegate chains (certificate parsing)
 *   WOLFFDO_ES384              the P-384 profile
 *   WOLFFDO_NO_SHA384          no SHA-384 (no fdo.download, SHA-256 only)
 *   WOLFFDO_CORTEXM_TLS        the TLS 1.3 client of src/port/net_tls.c;
 *                              wolfSSL then allocates from the heap
 * and the WOLFFDO_NO_* switches of its own. The footprint build in
 * tools/size and the NUCLEO-H563ZI example both use it, so the measured
 * profile is the shipped one. */

#ifndef WOLFFDO_CORTEXM_USER_SETTINGS_H
#define WOLFFDO_CORTEXM_USER_SETTINGS_H

#ifndef WOLFFDO_CORTEXM_TLS
    #define WOLFCRYPT_ONLY
#endif
#define SINGLE_THREADED
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define WOLFSSL_USER_IO
#ifndef WOLFFDO_CORTEXM_TLS
    #define NO_WOLFSSL_SMALL_STACK
#endif
#define WOLFSSL_IGNORE_FILE_WARN
#define SIZEOF_LONG_LONG 8
#define WOLFSSL_NO_SOCK
#define NO_ERROR_STRINGS
#ifndef WOLFFDO_CORTEXM_TLS
    #define WOLFSSL_NO_MALLOC
    #define NO_WOLFSSL_MEMORY
#else
    #define WOLFSSL_SMALL_STACK
#endif

/* entropy: hash DRBG seeded from the target's CUSTOM_RAND_GENERATE_SEED */
#define HAVE_HASHDRBG
#define NO_DEV_RANDOM

/* hashes and HMAC; SHA-384 goes with fdo.download and the ES384 profile */
#ifndef WOLFFDO_NO_SHA384
    #define WOLFSSL_SHA384
    #define WOLFSSL_SHA512
    #define WOLFSSL_NOSHA512_224
    #define WOLFSSL_NOSHA512_256
#else
    #define WOLFFDO_NO_DOWNLOAD
#endif
#define NO_MD4
#define NO_MD5
#define NO_SHA

/* AES-GCM for the TO2 session */
#define HAVE_AESGCM
#define GCM_SMALL
#define NO_AES_192
#define NO_AES_CBC
#define WOLFSSL_AES_DIRECT

/* ECC P-256 (and P-384) with the single precision math */
#define HAVE_ECC
#define ECC_USER_CURVES
#define ECC_TIMING_RESISTANT
#define WOLFSSL_SP_MATH
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_SMALL
#define SP_WORD_SIZE 32
#if defined(WOLFFDO_ES384) || defined(WOLFFDO_CORTEXM_TLS)
    #define HAVE_ECC384
    #define WOLFSSL_SP_384
    #define SP_INT_BITS 384
#else
    #define SP_INT_BITS 256
#endif

/* X.509 SubjectPublicKeyInfo decode only, unless delegate chains need
 * certificate parsing and the signature wrapper; the DI certificate
 * request needs the certificate writer and ECC key generation */
#ifndef WOLFFDO_CORTEXM_DELEGATE
    #if !defined(WOLFFDO_CORTEXM_CSR) && !defined(WOLFFDO_CORTEXM_TLS)
        #define NO_CERTS
    #endif
    #define NO_SIG_WRAPPER
    #define WOLFFDO_NO_DELEGATE
#endif
#ifdef WOLFFDO_CORTEXM_CSR
    #define WOLFSSL_CERT_REQ
    #define WOLFSSL_CERT_GEN
    #define WOLFSSL_KEY_GEN
#endif
#define NO_ASN_TIME
#define NO_PKCS8
#define NO_PKCS12
#define NO_PWDBASED

/* TLS 1.3 client only, ECDHE on P-256 and P-384, ECDSA server
 * certificates (P-384 is what a go-fdo -insecure-tls server presents);
 * the transport supplies the I/O callbacks */
#ifdef WOLFFDO_CORTEXM_TLS
    #define WOLFSSL_TLS13
    #define WOLFSSL_NO_TLS12
    #define NO_WOLFSSL_SERVER
    #define HAVE_TLS_EXTENSIONS
    #define HAVE_SUPPORTED_CURVES
    #define HAVE_SNI
    #define HAVE_HKDF
    #define NO_SESSION_CACHE
    #define NO_PSK
#endif

/* not used by the agent */
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_DES3
#define WOLFSSL_NO_SHAKE128
#define WOLFSSL_NO_SHAKE256
#define NO_OLD_TLS

/* wolfCOSE: COSE_Sign1 and COSE_Encrypt0 with ES256 (ES384) and the
 * external signer hook; no key serialisation, no MAC0 */
#define WOLFCOSE_ENABLE_DEPRECATED_ALGS
#define WOLFCOSE_ENABLE_EXT_SIGN
#define WOLFCOSE_NO_MAC0
#define WOLFCOSE_NO_KEY_ENCODE
#define WOLFCOSE_NO_KEY_DECODE
#ifdef WOLFFDO_ES384
    #define WOLFCOSE_ENABLE_ES384
    #define WOLFCOSE_ENABLE_HMAC384
#endif

/* wolfFDO: no post-quantum suites, module replies only in the queue
 * (devmod goes straight into the message), a 64-byte server name and no
 * error text table */
#define WOLFFDO_NO_PQC
#define WOLFFDO_SVCINFO_OUT_SZ 512
#define WOLFFDO_MAX_HOST_SZ 64
#define WOLFFDO_NO_ERROR_STRINGS

#endif /* WOLFFDO_CORTEXM_USER_SETTINGS_H */
