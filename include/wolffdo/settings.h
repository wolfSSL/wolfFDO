/* settings.h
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

#ifndef WOLFFDO_SETTINGS_H
#define WOLFFDO_SETTINGS_H

/* One configuration file: with WOLFSSL_USER_SETTINGS the user_settings.h
 * wolfSSL reads also carries the WOLFFDO_* options, and
 * WOLFFDO_USER_SETTINGS names it for a build of wolfFDO alone; without
 * either, an installed wolfSSL's options.h is taken. */
#ifdef WOLFFDO_USER_SETTINGS
    #include "user_settings.h"
#elif !defined(WOLFSSL_USER_SETTINGS)
    #include <wolfssl/options.h>
#endif
#include <wolfssl/wolfcrypt/settings.h>

/* Device attestation profile: ES256 (P-256, SHA-256, HMAC-SHA256) unless
 * WOLFFDO_ES384 selects P-384, SHA-384 and HMAC-SHA384. A configuration
 * with sgType or hmacType 0 takes these. */
#ifdef WOLFFDO_ES384
    #define WOLFFDO_SG_TYPE    WOLFFDO_SG_ES384
    #define WOLFFDO_HASH_TYPE  WOLFFDO_HASH_SHA384
    #define WOLFFDO_HMAC_TYPE  WOLFFDO_HMAC_SHA384
    #define WOLFFDO_HMAC_SECRET_SZ 64
    #define WOLFFDO_ECC_KEY_SZ 48
    #define WOLFFDO_ECC_CURVE  ECC_SECP384R1
#else
    #define WOLFFDO_SG_TYPE    WOLFFDO_SG_ES256
    #define WOLFFDO_HASH_TYPE  WOLFFDO_HASH_SHA256
    #define WOLFFDO_HMAC_TYPE  WOLFFDO_HMAC_SHA256
    #define WOLFFDO_HMAC_SECRET_SZ 16
    #define WOLFFDO_ECC_KEY_SZ 32
    #define WOLFFDO_ECC_CURVE  ECC_SECP256R1
#endif

/* Post-quantum suites are compiled in when wolfSSL provides them:
 * ML-KEM-768 key exchange unless WOLFFDO_NO_MLKEM, HashML-DSA-65
 * attestation unless WOLFFDO_NO_MLDSA, neither with WOLFFDO_NO_PQC. */
#if defined(WOLFSSL_HAVE_MLKEM) && !defined(WOLFFDO_NO_PQC) && \
    !defined(WOLFFDO_NO_MLKEM)
    #define WOLFFDO_HAVE_MLKEM
#endif
#if defined(WOLFSSL_HAVE_MLDSA) && !defined(WOLFFDO_NO_PQC) && \
    !defined(WOLFFDO_NO_MLDSA)
    #define WOLFFDO_HAVE_MLDSA
#endif

/* The ServiceInfo modules: WOLFFDO_NO_DOWNLOAD, WOLFFDO_NO_UPLOAD,
 * WOLFFDO_NO_WGET and WOLFFDO_NO_COMMAND leave fdo.download, fdo.upload,
 * fdo.wget and fdo.command out of the library. SHA-384 (and SHA-512) can
 * go with WOLFFDO_NO_SHA384 on a device without fdo.download, which checks
 * its file with it, and without the ES384 profile; the device then offers
 * SHA-256 only, and fdo.upload and fdo.wget, which hash their files with
 * SHA-384, go too. */
#ifdef WOLFFDO_NO_SHA384
    #ifndef WOLFFDO_NO_DOWNLOAD
        #error "fdo.download checks the file with SHA-384"
    #endif
    #ifndef WOLFFDO_NO_UPLOAD
        #define WOLFFDO_NO_UPLOAD
    #endif
    #ifndef WOLFFDO_NO_WGET
        #define WOLFFDO_NO_WGET
    #endif
    #ifdef WOLFFDO_ES384
        #error "the ES384 profile needs SHA-384"
    #endif
#endif

/* Message buffer: shared transmit/receive buffer supplied by the caller and
 * advertised to the Owner as maxDeviceMessageSize. A HashML-DSA-65 token
 * carries a 3309-byte signature. */
#ifndef WOLFFDO_MAX_MSG_SZ
    #ifdef WOLFFDO_HAVE_MLDSA
        #define WOLFFDO_MAX_MSG_SZ 8192
    #else
        #define WOLFFDO_MAX_MSG_SZ 4096
    #endif
#endif

/* RendezvousInfo bounds: directives per RendezvousInfo and instructions per
 * directive retained after decoding. */
#ifndef WOLFFDO_MAX_RVDIRECTIVES
    #define WOLFFDO_MAX_RVDIRECTIVES 4
#endif
#ifndef WOLFFDO_MAX_RVINSTR
    #define WOLFFDO_MAX_RVINSTR 8
#endif

/* DeviceCredential field bounds. */
#ifndef WOLFFDO_MAX_DEVINFO_SZ
    #define WOLFFDO_MAX_DEVINFO_SZ 64
#endif
#ifndef WOLFFDO_MAX_RVINFO_SZ
    #define WOLFFDO_MAX_RVINFO_SZ 512
#endif
#ifndef WOLFFDO_MAX_HMACREF_SZ
    #define WOLFFDO_MAX_HMACREF_SZ 64
#endif
/* Serialized credential image: header plus the CBOR body. */
#ifndef WOLFFDO_CRED_MAX_SZ
    #define WOLFFDO_CRED_MAX_SZ 1024
#endif

/* RVTO2Addr entries retained from a to1d blob. */
#ifndef WOLFFDO_MAX_RVTO2ADDR
    #define WOLFFDO_MAX_RVTO2ADDR 4
#endif
/* WOLFFDO_NO_ERROR_REPORT drops the ErrorMessage the Device sends the server
 * when it stops a protocol on its own; the spec recommends it but does not
 * require it. */

/* Longest host name the agent connects to (NUL included). */
#ifndef WOLFFDO_MAX_HOST_SZ
    #define WOLFFDO_MAX_HOST_SZ 128
#endif

/* Rendezvous blob retained for TO2; a delegate chain inside it needs room
 * for its certificates. */
#ifndef WOLFFDO_MAX_TO1D_SZ
    #ifdef WOLFFDO_NO_DELEGATE
        #define WOLFFDO_MAX_TO1D_SZ 512
    #else
        #define WOLFFDO_MAX_TO1D_SZ 2048
    #endif
#endif

/* Largest encoded PublicKey item kept for the replacement credential
 * (Owner2PubKey): a P-384 SubjectPublicKeyInfo fits in 128 bytes, an RSA
 * 3072 one needs 422. */
#ifndef WOLFFDO_MAX_PUBKEY_SZ
    #ifdef NO_RSA
        #define WOLFFDO_MAX_PUBKEY_SZ 160
    #else
        #define WOLFFDO_MAX_PUBKEY_SZ 448
    #endif
#endif
/* Queue for the module replies waiting for the next ServiceInfo message;
 * devmod goes straight into the message and needs no room here, so 256 is
 * enough for a device without fdo.command, which returns two output
 * streams of WOLFFDO_MAX_CMD_OUT_SZ. */
#ifndef WOLFFDO_SVCINFO_OUT_SZ
    #define WOLFFDO_SVCINFO_OUT_SZ 1024
#endif
/* Working buffer in TO2 for the COSE Enc_structure and, with RSA Owners,
 * the signature copy an RSA check works on (RSA 4096 plus the DigestInfo).
 * Signatures are made and checked from a streamed Sig_structure digest, so
 * no message has to fit here. */
#ifndef WOLFFDO_TO2_SCRATCH_SZ
    #ifdef NO_RSA
        #define WOLFFDO_TO2_SCRATCH_SZ 64
    #else
        #define WOLFFDO_TO2_SCRATCH_SZ 640
    #endif
#endif
/* Bound on TO2.DeviceSvcInfo20 / OwnerSvcInfo20 rounds, section 5.5.2. */
#ifndef WOLFFDO_MAX_SVCINFO_ROUNDS
    #define WOLFFDO_MAX_SVCINFO_ROUNDS 100000
#endif
/* fdo.download file name retained for the sink. */
#ifndef WOLFFDO_MAX_DL_NAME_SZ
    #define WOLFFDO_MAX_DL_NAME_SZ 160
#endif
/* Largest fdo.upload data chunk; the fdo-sim modules send at most 1014
 * bytes per chunk, and a chunk is cut smaller to fit one message. */
#ifndef WOLFFDO_UL_CHUNK_SZ
    #define WOLFFDO_UL_CHUNK_SZ 1014
#endif
/* fdo.wget: longest URL, the buffer that holds the response header and
 * each read, the bytes read per ServiceInfo round, the receive wait that
 * ends a round's reading, and the rounds in a row without a byte before
 * the fetch is given up. */
#ifndef WOLFFDO_MAX_URL_SZ
    #define WOLFFDO_MAX_URL_SZ 256
#endif
#ifndef WOLFFDO_WGET_BUF_SZ
    #define WOLFFDO_WGET_BUF_SZ 1024
#endif
#ifndef WOLFFDO_WGET_ROUND_SZ
    #define WOLFFDO_WGET_ROUND_SZ (256u * 1024u)
#endif
#ifndef WOLFFDO_WGET_RECV_MS
    #define WOLFFDO_WGET_RECV_MS 200u
#endif
#ifndef WOLFFDO_WGET_IDLE_ROUNDS
    #define WOLFFDO_WGET_IDLE_ROUNDS 60u
#endif
/* fdo.bmo: longest image_type, boot_args and version kept. */
#ifndef WOLFFDO_BMO_TYPE_SZ
    #define WOLFFDO_BMO_TYPE_SZ 80
#endif
#ifndef WOLFFDO_BMO_ARGS_SZ
    #define WOLFFDO_BMO_ARGS_SZ 256
#endif
#ifndef WOLFFDO_BMO_VER_SZ
    #define WOLFFDO_BMO_VER_SZ 32
#endif
/* Delegation: longest delegate certificate chain accepted (leaf first, the
 * top signed by the Owner); WOLFFDO_NO_DELEGATE refuses delegate chains in
 * TO2.ProveOVHdr20 and the rendezvous blob. */
#ifndef WOLFFDO_MAX_DELEGATE_CERTS
    #define WOLFFDO_MAX_DELEGATE_CERTS 4
#endif
/* fdo.command: command name, encoded argument list, argument count and the
 * output returned per stream (the rest is dropped). */
#ifndef WOLFFDO_MAX_CMD_SZ
    #define WOLFFDO_MAX_CMD_SZ 64
#endif
#ifndef WOLFFDO_MAX_CMD_ARGS_SZ
    #define WOLFFDO_MAX_CMD_ARGS_SZ 256
#endif
#ifndef WOLFFDO_MAX_CMD_ARGC
    #define WOLFFDO_MAX_CMD_ARGC 8
#endif
#ifndef WOLFFDO_MAX_CMD_OUT_SZ
    #define WOLFFDO_MAX_CMD_OUT_SZ 384
#endif
/* Pause between ServiceInfo rounds that carried nothing either way while a
 * module is still at work, and the longest RVDelaysec pause honored. */
#ifndef WOLFFDO_SVCINFO_IDLE_MS
    #define WOLFFDO_SVCINFO_IDLE_MS 1000
#endif
#ifndef WOLFFDO_MAX_RV_DELAY_SEC
    #define WOLFFDO_MAX_RV_DELAY_SEC 3600
#endif
/* Pause before the RendezvousInfo is tried again once every directive has
 * failed and none carried RVDelaysec: 120 s plus or minus 30 s, section
 * 3.8. */
#ifndef WOLFFDO_RV_RETRY_DELAY_SEC
    #define WOLFFDO_RV_RETRY_DELAY_SEC 120
#endif
#ifndef WOLFFDO_RV_RETRY_JITTER_SEC
    #define WOLFFDO_RV_RETRY_JITTER_SEC 30
#endif
/* Transport receive timeout unless the configuration gives one. */
#ifndef WOLFFDO_HTTP_TIMEOUT_MS
    #define WOLFFDO_HTTP_TIMEOUT_MS 30000
#endif
/* Default ServiceInfo message size when the peer gives null, section 5.5. */
#define WOLFFDO_SVCINFO_DEFAULT_SZ 1300

/* Largest CapabilityFlags byte string accepted from a peer. */
#ifndef WOLFFDO_MAX_CAPFLAGS_SZ
    #define WOLFFDO_MAX_CAPFLAGS_SZ 8
#endif

/* Authorization token echoed back to the server, including any scheme
 * prefix such as "Bearer ". */
#ifndef WOLFFDO_MAX_TOKEN_SZ
    #define WOLFFDO_MAX_TOKEN_SZ 128
#endif

/* HTTP path prefix in front of the message type: /fdo/<protver>/msg/ as
 * served by go-fdo; 200 selects the FDO 2.0 message set. */
#ifndef WOLFFDO_URL_PREFIX
    #define WOLFFDO_URL_PREFIX "/fdo/200/msg/"
#endif
/* FDO 1.1 (protocol version 101) alongside 2.0: the Device speaks the
 * version its credential was issued with; WOLFFDO_NO_PROTO_11 drops it. */
#ifndef WOLFFDO_URL_PREFIX_11
    #define WOLFFDO_URL_PREFIX_11 "/fdo/101/msg/"
#endif
#define WOLFFDO_PROTVER_11 101

#endif /* WOLFFDO_SETTINGS_H */
