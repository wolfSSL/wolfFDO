/* types.h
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

#ifndef WOLFFDO_TYPES_H
#define WOLFFDO_TYPES_H

#include <stddef.h>
#include <stdint.h>

#include <wolffdo/settings.h>
#include <wolffdo/visibility.h>
#include <wolfcose/wolfcose.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol constants and wire types of the FDO 2.0 device protocol with
 * their CBOR encoders and decoders. Applications use wolffdo.h; this layer
 * is for the protocol flows, the tests and the fuzz harnesses. */

/* ----- Protocol constants (FDO 2.0 PS, section 3) ----- */

#define WOLFFDO_PROTVER              200

#define WOLFFDO_GUID_SZ              16
#define WOLFFDO_NONCE_SZ             16
#ifdef WOLFFDO_NO_SHA384
    #define WOLFFDO_MAX_HASH_SZ      32
#else
    #define WOLFFDO_MAX_HASH_SZ      48
#endif

/* hashtype values, section 3.3.4 */
#define WOLFFDO_HASH_SHA256          (-16)
#define WOLFFDO_HASH_SHA384          (-43)
#define WOLFFDO_HMAC_SHA256          5
#define WOLFFDO_HMAC_SHA384          6

/* pkType values, section 3.3.6 */
#define WOLFFDO_PK_RSA2048RESTR      1
#define WOLFFDO_PK_RSAPKCS           5
#define WOLFFDO_PK_RSAPSS            6
#define WOLFFDO_PK_SECP256R1         10
#define WOLFFDO_PK_SECP384R1         11

/* pkEnc values, section 3.3.6 */
#define WOLFFDO_PKENC_CRYPTO         0
#define WOLFFDO_PKENC_X509           1
#define WOLFFDO_PKENC_X5CHAIN        2
#define WOLFFDO_PKENC_COSEKEY        3

/* RVVariable values, section 3.3.16 */
#define WOLFFDO_RV_DEVONLY           0
#define WOLFFDO_RV_OWNERONLY         1
#define WOLFFDO_RV_IPADDRESS         2
#define WOLFFDO_RV_DEVPORT           3
#define WOLFFDO_RV_OWNERPORT         4
#define WOLFFDO_RV_DNS               5
#define WOLFFDO_RV_SVCERTHASH        6
#define WOLFFDO_RV_CLCERTHASH        7
#define WOLFFDO_RV_USERINPUT         8
#define WOLFFDO_RV_WIFISSID          9
#define WOLFFDO_RV_WIFIPW            10
#define WOLFFDO_RV_MEDIUM            11
#define WOLFFDO_RV_PROTOCOL          12
#define WOLFFDO_RV_DELAYSEC          13
#define WOLFFDO_RV_BYPASS            14
#define WOLFFDO_RV_EXTRV             15

/* RVProtocol values */
#define WOLFFDO_RVPROT_REST          0
#define WOLFFDO_RVPROT_HTTP          1
#define WOLFFDO_RVPROT_HTTPS         2
#define WOLFFDO_RVPROT_TCP           3
#define WOLFFDO_RVPROT_TLS           4
#define WOLFFDO_RVPROT_COAPTCP       5
#define WOLFFDO_RVPROT_COAPUDP       6

/* TransportProtocol values, section 3.3.15 */
#define WOLFFDO_PROT_TCP             1
#define WOLFFDO_PROT_TLS             2
#define WOLFFDO_PROT_HTTP            3
#define WOLFFDO_PROT_COAP            4
#define WOLFFDO_PROT_HTTPS           5
#define WOLFFDO_PROT_COAPS           6

/* Message types */
#define WOLFFDO_MSG_ERROR            255
#define WOLFFDO_MSG_DI_APPSTART      10
#define WOLFFDO_MSG_DI_SETCRED       11
#define WOLFFDO_MSG_DI_SETHMAC       12
#define WOLFFDO_MSG_DI_DONE          13
#define WOLFFDO_MSG_TO1_HELLO_RV     30
#define WOLFFDO_MSG_TO1_HELLO_RV_ACK 31
#define WOLFFDO_MSG_TO1_PROVE_TO_RV  32
#define WOLFFDO_MSG_TO1_RV_REDIRECT  33
#define WOLFFDO_MSG_TO2_HELLO_PROBE  80
#define WOLFFDO_MSG_TO2_HELLO_ACK    81
#define WOLFFDO_MSG_TO2_PROVE_DEVICE 82
#define WOLFFDO_MSG_TO2_PROVE_OVHDR  83
#define WOLFFDO_MSG_TO2_GET_OVENTRY  84
#define WOLFFDO_MSG_TO2_OVENTRY      85
#define WOLFFDO_MSG_TO2_DEV_SVCINFO_RDY 86
#define WOLFFDO_MSG_TO2_SETUP_DEVICE 87
#define WOLFFDO_MSG_TO2_DEV_SVCINFO  88
#define WOLFFDO_MSG_TO2_OWNER_SVCINFO 89
#define WOLFFDO_MSG_TO2_DONE         90
#define WOLFFDO_MSG_TO2_DONE_ACK     91
/* FDO 1.1 TO2 */
#define WOLFFDO_MSG11_TO2_HELLO_DEVICE 60
#define WOLFFDO_MSG11_TO2_PROVE_OVHDR 61
#define WOLFFDO_MSG11_TO2_GET_OVENTRY 62
#define WOLFFDO_MSG11_TO2_OVENTRY    63
#define WOLFFDO_MSG11_TO2_PROVE_DEVICE 64
#define WOLFFDO_MSG11_TO2_SETUP_DEVICE 65
#define WOLFFDO_MSG11_TO2_DEV_SVCINFO_RDY 66
#define WOLFFDO_MSG11_TO2_OWNER_SVCINFO_RDY 67
#define WOLFFDO_MSG11_TO2_DEV_SVCINFO 68
#define WOLFFDO_MSG11_TO2_OWNER_SVCINFO 69
#define WOLFFDO_MSG11_TO2_DONE       70
#define WOLFFDO_MSG11_TO2_DONE2      71
/* FDO 1.1 COSE header labels: CUPHNonce and CUPHOwnerPubKey on
 * TO2.ProveOVHdr, EUPHNonce on TO2.ProveDevice */
#define WOLFFDO_HDR11_CUPH_NONCE     256
#define WOLFFDO_HDR11_CUPH_OWNER_KEY 257
#define WOLFFDO_HDR11_EUPH_NONCE     (-259)

/* FDODomainTag values for the COSE_Sign1 external_aad, section 3.3.8 */
#define WOLFFDO_AAD_OWNER_SIGN       "FDO-TO0-OwnerSign-v1"
#define WOLFFDO_AAD_PROVE_TO_RV      "FDO-TO1-ProveToRV-v1"
#define WOLFFDO_AAD_PROVE_DEVICE     "FDO-TO2-ProveDevice-v1"
#define WOLFFDO_AAD_PROVE_OVHDR      "FDO-TO2-ProveOVHdr-v1"
#define WOLFFDO_AAD_SETUP_DEVICE     "FDO-TO2-SetupDevice-v1"
#define WOLFFDO_AAD_OVENTRY          "FDO-OVEntry-v1"
/* Encoded size of [tstr] for the longest tag above */
#define WOLFFDO_MAX_AAD_SZ           32

/* ErrorMessage codes, section 5.1.1.1 */
#define WOLFFDO_EC_INVALID_JWT_TOKEN        1
#define WOLFFDO_EC_INVALID_OWNERSHIP_VOUCHER 2
#define WOLFFDO_EC_INVALID_OWNER_SIGN_BODY  3
#define WOLFFDO_EC_INVALID_IP_ADDRESS       4
#define WOLFFDO_EC_INVALID_GUID             5
#define WOLFFDO_EC_RESOURCE_NOT_FOUND       6
#define WOLFFDO_EC_SWITCH_VERSION           7
#define WOLFFDO_EC_MESSAGE_BODY_ERROR       100
#define WOLFFDO_EC_INVALID_MESSAGE_ERROR    101
#define WOLFFDO_EC_CRED_REUSE_ERROR         102
#define WOLFFDO_EC_CHANGE_CAP_ERROR         103
#define WOLFFDO_EC_DELEGATE_NOT_PERMITTED   104
#define WOLFFDO_EC_INTERNAL_SERVER_ERROR    500
/* ----- Types ----- */

/*!
    \ingroup wolfFDO_Config
    \brief Hash = [hashtype, bstr]; HMac uses the same shape with HMAC
    types.
*/
typedef struct WOLFFDO_HASH {
    int32_t type;                       /*!< WOLFFDO_HASH_* or WOLFFDO_HMAC_* */
    size_t  len;                        /*!< bytes used in val */
    uint8_t val[WOLFFDO_MAX_HASH_SZ];   /*!< the digest */
} WOLFFDO_HASH;

/* PublicKey = [pkType, pkEnc, pkBody]; body is zero-copy on decode. */
typedef struct WOLFFDO_PUBKEY {
    uint8_t        pkType;
    uint8_t        pkEnc;
    const uint8_t* body;
    size_t         bodyLen;
} WOLFFDO_PUBKEY;

/* SigInfo = [sgType, Info]; info is zero-copy on decode. */
typedef struct WOLFFDO_SIGINFO {
    int32_t        sgType;
    const uint8_t* info;
    size_t         infoLen;
} WOLFFDO_SIGINFO;

/* RendezvousInstr = [RVVariable, RVValue]; val holds the raw CBOR item that
 * was wrapped in the RVValue byte string. */
typedef struct WOLFFDO_RVINSTR {
    uint8_t        var;
    const uint8_t* val;
    size_t         valLen;
} WOLFFDO_RVINSTR;

typedef struct WOLFFDO_RVDIRECTIVE {
    size_t          count;
    WOLFFDO_RVINSTR instr[WOLFFDO_MAX_RVINSTR];
} WOLFFDO_RVDIRECTIVE;

typedef struct WOLFFDO_RVINFO {
    size_t              count;
    WOLFFDO_RVDIRECTIVE dir[WOLFFDO_MAX_RVDIRECTIVES];
} WOLFFDO_RVINFO;

/*!
    \ingroup wolfFDO_Errors
    \brief ErrorMessage = [EMErrorCode, EMPrevMsgID, EMErrorStr, EMErrorTs,
    EMErrorCID].

    A zero timestamp encodes as CBOR null.
*/
typedef struct WOLFFDO_ERRMSG {
    uint16_t    code;       /*!< WOLFFDO_EC_* error code */
    uint8_t     prevMsg;    /*!< the message type that failed */
    const char* str;        /*!< strLen bytes, not NUL-terminated, in the
                             * message buffer until the next call */
    size_t      strLen;     /*!< length of str */
    uint64_t    ts;         /*!< timestamp, 0 for none */
    uint64_t    cid;        /*!< correlation id */
} WOLFFDO_ERRMSG;

/* ----- CBOR helpers (fdo_cbor.c) ----- */

/* Begin a bstr-wrapped item: reserves room for the byte string header and
 * returns the mark needed by wolfFDO_CborWrapEnd. The item is encoded in
 * place and the header is fixed up when the wrap ends. */
WOLFFDO_API int wolfFDO_CborWrapBegin(WOLFCOSE_CBOR_CTX* ctx, size_t* mark);
WOLFFDO_API int wolfFDO_CborWrapEnd(WOLFCOSE_CBOR_CTX* ctx, size_t mark);
/* The header of a byte string of len bytes, with the bytes to follow. */
WOLFFDO_API int wolfFDO_CborBstrHead(WOLFCOSE_CBOR_CTX* ctx, size_t len);
/* An array whose item count is known only once its items are encoded:
 * room for the header is reserved at mark and the header written by
 * wolfFDO_CborArrayEnd with the count. */
WOLFFDO_API int wolfFDO_CborArrayBegin(WOLFCOSE_CBOR_CTX* ctx, size_t* mark);
WOLFFDO_API int wolfFDO_CborArrayEnd(WOLFCOSE_CBOR_CTX* ctx, size_t mark,
                                     size_t count);

/* Decode a byte string and open a decoder over its contents. */
WOLFFDO_API int wolfFDO_CborOpenBstr(WOLFCOSE_CBOR_CTX* ctx,
                                     WOLFCOSE_CBOR_CTX* inner);

/* Append an already encoded CBOR item. */
WOLFFDO_API int wolfFDO_CborEncodeRaw(WOLFCOSE_CBOR_CTX* ctx,
                                      const uint8_t* data, size_t len);

WOLFFDO_API int wolfFDO_CborDecodeBool(WOLFCOSE_CBOR_CTX* ctx, int* val);
WOLFFDO_API int wolfFDO_CborDecodeNull(WOLFCOSE_CBOR_CTX* ctx);
WOLFFDO_API int wolfFDO_CborIsNull(const WOLFCOSE_CBOR_CTX* ctx);

/* Decode an array header and require exactly count items. */
WOLFFDO_API int wolfFDO_CborExpectArray(WOLFCOSE_CBOR_CTX* ctx, size_t count);

/* Decode a byte string of exactly sz bytes into out. */
WOLFFDO_API int wolfFDO_CborDecodeFixedBstr(WOLFCOSE_CBOR_CTX* ctx,
                                            uint8_t* out, size_t sz);

/* ----- Protocol types (fdo_types.c) ----- */

WOLFFDO_API int wolfFDO_HashLen(int32_t type);
WOLFFDO_API int wolfFDO_HashEncode(WOLFCOSE_CBOR_CTX* ctx,
                                   const WOLFFDO_HASH* h);
WOLFFDO_API int wolfFDO_HashDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_HASH* h);

WOLFFDO_API int wolfFDO_PubKeyEncode(WOLFCOSE_CBOR_CTX* ctx,
                                     const WOLFFDO_PUBKEY* pk);
WOLFFDO_API int wolfFDO_PubKeyDecode(WOLFCOSE_CBOR_CTX* ctx,
                                     WOLFFDO_PUBKEY* pk);
/* The same, also returning the encoded item for hashing. */
WOLFFDO_API int wolfFDO_PubKeyDecodeRaw(WOLFCOSE_CBOR_CTX* ctx,
                                        WOLFFDO_PUBKEY* pk,
                                        const uint8_t** raw, size_t* rawLen);

WOLFFDO_API int wolfFDO_SigInfoEncode(WOLFCOSE_CBOR_CTX* ctx,
                                      const WOLFFDO_SIGINFO* si);
WOLFFDO_API int wolfFDO_SigInfoDecode(WOLFCOSE_CBOR_CTX* ctx,
                                      WOLFFDO_SIGINFO* si);

WOLFFDO_API int wolfFDO_RvInfoEncode(WOLFCOSE_CBOR_CTX* ctx,
                                     const WOLFFDO_RVINFO* rv);
WOLFFDO_API int wolfFDO_RvInfoDecode(WOLFCOSE_CBOR_CTX* ctx,
                                     WOLFFDO_RVINFO* rv);

WOLFFDO_API int wolfFDO_ErrMsgEncode(WOLFCOSE_CBOR_CTX* ctx,
                                     const WOLFFDO_ERRMSG* em);
WOLFFDO_API int wolfFDO_ErrMsgDecode(WOLFCOSE_CBOR_CTX* ctx,
                                     WOLFFDO_ERRMSG* em);

/* ----- Ownership voucher header (fdo_di.c) ----- */

/* Zero-copy view of OVHeader = [OVHProtVer, OVGuid, OVRVInfo, OVDeviceInfo,
 * OVPubKey, OVDevCertChainHash]. pubKeyRaw spans the encoded PublicKey, the
 * input to DCPubKeyHash. */
typedef struct WOLFFDO_OVHEADER {
    uint16_t       protVer;
    const uint8_t* guid;
    const uint8_t* rvInfo;
    size_t         rvInfoLen;
    const uint8_t* deviceInfo;
    size_t         deviceInfoLen;
    WOLFFDO_PUBKEY pubKey;
    const uint8_t* pubKeyRaw;
    size_t         pubKeyRawLen;
    int            haveCertChainHash;
    WOLFFDO_HASH   certChainHash;
} WOLFFDO_OVHEADER;

WOLFFDO_API int wolfFDO_OvHeaderDecode(WOLFCOSE_CBOR_CTX* ctx,
                                       WOLFFDO_OVHEADER* hdr);

/*!
    \ingroup wolfFDO_LowLevel
    \brief RVTO2AddrEntry = [RVIP, RVDNS, RVPort, RVProtocol, ?RVPref].

    ip and dns are zero-copy and NULL when the entry carries CBOR null.
*/
typedef struct WOLFFDO_RVTO2ADDR {
    const uint8_t* ip;          /*!< 4 or 16 bytes, or NULL */
    size_t         ipLen;       /*!< length of ip */
    const char*    dns;         /*!< not NUL terminated, or NULL */
    size_t         dnsLen;      /*!< length of dns */
    uint16_t       port;        /*!< the Owner port */
    uint8_t        protocol;    /*!< WOLFFDO_RVPROT_* */
} WOLFFDO_RVTO2ADDR;

/* Delegate chain, section 3.3.x: X.509 certificates in DER, leaf first; the
 * top certificate is signed by the Owner key. Pointers into the message. */
typedef struct WOLFFDO_DELEGATE_CHAIN {
    size_t         count;
    const uint8_t* der[WOLFFDO_MAX_DELEGATE_CERTS];
    size_t         len[WOLFFDO_MAX_DELEGATE_CERTS];
} WOLFFDO_DELEGATE_CHAIN;

/* DelegateChain = [bstr X509Certificate, ...]; the caller handles null. */
WOLFFDO_API int wolfFDO_DelegateChainDecode(WOLFCOSE_CBOR_CTX* ctx,
                                            WOLFFDO_DELEGATE_CHAIN* c);

/* Decoded to1d blob payload = [RVTO2Addr, to1dTo0dHash, DelegateChain].
 * Pointers reference the to1d bytes handed to wolfFDO_To1dDecode. */
typedef struct WOLFFDO_TO1D {
    size_t            count;
    WOLFFDO_RVTO2ADDR addr[WOLFFDO_MAX_RVTO2ADDR];
    WOLFFDO_HASH      to0dHash;
    int               haveDelegate;
    WOLFFDO_DELEGATE_CHAIN delegate;
} WOLFFDO_TO1D;

WOLFFDO_API int wolfFDO_To1dDecode(const uint8_t* to1d, size_t to1dLen,
                                   WOLFFDO_TO1D* out);

typedef struct WOLFFDO_HELLO_PROBE {
    const uint8_t* capFlags;
    size_t         capFlagsLen;
    const uint8_t* guid;             /* WOLFFDO_GUID_SZ bytes */
    uint16_t       maxDeviceMessageSize;
    const int32_t* hashTypes;
    size_t         hashTypesCount;
    const uint8_t* sugar;            /* WOLFFDO_NONCE_SZ bytes */
} WOLFFDO_HELLO_PROBE;

WOLFFDO_API int wolfFDO_To2EncodeHelloDeviceProbe(WOLFCOSE_CBOR_CTX* ctx,
                                                  const WOLFFDO_HELLO_PROBE* p);


#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_TYPES_H */
