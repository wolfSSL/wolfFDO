/* wolffdo.h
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

#ifndef WOLFFDO_H
#define WOLFFDO_H

#include <wolffdo/version.h>
#include <wolffdo/crypto.h>

#ifdef __cplusplus
extern "C" {
#endif
/* ----- Error codes ----- */

/*!
    \addtogroup wolfFDO_Errors
    @{

    Every function returns WOLFFDO_SUCCESS (0) or a negative WOLFFDO_E_*
    code unless its documentation says otherwise. A code returned by a
    backend or a ServiceInfo module reaches the application unchanged.
    Callbacks return 0 for success; what a failure means is given with each
    callback type.

    When the device stops DI, TO1 or TO2 after the server has answered, it
    sends the server an ErrorMessage (not with WOLFFDO_NO_ERROR_REPORT):
    MESSAGE_BODY_ERROR for E_BUFFER_SMALL, E_CBOR and E_LIMIT,
    INVALID_MESSAGE_ERROR for E_UNSUPPORTED, CRED_REUSE_ERROR,
    DELEGATE_NOT_PERMITTED, INVALID_OWNERSHIP_VOUCHER for E_VOUCHER,
    INTERNAL_SERVER_ERROR for E_STORAGE and INVALID_MESSAGE_ERROR
    ("verification failed") for the rest. E_NET, E_HTTP and E_PEER are not
    reported, and they are the failures wolfFDO_Onboard tries again after
    (E_PEER excepted).
*/
#define WOLFFDO_SUCCESS               0       /*!< success */
#define WOLFFDO_E_INVALID_ARG        (-1000)  /*!< a NULL or out-of-range
                                               * argument, or a call out of
                                               * order */
#define WOLFFDO_E_BUFFER_SMALL       (-1001)  /*!< a message or field does not
                                               * fit the buffer for it */
#define WOLFFDO_E_CBOR               (-1002)  /*!< a malformed message */
#define WOLFFDO_E_UNSUPPORTED        (-1003)  /*!< an algorithm, suite or
                                               * option this build does not
                                               * offer */
#define WOLFFDO_E_CRYPTO             (-1004)  /*!< a signature, MAC or
                                               * decryption failed to verify,
                                               * or a key operation failed */
#define WOLFFDO_E_LIMIT              (-1005)  /*!< a value past one of the
                                               * WOLFFDO_MAX_* bounds */
#define WOLFFDO_E_NET                (-1006)  /*!< the transport failed or
                                               * timed out */
#define WOLFFDO_E_HTTP               (-1007)  /*!< a malformed HTTP reply or
                                               * an HTTP error status */
#define WOLFFDO_E_NOT_FOUND          (-1008)  /*!< no credential, or no usable
                                               * Rendezvous or Owner address */
#define WOLFFDO_E_STORAGE            (-1009)  /*!< the credential store, key
                                               * backend or download sink
                                               * failed */
#define WOLFFDO_E_PEER               (-1010)  /*!< the server sent an
                                               * ErrorMessage
                                               * (wolfFDO_GetPeerError) */
#define WOLFFDO_E_PROTOCOL           (-1011)  /*!< an unexpected message, or a
                                               * module failure that is not a
                                               * WOLFFDO_E_* code */
#define WOLFFDO_E_CRED_REUSE         (-1012)  /*!< the Owner asked for
                                               * credential reuse and the
                                               * configuration refuses it */
#define WOLFFDO_E_INACTIVE           (-1013)  /*!< FDO disabled on this
                                               * device */
#define WOLFFDO_E_DELEGATE           (-1014)  /*!< delegate lacks the
                                               * permission */
#define WOLFFDO_E_BUILD              (-1015)  /*!< library and application
                                               * were built with different
                                               * options */
#define WOLFFDO_E_VOUCHER            (-1016)  /*!< the ownership voucher does
                                               * not check out */
#define WOLFFDO_E_LAST               WOLFFDO_E_VOUCHER /*!< the lowest code */

/*!
    \brief A short description of a WOLFFDO_E_* code.

    WOLFFDO_NO_ERROR_STRINGS leaves the table out and makes this a macro
    that gives "".

    \param ret a WOLFFDO_E_* code, or any other value
    \return a static string; "unknown" for a value that is not
    WOLFFDO_SUCCESS or a WOLFFDO_E_* code
*/
#ifndef WOLFFDO_NO_ERROR_STRINGS
WOLFFDO_API const char* wolfFDO_ErrorString(int ret);
#else
    #define wolfFDO_ErrorString(ret) ""
#endif

/*!
    \brief Debug log callback.

    Calls reach the callback only from a library built with WOLFFDO_DEBUG;
    one callback serves every context.

    Threads: a WOLFFDO_CTX and everything registered with it (transport,
    stores, modules, message buffer) belong to one thread at a time.
    Separate contexts with separate backends may run in parallel; the log
    callback is process-wide, so set it before any context runs.

    \param ctx the pointer given to wolfFDO_SetLogCb
    \param where names the step (a static string)
    \param code the message type or error code involved
    \param ret the result of the step
*/
typedef void (*WOLFFDO_LOG_CB)(void* ctx, const char* where, int code,
                               int ret);
/*!
    \brief Set the process-wide debug log callback.

    \param cb the callback, or NULL to stop logging
    \param ctx passed to every call of cb
    \sa WOLFFDO_LOG_CB
*/
WOLFFDO_API void wolfFDO_SetLogCb(WOLFFDO_LOG_CB cb, void* ctx);
/*! @} */

/* ----- Parameter values ----- */

/*!
    \addtogroup wolfFDO_Params
    @{
*/
/*! \name DeviceSgType values, section 3.3.5 (COSE algorithm identifiers) */
/*! @{ */
#define WOLFFDO_SG_ES256             (-7)     /*!< ECDSA P-256, SHA-256 */
#define WOLFFDO_SG_ES384             (-35)    /*!< ECDSA P-384, SHA-384 */
#define WOLFFDO_SG_RS256             (-257)   /*!< RSA PKCS#1 v1.5, SHA-256 */
#define WOLFFDO_SG_RS384             (-258)   /*!< RSA PKCS#1 v1.5, SHA-384 */
#define WOLFFDO_SG_PS256             (-37)    /*!< RSA-PSS, SHA-256 */
#define WOLFFDO_SG_PS384             (-38)    /*!< RSA-PSS, SHA-384 */
/*! Private-use COSE identifier (the range below -65536) for HashML-DSA-65
 *  (experimental): the Sig_structure is hashed with SHA-256 and signed as
 *  HashML-DSA with an empty context, which is what the TPM 2.0 v1.85
 *  Hash-ML-DSA keys tested produce. FIPS 204 asks for a 192-bit pre-hash at
 *  this level, so a wolfCrypt verifier needs
 *  WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH; verifiers use
 *  wc_MlDsaKey_VerifyCtxHash. Only the device attestation uses it. */
#define WOLFFDO_SG_HMLDSA65          (-65537)
/*! @} */

/*! \name Key exchange suites */
/*! @{ */
#define WOLFFDO_KEX_ECDH256          256      /*!< ECDH256 */
#define WOLFFDO_KEX_ECDH384          384      /*!< ECDH384 */
#define WOLFFDO_KEX_DHKEXID14        14       /*!< DHKEXid14 */
#define WOLFFDO_KEX_DHKEXID15        15       /*!< DHKEXid15 */
/* post-quantum suites proposed as a vendor extension */
#define WOLFFDO_KEX_MLKEM768         768      /*!< MLKEM768 (experimental
                                               * vendor extension) */
#define WOLFFDO_KEX_ECDH256_MLKEM768 1024     /*!< ECDH256MLKEM768 hybrid
                                               * (experimental vendor
                                               * extension) */
/*! @} */

/*! \name CipherSuites accepted in TO2.HelloDeviceAck20 (COSE algorithm ids) */
/*! @{ */
#define WOLFFDO_CIPHER_A128GCM       1        /*!< AES-128-GCM */
#define WOLFFDO_CIPHER_A256GCM       3        /*!< AES-256-GCM */
/*! @} */

/*! \name TO2.SetupDevice20 DispositionCode */
/*! @{ */
#define WOLFFDO_DISP_RESALE          1        /*!< a replacement credential */
#define WOLFFDO_DISP_CRED_REUSE      2        /*!< the credential is kept */
#define WOLFFDO_DISP_DISABLE         3        /*!< FDO disabled on the
                                               * device */
/*! @} */
/*! @} */

/* ----- Rendezvous targets (fdo_rv.c) ----- */

/*!
    \ingroup wolfFDO_LowLevel
    \brief One way to reach a Rendezvous Server, from a RendezvousInfo
    directive.

    dns and ip point into the RendezvousInfo bytes; dns is not NUL
    terminated. port defaults from the protocol when not given. A directive
    with only RVDelaysec has no address and asks for a pause.
*/
typedef struct WOLFFDO_RV_TARGET {
    const char*    dns;            /*!< RVDns, not NUL terminated, or NULL */
    size_t         dnsLen;         /*!< length of dns */
    const uint8_t* ip;             /*!< RVIPAddress, 4 or 16 bytes, or NULL */
    size_t         ipLen;          /*!< length of ip */
    uint16_t       port;           /*!< RVDevPort or the protocol default */
    uint8_t        protocol;       /*!< WOLFFDO_RVPROT_* */
    int            bypass;         /*!< RVBypass: this is the Owner, skip
                                    * TO1 */
    uint32_t       delaySec;       /*!< RVDelaysec */
    int            haveSvCertHash; /*!< RVSvCertHash: pin for the TLS
                                    * server */
    WOLFFDO_HASH   svCertHash;     /*!< the pin when haveSvCertHash */
} WOLFFDO_RV_TARGET;

/*!
    \ingroup wolfFDO_LowLevel
    \brief Return the next directive the Device can use.

    Directives marked RVOwnerOnly or needing user input, and malformed or
    unusable ones, are skipped.

    \param rvInfo the encoded RendezvousInfo
    \param rvInfoLen its length
    \param idx the position to start at (0 for the first); advanced past the
    directive returned
    \param t receives the directive
    \return WOLFFDO_SUCCESS with t filled
    \return WOLFFDO_E_NOT_FOUND after the last directive
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \return WOLFFDO_E_CBOR or WOLFFDO_E_LIMIT when the RendezvousInfo itself
    is malformed or past a WOLFFDO_MAX_* bound
    \sa wolfFDO_RvTargetHost
*/
WOLFFDO_API int wolfFDO_RvInfoNext(const uint8_t* rvInfo, size_t rvInfoLen,
                                   size_t* idx, WOLFFDO_RV_TARGET* t);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Whether a directive asks for TLS.

    \param t the directive
    \return 1 when the RVProtocol is https or tls, else 0
*/
WOLFFDO_API int wolfFDO_RvTargetIsTls(const WOLFFDO_RV_TARGET* t);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Host string for the transport.

    The DNS name, or the IP address in dotted (IPv4, including IPv4-mapped
    IPv6) or colon form.

    \param t the directive
    \param host receives the NUL-terminated host
    \param hostSz size of host (WOLFFDO_RV_HOST_SZ is always enough)
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_BUFFER_SMALL when host is too small
    \return WOLFFDO_E_NOT_FOUND when the directive has no address
    \return WOLFFDO_E_UNSUPPORTED for an IP address that is neither 4 nor 16
    bytes
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_RvTargetHost(const WOLFFDO_RV_TARGET* t, char* host,
                                     size_t hostSz);
/*! \ingroup wolfFDO_LowLevel
    \brief Host buffer size that always fits wolfFDO_RvTargetHost. */
#define WOLFFDO_RV_HOST_SZ WOLFFDO_MAX_HOST_SZ
/*!
    \ingroup wolfFDO_LowLevel
    \brief Host string for an Owner address from the rendezvous blob.

    \param a the RVTO2AddrEntry
    \param host receives the NUL-terminated host
    \param hostSz size of host
    \return as wolfFDO_RvTargetHost
    \sa wolfFDO_RvTargetHost
*/
WOLFFDO_API int wolfFDO_RvTo2AddrHost(const WOLFFDO_RVTO2ADDR* a, char* host,
                                      size_t hostSz);

/* ----- Device credential (fdo_cred.c) ----- */

/*!
    \ingroup wolfFDO_Credential
    \brief In-memory DeviceCredential.

    rvInfo holds the raw CBOR RendezvousInfo so it can be stored and
    replayed without re-encoding. hmacRef is either the raw HMAC secret or
    an opaque reference understood by the key backend.
*/
typedef struct WOLFFDO_CRED {
    uint32_t     gen;          /*!< store generation, highest wins */
    int          active;       /*!< 0 once an Owner disabled FDO */
    uint16_t     protVer;      /*!< 200 or 101 */
    int32_t      hmacType;     /*!< WOLFFDO_HMAC_* the voucher must use */
    size_t       deviceInfoLen; /*!< length of deviceInfo */
    char         deviceInfo[WOLFFDO_MAX_DEVINFO_SZ]; /*!< DeviceInfo */
    uint8_t      guid[WOLFFDO_GUID_SZ]; /*!< device GUID */
    size_t       rvInfoLen;    /*!< length of rvInfo */
    uint8_t      rvInfo[WOLFFDO_MAX_RVINFO_SZ]; /*!< encoded
                                                 * RendezvousInfo */
    WOLFFDO_HASH pubKeyHash;   /*!< hash of the manufacturer public key */
    size_t       hmacRefLen;   /*!< length of hmacRef */
    uint8_t      hmacRef[WOLFFDO_MAX_HMACREF_SZ]; /*!< HMAC secret or key
                                                   * backend reference */
} WOLFFDO_CRED;

/*!
    \ingroup wolfFDO_Config
    \brief Two-slot raw credential storage supplied by the port.

    \sa wolfFDO_CredLoad, wolfFDO_CredStore
*/
typedef struct WOLFFDO_CRED_CB {
    /*! Read a slot: return 0 with the slot contents (any length up to sz,
     *  garbage allowed, 0 for an empty slot) and -1 only when the storage
     *  itself could not be read, which is reported as WOLFFDO_E_STORAGE
     *  rather than as a device with no credential. */
    int (*read)(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len);
    /*! Replace a slot; non-zero on failure. */
    int (*write)(void* ctx, int slot, const uint8_t* buf, size_t len);
    /*! Leave a slot empty or holding an invalid image; non-zero on
     *  failure. */
    int (*erase)(void* ctx, int slot);
} WOLFFDO_CRED_CB;

/*!
    \ingroup wolfFDO_Credential
    \brief Size of the serialized credential header.

    A serialized credential is a WOLFFDO_CRED_HDR_SZ byte header ("WFDO",
    the format version, the 32-bit generation, the 16-bit body length and a
    CRC-32 over version, generation, length and body, all big-endian) and
    the CBOR body.
*/
#define WOLFFDO_CRED_HDR_SZ 15

/*!
    \ingroup wolfFDO_Credential
    \brief Serialize a credential.

    \param cred the credential
    \param out receives the header and body
    \param outSz size of out (WOLFFDO_CRED_MAX_SZ is always enough)
    \param outLen receives the serialized length
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_LIMIT or WOLFFDO_E_CBOR when it does not fit out
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \sa wolfFDO_CredParse
*/
WOLFFDO_API int wolfFDO_CredSerialize(const WOLFFDO_CRED* cred, uint8_t* out,
                                      size_t outSz, size_t* outLen);
/*!
    \ingroup wolfFDO_Credential
    \brief Parse a serialized credential.

    An image whose header, CRC or body does not check out is refused.

    \param in the serialized credential
    \param inLen its length
    \param cred receives the credential
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_CBOR for a bad header, CRC or body
    \return WOLFFDO_E_LIMIT for a field longer than its WOLFFDO_MAX_* bound
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \sa wolfFDO_CredSerialize
*/
WOLFFDO_API int wolfFDO_CredParse(const uint8_t* in, size_t inLen,
                                  WOLFFDO_CRED* cred);

/*!
    \ingroup wolfFDO_Credential
    \brief Load the valid slot with the highest generation.

    \param cb the credential store
    \param ctx the store's context
    \param cred receives the credential
    \param scratch working buffer for one serialized credential
    \param scratchSz its size, at least WOLFFDO_CRED_MAX_SZ
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_NOT_FOUND when neither slot holds a valid credential
    \return WOLFFDO_E_STORAGE when a slot could not be read
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_CredLoad(const WOLFFDO_CRED_CB* cb, void* ctx,
                                 WOLFFDO_CRED* cred, uint8_t* scratch,
                                 size_t scratchSz);
/*!
    \ingroup wolfFDO_Credential
    \brief Store a credential in the inactive slot.

    Bumps the generation, writes the inactive slot and verifies it by
    reading it back. On failure the previous slot is untouched and
    cred->gen reverts.

    \param cb the credential store
    \param ctx the store's context
    \param cred the credential; its generation is advanced
    \param scratch working buffer for two serialized credentials
    \param scratchSz its size, at least 2 * WOLFFDO_CRED_MAX_SZ
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_STORAGE when the write or the read-back fails
    \return WOLFFDO_E_BUFFER_SMALL when scratch is too small
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_CredStore(const WOLFFDO_CRED_CB* cb, void* ctx,
                                  WOLFFDO_CRED* cred, uint8_t* scratch,
                                  size_t scratchSz);
/*!
    \ingroup wolfFDO_Credential
    \brief Erase both slots; the device then needs a new DI.

    \param cb the credential store
    \param ctx the store's context
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_STORAGE when either slot refuses
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_CredErase(const WOLFFDO_CRED_CB* cb, void* ctx);

/*!
    \ingroup wolfFDO_Credential
    \brief IEEE CRC-32 (reflected, 0xEDB88320), the one in the credential
    header.

    \param crc the CRC so far (0 to start)
    \param data the bytes
    \param len their count
    \return the CRC continued over data
*/
WOLFFDO_API uint32_t wolfFDO_Crc32(uint32_t crc, const uint8_t* data,
                                   size_t len);

/* ----- Transport and HTTP (fdo_http.c) ----- */

/*!
    \ingroup wolfFDO_Config
    \brief Byte stream transport supplied by the port, one connection at a
    time.

    Every -1 is reported as WOLFFDO_E_NET.
*/
typedef struct WOLFFDO_NET_CB {
    /*! Open a stream to host:port. tls asks for TLS, which the port refuses
     *  with -1 when it cannot provide it; svCertHash is the server
     *  certificate hash from RendezvousInfo when there is one, else NULL. */
    int (*connect)(void* ctx, const char* host, uint16_t port, int tls,
                   const WOLFFDO_HASH* svCertHash);
    /*! Write the whole buffer, or return -1. */
    int (*send)(void* ctx, const uint8_t* buf, size_t sz);
    /*! Return 0 with up to sz bytes in got, a got of zero meaning the peer
     *  closed, and -1 on a failure or after timeoutMs without data. */
    int (*recv)(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                uint32_t timeoutMs);
    /*! Close the stream. */
    int (*close)(void* ctx);
} WOLFFDO_NET_CB;

/*!
    \ingroup wolfFDO_LowLevel
    \brief The HTTP client state, kept in WOLFFDO_CTX; the fields are
    private.
*/
typedef struct WOLFFDO_HTTP {
    /*! \cond PRIVATE */
    const WOLFFDO_NET_CB* net;
    void*       netCtx;
    const char* host;
    uint16_t    port;
    int         tls;
    uint16_t    protVer;         /* selects the message path, 200 or 101 */
    const WOLFFDO_HASH* svCertHash;
    int         connected;
    uint32_t    timeoutMs;
    size_t      tokenLen;
    char        token[WOLFFDO_MAX_TOKEN_SZ];
    /*! \endcond */
} WOLFFDO_HTTP;

/*!
    \ingroup wolfFDO_LowLevel
    \brief Set up the HTTP client over a transport.

    \param http the client state
    \param net the transport, kept by pointer
    \param netCtx the transport's context
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_HttpInit(WOLFFDO_HTTP* http, const WOLFFDO_NET_CB* net,
                                 void* netCtx);
/*!
    \ingroup wolfFDO_LowLevel
    \brief The server for the next requests; closes any open connection.

    \param http the client state
    \param host the server, kept by pointer: it must stay valid while it is
    in use
    \param port the server port
    \param tls non-zero to ask the transport for TLS
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_HttpSetServer(WOLFFDO_HTTP* http, const char* host,
                                      uint16_t port, int tls);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Protocol version for the request path; WOLFFDO_PROTVER by
    default.

    \param http the client state
    \param protVer 200 or 101
*/
WOLFFDO_API void wolfFDO_HttpSetProtVer(WOLFFDO_HTTP* http, uint16_t protVer);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Server certificate hash for the next connections; cleared by
    wolfFDO_HttpSetServer.

    \param http the client state
    \param h the hash, kept by pointer, or NULL
*/
WOLFFDO_API void wolfFDO_HttpSetServerCertHash(WOLFFDO_HTTP* http,
                                               const WOLFFDO_HASH* h);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Close the connection and forget the authorization token.

    \param http the client state
*/
WOLFFDO_API void wolfFDO_HttpReset(WOLFFDO_HTTP* http);

/*!
    \ingroup wolfFDO_LowLevel
    \brief POST one FDO message body and receive the reply body into the
    same buffer.

    An ErrorMessage reply (type 255) is returned as a success so the caller
    can decode it.

    \param http the client state
    \param msgType the FDO message type
    \param buf holds the body to send and receives the reply body
    \param bufSz size of buf
    \param bodyLen bytes of buf to send
    \param respLen receives the reply body length
    \param respType receives the Message-Type header of the reply
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_NET when the transport fails or times out
    \return WOLFFDO_E_HTTP for a malformed reply or a non-2xx status without
    an ErrorMessage
    \return WOLFFDO_E_BUFFER_SMALL when the reply does not fit buf
    \return WOLFFDO_E_INVALID_ARG for a NULL argument or no server set
*/
WOLFFDO_API int wolfFDO_HttpPost(WOLFFDO_HTTP* http, uint8_t msgType,
                                 uint8_t* buf, size_t bufSz, size_t bodyLen,
                                 size_t* respLen, uint8_t* respType);

/* ----- Device Initialize (fdo_di.c) ----- */

/*!
    \ingroup wolfFDO_LowLevel
    \brief Parameters for wolfFDO_DiRun.
*/
typedef struct WOLFFDO_DI_PARAMS {
    const uint8_t* capFlags;       /*!< CapabilityFlags item, or NULL */
    size_t         capFlagsLen;    /*!< length of capFlags */
    const uint8_t* mfgInfo;        /*!< encoded CBOR item or NULL for null */
    size_t         mfgInfoLen;     /*!< length of mfgInfo */
    int32_t        hmacType;       /*!< 0 for the profile's
                                    * WOLFFDO_HMAC_TYPE */
    uint16_t       protVer;        /*!< 0 for WOLFFDO_PROTVER, or 101 */
} WOLFFDO_DI_PARAMS;

/*!
    \ingroup wolfFDO_LowLevel
    \brief Run DI.AppStart through DI.Done and fill the credential.

    The caller stores the credential afterwards.

    \param http the client, with the manufacturer server set
    \param params the DI parameters
    \param key the key backend
    \param keyCtx its context
    \param cred receives the new credential
    \param buf the message buffer
    \param bufSz its size
    \param em receives an ErrorMessage from the server
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_PEER after an ErrorMessage, with em filled
    \return another WOLFFDO_E_* code on a local failure, after which an
    ErrorMessage is sent to the server
    \sa wolfFDO_DI
*/
WOLFFDO_API int wolfFDO_DiRun(WOLFFDO_HTTP* http,
                                 const WOLFFDO_DI_PARAMS* params,
                                 const WOLFFDO_KEY_CB* key, void* keyCtx,
                                 WOLFFDO_CRED* cred, uint8_t* buf, size_t bufSz,
                              WOLFFDO_ERRMSG* em);

/* ----- Transfer Ownership 1 (fdo_to1.c) ----- */

/*!
    \ingroup wolfFDO_LowLevel
    \brief Parameters for wolfFDO_To1Run.
*/
typedef struct WOLFFDO_TO1_PARAMS {
    const uint8_t* capFlags;       /*!< CapabilityFlags item, or NULL */
    size_t         capFlagsLen;    /*!< length of capFlags */
    int32_t        sgType;         /*!< 0 for the profile's WOLFFDO_SG_TYPE */
    uint16_t       protVer;        /*!< 0 for WOLFFDO_PROTVER, or 101 */
} WOLFFDO_TO1_PARAMS;

/*!
    \ingroup wolfFDO_LowLevel
    \brief Run TO1.HelloRV through TO1.RVRedirect against the Rendezvous
    Server selected in http.

    The first to1d blob (a tagged COSE_Sign1) is copied to to1d so it can be
    verified against the Owner key in TO2.

    \param http the client, with the Rendezvous Server set
    \param params the TO1 parameters
    \param cred the device credential
    \param devKey the device attestation key
    \param rng the random number generator
    \param buf the message buffer
    \param bufSz its size
    \param to1d receives the rendezvous blob
    \param to1dSz size of to1d (WOLFFDO_MAX_TO1D_SZ)
    \param to1dLen receives its length
    \param em receives an ErrorMessage from the server
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_PEER after an ErrorMessage, with em filled
    \return another WOLFFDO_E_* code on a local failure
    \sa wolfFDO_TO1
*/
WOLFFDO_API int wolfFDO_To1Run(WOLFFDO_HTTP* http,
                            const WOLFFDO_TO1_PARAMS* params,
                            const WOLFFDO_CRED* cred, WOLFCOSE_KEY* devKey,
                            WC_RNG* rng, uint8_t* buf, size_t bufSz,
                            uint8_t* to1d, size_t to1dSz, size_t* to1dLen,
                            WOLFFDO_ERRMSG* em);

/* ----- Transfer Ownership 2 (fdo_to2.c) ----- */

typedef struct WOLFFDO_TO2 WOLFFDO_TO2;
/* the message ids and shapes of the protocol version in use (internal) */
struct WOLFFDO_TO2_PROTO;
struct WOLFFDO_CTX;

/*!
    \ingroup wolfFDO_Modules
    \brief A ServiceInfo module.

    A non-zero return from recv or poll ends TO2: a WOLFFDO_E_* code is
    reported as it is, anything else as WOLFFDO_E_PROTOCOL.

    \sa wolfFDO_To2QueueKv
*/
typedef struct WOLFFDO_MODULE {
    const char* name;   /*!< the module name, e.g. "fdo.download" */
    /*! Called for each Owner message addressed to the module: msg is the
     *  message name after "name:" and val is one encoded CBOR item. Replies
     *  are queued with wolfFDO_To2QueueKv and go out in the next
     *  TO2.DeviceSvcInfo20. */
    int (*recv)(void* ctx, WOLFFDO_TO2* to2, const char* msg, size_t msgLen,
                const uint8_t* val, size_t valLen);
    /*! When not NULL, called once per round so a module with work in
     *  progress can queue results as they come and set busy, which keeps
     *  the exchange going until it is done. */
    int (*poll)(void* ctx, WOLFFDO_TO2* to2, int* busy);
    void (*end)(void* ctx);     /*!< TO2 is over, finished or not; NULL if
                                 * the module keeps nothing open */
    void* ctx;                  /*!< passed to every callback */
} WOLFFDO_MODULE;

/*!
    \ingroup wolfFDO_Config
    \brief devmod values sent in the first TO2.DeviceSvcInfo20, section
    3.9.2.
*/
typedef struct WOLFFDO_DEVMOD {
    const char* os;       /*!< devmod:os */
    const char* arch;     /*!< devmod:arch */
    const char* version;  /*!< devmod:version */
    const char* device;   /*!< devmod:device */
    const char* sep;      /*!< devmod:sep, the path separator */
    const char* bin;      /*!< devmod:bin, the executable type */
    const char* sn;       /*!< devmod:sn, or NULL to omit it */
} WOLFFDO_DEVMOD;

/*!
    \ingroup wolfFDO_Config
    \brief Everything the agent needs from the port and the application.

    Owned by the caller for the life of the context. The credential store
    works in scratch when one is given (two serialized credentials,
    2 * WOLFFDO_CRED_MAX_SZ), else in the message buffer, which is idle
    whenever the store runs. Without a credential store the application
    keeps the credential itself through wolfFDO_SetCredential and
    wolfFDO_GetCredential.
*/
typedef struct WOLFFDO_CONFIG {
    const WOLFFDO_NET_CB*  net;           /*!< the transport */
    void*                  netCtx;        /*!< its context */
    const WOLFFDO_KEY_CB*  key;           /*!< the key backend */
    void*                  keyCtx;        /*!< its context */
    const WOLFFDO_CRED_CB* cred;          /*!< the credential store, or NULL */
    void*                  credCtx;       /*!< its context */
    WC_RNG*                rng;           /*!< an initialized wolfCrypt RNG */
    uint8_t*               buf;           /*!< the message buffer,
                                           * WOLFFDO_MAX_MSG_SZ covers every
                                           * supported configuration */
    size_t                 bufSz;         /*!< its size */
    uint8_t*               scratch;       /*!< for the credential store: at
                                           * least 2 * WOLFFDO_CRED_MAX_SZ,
                                           * or NULL to use buf */
    size_t                 scratchSz;     /*!< its size */
    const uint8_t*         capFlags;      /*!< CapabilityFlags, or NULL */
    size_t                 capFlagsLen;   /*!< length of capFlags */
    int32_t                sgType;        /*!< 0 for the profile's default */
    int32_t                hmacType;      /*!< 0 for the profile's default */
    int                    kexSuite;      /*!< preferred WOLFFDO_KEX_* */
    int                    cipher;        /*!< preferred WOLFFDO_CIPHER_* */
    int                    requireKexSuite; /*!< no other suite is
                                             * accepted */
    int                    requireCipher; /*!< no other cipher is accepted */
    int                    allowCredReuse; /*!< accept DispCredReuse */
    const WOLFFDO_DEVMOD*  devmod;        /*!< devmod values */
    const WOLFFDO_MODULE*  modules;       /*!< modules other than devmod */
    size_t                 moduleCount;   /*!< entries in modules */
    uint32_t               timeoutMs;     /*!< 0 for the default */
    /*! Waits: RVDelaysec pauses, idle ServiceInfo rounds and the gap
     *  between onboarding attempts; NULL skips every wait. */
    int (*delayMs)(void* ctx, uint32_t ms);
    void*                  delayCtx;      /*!< passed to delayMs */
    /*! Called by wolfFDO_Onboard once TO1 has succeeded and before TO2
     *  starts, on every attempt; a device confirms its firmware image here.
     *  A non-zero return (a WOLFFDO_E_* code) ends the onboarding. */
    int (*afterTo1)(void* ctx, struct WOLFFDO_CTX* fdo);
    void*                  afterTo1Ctx;   /*!< passed to afterTo1 */
    uint32_t               idleMs;        /*!< 0 for WOLFFDO_SVCINFO_IDLE_MS */
    unsigned               retries;       /*!< further onboarding attempts
                                           * after a transport failure */
    uint32_t               retryDelayMs;  /*!< pause between attempts; 0 for
                                           * the specification's 120 s plus
                                           * or minus 30 s */
    uint16_t               protVer;       /*!< for DI: 0 for WOLFFDO_PROTVER,
                                           * or 101; TO1 and TO2 follow the
                                           * credential */
} WOLFFDO_CONFIG;

/*!
    \ingroup wolfFDO_LowLevel
    \brief TO2 state; the fields are private.

    The caller owns the message buffer: unencrypted messages use all of it,
    encrypted ones keep the plaintext in the upper half and the
    COSE_Encrypt0 in the lower half.
*/
struct WOLFFDO_TO2 {
    /*! \cond PRIVATE */
    WOLFFDO_HTTP*             http;
    const WOLFFDO_CONFIG*     cfg;
    const WOLFFDO_KEY_CB*     key;
    void*                     keyCtx;
    WOLFCOSE_KEY*             devKey;
    const WOLFFDO_CRED*       cred;
    WC_RNG*                   rng;
    uint8_t*                  buf;
    size_t                    bufSz;
    size_t                    half;
    const uint8_t*            to1d;
    size_t                    to1dLen;

    int32_t  sgType;                  /* the attestation profile in use */
    uint8_t  nonceProveDv[WOLFFDO_NONCE_SZ];
    uint8_t  nonceProveOv[WOLFFDO_NONCE_SZ];
    uint8_t  nonceSetupDv[WOLFFDO_NONCE_SZ];
    uint8_t  probeHash256[32];
#ifndef WOLFFDO_NO_SHA384
    uint8_t  probeHash384[48];
#endif

    int      kexSuite;
    union {
        WOLFFDO_KEX_ECDH  ecdh;
#ifndef NO_DH
        WOLFFDO_KEX_DH    dh;
#endif
#ifdef WOLFFDO_HAVE_MLKEM
        WOLFFDO_KEX_MLKEM mlkem;
#endif
    } kex;
    int      cipher;
    size_t   sekLen;
    uint8_t  sek[32];
    WOLFCOSE_KEY sekKey;

    WOLFFDO_VERIFY_KEY vk;            /* whichever key is being checked */
    WOLFFDO_PUBKEY signer;            /* the Owner, or its delegate leaf,
                                       * that signed ProveOVHdr20 */
    uint8_t  signerSpki[WOLFFDO_MAX_PUBKEY_SZ];
    int      delegated;
    uint32_t delegatePerms;           /* WOLFFDO_DLG_* the chain grants */
    uint8_t  ownerKeyHash[32];        /* SHA-256 of the OwnerPubKey item */
#ifdef WOLFFDO_HAVE_BMO
    WOLFFDO_PUBKEY owner;             /* the Owner key TO2 proved, for
                                       * fdo.bmo artifacts */
    uint8_t  ownerSpki[WOLFFDO_MAX_PUBKEY_SZ];
#endif
    uint8_t  mfgKeyHash[32];
    uint8_t  numEntries;
    int32_t  hmacType;
    uint8_t  prevHash256[32];         /* H[OVHeader||HMac] candidates */
    uint8_t  hdrInfoHash256[32];      /* H[Guid||DeviceInfo] candidates */
#ifndef WOLFFDO_NO_SHA384
    uint8_t  prevHash384[48];
    uint8_t  hdrInfoHash384[48];
#endif
    int      haveCertChainHash;
    WOLFFDO_HASH certChainHash;

    int      disposition;
    WOLFFDO_CRED newCred;
    size_t   owner2RawLen;
    uint8_t  owner2Raw[WOLFFDO_MAX_PUBKEY_SZ];
    size_t   maxDevSvcInfoSz;
    size_t   maxOwnerSvcInfoSz;
    size_t   maxOwnerMsgSz;           /* 0 until the Owner says */
    uint8_t  lastRecv;                /* type of the last reply received */

    size_t   outLen;
    size_t   outCount;
    uint8_t  out[WOLFFDO_SVCINFO_OUT_SZ];
    uint8_t  devmodIdx;               /* next devmod item to send */
    uint8_t  scratch[WOLFFDO_TO2_SCRATCH_SZ];
    WOLFFDO_ERRMSG* em;               /* receives a peer ErrorMessage */
    const struct WOLFFDO_TO2_PROTO* proto;
#ifndef WOLFFDO_NO_PROTO_11
    size_t   peerParamLen;            /* xA from the 1.1 ProveOVHdr */
    uint8_t  peerParam[WOLFFDO_KEX11_MAX_PARAM_SZ];
#endif
    /*! \endcond */
};

/*! \cond PRIVATE */
/* The build options that shape the structures above, as the library and
 * the application each see them; wolfFDO_Init compares the two. */
#ifdef NO_RSA
    #define WOLFFDO_BUILD_NO_RSA     1u
#else
    #define WOLFFDO_BUILD_NO_RSA     0u
#endif
#ifdef NO_DH
    #define WOLFFDO_BUILD_NO_DH      1u
#else
    #define WOLFFDO_BUILD_NO_DH      0u
#endif
#ifdef WOLFFDO_HAVE_MLKEM
    #define WOLFFDO_BUILD_MLKEM      1u
#else
    #define WOLFFDO_BUILD_MLKEM      0u
#endif
#ifdef WOLFFDO_HAVE_MLDSA
    #define WOLFFDO_BUILD_MLDSA      1u
#else
    #define WOLFFDO_BUILD_MLDSA      0u
#endif
#ifdef WOLFFDO_NO_PROTO_11
    #define WOLFFDO_BUILD_NO_11      1u
#else
    #define WOLFFDO_BUILD_NO_11      0u
#endif
#ifdef WOLFFDO_NO_DELEGATE
    #define WOLFFDO_BUILD_NO_DLG     1u
#else
    #define WOLFFDO_BUILD_NO_DLG     0u
#endif
#ifdef WOLFFDO_ES384
    #define WOLFFDO_BUILD_ES384      1u
#else
    #define WOLFFDO_BUILD_ES384      0u
#endif
#ifdef WOLFFDO_NO_SHA384
    #define WOLFFDO_BUILD_NO_SHA384  1u
#else
    #define WOLFFDO_BUILD_NO_SHA384  0u
#endif
#define WOLFFDO_BUILD_ID \
    ((uint32_t)(WOLFFDO_BUILD_NO_RSA | (WOLFFDO_BUILD_NO_DH << 1) | \
                (WOLFFDO_BUILD_MLKEM << 2) | (WOLFFDO_BUILD_MLDSA << 3) | \
                (WOLFFDO_BUILD_NO_11 << 4) | (WOLFFDO_BUILD_NO_DLG << 5) | \
                (WOLFFDO_BUILD_ES384 << 6) | (WOLFFDO_BUILD_NO_SHA384 << 7) | \
                ((uint32_t)(sizeof(WOLFFDO_TO2) & 0xFFFFu) << 16)))

/*! \endcond */

/*!
    \ingroup wolfFDO_LowLevel
    \brief Bind a TO2 run to its inputs.

    \param to2 the TO2 state
    \param http the client, with the Owner set
    \param cfg the configuration: key backend, RNG, message buffer, suite
    and cipher policy, devmod and modules
    \param devKey the device attestation key
    \param cred the device credential
    \param to1d the rendezvous blob from TO1, or NULL after RVBypass
    \param to1dLen its length
    \param em receives an ErrorMessage from the Owner
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_UNSUPPORTED for a suite or cipher this build does not
    offer
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \sa wolfFDO_To2Run, wolfFDO_To2Free
*/
WOLFFDO_API int wolfFDO_To2Init(WOLFFDO_TO2* to2, WOLFFDO_HTTP* http,
                                const WOLFFDO_CONFIG* cfg,
                                WOLFCOSE_KEY* devKey,
                                const WOLFFDO_CRED* cred,
                                const uint8_t* to1d, size_t to1dLen,
                                WOLFFDO_ERRMSG* em);

/*!
    \ingroup wolfFDO_LowLevel
    \brief Run TO2.HelloDeviceProbe through TO2.DoneAck20.

    On success the disposition tells whether the new credential
    (DispResale) replaces the current one or the current one is kept
    (DispCredReuse). Call wolfFDO_To2ModulesEnd and wolfFDO_To2Free
    afterwards whatever the outcome.

    \param to2 the TO2 state from wolfFDO_To2Init
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_PEER after an ErrorMessage from the Owner, with em
    filled
    \return another WOLFFDO_E_* code, or a module's own code, on a local
    failure, after which an ErrorMessage is sent to the Owner
    \sa wolfFDO_TO2
*/
WOLFFDO_API int wolfFDO_To2Run(WOLFFDO_TO2* to2);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Tell the modules the run is over, whatever its outcome, so a
    module with something open (a file, a running command) closes it.

    \param to2 the TO2 state
*/
WOLFFDO_API void wolfFDO_To2ModulesEnd(WOLFFDO_TO2* to2);
/*!
    \ingroup wolfFDO_LowLevel
    \brief Release the session keys and wipe the secrets the run held.

    \param to2 the TO2 state
*/
WOLFFDO_API void wolfFDO_To2Free(WOLFFDO_TO2* to2);

/*!
    \ingroup wolfFDO_Modules
    \brief Queue one ServiceInfoKV [key, bstr .cbor val] for the next
    TO2.DeviceSvcInfo20.

    The typed forms below encode the value themselves.

    \param to2 the TO2 state passed to the module
    \param key the message key, "module:message"
    \param val one complete encoded CBOR item (the bstr, tstr, int or bool
    the module defines), not raw bytes
    \param valLen its length
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_LIMIT when the queue (WOLFFDO_SVCINFO_OUT_SZ) is full
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_To2QueueKv(WOLFFDO_TO2* to2, const char* key,
                                   const uint8_t* val, size_t valLen);
/*!
    \ingroup wolfFDO_Modules
    \brief Queue a boolean ServiceInfoKV.

    \param to2 the TO2 state passed to the module
    \param key the message key
    \param value the value, non-zero for true
    \return as wolfFDO_To2QueueKv
*/
WOLFFDO_API int wolfFDO_To2QueueBool(WOLFFDO_TO2* to2, const char* key,
                                     int value);
/*!
    \ingroup wolfFDO_Modules
    \brief Queue an integer ServiceInfoKV.

    \param to2 the TO2 state passed to the module
    \param key the message key
    \param value the value
    \return as wolfFDO_To2QueueKv
*/
WOLFFDO_API int wolfFDO_To2QueueInt(WOLFFDO_TO2* to2, const char* key,
                                    int64_t value);
/*!
    \ingroup wolfFDO_Modules
    \brief Queue a byte string ServiceInfoKV.

    \param to2 the TO2 state passed to the module
    \param key the message key
    \param data the bytes (NULL only with len 0)
    \param len their count
    \return as wolfFDO_To2QueueKv
*/
WOLFFDO_API int wolfFDO_To2QueueBstr(WOLFFDO_TO2* to2, const char* key,
                                     const uint8_t* data, size_t len);
/*!
    \ingroup wolfFDO_Modules
    \brief Queue a text string ServiceInfoKV.

    \param to2 the TO2 state passed to the module
    \param key the message key
    \param s the NUL-terminated text
    \return as wolfFDO_To2QueueKv
*/
WOLFFDO_API int wolfFDO_To2QueueTstr(WOLFFDO_TO2* to2, const char* key,
                                     const char* s);

/* ----- fdo.download module (fdo_sim_download.c) ----- */

/*!
    \ingroup wolfFDO_Config
    \brief Sink for a downloaded file (fdo.download and fdo.wget).

    A non-zero return from begin or write is WOLFFDO_E_STORAGE: it ends TO2
    for fdo.download and fails the fetch for fdo.wget.
*/
typedef struct WOLFFDO_DL_SINK {
    /*! Called before the first data with the name and the length announced
     *  so far (0 when not yet known). */
    int (*begin)(void* ctx, const char* name, size_t nameLen,
                 uint32_t length);
    /*! Called with each run of data, in order. */
    int (*write)(void* ctx, const uint8_t* data, size_t len);
    /*! Called with ok set when the length and hash checked, or with ok 0
     *  for a transfer abandoned. A non-zero return turns a good file into
     *  a failed one for the Owner. */
    int (*end)(void* ctx, int ok);
} WOLFFDO_DL_SINK;

/*! \cond PRIVATE */
/* A file open on a sink with its running SHA-384, shared by fdo.download
 * and fdo.wget (internal). */
typedef struct WOLFFDO_DL_STREAM {
    const WOLFFDO_DL_SINK* sink;
    void*     sinkCtx;
    int       open;
    uint32_t  written;
    WOLFFDO_HASH_CTX hash;
} WOLFFDO_DL_STREAM;
/*! \endcond */

/*!
    \ingroup wolfFDO_Modules
    \brief fdo.download module state; the fields are private.

    Allocated by the application and kept, like the WOLFFDO_MODULE it
    fills, for as long as the module is registered. The same holds for
    WOLFFDO_COMMAND, WOLFFDO_UPLOAD and WOLFFDO_WGET.
*/
typedef struct WOLFFDO_DOWNLOAD {
    /*! \cond PRIVATE */
    WOLFFDO_DL_STREAM stream;
    size_t    nameLen;
    char      name[WOLFFDO_MAX_DL_NAME_SZ];
    int       haveLength;
    uint32_t  length;
    int       haveSha;
    uint8_t   sha384[48];
    /*! \endcond */
} WOLFFDO_DOWNLOAD;

/*!
    \ingroup wolfFDO_Modules
    \brief Fill a module for fdo.download.

    The file goes to the sink and its SHA-384 is checked against the one the
    Owner sends.

    \param dl the module state
    \param sink the download sink, which must outlive the module
    \param sinkCtx its context
    \param mod receives the module to register in WOLFFDO_CONFIG.modules
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_DownloadInit(WOLFFDO_DOWNLOAD* dl,
                                     const WOLFFDO_DL_SINK* sink,
                                     void* sinkCtx, WOLFFDO_MODULE* mod);

/* ----- fdo.command module (fdo_sim_command.c) ----- */

/*!
    \ingroup wolfFDO_Config
    \brief Runs commands for fdo.command.

    \sa wolfFDO_CommandInit
*/
typedef struct WOLFFDO_CMD_RUNNER {
    /*! Launch argv (NULL terminated); non-zero when it cannot. */
    int (*start)(void* ctx, const char* const* argv);
    /*! Called once per ServiceInfo round: move whatever output arrived
     *  since the last call into out and err (as far as they go; NULL when
     *  the Owner did not ask for the stream) and set done with exitCode
     *  once the command has ended. */
    int (*poll)(void* ctx, uint8_t* out, size_t outSz, size_t* outLen,
                uint8_t* err, size_t errSz, size_t* errLen, int* exitCode,
                int* done);
    /*! Abandon a running command. */
    int (*stop)(void* ctx);
} WOLFFDO_CMD_RUNNER;

/*!
    \ingroup wolfFDO_Modules
    \brief fdo.command module state; the fields are private.
*/
typedef struct WOLFFDO_COMMAND {
    /*! \cond PRIVATE */
    const WOLFFDO_CMD_RUNNER* runner;
    void*       runCtx;
    int         running;
    char        cmd[WOLFFDO_MAX_CMD_SZ];
    size_t      argsLen;             /* encoded [tstr...] as received */
    uint8_t     args[WOLFFDO_MAX_CMD_ARGS_SZ];
    char        argStr[WOLFFDO_MAX_CMD_ARGS_SZ];
    const char* argv[WOLFFDO_MAX_CMD_ARGC + 2];
    int         mayFail;
    int         wantStdout;
    int         wantStderr;
    uint8_t     out[WOLFFDO_MAX_CMD_OUT_SZ];
    uint8_t     err[WOLFFDO_MAX_CMD_OUT_SZ];
    /*! \endcond */
} WOLFFDO_COMMAND;

/*!
    \ingroup wolfFDO_Modules
    \brief Fill a module for fdo.command.

    The command starts when execute arrives; its output goes back as it
    arrives, round by round, and exitcode when it ends. A non-zero exit ends
    TO2 unless the Owner set may_fail. The Owner chooses the command: put
    wolfFDO_CmdAllow in front of the runner.

    \param c the module state
    \param runner the command runner, which must outlive the module
    \param runCtx its context
    \param mod receives the module to register in WOLFFDO_CONFIG.modules
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_CommandInit(WOLFFDO_COMMAND* c,
                                    const WOLFFDO_CMD_RUNNER* runner,
                                    void* runCtx, WOLFFDO_MODULE* mod);

/* ----- fdo.upload module (fdo_sim_upload.c) ----- */

/*!
    \ingroup wolfFDO_Config
    \brief Source of a file the Owner asks for by name.

    The Owner chooses the name, so the source decides what may be read.
*/
typedef struct WOLFFDO_UL_SOURCE {
    /*! Refuse (non-zero) a name it will not serve, else give the length. */
    int (*open)(void* ctx, const char* name, size_t nameLen,
                uint32_t* length);
    /*! Fill up to sz bytes; non-zero on failure. */
    int (*read)(void* ctx, uint8_t* buf, size_t sz, size_t* got);
    /*! Called once the file is sent or TO2 ends. */
    void (*close)(void* ctx);
} WOLFFDO_UL_SOURCE;

/*!
    \ingroup wolfFDO_Modules
    \brief fdo.upload module state; the fields are private.
*/
typedef struct WOLFFDO_UPLOAD {
    /*! \cond PRIVATE */
    const WOLFFDO_UL_SOURCE* src;
    void*     srcCtx;
    int       needSha;
    int       open;
    uint32_t  length;
    uint32_t  sent;
    WOLFFDO_HASH_CTX hash;
    uint8_t   chunk[WOLFFDO_UL_CHUNK_SZ];
    /*! \endcond */
} WOLFFDO_UPLOAD;

/*!
    \ingroup wolfFDO_Modules
    \brief Fill a module for fdo.upload.

    name opens the file and answers its length; the data follows a chunk
    per round, then its SHA-384 when the Owner asked with need-sha.

    \param ul the module state
    \param src the file source, which must outlive the module
    \param srcCtx its context
    \param mod receives the module to register in WOLFFDO_CONFIG.modules
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
*/
WOLFFDO_API int wolfFDO_UploadInit(WOLFFDO_UPLOAD* ul,
                                   const WOLFFDO_UL_SOURCE* src,
                                   void* srcCtx, WOLFFDO_MODULE* mod);

/* ----- fdo.wget module (fdo_sim_wget.c) ----- */

/*!
    \ingroup wolfFDO_Modules
    \brief Optional check of the URL the Owner gave, before connecting.

    Without one any http or https URL is fetched.

    \param ctx the context given to wolfFDO_WgetSetAllow
    \param host the URL host
    \param port the URL port
    \param tls non-zero for https
    \return 0 to allow, non-zero to refuse
*/
typedef int (*WOLFFDO_WGET_ALLOW)(void* ctx, const char* host, uint16_t port,
                                  int tls);

/*!
    \ingroup wolfFDO_Modules
    \brief fdo.wget module state; the fields are private.
*/
typedef struct WOLFFDO_WGET {
    /*! \cond PRIVATE */
    const WOLFFDO_NET_CB* net;
    void*     netCtx;
    WOLFFDO_DL_STREAM stream;
    WOLFFDO_WGET_ALLOW allow;
    void*     allowCtx;
    uint64_t  length;
    uint64_t  chunkLeft;
    size_t    have;
    size_t    nameLen;
    unsigned  idle;
    int       state;
    int       chunkState;
    int       chunked;
    int       haveLength;
    int       haveSha;
    int       connected;
    int       tls;
    uint16_t  port;
    uint8_t   sha384[48];
    char      name[WOLFFDO_MAX_DL_NAME_SZ];
    char      host[WOLFFDO_MAX_HOST_SZ];
    char      path[WOLFFDO_MAX_URL_SZ];
    uint8_t   buf[WOLFFDO_WGET_BUF_SZ];
    /*! \endcond */
} WOLFFDO_WGET;

/*!
    \ingroup wolfFDO_Modules
    \brief Fill a module for fdo.wget.

    name and url (and optionally sha-384) start a GET on the module's own
    connection; the body goes to the sink a slice per round, and done with
    the byte count, or error with a reason, goes back to the Owner. An https
    URL is only as trusted as the transport given here (a plain socket
    fetches http only).

    \param w the module state
    \param net the transport for the fetch, separate from TO2's
    \param netCtx its context
    \param sink the download sink, which must outlive the module
    \param sinkCtx its context
    \param mod receives the module to register in WOLFFDO_CONFIG.modules
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \sa wolfFDO_WgetSetAllow
*/
WOLFFDO_API int wolfFDO_WgetInit(WOLFFDO_WGET* w, const WOLFFDO_NET_CB* net,
                                 void* netCtx, const WOLFFDO_DL_SINK* sink,
                                 void* sinkCtx, WOLFFDO_MODULE* mod);
/*!
    \ingroup wolfFDO_Modules
    \brief Set the URL check for fdo.wget.

    \param w the module state
    \param allow the check, or NULL to fetch any URL
    \param ctx passed to allow
*/
WOLFFDO_API void wolfFDO_WgetSetAllow(WOLFFDO_WGET* w,
                                      WOLFFDO_WGET_ALLOW allow, void* ctx);

/* ----- fdo.bmo module (fdo_sim_bmo.c) ----- */

/*!
    \ingroup wolfFDO_Modules
    \brief An image offered through fdo.bmo, as image-begin described it.
*/
typedef struct WOLFFDO_BMO_IMAGE {
    char     type[WOLFFDO_BMO_TYPE_SZ];  /*!< image_type, a MIME type */
    char     bootArgs[WOLFFDO_BMO_ARGS_SZ]; /*!< boot_args, or empty */
    char     name[WOLFFDO_MAX_DL_NAME_SZ]; /*!< name, informational, may be
                                            *   cut short */
    char     version[WOLFFDO_BMO_VER_SZ]; /*!< version, informational, may
                                           *   be cut short */
    int      haveSize;                   /*!< total_size was given */
    uint32_t size;                       /*!< total_size */
    int32_t  hashType;                   /*!< WOLFFDO_HASH_SHA256 or 384 */
    int      artifact;                   /*!< authorized by a signed
                                          *   artifact, not the channel */
} WOLFFDO_BMO_IMAGE;

/*!
    \ingroup wolfFDO_Modules
    \brief Application callbacks for fdo.bmo.
*/
typedef struct WOLFFDO_BMO_CB {
    /*! Accept (return 0) or refuse an authorized image before any data, with
     *  an fdo.bmo reason code: 1 unknown type, 2 invalid format, 3 too
     *  large. Required. */
    int (*accept)(void* ctx, const WOLFFDO_BMO_IMAGE* img);
    /*! Apply an authorized set: params is the encoded array of [name, value]
     *  pairs, all applied or none. Returns the response status: 0 applied,
     *  1 applied with a caveat, 2 none applied; msg (msgSz bytes) may get a
     *  NUL-terminated note. NULL answers every set with status 2. */
    int (*set)(void* ctx, const uint8_t* params, size_t len, char* msg,
               size_t msgSz);
    /*! A trusted time in seconds since 1970 for not_before / not_after, or
     *  non-zero when the device has no clock worth trusting. NULL rejects
     *  every time-bounded artifact. */
    int (*now)(void* ctx, uint64_t* sec);
} WOLFFDO_BMO_CB;

/*! \ingroup wolfFDO_Modules
    \brief wolfFDO_BmoResult: an image arrived whole and checked */
#define WOLFFDO_BMO_IMAGE_READY 0x01
/*! \ingroup wolfFDO_Modules
    \brief wolfFDO_BmoResult: a set was applied */
#define WOLFFDO_BMO_SET_APPLIED 0x02

/*!
    \ingroup wolfFDO_Modules
    \brief fdo.bmo module state; the fields are private.
*/
typedef struct WOLFFDO_BMO {
    /*! \cond PRIVATE */
    WOLFFDO_DL_STREAM stream;
    const WOLFFDO_BMO_CB* cb;
    void*     cbCtx;
    WOLFFDO_BMO_IMAGE img;
    int       receiving;
    int       strict;
    int       result;
    uint32_t  nextChunk;
    int       haveExpected;
    uint8_t   expected[WOLFFDO_MAX_HASH_SZ];
    /*! \endcond */
} WOLFFDO_BMO;

/*!
    \ingroup wolfFDO_Modules
    \brief Fill a module for fdo.bmo (bare metal onboarding), built with
    WOLFFDO_HAVE_BMO.

    The Owner offers boot images and BIOS settings. Each image-begin and set
    is authorized by the TO2 channel (the Owner itself, or a delegate whose
    chain grants the provision permission) or by a COSE_Sign1 artifact from
    the Owner key or such a delegate; a signed message that fails a check
    is refused, never taken as unsigned. Accepted images go to the sink and
    are checked against their hash; only the inline delivery mode is
    supported. Once wolfFDO_Onboard returns, wolfFDO_BmoResult says whether
    there is an image to boot.

    \param b the module state
    \param cb the application callbacks, which must outlive the module
    \param cbCtx passed to the callbacks
    \param sink the image sink, which must outlive the module
    \param sinkCtx its context
    \param mod receives the module to register in WOLFFDO_CONFIG.modules
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument or no accept callback
    \sa wolfFDO_BmoResult
*/
WOLFFDO_API int wolfFDO_BmoInit(WOLFFDO_BMO* b, const WOLFFDO_BMO_CB* cb,
                                void* cbCtx, const WOLFFDO_DL_SINK* sink,
                                void* sinkCtx, WOLFFDO_MODULE* mod);
/*!
    \ingroup wolfFDO_Modules
    \brief Require a signed artifact for every image-begin and set, even
    from a TO2 peer allowed to provision. Off by default.

    \param b the module state
    \param on non-zero to require artifacts
*/
WOLFFDO_API void wolfFDO_BmoSetStrict(WOLFFDO_BMO* b, int on);
/*!
    \ingroup wolfFDO_Modules
    \brief What fdo.bmo delivered.

    With neither flag set nothing was provisioned, and the device must not
    treat onboarding as complete on the strength of fdo.bmo.

    \param b the module state
    \param img receives the image that is ready, when not NULL
    \return WOLFFDO_BMO_IMAGE_READY and / or WOLFFDO_BMO_SET_APPLIED, or 0
*/
WOLFFDO_API int wolfFDO_BmoResult(const WOLFFDO_BMO* b,
                                  const WOLFFDO_BMO_IMAGE** img);

/* ----- Device agent (fdo.c) ----- */

/*!
    \ingroup wolfFDO_Agent
    \brief The device agent; the fields are private.

    Allocated by the application (statically on a device without a heap).
    It keeps the WOLFFDO_CONFIG by pointer, so the configuration and
    everything it points to must outlive the context.
*/
typedef struct WOLFFDO_CTX {
    /*! \cond PRIVATE */
    const WOLFFDO_CONFIG* cfg;
    WOLFFDO_HTTP          http;
    char                  host[WOLFFDO_MAX_HOST_SZ];
    WOLFFDO_CRED          cred;
    int                   haveCred;
    WOLFCOSE_KEY          devKey;
    int                   devKeyInit;
    size_t                to1dLen;
    uint8_t               to1d[WOLFFDO_MAX_TO1D_SZ];
    int                   bypass;        /* RVBypass: the Owner is known */
    char                  bypassHost[WOLFFDO_MAX_HOST_SZ];
    uint16_t              bypassPort;
    int                   bypassTls;
    WOLFFDO_HASH          svCertHash;    /* pin from the directive in use */
    WOLFFDO_TO2           to2;
    int                   to2Active;
    WOLFFDO_ERRMSG        em;
    /*! \endcond */
} WOLFFDO_CTX;

/*!
    \ingroup wolfFDO_Agent
    \brief Bind the context to its configuration and load the credential
    from the store when one is configured.

    Called through the wolfFDO_Init macro, which passes the context size
    and WOLFFDO_BUILD_ID the application sees: the library and the
    application must have been built with the same options and buffer
    sizes. An empty credential store is a new device, not an error.

    \param ctx the context to fill
    \param cfg the configuration, kept by pointer
    \param ctxSz sizeof(WOLFFDO_CTX) as the application sees it
    \param buildId WOLFFDO_BUILD_ID as the application sees it
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_BUILD when the library was built with other options
    \return WOLFFDO_E_STORAGE when the credential store cannot be read
    \return WOLFFDO_E_INVALID_ARG for a NULL argument or a configuration
    without a transport, key backend, RNG or message buffer, or with a
    moduleCount and no modules
    \sa wolfFDO_Free
*/
WOLFFDO_API int wolfFDO_Init_ex(WOLFFDO_CTX* ctx, const WOLFFDO_CONFIG* cfg,
                                size_t ctxSz, uint32_t buildId);
/*!
    \ingroup wolfFDO_Agent
    \brief Bind the context to its configuration; see wolfFDO_Init_ex.

    _Example_
    \code
    static WOLFFDO_CTX fdo;
    static uint8_t msg[WOLFFDO_MAX_MSG_SZ];
    WOLFFDO_CONFIG cfg;
    int ret;

    memset(&cfg, 0, sizeof(cfg));
    cfg.net = &wolfFDO_NetPosix;  cfg.netCtx = &netPosix;
    cfg.key = &wolfFDO_KeySw;     cfg.keyCtx = &keySw;
    cfg.cred = &wolfFDO_CredFile; cfg.credCtx = &credFile;
    cfg.rng = &rng;
    cfg.buf = msg;
    cfg.bufSz = sizeof(msg);
    cfg.devmod = &devmod;

    ret = wolfFDO_Init(&fdo, &cfg);
    if (ret == WOLFFDO_SUCCESS) {
        ret = (wolfFDO_GetCredential(&fdo) == NULL)
            ? wolfFDO_DI(&fdo, "mfg.example.com", 8039, 0, NULL, 0)
            : wolfFDO_Onboard(&fdo);
    }
    wolfFDO_Free(&fdo);
    \endcode
*/
#define wolfFDO_Init(ctx, cfg) \
    wolfFDO_Init_ex((ctx), (cfg), sizeof(WOLFFDO_CTX), WOLFFDO_BUILD_ID)
/*!
    \ingroup wolfFDO_Agent
    \brief Release keys and connections and wipe the credential, the
    session state and the message buffer.

    \param ctx the context
*/
WOLFFDO_API void wolfFDO_Free(WOLFFDO_CTX* ctx);

/*!
    \ingroup wolfFDO_Agent
    \brief Use a credential the application keeps itself.

    The credential is copied into the context and not written to the
    credential store.

    \param ctx the context
    \param cred the credential
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG for a NULL argument
    \sa wolfFDO_GetCredential
*/
WOLFFDO_API int wolfFDO_SetCredential(WOLFFDO_CTX* ctx,
                                      const WOLFFDO_CRED* cred);
/*!
    \ingroup wolfFDO_Agent
    \brief The current credential.

    \param ctx the context
    \return the credential, or NULL before DI
*/
WOLFFDO_API const WOLFFDO_CRED* wolfFDO_GetCredential(const WOLFFDO_CTX* ctx);
/*!
    \ingroup wolfFDO_Agent
    \brief The ErrorMessage behind the last WOLFFDO_E_PEER.

    \param ctx the context
    \return the ErrorMessage (NULL for a NULL ctx); its str is not NUL
    terminated (strLen bytes), points into the message buffer and is valid
    until the next protocol run
*/
WOLFFDO_API const WOLFFDO_ERRMSG* wolfFDO_GetPeerError(
    const WOLFFDO_CTX* ctx);

/*!
    \ingroup wolfFDO_Agent
    \brief Device Initialize at the manufacturer.

    The new credential is stored on success, replacing any earlier one.

    \param ctx the context
    \param host the manufacturer server
    \param port its port
    \param tls non-zero for TLS
    \param mfgInfo the encoded DeviceMfgInfo item, or NULL for null
    \param mfgInfoLen its length
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_PEER after an ErrorMessage (wolfFDO_GetPeerError)
    \return WOLFFDO_E_STORAGE when the credential cannot be stored
    \return another WOLFFDO_E_* code on a failure
*/
WOLFFDO_API int wolfFDO_DI(WOLFFDO_CTX* ctx, const char* host, uint16_t port,
                           int tls, const uint8_t* mfgInfo, size_t mfgInfoLen);

/*!
    \ingroup wolfFDO_Agent
    \brief Transfer Ownership 1.

    With a NULL host the RendezvousInfo directives in the credential are
    tried in order until a Rendezvous Server answers (the DNS name first,
    then the IP address of the same directive); a directive marked RVBypass
    names the Owner and skips TO1.

    \param ctx the context
    \param host a Rendezvous Server, or NULL to use the credential
    \param port its port (ignored with a NULL host)
    \param tls non-zero for TLS (ignored with a NULL host)
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INACTIVE once an Owner has disabled FDO on this device
    \return WOLFFDO_E_NOT_FOUND without a credential or a usable directive
    \return another WOLFFDO_E_* code on a failure
    \sa wolfFDO_Onboard
*/
WOLFFDO_API int wolfFDO_TO1(WOLFFDO_CTX* ctx, const char* host, uint16_t port,
                            int tls);

/*!
    \ingroup wolfFDO_Agent
    \brief Transfer Ownership 2.

    With a NULL host the Owner addresses from the rendezvous blob (or the
    RVBypass directive) are tried in order. On DispResale the replacement
    credential is stored and becomes current.

    \param ctx the context
    \param host the Owner, or NULL to use the result of TO1
    \param port its port (ignored with a NULL host)
    \param tls non-zero for TLS (ignored with a NULL host)
    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_NOT_FOUND without a credential or an Owner address
    \return WOLFFDO_E_PEER after an ErrorMessage (wolfFDO_GetPeerError)
    \return another WOLFFDO_E_* code, or a module's own code, on a failure
    \sa wolfFDO_GetDisposition
*/
WOLFFDO_API int wolfFDO_TO2(WOLFFDO_CTX* ctx, const char* host, uint16_t port,
                            int tls);

/*!
    \ingroup wolfFDO_Agent
    \brief Onboard: TO1 then TO2 from the credential alone.

    afterTo1 runs in between. A transport failure (E_NET, E_HTTP) is tried
    again up to retries times; FDO has no session resumption, so a new TO2
    starts every module, fdo.download included, from the beginning. The
    pause between attempts is retryDelayMs, or the specification's 120 s
    plus or minus 30 s when that is 0.

    \param ctx the context
    \return WOLFFDO_SUCCESS on success
    \return the last attempt's code otherwise, as wolfFDO_TO1 and
    wolfFDO_TO2
*/
WOLFFDO_API int wolfFDO_Onboard(WOLFFDO_CTX* ctx);

/*!
    \ingroup wolfFDO_Agent
    \brief The disposition of the last TO2 that completed.

    \param ctx the context
    \return a WOLFFDO_DISP_* code, or 0
*/
WOLFFDO_API int wolfFDO_GetDisposition(const WOLFFDO_CTX* ctx);
/*!
    \ingroup wolfFDO_Agent
    \brief The key exchange suite of the last TO2 that completed.

    \param ctx the context
    \return a WOLFFDO_KEX_* suite, or 0
*/
WOLFFDO_API int wolfFDO_GetKexSuite(const WOLFFDO_CTX* ctx);


#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_H */
