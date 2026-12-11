/* crypto.h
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

#ifndef WOLFFDO_CRYPTO_H
#define WOLFFDO_CRYPTO_H

#include <wolffdo/types.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#ifndef NO_DH
#include <wolfssl/wolfcrypt/dh.h>
#endif
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/rsa.h>
#endif
#ifdef WOLFFDO_HAVE_MLKEM
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Hashing, the TO2 key derivation function, key exchange, the Entity
 * Attestation Token and the COSE helpers used by the protocol flows. */

/* ----- Crypto (fdo_crypto.c) ----- */

/* Incremental hash over several non-contiguous inputs. */
typedef struct WOLFFDO_HASH_CTX {
    int32_t type;
    union {
        wc_Sha256 sha256;
#ifndef WOLFFDO_NO_SHA384
        wc_Sha384 sha384;
#endif
    } u;
} WOLFFDO_HASH_CTX;

/* Wipe memory that held a secret; survives dead-store elimination. */
WOLFFDO_API void wolfFDO_Zero(void* mem, size_t len);
WOLFFDO_API int wolfFDO_Hash(int32_t type, const uint8_t* data, size_t len,
                             WOLFFDO_HASH* out);
/* The same with the digest written to out, and only on success. */
WOLFFDO_API int wolfFDO_HashInto(int32_t type, const uint8_t* data,
                                 size_t len, uint8_t* out, size_t outSz,
                                 size_t* outLen);

WOLFFDO_API int wolfFDO_HashInit(WOLFFDO_HASH_CTX* ctx, int32_t type);
WOLFFDO_API int wolfFDO_HashUpdate(WOLFFDO_HASH_CTX* ctx,
                                   const uint8_t* data, size_t len);
WOLFFDO_API int wolfFDO_HashFinal(WOLFFDO_HASH_CTX* ctx, WOLFFDO_HASH* out);
/* Hash of a || b. */
WOLFFDO_API int wolfFDO_Hash2(int32_t type, const uint8_t* a, size_t aLen,
                              const uint8_t* b, size_t bLen,
                              WOLFFDO_HASH* out);
/* Constant-time comparison; 1 when equal, 0 for NULL or zero length. */
WOLFFDO_API int wolfFDO_CtEqual(const uint8_t* a, const uint8_t* b,
                                size_t len);
WOLFFDO_API int wolfFDO_Hmac(int32_t type, const uint8_t* key, size_t keyLen,
                             const uint8_t* data, size_t len,
                             WOLFFDO_HASH* out);

/* SP 800-108 counter-mode KDF as profiled in section 3.7.4: single byte
 * counter, label "FIDO-KDF", context "AutomaticOnboardTunnel" followed by
 * ContextRand, L in bits as two big-endian bytes. Produces outLen bytes. */
WOLFFDO_API int wolfFDO_Kdf(int32_t hmacType, const uint8_t* shSe,
                            size_t shSeLen, const uint8_t* contextRand,
                            size_t contextRandLen, uint8_t* out,
                            size_t outLen);

/* ----- Entity Attestation Token (fdo_eat.c) ----- */

/* EAT claim labels, section 3.6 and Appendix E */
#define WOLFFDO_EAT_NONCE            10
#define WOLFFDO_EAT_UEID             256
#define WOLFFDO_EAT_FDO              (-257)
#define WOLFFDO_EAT_UEID_RAND        0x01
#define WOLFFDO_EAT_UEID_SZ          (1 + WOLFFDO_GUID_SZ)

/* Claims for TO1.ProveToRV and TO2.ProveDevice20. fdoPayload is an already
 * encoded CBOR item placed under EAT-FDO, or NULL to omit the claim. */
typedef struct WOLFFDO_EAT_CLAIMS {
    const uint8_t* nonce;            /* WOLFFDO_NONCE_SZ bytes */
    const uint8_t* guid;             /* WOLFFDO_GUID_SZ bytes */
    const uint8_t* fdoPayload;
    size_t         fdoPayloadLen;
} WOLFFDO_EAT_CLAIMS;

WOLFFDO_API int wolfFDO_EatEncodeClaims(WOLFCOSE_CBOR_CTX* ctx,
                                        const WOLFFDO_EAT_CLAIMS* claims);

/* Encode the claims into payloadBuf and sign them as a tagged COSE_Sign1
 * with the device key. aad is the encoded FDOExternalAAD for the message
 * (wolfFDO_DomainAadEncode). A key with an external signer (every key
 * backend) signs the streamed Sig_structure digest and needs no scratch;
 * a key holding its own wolfCrypt key signs through wolfCOSE in scratch. */
WOLFFDO_API int wolfFDO_EatSign(WOLFCOSE_KEY* key, int32_t alg,
                                const WOLFFDO_EAT_CLAIMS* claims,
                                const uint8_t* aad, size_t aadLen,
                                uint8_t* payloadBuf, size_t payloadSz,
                                uint8_t* scratch, size_t scratchSz,
                                uint8_t* out, size_t outSz, size_t* outLen,
                                WC_RNG* rng);

/* ----- Key exchange (fdo_kex.c) ----- */

#define WOLFFDO_MLKEM768_EK_SZ       1184
#define WOLFFDO_MLKEM768_CT_SZ       1088
#define WOLFFDO_MLKEM_SS_SZ          32
/* ECDH256 parameter in the hybrid suite: blen||x||blen||y||blen||rand */
#define WOLFFDO_ECDH256_PARAM_SZ     86
#define WOLFFDO_KEX_MAX_COORD_SZ     48
#define WOLFFDO_KEX_MAX_RAND_SZ      48
/* blen(x) || x || blen(y) || y || blen(rand) || rand */
#define WOLFFDO_KEX_ECDH_PARAM_SZ    (6 + 2 * WOLFFDO_KEX_MAX_COORD_SZ + \
                                      WOLFFDO_KEX_MAX_RAND_SZ)
/* Shx || DeviceRandom || OwnerRandom */
#define WOLFFDO_KEX_ECDH_SHSE_SZ     (WOLFFDO_KEX_MAX_COORD_SZ + \
                                      2 * WOLFFDO_KEX_MAX_RAND_SZ)
/* RFC 3526 group 15 modulus, the largest DHKEX parameter and secret */
#define WOLFFDO_DH_MAX_SZ            384
#if defined(WOLFFDO_HAVE_MLKEM)
    #define WOLFFDO_KEX_MAX_PARAM_SZ (WOLFFDO_ECDH256_PARAM_SZ + \
                                      WOLFFDO_MLKEM768_EK_SZ)
    #define WOLFFDO_KEX_MAX_SHSE_SZ  WOLFFDO_DH_MAX_SZ
#elif !defined(NO_DH)
    #define WOLFFDO_KEX_MAX_PARAM_SZ WOLFFDO_DH_MAX_SZ
    #define WOLFFDO_KEX_MAX_SHSE_SZ  WOLFFDO_DH_MAX_SZ
#else
    #define WOLFFDO_KEX_MAX_PARAM_SZ WOLFFDO_KEX_ECDH_PARAM_SZ
    #define WOLFFDO_KEX_MAX_SHSE_SZ  WOLFFDO_KEX_ECDH_SHSE_SZ
#endif
/* FDO 1.1 has no post-quantum suite: ECDH and DHKEX parameters only. */
#ifndef NO_DH
    #define WOLFFDO_KEX11_MAX_PARAM_SZ WOLFFDO_DH_MAX_SZ
#else
    #define WOLFFDO_KEX11_MAX_PARAM_SZ WOLFFDO_KEX_ECDH_PARAM_SZ
#endif
/* RSA 4096 signature, the largest Owner signature accepted */
#define WOLFFDO_RSA_MAX_SZ           512

/* ECDH key exchange state, section 3.7.3. The ephemeral key is used once. */
typedef struct WOLFFDO_KEX_ECDH {
    int     suite;
    int     coordSz;
    size_t  randLen;
    uint8_t rand[WOLFFDO_KEX_MAX_RAND_SZ];
    ecc_key key;
    int     keyInit;
} WOLFFDO_KEX_ECDH;

WOLFFDO_API int wolfFDO_KexEcdhInit(WOLFFDO_KEX_ECDH* kex, int suite,
                                    WC_RNG* rng);
/* Device parameter for TO2.ProveDevice20.xAKeyExchange. */
WOLFFDO_API int wolfFDO_KexEcdhGetParam(WOLFFDO_KEX_ECDH* kex, uint8_t* out,
                                        size_t outSz, size_t* outLen);
/* The order of the two randoms in ShSe = Shx || random || random */
#define WOLFFDO_KEX_PEER_RAND_FIRST  0
#define WOLFFDO_KEX_OWN_RAND_FIRST   1
/* FDO 2.0 order: WOLFFDO_KEX20_DEVICE_RAND_FIRST gives DeviceRandom ||
 * OwnerRandom, the 2.0 draft's order by role, which the go-fdo fdo20-merge3
 * branch and fdo-uefi-rs use; go-fdo up to PR 285 uses the Owner first. */
#ifdef WOLFFDO_KEX20_DEVICE_RAND_FIRST
    #define WOLFFDO_KEX20_ORDER        WOLFFDO_KEX_OWN_RAND_FIRST
    #define WOLFFDO_KEX20_OWNER_ORDER  WOLFFDO_KEX_PEER_RAND_FIRST
#else
    #define WOLFFDO_KEX20_ORDER        WOLFFDO_KEX_PEER_RAND_FIRST
    #define WOLFFDO_KEX20_OWNER_ORDER  WOLFFDO_KEX_OWN_RAND_FIRST
#endif

/* Combine the peer parameter into ShSe. The Device puts the Owner's random
 * first in FDO 2.0 (what go-fdo derives when the Device sends xA in
 * TO2.ProveDevice20 and the Owner answers with xB) and its own first in
 * FDO 1.1, where the Owner sends first; section 3.7.3 of the 2.0 text
 * still reads as the 1.1 order. */
WOLFFDO_API int wolfFDO_KexEcdhDerive(WOLFFDO_KEX_ECDH* kex, int order,
                                      const uint8_t* peer, size_t peerLen,
                                      uint8_t* shSe, size_t shSeSz,
                                      size_t* shSeLen);
WOLFFDO_API void wolfFDO_KexEcdhFree(WOLFFDO_KEX_ECDH* kex);

#ifndef NO_DH
/* Diffie-Hellman key exchange, section 3.7.1: RFC 3526 group 14 (2048) or
 * 15 (3072), parameters as big-endian integers, ShSe the shared secret at
 * the modulus length. Used with RSA Owner keys. */
typedef struct WOLFFDO_KEX_DH {
    int     suite;
    size_t  pSz;
    DhKey   key;
    int     keyInit;
    word32  privLen;
    uint8_t priv[WOLFFDO_DH_MAX_SZ];
} WOLFFDO_KEX_DH;

/* Generate the key pair and write the Device parameter. */
WOLFFDO_API int wolfFDO_KexDhInit(WOLFFDO_KEX_DH* kex, int suite, WC_RNG* rng,
                                  uint8_t* param, size_t paramSz,
                                  size_t* paramLen);
WOLFFDO_API int wolfFDO_KexDhDerive(WOLFFDO_KEX_DH* kex, const uint8_t* peer,
                                    size_t peerLen, uint8_t* shSe,
                                    size_t shSeSz, size_t* shSeLen);
WOLFFDO_API void wolfFDO_KexDhFree(WOLFFDO_KEX_DH* kex);
#endif

#ifdef WOLFFDO_HAVE_MLKEM
/* ML-KEM-768 key exchange, alone or hybrid with ECDH256: the Device sends
 * its encapsulation key (after the ECDH parameter in the hybrid), the Owner
 * answers with the ciphertext (after its ECDH parameter), ShSe is
 * [Shx || OwnerRandom || DeviceRandom ||] shared secret. */
typedef struct WOLFFDO_KEX_MLKEM {
    int              suite;
    int              hybrid;
    MlKemKey         key;
    int              keyInit;
    WOLFFDO_KEX_ECDH ecdh;
} WOLFFDO_KEX_MLKEM;

WOLFFDO_API int wolfFDO_KexMlKemInit(WOLFFDO_KEX_MLKEM* kex, int suite,
                                     WC_RNG* rng, uint8_t* param,
                                     size_t paramSz, size_t* paramLen);
WOLFFDO_API int wolfFDO_KexMlKemDerive(WOLFFDO_KEX_MLKEM* kex,
                                       const uint8_t* peer, size_t peerLen,
                                       uint8_t* shSe, size_t shSeSz,
                                       size_t* shSeLen);
WOLFFDO_API void wolfFDO_KexMlKemFree(WOLFFDO_KEX_MLKEM* kex);
#endif

/* ----- Key backend ----- */

/*!
    \ingroup wolfFDO_Config
    \brief The device key and the credential HMAC secret, supplied by the
    port.

    Each callback returns 0 on success; a failure is reported as
    WOLFFDO_E_CRYPTO.
*/
typedef struct WOLFFDO_KEY_CB {
    /*! Create a fresh secret and return the reference that is stored in
     *  the credential (the raw secret for the software backend, a handle
     *  for a TPM); oldRef is the reference the current credential uses,
     *  NULL at DI, and must stay usable until the new credential is
     *  committed. */
    int (*hmacGen)(void* ctx, int32_t hmacType, const uint8_t* oldRef,
                   size_t oldRefLen, uint8_t* ref, size_t refSz,
                   size_t* refLen);
    /*! Compute the HMAC of data with the referenced secret. */
    int (*hmac)(void* ctx, int32_t hmacType, const uint8_t* ref,
                size_t refLen, const uint8_t* data, size_t len,
                WOLFFDO_HASH* out);
    /*! Sign tbs (the digest for ES256, ES384, RS* and PS*, the whole
     *  Sig_structure otherwise) with the device key for algorithm alg,
     *  writing up to sigSz bytes and the length to sigLen, as
     *  WOLFCOSE_SIGN_CB. */
    int (*sign)(void* ctx, int32_t alg, const uint8_t* tbs, size_t tbsSz,
                uint8_t* sig, size_t sigSz, size_t* sigLen);
} WOLFFDO_KEY_CB;

/* ----- Delegation (fdo_delegate.c) ----- */

/* Permissions a delegate chain grants, the fdo-ekt-permit-* extended key
 * usage OIDs: a permission holds only when every certificate carries it. */
#define WOLFFDO_DLG_REDIRECT         0x01u   /* sign the rendezvous blob */
#define WOLFFDO_DLG_ONBOARD_NEW_CRED 0x02u
#define WOLFFDO_DLG_ONBOARD_REUSE    0x04u
#define WOLFFDO_DLG_ONBOARD_DISABLE  0x08u
#define WOLFFDO_DLG_ONBOARD_ANY      0x0Eu
#define WOLFFDO_DLG_PROVISION        0x40u   /* fdo.bmo artifacts, PERM.7 */

/* Check the chain: each certificate signed by the next, the top by owner,
 * issuers marked CA; perms receives the permissions the whole chain grants
 * and leaf the leaf's public key with its SubjectPublicKeyInfo copied into
 * leafSpki. Validity periods are not checked: the device has no trusted
 * clock before it is onboarded. */
WOLFFDO_API int wolfFDO_DelegateChainVerify(const WOLFFDO_DELEGATE_CHAIN* c,
                                            const WOLFFDO_PUBKEY* owner,
                                            uint32_t* perms,
                                            WOLFFDO_PUBKEY* leaf,
                                            uint8_t* leafSpki,
                                            size_t leafSpkiSz);

/* ----- COSE helpers (fdo_cose.c) ----- */

/* Encode FDOExternalAAD = [FDODomainTag]. */
WOLFFDO_API int wolfFDO_DomainAadEncode(const char* tag, uint8_t* out,
                                        size_t outSz, size_t* outLen);

/* Set up a COSE key that signs through the key backend: the curve follows
 * sgType and the signature is produced by cb->sign. */
WOLFFDO_API int wolfFDO_DevKeyInit(WOLFCOSE_KEY* key, int32_t sgType,
                                   const WOLFFDO_KEY_CB* cb, void* cbCtx);

/* The raw CBOR value under label in the unprotected header of a COSE_Sign1
 * (tagged or not); WOLFFDO_E_NOT_FOUND when absent. */
WOLFFDO_API int wolfFDO_Sign1Unprotected(const uint8_t* in, size_t inLen,
                                         int64_t label, const uint8_t** val,
                                         size_t* valLen);

/* A tagged COSE_Sign1 with protected {1: alg}, the given encoded
 * unprotected map and the external AAD, signed through the key backend
 * (ES256, ES384 or HashML-DSA-65) with the signature written straight into
 * out; scratch is not used. */
WOLFFDO_API int wolfFDO_Sign1Build(const WOLFFDO_KEY_CB* key, void* keyCtx,
                                   int32_t alg, const uint8_t* payload,
                                   size_t payloadLen, const uint8_t* aad,
                                   size_t aadLen, const uint8_t* unprot,
                                   size_t unprotLen, uint8_t* scratch,
                                   size_t scratchSz, uint8_t* out,
                                   size_t outSz, size_t* outLen);
/* The same from a bare signing callback (the wolfCOSE external signer
 * shape), the form the attestation token uses for HashML-DSA. */
WOLFFDO_API int wolfFDO_Sign1BuildCb(WOLFCOSE_SIGN_CB sign, void* signCtx,
                                     int32_t alg, const uint8_t* payload,
                                     size_t payloadLen, const uint8_t* aad,
                                     size_t aadLen, const uint8_t* unprot,
                                     size_t unprotLen, uint8_t* scratch,
                                     size_t scratchSz, uint8_t* out,
                                     size_t outSz, size_t* outLen);
/* Sig_structure = ["Signature1", protected, external_aad, payload], what a
 * COSE_Sign1 signature covers. */
WOLFFDO_API int wolfFDO_SigStructure(const uint8_t* prot, size_t protLen,
                                     const uint8_t* aad, size_t aadLen,
                                     const uint8_t* payload, size_t payloadLen,
                                     uint8_t* out, size_t outSz,
                                     size_t* outLen);
/* Its digest, computed as the structure would be encoded without holding
 * it: what the signers and verifiers here work from. */
WOLFFDO_API int wolfFDO_SigStructureHash(int32_t hashType,
                                         const uint8_t* prot, size_t protLen,
                                         const uint8_t* aad, size_t aadLen,
                                         const uint8_t* payload,
                                         size_t payloadLen, uint8_t* digest,
                                         size_t digestSz, size_t* digestLen);
/* ML-DSA-65 signature size, the HashML-DSA-65 attestation signature. */
#define WOLFFDO_HMLDSA65_SIG_SZ 3309

/* Locate the payload of a COSE_Sign1 (tagged or not) without verifying. */
WOLFFDO_API int wolfFDO_Sign1Payload(const uint8_t* in, size_t inLen,
                                     const uint8_t** payload,
                                     size_t* payloadLen);

#ifndef NO_RSA
/* Verify a COSE_Sign1 signed with an RSA Owner key: RS256/RS384 (PKCS#1
 * v1.5) or PS256/PS384 (PSS), as the protected header says; alg returns
 * the algorithm found so the caller can match it to the key type. scratch
 * holds the signature copy the check works on and the expected DigestInfo:
 * the signature size plus 128 bytes. */
WOLFFDO_API int wolfFDO_Sign1VerifyRsa(RsaKey* key, const uint8_t* in,
                                       size_t inLen, const uint8_t* aad,
                                       size_t aadLen, uint8_t* scratch,
                                       size_t scratchSz, int32_t* alg);
#endif

/* A public key the Owner side presented, loaded for signature checks. */
typedef struct WOLFFDO_VERIFY_KEY {
    int      kind;                 /* 0 none, 1 ECC, 2 RSA */
    uint8_t  pkType;
    int32_t  crv;
    union {
        ecc_key  ecc;
#ifndef NO_RSA
        RsaKey   rsa;
#endif
    } u;
} WOLFFDO_VERIFY_KEY;

/* Load an X509 (SubjectPublicKeyInfo) PublicKey of any supported type into
 * vk, which is zero-initialized or holds a key loaded before (it is freed
 * first). */
WOLFFDO_API int wolfFDO_VerifyKeyLoad(const WOLFFDO_PUBKEY* pk,
                                      WOLFFDO_VERIFY_KEY* vk);
WOLFFDO_API void wolfFDO_VerifyKeyFree(WOLFFDO_VERIFY_KEY* vk);

/* Verify a tagged COSE_Sign1 under the domain tag (NULL for none, as in
 * FDO 1.1) with an ECC or RSA key; an RSAPSS key must have signed with
 * PS*, the PKCS types with RS*, and an ECC key with the ES* of its curve.
 * Only the RSA check uses scratch. */
WOLFFDO_API int wolfFDO_Sign1VerifyKey(WOLFFDO_VERIFY_KEY* vk,
                                       const uint8_t* in, size_t inLen,
                                       const char* tag, uint8_t* scratch,
                                       size_t scratchSz);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_CRYPTO_H */
