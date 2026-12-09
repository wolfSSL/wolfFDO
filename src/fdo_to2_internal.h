/* fdo_to2_internal.h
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

#ifndef WOLFFDO_TO2_INTERNAL_H
#define WOLFFDO_TO2_INTERNAL_H

#include "fdo_internal.h"

/* Encrypt0 framing plus the GCM tag around a plaintext */
#define TO2_ENC_OVERHEAD     64u
/* CBOR framing of [null, bool, [ ...KV ]] around the queued items */
#define TO2_SVCINFO_OVERHEAD 8u
/* smallest maxDeviceServiceInfoSz accepted from the Owner; the spec default
 * is 1300 and devmod alone needs a few hundred bytes */
#define TO2_SVCINFO_MIN_SZ   256u
#define TO2_MAX_U16          65535u

/* What differs between the 2.0 and 1.1 message sets in the shared steps:
 * the entry and ServiceInfo message types, whether an entry travels inside
 * a byte string, the domain tag on an entry (none in 1.1) and the arity of
 * TO2.DeviceSvcInfo (no ReplacementHMac slot in 1.1). */
struct WOLFFDO_TO2_PROTO {
    uint8_t     msgGetEntry;
    uint8_t     msgEntry;
    uint8_t     msgDevSvcInfo;
    uint8_t     msgOwnerSvcInfo;
    uint8_t     entryInline;
    uint8_t     devSvcInfoArity;
    const char* entryAad;
};
typedef struct WOLFFDO_TO2_PROTO WOLFFDO_TO2_PROTO;
extern const WOLFFDO_TO2_PROTO wolfFDO_To2Proto20;
#ifndef WOLFFDO_NO_PROTO_11
extern const WOLFFDO_TO2_PROTO wolfFDO_To2Proto11;
#endif

/* What the checks need from TO2.ProveOVHdr20 (or the 1.1 ProveOVHdr). */
typedef struct WOLFFDO_OVHDR_VIEW {
    WOLFCOSE_CBOR_CTX hdrCtx;        /* the OVHeader bytes */
    WOLFFDO_OVHEADER  hdr;
    WOLFFDO_HASH      hmac;
    const uint8_t*    hmacRaw;
    size_t            hmacRawLen;
    const uint8_t*    xB;            /* the peer's key exchange parameter */
    size_t            xBLen;
    WOLFFDO_PUBKEY    ownerPk;
    const uint8_t*    ownerRaw;
    size_t            ownerRawLen;
    int               haveChain;
    WOLFFDO_DELEGATE_CHAIN chain;
} WOLFFDO_OVHDR_VIEW;

/* The ProveOVHdr payload items both versions share, after the array
 * header: bstr OVHeader, NumOVEntries, HMac, NonceTO2ProveOV. */
WOLFFDO_LOCAL int wolfFDO_To2OvHdrPrefix(WOLFFDO_TO2* t,
                                         WOLFCOSE_CBOR_CTX* ctx,
                                         WOLFFDO_OVHDR_VIEW* v);
/* Both hashes of the hello message just built, for the Owner's echo, and
 * the check of that echo; type receives the hash type the Owner chose. */
WOLFFDO_LOCAL int wolfFDO_To2HelloHashes(WOLFFDO_TO2* t, size_t len);
WOLFFDO_LOCAL int wolfFDO_To2CheckHelloHash(WOLFFDO_TO2* t,
                                            WOLFCOSE_CBOR_CTX* ctx,
                                            int32_t* type);
/* [RendezvousInfo, Guid, NonceTO2SetupDv, Owner2PubKey] signed by Owner2
 * under tag (NULL for 1.1): the GUID lands in newCred, the RendezvousInfo
 * and the PublicKey item are returned as spans into the message. */
WOLFFDO_LOCAL int wolfFDO_To2ParseNewCred(WOLFFDO_TO2* t,
                                          WOLFCOSE_CBOR_CTX* ctx,
                                          const char* tag, size_t respLen,
                                          const uint8_t** rv, size_t* rvLen,
                                          const uint8_t** pkRaw,
                                          size_t* pkRawLen);
/* Longest byte string one queued [key, bstr] item can carry whole. */
WOLFFDO_LOCAL size_t wolfFDO_To2BstrRoom(const WOLFFDO_TO2* t,
                                         size_t keyLen);
/* maxDeviceServiceInfoSz, null for the default, bounded to the buffer. */
WOLFFDO_LOCAL int wolfFDO_To2ReadMaxSvcInfo(WOLFFDO_TO2* t,
                                            WOLFCOSE_CBOR_CTX* ctx);
/* The final acknowledgement [NonceTO2SetupDv] in the upper half. */
WOLFFDO_LOCAL int wolfFDO_To2DoneAck(WOLFFDO_TO2* t, size_t respLen);
/* The header must describe this device, carry an HMAC under the DI secret
 * and the manufacturer key the credential hashes. */
WOLFFDO_LOCAL int wolfFDO_To2CheckHeader(WOLFFDO_TO2* t,
                                         const WOLFFDO_OVHDR_VIEW* v);
/* Record the Owner key hash, the manufacturer key as the first chain signer
 * and the certificate chain hash from the header. */
WOLFFDO_LOCAL int wolfFDO_To2OwnerAnchors(WOLFFDO_TO2* t,
                                          const WOLFFDO_OVHDR_VIEW* v);
/* HashPrevEntry and HashHdrInfo candidates for both hash types. */
WOLFFDO_LOCAL int wolfFDO_To2ChainAnchors(WOLFFDO_TO2* t,
                                          const WOLFFDO_OVHDR_VIEW* v);
/* Finish the key exchange with the peer parameter: SEK from the KDF. order
 * is WOLFFDO_KEX_PEER_RAND_FIRST when this side sent its parameter first. */
WOLFFDO_LOCAL int wolfFDO_To2KexDerive(WOLFFDO_TO2* t, const uint8_t* peer,
                                       size_t peerLen, int order);
/* The key exchange family behind a suite id. */
#define TO2_KEX_ECDH  0
#define TO2_KEX_DH    1
#define TO2_KEX_MLKEM 2
WOLFFDO_LOCAL int wolfFDO_To2KexKind(int suite);
/* The kexSuiteName of a suite id, NULL for one not known here. */
WOLFFDO_LOCAL const char* wolfFDO_To2SuiteName(int suite);
/* Start the key exchange: this side's parameter into param. */
WOLFFDO_LOCAL int wolfFDO_To2KexInit(WOLFFDO_TO2* t, uint8_t* param,
                                     size_t paramSz, size_t* paramLen);
/* The replacement credential and its HMAC under the new secret. */
WOLFFDO_LOCAL int wolfFDO_To2BuildNewCred(WOLFFDO_TO2* t, WOLFFDO_HASH* hmac);

/* POST len bytes of buf and expect a want reply back in buf. */
WOLFFDO_LOCAL int wolfFDO_To2Post(WOLFFDO_TO2* t, uint8_t type, size_t len,
                                  uint8_t want, size_t* respLen);

/* Send the plaintext in the upper half as a COSE_Encrypt0 and decrypt the
 * reply back into the upper half. */
WOLFFDO_LOCAL int wolfFDO_To2PostEnc(WOLFFDO_TO2* t, uint8_t type,
                                     size_t plainLen, uint8_t want,
                                     size_t* respPlainLen);
/* Send len bytes of buf in the clear and decrypt the reply into the upper
 * half (FDO 1.1 TO2.ProveDevice). */
WOLFFDO_LOCAL int wolfFDO_To2PostDecrypt(WOLFFDO_TO2* t, uint8_t type,
                                         size_t len, uint8_t want,
                                         size_t* respPlainLen);

/* Verify a tagged COSE_Sign1 from the Owner side with a domain tag. */
WOLFFDO_LOCAL int wolfFDO_To2Verify(WOLFFDO_TO2* t, WOLFFDO_VERIFY_KEY* vk,
                                    const char* tag, const uint8_t* in,
                                    size_t inLen);

WOLFFDO_LOCAL void wolfFDO_To2KexFree(WOLFFDO_TO2* t);
#ifdef WOLFFDO_HAVE_BMO
/* Keep a copy of the Owner key TO2 checked ProveOVHdr against. */
WOLFFDO_LOCAL int wolfFDO_To2KeepOwner(WOLFFDO_TO2* t,
                                       const WOLFFDO_PUBKEY* pk);
#endif

/* Protocol steps after TO2.ProveDevice20, one file each. */
WOLFFDO_LOCAL int wolfFDO_To2ProveOvHdr(WOLFFDO_TO2* t, size_t respLen);
WOLFFDO_LOCAL int wolfFDO_To2Entries(WOLFFDO_TO2* t);
WOLFFDO_LOCAL int wolfFDO_To2SetupDevice(WOLFFDO_TO2* t);
WOLFFDO_LOCAL int wolfFDO_To2SvcInfo(WOLFFDO_TO2* t);
WOLFFDO_LOCAL int wolfFDO_To2Done(WOLFFDO_TO2* t);

#ifndef WOLFFDO_NO_PROTO_11
/* FDO 1.1 TO2: HelloDevice through Done2 (fdo_to2_v11.c). */
WOLFFDO_LOCAL int wolfFDO_To2Run11(WOLFFDO_TO2* t);
#endif

#endif /* WOLFFDO_TO2_INTERNAL_H */
