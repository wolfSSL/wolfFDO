/* mock_owner.h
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

/* A Manufacturer, Rendezvous Server and Owner in one behind the transport
 * callbacks: enough of the server side of FDO 2.0 to run DI, TO1 and TO2
 * end to end in a test, with switches that break individual steps. */

#ifndef WOLFFDO_MOCK_OWNER_H
#define WOLFFDO_MOCK_OWNER_H

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_sw.h>

#define MOCK_SPKI_SZ   640
#define MOCK_HDR_SZ    512
#define MOCK_MSG_SZ    8192

typedef struct MOCK_OWNER {
    WC_RNG      rng;
    ecc_key     mfgKey;             /* OVPubKey, signs entry 0 */
    ecc_key     ownerKey;           /* ProveOVHdr20, to1d, SetupDevice20 */
#ifndef NO_RSA
    RsaKey      ownerRsa;           /* the Owner key when ownerRsaInit */
#endif
    int         ownerRsaInit;
    uint8_t     ownerPkType;        /* WOLFFDO_PK_* of the Owner key */
    uint8_t     mfgPkType;
    int32_t     hashType;           /* chain hashes follow the device's HMAC */
    ecc_key     otherKey;           /* a key the device must not trust */
    ecc_key     midKey;             /* signs entry 1 of a two-entry chain */
    uint8_t     midSpki[MOCK_SPKI_SZ];
    size_t      midSpkiLen;
    uint8_t     entry0[MOCK_MSG_SZ / 2];
    size_t      entry0Len;
    uint8_t     mfgSpki[MOCK_SPKI_SZ];
    size_t      mfgSpkiLen;
    uint8_t     ownerSpki[MOCK_SPKI_SZ];
    size_t      ownerSpkiLen;
    uint8_t     otherSpki[MOCK_SPKI_SZ];
    size_t      otherSpkiLen;
    uint8_t     guid[WOLFFDO_GUID_SZ];
    uint8_t     ovHeader[MOCK_HDR_SZ];
    size_t      ovHeaderLen;
    uint8_t     hmacRaw[64];        /* the HMac item from DI.SetHMAC */
    size_t      hmacRawLen;
    int         haveHmac;

    /* TO2 session */
    uint8_t     nonceProveDv[WOLFFDO_NONCE_SZ];
    uint8_t     nonceSetupDv[WOLFFDO_NONCE_SZ];
    WOLFFDO_HASH probeHash;
    WOLFFDO_KEX_ECDH kex;
#ifndef NO_DH
    WOLFFDO_KEX_DH dh;
#endif
    int         kexSuite;
    int         cipher;
    size_t      sekLen;
    uint8_t     sek[32];
    WOLFCOSE_KEY sekKey;
    int         sekInit;
    int         downloadSent;

    /* FDO 1.1 when 101: the credential and every message follow 1.1 */
    uint16_t    protVer;
    unsigned    pathVer;            /* version seen in the request paths */
    WOLFFDO_KEY_SW ownerSw;         /* signs through the software backend */
    WOLFFDO_KEY_SW otherSw;         /* otherKey, for badOwnerSig in 1.1 */

    /* switches, all off by default */
    int         numEntries;         /* 0: the manufacturer is the Owner,
                                     * 1, or 2 with midKey in between */
    unsigned    svcInfoMax;         /* maxDeviceServiceInfoSz, 0: 1300 */
    unsigned    devRounds;          /* DeviceServiceInfo messages seen */
    int         failConnects;       /* refuse this many connects first */
    int         badHmac;            /* HMac in ProveOVHdr20 altered */
    int         badNonceOv;         /* NonceTO2ProveOV altered */
    int         badHashPrev;        /* hashPrev in HelloDeviceAck20 altered */
    int         wrongGuid;          /* Guid in HelloDeviceAck20 altered */
    int         badTo1dKey;         /* to1d signed with otherKey */
    int         badEntrySig;        /* entry 0 signed with otherKey */
    int         badOwnerSig;        /* ProveOVHdr signed with otherKey */
    int         tinySvcInfo;        /* maxDeviceServiceInfoSz 4 */
    int         splitDownload;      /* fdo.download over two Owner messages
                                     * with IsMoreServiceInfo; 2: half the
                                     * data in each */
    int         downloadPart;
    int         noDownloadSha;      /* fdo.download without sha-384 */
    int         resale;             /* DispResale instead of DispCredReuse */
    int         disable;            /* DispDisable */
    unsigned    ownerMsgMax;        /* maxOwnerMessageSize, 0: 4096 */
    int         badProtVer;         /* OVHeader with the wrong version */
    int         rvWithIp;           /* RendezvousInfo also names 127.0.0.1 */
    unsigned    rvDelay;            /* RVDelaysec in the directive */
    const char* failHost;           /* refuse connects to this host... */
    int         failHostTimes;      /* ...this many times */
    int         hostFails;
    int         closeAfterReply;    /* the server closes each connection once
                                     * its reply is read, without saying so */
    int         closed;
    unsigned    connects;           /* connections opened */
    int         https;              /* RendezvousInfo and the to1d address
                                     * say https (OVHeader rebuilt by
                                     * mock_owner_set_protver) */
    int         httpStatus;         /* status of every good reply, 0: 200 */
    int         commandExecTwice;   /* execute sent twice */
    int         commandAbandon;     /* an ErrorMessage answers the first
                                     * DeviceServiceInfo after execute */
    int         rsaCrit;            /* RSA protected header carries crit */
    int         rsaSha384;          /* RS384 / PS384 instead of the 256s */
    int         garbageAt;          /* answer this message type with bytes
                                     * that are not CBOR... */
    int         wrongTypeAt;        /* ...with the wrong Message-Type */
    int         shortLenAt;         /* ...with a Content-Length below the body */
    int         longLenAt;          /* ...with a Content-Length past the body */
    int         cutAt;              /* ...closed halfway through the body */
    int         cutDownload;        /* the reply with the second half of a
                                     * splitDownload 2 is cut, once */
    const char* uploadName;         /* asked for through fdo.upload */
    int         uploadNoSha;        /* need-sha false */
    int         uploadSent;
    int         uploadActive;       /* what the device answered */
    int         uploadHaveLen;
    uint64_t    uploadLen;
    size_t      uploadGot;
    int         uploadHaveSha;
    uint8_t     uploadSha[48];
    uint8_t     upload[MOCK_MSG_SZ];
    size_t      cutUploadAt;        /* the reply once this many bytes have
                                     * been uploaded is cut, once */
    const char* wgetUrl;            /* fdo.wget asks for this... */
    const char* wgetName;           /* ...under this name... */
    const uint8_t* wgetSha;         /* ...with this SHA-384, or none */
    int         wgetSent;
    int         wgetActive;         /* what the device answered */
    int         wgetDone;
    int64_t     wgetBytes;
    int         wgetError;
    char        wgetReason[64];
    unsigned    cutRound;           /* the reply to this DeviceServiceInfo
                                     * round is cut, once */
    const char* wgetUrl2;           /* then this url alone, once answered */
    int         wgetSent2;
    unsigned    wgetAnswers;
    unsigned    to1dAddrs;          /* the to1d repeats its address, 0: 1 */
    unsigned    svcInfoStarts;      /* TO2 runs that reached ServiceInfo */
    int         noBodyAt;           /* ...with a 400 and nothing else */
    int         recvOneByte;        /* the transport hands over one byte
                                     * per recv */
    int         badDisposition;     /* SetupDevice20 with disposition 9 */
    unsigned    commandArgc;        /* fdo.command args sent, 0: one */
    int         errorAt;            /* answer this message type with an
                                     * ErrorMessage */
    const char* kexOffer[4];
    size_t      kexOfferCount;      /* 0: ECDH256 and ECDH384 */
    int         cipherOffer[4];
    size_t      cipherOfferCount;   /* 0: A128GCM and A256GCM */
    const uint8_t* download;        /* served through fdo.download */
    size_t      downloadLen;
    /* delegation: the onboarding delegate signs ProveOVHdr20 and reuse
     * SetupDevice20, the redirect delegate signs the to1d */
    ecc_key     onbLeafKey;
    int         onbLeafInit;
    const uint8_t* onbCert[WOLFFDO_MAX_DELEGATE_CERTS];
    size_t      onbCertLen[WOLFFDO_MAX_DELEGATE_CERTS];
    size_t      onbCount;
    ecc_key     rvLeafKey;
    int         rvLeafInit;
    const uint8_t* rvCert[WOLFFDO_MAX_DELEGATE_CERTS];
    size_t      rvCertLen[WOLFFDO_MAX_DELEGATE_CERTS];
    size_t      rvCount;

    /* what the device handed back at resale: the GUID it was given and
     * the ReplacementHMac from TO2.Done20, for mock_owner_adopt_resale */
    uint8_t     guid2[WOLFFDO_GUID_SZ];
    uint8_t     hmacNew[64];
    size_t      hmacNewLen;

    const char* command;            /* run through fdo.command */
    const char* commandArg;
    int         commandMayFail;
    int         commandStderr;      /* return_stderr */
    int         commandArgsSplit;   /* args in two pieces */
    int         commandSent;
    char        cmdStdout[128];
    size_t      cmdStdoutLen;
    char        cmdStderr[128];
    size_t      cmdStderrLen;
    int         cmdExitCode;
    int         gotExitCode;

    /* the device public key, when the Owner should verify the device's
     * attestation tokens: x || y for ES256/ES384, the ML-DSA public key for
     * WOLFFDO_SG_HMLDSA65 */
    const uint8_t* devPub;
    size_t      devPubLen;
    int32_t     devSgType;
    unsigned    eatVerified;
    /* the devmod keys as they arrive: all ten, once, in order */
    unsigned    devmodNext;
    int         devmodOrderBad;
    int         devmodDone;

    /* what the device sent back */
    int         gotError;
    uint16_t    errorCode;
    uint8_t     errorPrevMsg;
    unsigned    requests;

    /* transport */
    uint8_t     req[MOCK_MSG_SZ];
    size_t      reqLen;
    uint8_t     body[MOCK_MSG_SZ];
    uint8_t     plain[MOCK_MSG_SZ];
    uint8_t     resp[MOCK_MSG_SZ];
    size_t      respLen;
    size_t      respPos;
    uint8_t     scratch[MOCK_MSG_SZ];
    uint8_t     signedItem[MOCK_MSG_SZ / 2];
} MOCK_OWNER;

int  mock_owner_init(MOCK_OWNER* m);
/* switch to a one-entry voucher with its own manufacturer key */
int  mock_owner_chain(MOCK_OWNER* m);
/* two entries: manufacturer -> midKey -> Owner */
int  mock_owner_chain2(MOCK_OWNER* m);
/* replace the Owner key with a fresh RSA-2048 key signing RS256, or PS256
 * when pss is set */
int  mock_owner_set_rsa(MOCK_OWNER* m, int pss);
/* the same with the modulus size and SHA-384 (RS384 / PS384) chosen */
int  mock_owner_set_rsa_ex(MOCK_OWNER* m, int pss, int bits, int sha384);
/* replace the Owner key with a fresh P-384 key signing ES384 */
int  mock_owner_set_p384(MOCK_OWNER* m);
/* after a resale onboarding: the replacement voucher (no entries, the
 * GUID handed out, the device's ReplacementHMac) becomes the current one,
 * so the device can onboard again from its new credential */
int  mock_owner_adopt_resale(MOCK_OWNER* m);
/* COSE_Encrypt0 with the session key of the TO2 in progress */
int  mock_owner_encrypt(MOCK_OWNER* m, const uint8_t* plain, size_t plainLen,
                        uint8_t* out, size_t outSz, size_t* outLen);
/* speak FDO 1.1 (WOLFFDO_PROTVER_11) or 2.0 (WOLFFDO_PROTVER); also
 * rebuilds the OVHeader after badProtVer, rvWithIp or rvDelay changed */
int  mock_owner_set_protver(MOCK_OWNER* m, uint16_t protVer);
/* replace the Owner key with a known one (SEC1 DER) so delegate chains
 * issued against it verify */
int  mock_owner_set_key(MOCK_OWNER* m, const uint8_t* der, size_t len);
/* an onboarding delegate: certificates leaf first, the leaf key (SEC1 DER) */
int  mock_owner_delegate(MOCK_OWNER* m, const uint8_t* const* certs,
                         const size_t* lens, size_t count,
                         const uint8_t* leafKey, size_t leafKeyLen);
/* a redirect delegate for the rendezvous blob */
int  mock_owner_rv_delegate(MOCK_OWNER* m, const uint8_t* const* certs,
                            const size_t* lens, size_t count,
                            const uint8_t* leafKey, size_t leafKeyLen);
void mock_owner_free(MOCK_OWNER* m);

extern const WOLFFDO_NET_CB mockNet;

#endif /* WOLFFDO_MOCK_OWNER_H */
