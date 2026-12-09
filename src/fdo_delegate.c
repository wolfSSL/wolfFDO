/* fdo_delegate.c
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

/* Delegate chains: the Owner hands a key the right to act for it through
 * X.509 certificates, leaf first, the top one signed by the Owner key, each
 * passing on the permissions it carries as extended key usage OIDs. The
 * leaf then signs TO2.ProveOVHdr20, TO2.SetupDevice20 or the rendezvous
 * blob in the Owner's place. */

#include <string.h>
#include "fdo_internal.h"
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/signature.h>

/* The certificate walk reads DecodedCert fields (extensions, certBegin,
 * sigIndex, signatureOID, signature, keyOID, pkCurveOID, publicKey, isCA)
 * that wolfSSL keeps in asn.h rather than the public API; they have been
 * stable since the 5.x series this build requires. */
#if LIBWOLFSSL_VERSION_HEX < 0x05007000
    #error "delegate chains need wolfSSL 5.7.0 or later"
#endif

int wolfFDO_DelegateChainDecode(WOLFCOSE_CBOR_CTX* ctx,
                                WOLFFDO_DELEGATE_CHAIN* c)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t count = 0u;
    size_t i;

    if ((ctx != NULL) && (c != NULL)) {
        memset(c, 0, sizeof(*c));
        ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &count));
        if ((ret == WOLFFDO_SUCCESS) && (count == 0u)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        if ((ret == WOLFFDO_SUCCESS) && (count > WOLFFDO_MAX_DELEGATE_CERTS)) {
            ret = WOLFFDO_E_LIMIT;
        }
        for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &c->der[i],
                                                     &c->len[i]));
        }
        if (ret == WOLFFDO_SUCCESS) {
            c->count = count;
        }
    }
    return ret;
}

#ifndef WOLFFDO_NO_DELEGATE

/* 1.3.6.1.4.1.45724.3.1 followed by the permission number */
static const uint8_t permOidPrefix[10] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82,
                                           0xE5, 0x1C, 0x03, 0x01 };
/* 2.5.29.37 */
static const uint8_t ekuOid[3] = { 0x55, 0x1D, 0x25 };

/* One DER element: tag, content and what follows it. */
static int der_next(const uint8_t* p, const uint8_t* end, uint8_t* tag,
                    const uint8_t** content, size_t* len, const uint8_t** next)
{
    size_t n;
    size_t hdr;

    if ((end - p) < 2) {
        return -1;
    }
    *tag = p[0];
    if ((p[1] & 0x80u) == 0u) {
        n = p[1];
        hdr = 2u;
    }
    else if (p[1] == 0x81u) {
        if ((end - p) < 3) {
            return -1;
        }
        n = p[2];
        hdr = 3u;
    }
    else if (p[1] == 0x82u) {
        if ((end - p) < 4) {
            return -1;
        }
        n = ((size_t)p[2] << 8) | p[3];
        hdr = 4u;
    }
    else {
        return -1;
    }
    if ((size_t)(end - p) < (hdr + n)) {
        return -1;
    }
    *content = p + hdr;
    *len = n;
    *next = p + hdr + n;
    return 0;
}

/* The permissions in the extended key usage extension of a parsed
 * certificate: a SEQUENCE of Extension { OID, [critical], OCTET STRING {
 * SEQUENCE OF OID } }. */
static uint32_t cert_perms(const DecodedCert* dc)
{
    const uint8_t* p = dc->extensions;
    const uint8_t* end;
    const uint8_t* ext;
    const uint8_t* extEnd;
    const uint8_t* oid;
    const uint8_t* val;
    const uint8_t* seq;
    const uint8_t* next;
    size_t len;
    uint8_t tag;
    uint32_t perms = 0u;

    if ((p == NULL) || (dc->extensionsSz <= 0)) {
        return 0u;
    }
    end = p + dc->extensionsSz;
    /* the [3] EXPLICIT wrapper when present, then the extensions SEQUENCE */
    if ((der_next(p, end, &tag, &p, &len, &next) != 0)) {
        return 0u;
    }
    if (tag == 0xA3u) {
        end = p + len;
        if ((der_next(p, end, &tag, &p, &len, &next) != 0)) {
            return 0u;
        }
    }
    if (tag != 0x30u) {
        return 0u;
    }
    end = p + len;
    while (p < end) {
        if ((der_next(p, end, &tag, &ext, &len, &next) != 0) ||
            (tag != 0x30u)) {
            break;
        }
        extEnd = ext + len;
        p = next;
        if ((der_next(ext, extEnd, &tag, &oid, &len, &ext) != 0) ||
            (tag != 0x06u)) {
            break;
        }
        if ((len != sizeof(ekuOid)) || (memcmp(oid, ekuOid, len) != 0)) {
            continue;
        }
        if (der_next(ext, extEnd, &tag, &val, &len, &ext) != 0) {
            break;
        }
        if (tag == 0x01u) {
            /* critical flag, then the value */
            if (der_next(ext, extEnd, &tag, &val, &len, &ext) != 0) {
                break;
            }
        }
        if (tag != 0x04u) {
            break;
        }
        extEnd = val + len;
        if ((der_next(val, extEnd, &tag, &seq, &len, &next) != 0) ||
            (tag != 0x30u)) {
            break;
        }
        extEnd = seq + len;
        while (seq < extEnd) {
            if ((der_next(seq, extEnd, &tag, &oid, &len, &seq) != 0) ||
                (tag != 0x06u)) {
                break;
            }
            if ((len == sizeof(permOidPrefix) + 1u) &&
                (memcmp(oid, permOidPrefix, sizeof(permOidPrefix)) == 0) &&
                (((oid[sizeof(permOidPrefix)] >= 1u) &&
                  (oid[sizeof(permOidPrefix)] <= 4u)) ||
                 (oid[sizeof(permOidPrefix)] == 7u))) {
                perms |= 1u << (oid[sizeof(permOidPrefix)] - 1u);
            }
        }
        break;
    }
    return perms;
}

/* The certificate's signature over its TBSCertificate under the issuer key. */
static int verify_cert(const DecodedCert* dc, const uint8_t* der,
                       const uint8_t* issuerSpki, size_t issuerSpkiLen,
                       int issuerIsRsa)
{
    int ret = WOLFFDO_SUCCESS;
    WOLFFDO_HASH h;
    int32_t hashType;
    enum wc_HashType wcHash;
    word32 idx = 0u;
    int rc;

    switch (dc->signatureOID) {
        case CTC_SHA256wECDSA:
        case CTC_SHA256wRSA:
            hashType = WOLFFDO_HASH_SHA256;
            wcHash = WC_HASH_TYPE_SHA256;
            break;
        case CTC_SHA384wECDSA:
        case CTC_SHA384wRSA:
            hashType = WOLFFDO_HASH_SHA384;
            wcHash = WC_HASH_TYPE_SHA384;
            break;
        default:
            return WOLFFDO_E_UNSUPPORTED;
    }
    if (dc->sigIndex <= dc->certBegin) {
        return WOLFFDO_E_PROTOCOL;
    }
    ret = wolfFDO_Hash(hashType, der + dc->certBegin,
                       dc->sigIndex - dc->certBegin, &h);
    if (ret != WOLFFDO_SUCCESS) {
        return ret;
    }
    if (issuerIsRsa) {
#ifndef NO_RSA
        RsaKey key;
        if ((dc->signatureOID == CTC_SHA256wECDSA) ||
            (dc->signatureOID == CTC_SHA384wECDSA)) {
            return WOLFFDO_E_PROTOCOL;
        }
        if (wc_InitRsaKey(&key, NULL) != 0) {
            return WOLFFDO_E_CRYPTO;
        }
        rc = wc_RsaPublicKeyDecode(issuerSpki, &idx, &key,
                                   (word32)issuerSpkiLen);
        if (rc == 0) {
            rc = wc_SignatureVerifyHash(wcHash, WC_SIGNATURE_TYPE_RSA_W_ENC,
                                        h.val, (word32)h.len, dc->signature,
                                        dc->sigLength, &key, sizeof(key));
        }
        wc_FreeRsaKey(&key);
        ret = (rc == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
#else
        ret = WOLFFDO_E_UNSUPPORTED;
#endif
    }
    else {
        ecc_key key;
        if ((dc->signatureOID == CTC_SHA256wRSA) ||
            (dc->signatureOID == CTC_SHA384wRSA)) {
            return WOLFFDO_E_PROTOCOL;
        }
        if (wc_ecc_init(&key) != 0) {
            return WOLFFDO_E_CRYPTO;
        }
        rc = wc_EccPublicKeyDecode(issuerSpki, &idx, &key,
                                   (word32)issuerSpkiLen);
        if (rc == 0) {
            rc = wc_SignatureVerifyHash(wcHash, WC_SIGNATURE_TYPE_ECC, h.val,
                                        (word32)h.len, dc->signature,
                                        dc->sigLength, &key, sizeof(key));
        }
        wc_ecc_free(&key);
        ret = (rc == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    }
    return ret;
}

/* pkType for a parsed certificate's key */
static int key_pktype(const DecodedCert* dc, uint8_t* pkType)
{
    int ret = WOLFFDO_SUCCESS;

    if (dc->keyOID == ECDSAk) {
        if (dc->pkCurveOID == ECC_SECP256R1_OID) {
            *pkType = WOLFFDO_PK_SECP256R1;
        }
        else if (dc->pkCurveOID == ECC_SECP384R1_OID) {
            *pkType = WOLFFDO_PK_SECP384R1;
        }
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
    }
    else if (dc->keyOID == RSAk) {
        *pkType = WOLFFDO_PK_RSAPKCS;
    }
    else {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    return ret;
}

int wolfFDO_DelegateChainVerify(const WOLFFDO_DELEGATE_CHAIN* c,
                                const WOLFFDO_PUBKEY* owner, uint32_t* perms,
                                WOLFFDO_PUBKEY* leaf, uint8_t* leafSpki,
                                size_t leafSpkiSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    DecodedCert dc;
    uint8_t issuerSpki[WOLFFDO_MAX_PUBKEY_SZ];
    size_t issuerSpkiLen;
    int issuerIsRsa;
    uint32_t granted = WOLFFDO_DLG_ONBOARD_ANY | WOLFFDO_DLG_REDIRECT |
                       WOLFFDO_DLG_PROVISION;
    uint8_t pkType = 0u;
    size_t i;

    if ((c == NULL) || (c->count == 0u) || (owner == NULL) ||
        (owner->pkEnc != WOLFFDO_PKENC_X509) ||
        (owner->bodyLen > sizeof(issuerSpki)) || (perms == NULL) ||
        (leaf == NULL) || (leafSpki == NULL)) {
        return ret;
    }
    memcpy(issuerSpki, owner->body, owner->bodyLen);
    issuerSpkiLen = owner->bodyLen;
    issuerIsRsa = wolfFDO_PkTypeIsRsa(owner->pkType);
    ret = WOLFFDO_SUCCESS;
    /* from the certificate the Owner signed down to the leaf */
    for (i = c->count; (ret == WOLFFDO_SUCCESS) && (i > 0u); i--) {
        const uint8_t* der = c->der[i - 1u];
        size_t len = c->len[i - 1u];

        wc_InitDecodedCert(&dc, der, (word32)len, NULL);
        if (wc_ParseCert(&dc, CERT_TYPE, NO_VERIFY, NULL) != 0) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        if ((ret == WOLFFDO_SUCCESS) && (i > 1u) && !dc.isCA) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = verify_cert(&dc, der, issuerSpki, issuerSpkiLen, issuerIsRsa);
        }
        if (ret == WOLFFDO_SUCCESS) {
            granted &= cert_perms(&dc);
            ret = key_pktype(&dc, &pkType);
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((dc.publicKey == NULL) || (dc.pubKeySize > sizeof(issuerSpki)))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(issuerSpki, dc.publicKey, dc.pubKeySize);
            issuerSpkiLen = dc.pubKeySize;
            issuerIsRsa = (dc.keyOID == RSAk);
        }
        wc_FreeDecodedCert(&dc);
    }
    if ((ret == WOLFFDO_SUCCESS) && (issuerSpkiLen > leafSpkiSz)) {
        ret = WOLFFDO_E_BUFFER_SMALL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        memcpy(leafSpki, issuerSpki, issuerSpkiLen);
        leaf->pkType = pkType;
        leaf->pkEnc = WOLFFDO_PKENC_X509;
        leaf->body = leafSpki;
        leaf->bodyLen = issuerSpkiLen;
        *perms = granted;
    }
    return ret;
}

#else

int wolfFDO_DelegateChainVerify(const WOLFFDO_DELEGATE_CHAIN* c,
                                const WOLFFDO_PUBKEY* owner, uint32_t* perms,
                                WOLFFDO_PUBKEY* leaf, uint8_t* leafSpki,
                                size_t leafSpkiSz)
{
    (void)c; (void)owner; (void)perms; (void)leaf; (void)leafSpki;
    (void)leafSpkiSz;
    return WOLFFDO_E_UNSUPPORTED;
}

#endif /* !WOLFFDO_NO_DELEGATE */
