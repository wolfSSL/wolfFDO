/* test_to2.c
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

#include "test_suite.h"
#include "to_vectors.h"
#include <wolfssl/wolfcrypt/asn_public.h>

static int load_pubkey(const WOLFFDO_PUBKEY* pk, ecc_key* ecc,
                       WOLFCOSE_KEY* key)
{
    word32 idx = 0u;

    CHECK(pk->pkType == WOLFFDO_PK_SECP256R1 && pk->pkEnc == WOLFFDO_PKENC_X509);
    CHECK(wc_ecc_init(ecc) == 0);
    CHECK(wc_EccPublicKeyDecode(pk->body, &idx, ecc, (word32)pk->bodyLen) == 0);
    CHECK(wc_CoseKey_Init(key) == WOLFCOSE_SUCCESS);
    CHECK(wc_CoseKey_SetEcc(key, WOLFCOSE_CRV_P256, ecc) == WOLFCOSE_SUCCESS);
    return 0;
}

static int verify_with(WOLFCOSE_KEY* key, const char* tag, const uint8_t* in,
                       size_t inLen)
{
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t scratch[1024];
    size_t aadLen = 0u;
    WOLFCOSE_HDR hdr;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;

    CHECK(wolfFDO_DomainAadEncode(tag, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CoseSign1_Verify(key, in, inLen, NULL, 0u, aad, aadLen, scratch,
                              sizeof(scratch), &hdr, &payload,
                              &payloadLen) == WOLFCOSE_SUCCESS);
    return 0;
}

/* HelloDeviceAck20: hashPrev is SHA-384 over the probe as sent */
static int test_hello_ack(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    WOLFFDO_HASH calc;
    uint8_t guid[WOLFFDO_GUID_SZ];
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    uint64_t v = 0u;
    int64_t c = 0;
    size_t count = 0u;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    CHECK(wc_CBOR_DecoderInit(&ctx, to2HelloAck81, sizeof(to2HelloAck81)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 8u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, guid, sizeof(guid)) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 65535u);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 1u);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS);
    CHECK(sLen == 7u && memcmp(s, "ECDH256", 7u) == 0);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 2u);
    CHECK(wc_CBOR_DecodeInt(&ctx, &c) == WOLFCOSE_SUCCESS && c == WOLFFDO_CIPHER_A256GCM);
    CHECK(wc_CBOR_DecodeInt(&ctx, &c) == WOLFCOSE_SUCCESS && c == WOLFFDO_CIPHER_A128GCM);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce)) == WOLFFDO_SUCCESS);
#ifndef WOLFFDO_NO_SHA384
    CHECK(wolfFDO_HashDecode(&ctx, &h) == WOLFFDO_SUCCESS);
    CHECK(h.type == WOLFFDO_HASH_SHA384 && h.len == 48u);
    CHECK(ctx.idx == ctx.bufSz);

    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, to2Probe80, sizeof(to2Probe80), &calc) == WOLFFDO_SUCCESS);
    CHECK(memcmp(calc.val, h.val, 48u) == 0);
#else
    /* the captured Owner hashed with SHA-384, which this build lacks */
    CHECK(wolfFDO_HashDecode(&ctx, &h) != WOLFFDO_SUCCESS);
    (void)calc;
#endif
    return 0;
}

/* ProveDevice20 EAT-FDO claim: [kex, cipher, xA, nonce, hashPrev2] with
 * hashPrev2 = SHA-384 over the ack as received */
static int test_prove_device_payload(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    WOLFFDO_HASH calc;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    size_t count = 0u;
    int64_t label = 0;
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    uint64_t v = 0u;

    CHECK(wolfFDO_Sign1Payload(to2ProveDevice82, sizeof(to2ProveDevice82), &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, payload, payloadLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeMapStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 3u);
    CHECK(wc_CBOR_DecodeInt(&ctx, &label) == WOLFCOSE_SUCCESS && label == WOLFFDO_EAT_NONCE);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeInt(&ctx, &label) == WOLFCOSE_SUCCESS && label == WOLFFDO_EAT_UEID);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeInt(&ctx, &label) == WOLFCOSE_SUCCESS && label == WOLFFDO_EAT_FDO);
    CHECK(wolfFDO_CborExpectArray(&ctx, 5u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 7u);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == WOLFFDO_CIPHER_A128GCM);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 86u);
    CHECK(s[0] == 0u && s[1] == 32u && s[68] == 0u && s[69] == 16u);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 16u);
#ifndef WOLFFDO_NO_SHA384
    CHECK(wolfFDO_HashDecode(&ctx, &h) == WOLFFDO_SUCCESS && h.type == WOLFFDO_HASH_SHA384);
    CHECK(ctx.idx == ctx.bufSz);
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, to2HelloAck81, sizeof(to2HelloAck81), &calc) == WOLFFDO_SUCCESS);
    CHECK(memcmp(calc.val, h.val, 48u) == 0);
#else
    CHECK(wolfFDO_HashDecode(&ctx, &h) != WOLFFDO_SUCCESS);
    (void)calc;
#endif
    return 0;
}

/* ProveOVHdr20 and the single OVEntry: signatures with their domain tags,
 * the entry hash chain and the Owner key closing it. */
static int test_voucher_chain(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX inner;
    WOLFFDO_OVHEADER hdr;
    WOLFFDO_HASH hmac;
    WOLFFDO_HASH prev;
    WOLFFDO_HASH hdrInfo;
    WOLFFDO_HASH calc;
    WOLFFDO_HASH_CTX hc;
    WOLFFDO_PUBKEY ownerPk;
    WOLFFDO_PUBKEY entryPk;
    ecc_key ownerEcc;
    ecc_key mfgEcc;
    WOLFCOSE_KEY ownerKey;
    WOLFCOSE_KEY mfgKey;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* hmacRaw = NULL;
    size_t hmacRawLen = 0u;
    const uint8_t* ownerRaw = NULL;
    size_t ownerRawLen = 0u;
    const uint8_t* entry = NULL;
    size_t entryLen = 0u;
    const uint8_t* pkRaw = NULL;
    size_t pkRawLen = 0u;
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    uint64_t v = 0u;
    size_t mark;
    size_t start;

    /* TO2ProveOVHdrPayload = [bstr OVHeader, NumOVEntries, HMac, Nonce,
     * xB, maxOwnerMessageSize, OwnerPubKey, DelegateChain] */
    CHECK(wolfFDO_Sign1Payload(to2ProveOvHdr83, sizeof(to2ProveOvHdr83), &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, payload, payloadLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 8u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CborOpenBstr(&ctx, &inner) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_OvHeaderDecode(&inner, &hdr) == WOLFFDO_SUCCESS);
    CHECK(hdr.protVer == 200u && hdr.deviceInfoLen == 6u);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 1u);
    mark = ctx.idx;
    CHECK(wolfFDO_HashDecode(&ctx, &hmac) == WOLFFDO_SUCCESS);
    CHECK(hmac.type == WOLFFDO_HMAC_SHA256 && hmac.len == 32u);
    hmacRaw = payload + mark;
    hmacRawLen = ctx.idx - mark;
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce)) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 65535u);
    start = ctx.idx;
    CHECK(wolfFDO_PubKeyDecode(&ctx, &ownerPk) == WOLFFDO_SUCCESS);
    ownerRaw = payload + start;
    ownerRawLen = ctx.idx - start;
    CHECK(wolfFDO_CborDecodeNull(&ctx) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == ctx.bufSz);

    /* the Owner key verifies the message */
    CHECK(load_pubkey(&ownerPk, &ownerEcc, &ownerKey) == 0);
    CHECK(verify_with(&ownerKey, WOLFFDO_AAD_PROVE_OVHDR, to2ProveOvHdr83, sizeof(to2ProveOvHdr83)) == 0);
    /* and the rendezvous blob from TO1 */
    CHECK(wc_CBOR_DecoderInit(&ctx, to1RvRedirect33, sizeof(to1RvRedirect33)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 1u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_SkipItem(&ctx, &entry, &entryLen) == WOLFCOSE_SUCCESS);
    CHECK(verify_with(&ownerKey, WOLFFDO_AAD_OWNER_SIGN, entry, entryLen) == 0);

    /* OVNextEntry20 = [0, bstr OVEntry] */
    CHECK(wc_CBOR_DecoderInit(&ctx, to2OvNextEntry85, sizeof(to2OvNextEntry85)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 0u);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &entry, &entryLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_Sign1Payload(entry, entryLen, &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, payload, payloadLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 4u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashDecode(&ctx, &prev) == WOLFFDO_SUCCESS && prev.type == WOLFFDO_HASH_SHA256);
    CHECK(wolfFDO_HashDecode(&ctx, &hdrInfo) == WOLFFDO_SUCCESS && hdrInfo.type == WOLFFDO_HASH_SHA256);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    start = ctx.idx;
    CHECK(wolfFDO_PubKeyDecode(&ctx, &entryPk) == WOLFFDO_SUCCESS);
    pkRaw = payload + start;
    pkRawLen = ctx.idx - start;
    CHECK(ctx.idx == ctx.bufSz);

    /* OVEHashPrevEntry = H[OVHeader || HMac] */
    CHECK(wolfFDO_HashInit(&hc, WOLFFDO_HASH_SHA256) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashUpdate(&hc, inner.cbuf, inner.bufSz) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashUpdate(&hc, hmacRaw, hmacRawLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashFinal(&hc, &calc) == WOLFFDO_SUCCESS);
    CHECK(memcmp(calc.val, prev.val, 32u) == 0);
    /* OVEHashHdrInfo = H[Guid || DeviceInfo] */
    CHECK(wolfFDO_HashInit(&hc, WOLFFDO_HASH_SHA256) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashUpdate(&hc, hdr.guid, WOLFFDO_GUID_SZ) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashUpdate(&hc, hdr.deviceInfo, hdr.deviceInfoLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_HashFinal(&hc, &calc) == WOLFFDO_SUCCESS);
    CHECK(memcmp(calc.val, hdrInfo.val, 32u) == 0);
    /* signed by the manufacturer key from the header */
    CHECK(load_pubkey(&hdr.pubKey, &mfgEcc, &mfgKey) == 0);
    CHECK(verify_with(&mfgKey, WOLFFDO_AAD_OVENTRY, entry, entryLen) == 0);
    /* the last entry carries the Owner key */
    CHECK(pkRawLen == ownerRawLen && memcmp(pkRaw, ownerRaw, pkRawLen) == 0);

    wc_CoseKey_Free(&ownerKey);
    wc_CoseKey_Free(&mfgKey);
    wc_ecc_free(&ownerEcc);
    wc_ecc_free(&mfgEcc);
    return 0;
}

/* SetupDevice20 (decrypted): DispResale with ReplacementCred signed by
 * Owner2 */
static int test_setup_device(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_PUBKEY owner2Pk;
    ecc_key ecc;
    WOLFCOSE_KEY key;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* rv = NULL;
    size_t rvLen = 0u;
    uint8_t guid[WOLFFDO_GUID_SZ];
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    uint64_t v = 0u;

    CHECK(wolfFDO_Sign1Payload(to2SetupDevice87, sizeof(to2SetupDevice87), &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, payload, payloadLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == WOLFFDO_DISP_RESALE);
    CHECK(wolfFDO_CborExpectArray(&ctx, 4u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_SkipItem(&ctx, &rv, &rvLen) == WOLFCOSE_SUCCESS && rv[0] == 0x82u);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, guid, sizeof(guid)) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce)) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_PubKeyDecode(&ctx, &owner2Pk) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 1300u);
    CHECK(ctx.idx == ctx.bufSz);
    CHECK(load_pubkey(&owner2Pk, &ecc, &key) == 0);
    CHECK(verify_with(&key, WOLFFDO_AAD_SETUP_DEVICE, to2SetupDevice87, sizeof(to2SetupDevice87)) == 0);
    wc_CoseKey_Free(&key);
    wc_ecc_free(&ecc);
    return 0;
}

#ifndef WOLFFDO_NO_DOWNLOAD
/* fdo.download fed with the Owner's messages from the transcript and the
 * 40-byte file; the module must answer active and done with the count. */
typedef struct {
    uint8_t data[64];
    size_t  len;
    int     begun;
    int     ended;
    int     ok;
} MEM_SINK;

static int mem_begin(void* ctx, const char* name, size_t nameLen,
                     uint32_t length)
{
    MEM_SINK* m = (MEM_SINK*)ctx;
    (void)name;
    m->begun = (nameLen > 0u) && (length == 40u);
    return 0;
}

static int mem_write(void* ctx, const uint8_t* data, size_t len)
{
    MEM_SINK* m = (MEM_SINK*)ctx;
    if ((m->len + len) > sizeof(m->data)) {
        return -1;
    }
    memcpy(m->data + m->len, data, len);
    m->len += len;
    return 0;
}

static int mem_end(void* ctx, int ok)
{
    MEM_SINK* m = (MEM_SINK*)ctx;
    m->ended = 1;
    m->ok = ok;
    return 0;
}

static const WOLFFDO_DL_SINK memSink = { mem_begin, mem_write, mem_end };

static int feed_kv(WOLFFDO_TO2* to2, const WOLFFDO_MODULE* mod,
                   const uint8_t* key, size_t keyLen, const uint8_t* val,
                   size_t valLen)
{
    const char* sep = (const char*)memchr(key, ':', keyLen);
    size_t nameLen;

    CHECK(sep != NULL);
    nameLen = (size_t)((const uint8_t*)sep - key);
    CHECK(nameLen == strlen(mod->name) && memcmp(mod->name, key, nameLen) == 0);
    CHECK(mod->recv(mod->ctx, to2, sep + 1, keyLen - nameLen - 1u, val, valLen) == 0);
    return 0;
}

static int test_download_module(void)
{
    static WOLFFDO_TO2 to2;
    static const uint8_t fileData[42] = {
        0x58, 0x28,
        0x86, 0x40, 0x80, 0x50, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x00, 0x81,
        0x2f, 0x50, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
        0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf
    };
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX kv;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_MODULE mod;
    MEM_SINK sink;
    size_t count = 0u;
    size_t i;
    int flag = 0;
    const uint8_t* key = NULL;
    size_t keyLen = 0u;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
    CHECK(wolfFDO_DownloadInit(&dl, &memSink, &sink, &mod) == WOLFFDO_SUCCESS);
    CHECK(strcmp(mod.name, "fdo.download") == 0);

    /* [false, false, [active, name, length, sha-384]] */
    CHECK(wc_CBOR_DecoderInit(&ctx, to2OwnerSvcInfo89Dl, sizeof(to2OwnerSvcInfo89Dl)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 3u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &flag) == WOLFFDO_SUCCESS && flag == 0);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &flag) == WOLFFDO_SUCCESS && flag == 0);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 4u);
    for (i = 0u; i < count; i++) {
        CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
        CHECK(wc_CBOR_DecodeTstr(&ctx, &key, &keyLen) == WOLFCOSE_SUCCESS);
        CHECK(wolfFDO_CborOpenBstr(&ctx, &kv) == WOLFFDO_SUCCESS);
        CHECK(feed_kv(&to2, &mod, key, keyLen, kv.cbuf, kv.bufSz) == 0);
    }
    CHECK(ctx.idx == ctx.bufSz);
    CHECK(dl.nameLen == 10u && dl.haveLength && dl.length == 40u && dl.haveSha);
    /* the activation reply is queued */
    CHECK(to2.outCount == 1u);
    CHECK(wc_CBOR_DecoderInit(&ctx, to2.out, to2.outLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS);
    CHECK(sLen == 19u && memcmp(s, "fdo.download:active", 19u) == 0);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 1u && s[0] == 0xF5u);

    /* the data chunk completes the file and the SHA-384 matches */
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:data", 17u, fileData, sizeof(fileData)) == 0);
    CHECK(sink.begun && sink.ended && sink.ok && sink.len == 40u);
    CHECK(memcmp(sink.data, fileData + 2, 40u) == 0);
    CHECK(to2.outCount == 2u);
    CHECK(wc_CBOR_DecoderInit(&ctx, to2.out, to2.outLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS);
    CHECK(sLen == 17u && memcmp(s, "fdo.download:done", 17u) == 0);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 2u);
    CHECK(s[0] == 0x18u && s[1] == 40u);
    CHECK(dl.stream.open == 0 && dl.stream.written == 0u);
    return 0;
}

/* a corrupted chunk makes the module report -1 */
static int test_download_bad_hash(void)
{
    static WOLFFDO_TO2 to2;
    static const uint8_t len40[2] = { 0x18, 0x28 };
    static const uint8_t name[4] = { 0x63, 'a', '.', 'b' };
    uint8_t sha[50];
    uint8_t chunk[42];
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_MODULE mod;
    MEM_SINK sink;
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
    memset(chunk, 0x41, sizeof(chunk));
    chunk[0] = 0x58u;
    chunk[1] = 40u;
    memset(sha, 0, sizeof(sha));
    sha[0] = 0x58u;
    sha[1] = 48u;
    CHECK(wolfFDO_DownloadInit(&dl, &memSink, &sink, &mod) == WOLFFDO_SUCCESS);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:name", 17u, name, sizeof(name)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:length", 19u, len40, sizeof(len40)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:sha-384", 20u, sha, sizeof(sha)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:data", 17u, chunk, sizeof(chunk)) == 0);
    CHECK(sink.ended && !sink.ok);
    CHECK(to2.outCount == 1u);
    CHECK(wc_CBOR_DecoderInit(&ctx, to2.out, to2.outLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 1u && s[0] == 0x20u);
    return 0;
}

/* the length may arrive after the data */
static int test_download_late_length(void)
{
    static WOLFFDO_TO2 to2;
    static const uint8_t len40[2] = { 0x18, 0x28 };
    static const uint8_t name[4] = { 0x63, 'a', '.', 'b' };
    uint8_t sha[50];
    uint8_t chunk[42];
    WOLFFDO_HASH h;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_MODULE mod;
    MEM_SINK sink;

    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
    memset(chunk, 0x41, sizeof(chunk));
    chunk[0] = 0x58u;
    chunk[1] = 40u;
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA384, chunk + 2, 40u, &h) == WOLFFDO_SUCCESS);
    sha[0] = 0x58u;
    sha[1] = 48u;
    memcpy(sha + 2, h.val, 48u);
    CHECK(wolfFDO_DownloadInit(&dl, &memSink, &sink, &mod) == WOLFFDO_SUCCESS);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:name", 17u, name, sizeof(name)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:sha-384", 20u, sha, sizeof(sha)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:data", 17u, chunk, sizeof(chunk)) == 0);
    CHECK(!sink.ended && dl.stream.open);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:length", 19u, len40, sizeof(len40)) == 0);
    CHECK(sink.ended && sink.ok && (sink.len == 40u));
    CHECK(to2.outCount == 1u && !dl.stream.open);
    return 0;
}

/* the native ECDSA check of an Owner message: the go-fdo ProveOVHdr20 under
 * its key, then a wrong domain tag, a damaged signature, a short one and a
 * protected header claiming the other curve's algorithm */
#endif /* !WOLFFDO_NO_DOWNLOAD */

static int test_sign1_verify_ecc(void)
{
    static uint8_t buf[sizeof(to2ProveOvHdr83) + 1];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_PUBKEY ownerPk;
    WOLFFDO_VERIFY_KEY vk;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    size_t n = sizeof(to2ProveOvHdr83);

    memset(&vk, 0, sizeof(vk));
    CHECK(wolfFDO_Sign1Payload(to2ProveOvHdr83, n, &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, payload, payloadLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 8u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_PubKeyDecode(&ctx, &ownerPk) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_VerifyKeyLoad(&ownerPk, &vk) == WOLFFDO_SUCCESS);

    CHECK(wolfFDO_Sign1VerifyKey(&vk, to2ProveOvHdr83, n, WOLFFDO_AAD_PROVE_OVHDR, NULL, 0u) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Sign1VerifyKey(&vk, to2ProveOvHdr83, n, WOLFFDO_AAD_OVENTRY, NULL, 0u) == WOLFFDO_E_CRYPTO);
    CHECK(wolfFDO_Sign1VerifyKey(&vk, to2ProveOvHdr83, n, NULL, NULL, 0u) == WOLFFDO_E_CRYPTO);
    memcpy(buf, to2ProveOvHdr83, n);
    buf[n - 1u] ^= 0x01u;
    CHECK(wolfFDO_Sign1VerifyKey(&vk, buf, n, WOLFFDO_AAD_PROVE_OVHDR, NULL, 0u) == WOLFFDO_E_CRYPTO);
    /* the signature is the last 64 bytes behind a 0x58 0x40 header */
    memcpy(buf, to2ProveOvHdr83, n);
    CHECK(buf[n - 66u] == 0x58u && buf[n - 65u] == 0x40u);
    buf[n - 65u] = 0x3Fu;
    CHECK(wolfFDO_Sign1VerifyKey(&vk, buf, n - 1u, WOLFFDO_AAD_PROVE_OVHDR, NULL, 0u) == WOLFFDO_E_CRYPTO);
    /* protected {1: ES384} on a P-256 key */
    CHECK(to2ProveOvHdr83[2] == 0x43u && to2ProveOvHdr83[5] == 0x26u);
    buf[0] = to2ProveOvHdr83[0];
    buf[1] = to2ProveOvHdr83[1];
    buf[2] = 0x44u;
    buf[3] = 0xA1u;
    buf[4] = 0x01u;
    buf[5] = 0x38u;
    buf[6] = 0x22u;
    memcpy(buf + 7, to2ProveOvHdr83 + 6, n - 6u);
    CHECK(wolfFDO_Sign1VerifyKey(&vk, buf, n + 1u, WOLFFDO_AAD_PROVE_OVHDR, NULL, 0u) == WOLFFDO_E_PROTOCOL);
    wolfFDO_VerifyKeyFree(&vk);
    return 0;
}

/* a COSE_Sign1 with bytes after the signature is not accepted */
static int test_sign1_trailing(void)
{
    uint8_t buf[sizeof(to2ProveOvHdr83) + 1];
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;

    memcpy(buf, to2ProveOvHdr83, sizeof(to2ProveOvHdr83));
    buf[sizeof(to2ProveOvHdr83)] = 0x00u;
    CHECK(wolfFDO_Sign1Payload(buf, sizeof(to2ProveOvHdr83), &payload, &payloadLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Sign1Payload(buf, sizeof(buf), &payload, &payloadLen) == WOLFFDO_E_CBOR);
    return 0;
}

/* a download the Owner never hashed is not accepted */
#ifndef WOLFFDO_NO_DOWNLOAD
static int test_download_no_hash(void)
{
    static WOLFFDO_TO2 to2;
    static const uint8_t len40[2] = { 0x18, 0x28 };
    static const uint8_t name[4] = { 0x63, 'a', '.', 'b' };
    uint8_t chunk[42];
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_MODULE mod;
    MEM_SINK sink;
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
    memset(chunk, 0x41, sizeof(chunk));
    chunk[0] = 0x58u;
    chunk[1] = 40u;
    CHECK(wolfFDO_DownloadInit(&dl, &memSink, &sink, &mod) == WOLFFDO_SUCCESS);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:name", 17u, name, sizeof(name)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:length", 19u, len40, sizeof(len40)) == 0);
    CHECK(feed_kv(&to2, &mod, (const uint8_t*)"fdo.download:data", 17u, chunk, sizeof(chunk)) == 0);
    CHECK(sink.ended && !sink.ok);
    CHECK(to2.outCount == 1u);
    CHECK(wc_CBOR_DecoderInit(&ctx, to2.out, to2.outLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 1u && s[0] == 0x20u);
    return 0;
}

#endif /* !WOLFFDO_NO_DOWNLOAD */

int test_to2(void)
{
    int failures = 0;

    printf("--- Transfer Ownership 2 ---\n");
    RUN(test_hello_ack);
    RUN(test_prove_device_payload);
    RUN(test_voucher_chain);
    RUN(test_setup_device);
#ifndef WOLFFDO_NO_DOWNLOAD
    RUN(test_download_module);
    RUN(test_download_bad_hash);
    RUN(test_download_no_hash);
    RUN(test_download_late_length);
#endif
    RUN(test_sign1_trailing);
    RUN(test_sign1_verify_ecc);
    return failures;
}
