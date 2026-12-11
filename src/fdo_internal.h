/* fdo_internal.h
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

#ifndef WOLFFDO_INTERNAL_H
#define WOLFFDO_INTERNAL_H

#include <wolffdo/wolffdo.h>

/* Map a wolfCOSE CBOR result to a wolfFDO result. */
WOLFFDO_LOCAL int wolfFDO_CborErr(int ret);

/* A module, sink or runner result: 0, a WOLFFDO_E_* code kept as it is, or
 * anything else as a protocol failure. */
WOLFFDO_LOCAL int wolfFDO_ModuleErr(int ret);

/* msgLen bytes of msg are the string want. */
WOLFFDO_LOCAL int wolfFDO_StrIs(const char* msg, size_t msgLen,
                                const char* want);

/* The [CapabilityFlags, VendorCapFlags] prefix opening a 2.0 message. */
WOLFFDO_LOCAL int wolfFDO_PutCapFlags(WOLFCOSE_CBOR_CTX* ctx,
                                      const uint8_t* capFlags, size_t len);
/* Open a reply of count items, skipping the capability flags prefix of a
 * 2.0 message when skipCap is set. */
WOLFFDO_LOCAL int wolfFDO_OpenReply(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* buf,
                                    size_t len, size_t count, int skipCap);

#ifdef WOLFFDO_DEBUG
WOLFFDO_LOCAL void wolfFDO_Log(const char* where, int code, int ret);
    #define WOLFFDO_LOG(where, code, ret) \
        wolfFDO_Log((where), (int)(code), (ret))
#else
    #define WOLFFDO_LOG(where, code, ret) ((void)0)
#endif

/* Decode and discard the [CapabilityFlags, VendorCapFlags] prefix that
 * opens the first message of each 2.0 protocol. */
WOLFFDO_LOCAL int wolfFDO_SkipCapFlags(WOLFCOSE_CBOR_CTX* ctx);

/* Check the Message-Type of a reply. An ErrorMessage is decoded into em
 * and reported as WOLFFDO_E_PEER; any other unexpected type is
 * WOLFFDO_E_PROTOCOL. */
WOLFFDO_LOCAL int wolfFDO_CheckResponse(uint8_t respType, uint8_t want,
                                        const uint8_t* buf, size_t respLen,
                                        WOLFFDO_ERRMSG* em);
/* POST len bytes of buf and check that a want reply came back in buf;
 * stage, when given, receives the reply type for a later ErrorMessage. */
WOLFFDO_LOCAL int wolfFDO_PostExpect(WOLFFDO_HTTP* http, uint8_t type,
                                     uint8_t* buf, size_t bufSz, size_t len,
                                     uint8_t want, size_t* respLen,
                                     WOLFFDO_ERRMSG* em, uint8_t* stage);

WOLFFDO_LOCAL int wolfFDO_PkTypeIsRsa(uint8_t pkType);
/* An HTTP header line "name: value" (name case-insensitive): the value with
 * leading blanks skipped; a decimal number of one or more digits. */
WOLFFDO_LOCAL int wolfFDO_HttpHeaderIs(const char* line, size_t lineLen,
                                       const char* name, size_t nameLen,
                                       const char** value, size_t* valueLen);
WOLFFDO_LOCAL int wolfFDO_HttpParseUint(const char* s, size_t len,
                                        uint64_t* out);
/* len bytes of a and b equal, letters compared without case */
WOLFFDO_LOCAL int wolfFDO_HttpIEquals(const char* a, const char* b,
                                      size_t len);
/* Helpers fdo.wget shares with the HTTP client and fdo.download; without
 * fdo.wget they are file-local, so the compiler can fold them into their
 * one caller. */
#ifdef WOLFFDO_NO_WGET
    #define WOLFFDO_WGET_SHARED static
#else
    #define WOLFFDO_WGET_SHARED WOLFFDO_LOCAL
/* The length of the header block (blank line included) in the first have
 * bytes of buf, 0 while it is incomplete; scan keeps the search position
 * between calls on a growing buffer and starts at 0. */
WOLFFDO_LOCAL size_t wolfFDO_HttpHeadEnd(const uint8_t* buf, size_t have,
                                         size_t* scan);
/* The status code of the "HTTP/1.x NNN" line that opens the header. */
WOLFFDO_LOCAL int wolfFDO_HttpStatus(const uint8_t* buf, size_t hdrLen,
                                     uint64_t* status);
/* The next line of the header block from pos, without its CRLF; 0 at the
 * blank line or the end. */
WOLFFDO_LOCAL int wolfFDO_HttpNextLine(const uint8_t* buf, size_t hdrLen,
                                       size_t* pos, const char** line,
                                       size_t* lineLen);
/* Append a string, a decimal number, or "host:port" (an IPv6 literal in
 * brackets) to a request at pos; 0 once it no longer fits, and every call
 * after that returns 0 too. */
WOLFFDO_LOCAL size_t wolfFDO_HttpPut(char* out, size_t outSz, size_t pos,
                                     const char* s);
WOLFFDO_LOCAL size_t wolfFDO_HttpPutUint(char* out, size_t outSz, size_t pos,
                                         unsigned v);
WOLFFDO_LOCAL size_t wolfFDO_HttpPutHost(char* out, size_t outSz, size_t pos,
                                         const char* host, uint16_t port);
#endif
/* The download stream: shared by fdo.download, fdo.wget and fdo.bmo, and
 * file-local to fdo.download when it is the only user. */
#if defined(WOLFFDO_NO_WGET) && !defined(WOLFFDO_HAVE_BMO)
    #define WOLFFDO_DL_SHARED static
#else
    #define WOLFFDO_DL_SHARED WOLFFDO_LOCAL
/* Open the sink for a file and start its hash (WOLFFDO_HASH_SHA256 or
 * SHA384); write data to both. */
WOLFFDO_LOCAL int wolfFDO_DlStreamBegin(WOLFFDO_DL_STREAM* s, const char* name,
                                        size_t nameLen, uint32_t length,
                                        int32_t hashType);
WOLFFDO_LOCAL int wolfFDO_DlStreamWrite(WOLFFDO_DL_STREAM* s,
                                        const uint8_t* p, size_t n);
/* Close the file: ok (in and out) stays set only when the hash matches
 * expect (not checked when NULL) and the sink accepts the end; returns
 * WOLFFDO_E_STORAGE when the sink refuses a file that checked. */
WOLFFDO_LOCAL int wolfFDO_DlStreamEnd(WOLFFDO_DL_STREAM* s,
                                      const uint8_t* expect, int* ok);
/* End a file still open as failed. */
WOLFFDO_LOCAL void wolfFDO_DlStreamAbort(WOLFFDO_DL_STREAM* s);
#endif


/* ErrorMessage for a local failure, section 5.1.1: sent only after a
 * reply was received (prevMsg not 0) and when ret is not a transport
 * failure or an error the server already sent. Best effort; the reply is
 * ignored and buf is overwritten. */
#ifndef WOLFFDO_NO_ERROR_REPORT
WOLFFDO_LOCAL void wolfFDO_SendError(WOLFFDO_HTTP* http, int ret,
                                     uint8_t prevMsg, uint8_t* buf,
                                     size_t bufSz);
#else
#define wolfFDO_SendError(http, ret, prevMsg, buf, bufSz) ((void)0)
#endif

#endif /* WOLFFDO_INTERNAL_H */
