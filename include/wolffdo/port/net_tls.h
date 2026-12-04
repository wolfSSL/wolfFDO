/* net_tls.h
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

#ifndef WOLFFDO_PORT_NET_TLS_H
#define WOLFFDO_PORT_NET_TLS_H

#include <wolffdo/wolffdo.h>
#include <wolfssl/ssl.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief TLS with wolfSSL over another transport.

    The transport underneath is net_posix, net_wolfip or any
    WOLFFDO_NET_CB: wolfSSL reads and writes through its send and recv, so
    the timeouts and the end of stream stay the transport's. A connection
    asked for with tls is verified against the server certificate hash from
    RendezvousInfo when the directive carries one, else against the pin set
    with wolfFDO_NetTlsSetPin, else against the CA chain set with
    wolfFDO_NetTlsSetCa; with none of them it fails unless allowUnverified
    is set (development only). The CA chain check also binds the
    certificate to the host (an address endpoint needs an iPAddress SAN).
    Plain connections pass through untouched.
*/
typedef struct WOLFFDO_NET_TLS {
    /*! \cond PRIVATE */
    const WOLFFDO_NET_CB* tcp;         /* the transport underneath */
    void*             tcpCtx;
    WOLFSSL_CTX*      ctx;
    WOLFSSL*          ssl;
    int               havePin;
    WOLFFDO_HASH      pin;
    const WOLFFDO_HASH* connPin;
    int               haveCa;
    /*! \endcond */
    int               allowUnverified;     /*!< accept an unverified server
                                            * (development only) */
    uint32_t          handshakeTimeoutMs;  /*!< each read of the handshake
                                            * (WOLFFDO_HTTP_TIMEOUT_MS) */
    /*! \cond PRIVATE */
    uint32_t          ioTimeoutMs;
    /*! \endcond */
} WOLFFDO_NET_TLS;

/*!
    \ingroup wolfFDO_Port
    \brief The TLS transport callbacks, with a WOLFFDO_NET_TLS as context.
*/
extern const WOLFFDO_NET_CB wolfFDO_NetTls;

/*!
    \ingroup wolfFDO_Port
    \brief Set up TLS over another transport.

    Calls wolfSSL_Init and creates the TLS client context.

    \param n the TLS state
    \param tcp the transport underneath, kept by pointer
    \param tcpCtx the context passed to tcp

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_CRYPTO when wolfSSL cannot be initialized or the
    context cannot be created
    \return WOLFFDO_E_INVALID_ARG when n or tcp is NULL or tcp lacks a
    callback

    \sa wolfFDO_NetTlsSetPin
    \sa wolfFDO_NetTlsSetCa
    \sa wolfFDO_NetTlsFree
*/
WOLFFDO_API int wolfFDO_NetTlsInit(WOLFFDO_NET_TLS* n,
                                   const WOLFFDO_NET_CB* tcp, void* tcpCtx);
/*!
    \ingroup wolfFDO_Port
    \brief Load the CA certificate(s) a server chain is verified against.

    \param n the TLS state, after wolfFDO_NetTlsInit
    \param ca the certificate(s)
    \param caLen the length of ca
    \param format WOLFSSL_FILETYPE_PEM or WOLFSSL_FILETYPE_ASN1

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_CRYPTO when wolfSSL does not accept the certificates
    \return WOLFFDO_E_INVALID_ARG when n or ca is NULL or n is not
    initialized

    \sa wolfFDO_NetTlsSetPin
*/
WOLFFDO_API int wolfFDO_NetTlsSetCa(WOLFFDO_NET_TLS* n, const uint8_t* ca,
                                    size_t caLen, int format);
/*!
    \ingroup wolfFDO_Port
    \brief Pin the server certificate for every TLS connection that
    RendezvousInfo does not pin itself.

    \param n the TLS state
    \param pin the hash of the server certificate (DER), copied

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when n or pin is NULL or the hash length
    does not match its type

    \sa wolfFDO_NetTlsSetCa
*/
WOLFFDO_API int wolfFDO_NetTlsSetPin(WOLFFDO_NET_TLS* n,
                                     const WOLFFDO_HASH* pin);
/*!
    \ingroup wolfFDO_Port
    \brief Free the wolfSSL session and context and call wolfSSL_Cleanup.

    \param n the TLS state

    \sa wolfFDO_NetTlsInit
*/
WOLFFDO_API void wolfFDO_NetTlsFree(WOLFFDO_NET_TLS* n);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_NET_TLS_H */
