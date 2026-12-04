/* net_posix.h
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

#ifndef WOLFFDO_PORT_NET_POSIX_H
#define WOLFFDO_PORT_NET_POSIX_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Plain TCP transport over BSD sockets.

    getaddrinfo, a blocking connect and poll() for the receive timeout. tls
    is refused; put wolfFDO_NetTls on top for TLS.
*/
typedef struct WOLFFDO_NET_POSIX {
    /*! \cond PRIVATE */
    int fd;
    /*! \endcond */
} WOLFFDO_NET_POSIX;

/*!
    \ingroup wolfFDO_Port
    \brief The socket transport callbacks, with a WOLFFDO_NET_POSIX as
    context.
*/
extern const WOLFFDO_NET_CB wolfFDO_NetPosix;

/*!
    \ingroup wolfFDO_Port
    \brief Reset a socket transport before use.

    \param n the transport state

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when n is NULL

    \sa wolfFDO_NetTlsInit
*/
WOLFFDO_API int wolfFDO_NetPosixInit(WOLFFDO_NET_POSIX* n);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_NET_POSIX_H */
