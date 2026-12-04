/* net_wolfip.h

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

/* Transport over wolfIP: a blocking WOLFFDO_NET_CB built from the
 * non-blocking socket API by polling the stack inside each call. The
 * caller supplies the millisecond clock the stack timers run on. Host
 * names are resolved with the stack's DNS client (one lookup at a time). */

#ifndef WOLFFDO_PORT_NET_WOLFIP_H
#define WOLFFDO_PORT_NET_WOLFIP_H

#include <wolffdo/wolffdo.h>
#include "wolfip.h"

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief TCP transport over wolfIP for bare-metal targets.

    The application keeps polling the stack; the transport waits on it with
    the nowMs clock. lastOp and lastRc say where the last failure was.
*/
typedef struct WOLFFDO_NET_WOLFIP {
    /*! \cond PRIVATE */
    struct wolfIP* stack;
    uint32_t     (*nowMs)(void);
    /*! \endcond */
    uint32_t       connectTimeoutMs;   /*!< DNS, connect and send deadline
                                        * (10 s) */
    /*! \cond PRIVATE */
    int            fd;
    /*! \endcond */
    int            lastOp;             /*!< WOLFFDO_NET_WOLFIP_OP_* of the
                                        * last failure */
    int            lastRc;             /*!< its wolfIP return code */
    /*! \cond PRIVATE */
    volatile uint32_t dnsIp;           /* the lookup in flight */
    volatile int   dnsDone;
    /*! \endcond */
} WOLFFDO_NET_WOLFIP;

/*! \addtogroup wolfFDO_Port
    @{ */
#define WOLFFDO_NET_WOLFIP_OP_DNS     1 /*!< lastOp: the DNS lookup */
#define WOLFFDO_NET_WOLFIP_OP_SOCKET  2 /*!< lastOp: opening the socket */
#define WOLFFDO_NET_WOLFIP_OP_CONNECT 3 /*!< lastOp: the connect */
#define WOLFFDO_NET_WOLFIP_OP_SEND    4 /*!< lastOp: a send */
#define WOLFFDO_NET_WOLFIP_OP_RECV    5 /*!< lastOp: a receive */
/*! @} */

/*!
    \ingroup wolfFDO_Port
    \brief The wolfIP transport callbacks, with a WOLFFDO_NET_WOLFIP as
    context.
*/
extern const WOLFFDO_NET_CB wolfFDO_NetWolfIP;

/*!
    \ingroup wolfFDO_Port
    \brief Set up the wolfIP transport.

    \param n the transport state
    \param stack the wolfIP stack, kept by pointer
    \param nowMs a millisecond clock for the deadlines

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when an argument is NULL

    \sa wolfFDO_NetTlsInit
*/
WOLFFDO_API int wolfFDO_NetWolfIPInit(WOLFFDO_NET_WOLFIP* n,
                                      struct wolfIP* stack,
                                      uint32_t (*nowMs)(void));

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_NET_WOLFIP_H */
