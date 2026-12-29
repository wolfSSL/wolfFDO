/* net_efi_tcp4.h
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

/* TCP transport over the UEFI EFI_TCP4 protocol, for a device agent that
 * runs as a UEFI application before ExitBootServices. */

#ifndef WOLFFDO_PORT_NET_EFI_TCP4_H
#define WOLFFDO_PORT_NET_EFI_TCP4_H

#include <efi.h>
#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*! \addtogroup wolfFDO_Port
    @{ */
#ifndef WOLFFDO_NET_EFI_BUF_SZ
    #define WOLFFDO_NET_EFI_BUF_SZ 2048 /*!< transmit and receive bounce
                                         *   buffers of the EFI_TCP4
                                         *   transport */
#endif
#define WOLFFDO_NET_EFI_OP_LOCATE    1 /*!< lastOp: finding EFI_TCP4 */
#define WOLFFDO_NET_EFI_OP_CONFIG    2 /*!< lastOp: Configure (address) */
#define WOLFFDO_NET_EFI_OP_CONNECT   3 /*!< lastOp: the connect */
#define WOLFFDO_NET_EFI_OP_SEND      4 /*!< lastOp: a transmit */
#define WOLFFDO_NET_EFI_OP_RECV      5 /*!< lastOp: a receive */
#define WOLFFDO_NET_EFI_OP_CANCEL    6 /*!< lastOp: a cancelled request
                                        *   that did not complete; the
                                        *   transport is unusable */
/*! @} */

/*!
    \ingroup wolfFDO_Port
    \brief Plain TCP transport over EFI_TCP4.

    One EFI_TCP4 child per connection on the first handle with the TCP4
    service binding, connecting the controllers once when there is none.
    The host is a dotted-quad IPv4 address; the station address is the
    interface's default (DHCP or the configured static one), waited for up
    to configMs. Every request is polled to completion or to its timeout;
    a request that times out is cancelled, then the instance reset, and
    waited for each time, so the firmware
    never writes to memory the transport has handed back. tls is refused;
    put wolfFDO_NetTls on top for TLS. lastOp and lastStatus say where the
    last failure was.
*/
typedef struct WOLFFDO_NET_EFI_TCP4 {
    /*! \cond PRIVATE */
    EFI_BOOT_SERVICES*         bs;
    EFI_HANDLE                 image;
    EFI_HANDLE                 sbHandle;
    void*                      sb;
    EFI_HANDLE                 child;
    void*                      tcp;
    EFI_EVENT                  timer;
    EFI_TCP4_CONFIG_DATA       cfg;
    EFI_TCP4_CONNECTION_TOKEN  connTok;
    EFI_TCP4_IO_TOKEN          txTok;
    EFI_TCP4_IO_TOKEN          rxTok;
    EFI_TCP4_CLOSE_TOKEN       closeTok;
    EFI_TCP4_TRANSMIT_DATA     txData;
    EFI_TCP4_RECEIVE_DATA      rxData;
    uint8_t                    txBuf[WOLFFDO_NET_EFI_BUF_SZ];
    uint8_t                    rxBuf[WOLFFDO_NET_EFI_BUF_SZ];
    size_t                     rxHave;
    size_t                     rxOff;
    volatile int               connDone;
    volatile int               txDone;
    volatile int               rxDone;
    volatile int               closeDone;
    int                        broken;
    volatile int*              pend;
    /*! \endcond */
    uint32_t                   configMs;   /*!< wait for an address, ms */
    uint32_t                   connectMs;  /*!< connect timeout, ms */
    uint32_t                   sendMs;     /*!< transmit timeout, ms */
    int                        lastOp;     /*!< WOLFFDO_NET_EFI_OP_* of the
                                            *   last failure */
    EFI_STATUS                 lastStatus; /*!< its EFI status */
} WOLFFDO_NET_EFI_TCP4;

/*!
    \ingroup wolfFDO_Port
    \brief The EFI_TCP4 transport callbacks, with a WOLFFDO_NET_EFI_TCP4 as
    context.
*/
extern const WOLFFDO_NET_CB wolfFDO_NetEfiTcp4;

/*!
    \ingroup wolfFDO_Port
    \brief Set up an EFI_TCP4 transport before use.

    Sets configMs to 10 s, connectMs to 10 s and sendMs to 30 s, which the
    caller may change before the first connect.

    \param n the transport state
    \param image the application's image handle, the agent for protocol
    opens
    \param bs the boot services table

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when an argument is NULL
*/
WOLFFDO_API int wolfFDO_NetEfiTcp4Init(WOLFFDO_NET_EFI_TCP4* n,
                                       EFI_HANDLE image,
                                       EFI_BOOT_SERVICES* bs);

/*!
    \ingroup wolfFDO_Port
    \brief Whether the firmware still holds a request of this transport.

    A request that neither completed nor was aborted by a cancel and an
    instance reset still points into the transport state, and its
    completion still calls into the application. Such an application must
    not return to the firmware or release that memory; resetting the
    platform is the way out. Polls the instance once; a request that has
    completed since its wait gave up releases the instance and no longer
    counts as pending.

    \param n the transport state

    \return 1 when a request is still pending, 0 otherwise
*/
WOLFFDO_API int wolfFDO_NetEfiTcp4Busy(WOLFFDO_NET_EFI_TCP4* n);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_NET_EFI_TCP4_H */
