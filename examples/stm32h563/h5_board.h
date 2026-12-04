/* h5_board.h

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

/* NUCLEO-H563ZI board support for the wolfFDO example: the non-secure
 * application launched by wolfBoot (TZEN=1), bare registers through the
 * non-secure aliases, HSI at 32 MHz, USART3 console on the ST-LINK VCP,
 * the RNG peripheral, a SysTick millisecond clock and the RMII pins of
 * the on-board LAN8742A. */

#ifndef WOLFFDO_H5_BOARD_H
#define WOLFFDO_H5_BOARD_H

#include <stdint.h>
#include <stddef.h>
#include "wolfip.h"

void     board_init(void);
uint32_t board_ms(void);
uint32_t board_sysclk_hz(void);
void     board_delay_ms(uint32_t ms);
void     board_led(int on);
void     board_puts(const char* s);
void     board_puthex(uint32_t v);
void     board_putdec(uint32_t v);
void     board_putip4(ip4 ip);
/* MAC, PHY and DMA up; returns the stm32_eth_init result (bit 8 = link) */
int      board_eth_init(struct wolfIP* stack);
int      board_rand_block(unsigned char* out, unsigned int sz);

#endif /* WOLFFDO_H5_BOARD_H */
