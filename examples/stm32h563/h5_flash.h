/* h5_flash.h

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

/* Non-secure flash programming for the credential sectors above the
 * wolfBoot partitions (bank 2, non-secure in SECWM and in the SAU). */

#ifndef WOLFFDO_H5_FLASH_H
#define WOLFFDO_H5_FLASH_H

#include <stdint.h>
#include <stddef.h>
#include <wolffdo/port/cred_flash.h>

int h5_flash_erase(uint32_t addr, size_t len);
int h5_flash_write(uint32_t addr, const uint8_t* data, size_t len);

extern const WOLFFDO_FLASH_OPS h5FlashOps;

#endif /* WOLFFDO_H5_FLASH_H */
