/* h5_flash.c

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

#include <string.h>
#include "h5_flash.h"

/* RM0481 non-secure flash registers */
#define FLASH_NS_BASE   0x40022000u
#define FLASH_KEYR      (*(volatile uint32_t*)(FLASH_NS_BASE + 0x04u))
#define FLASH_SR        (*(volatile uint32_t*)(FLASH_NS_BASE + 0x20u))
#define FLASH_CR        (*(volatile uint32_t*)(FLASH_NS_BASE + 0x28u))
#define FLASH_CCR       (*(volatile uint32_t*)(FLASH_NS_BASE + 0x30u))
#define FLASH_OPTSR_CUR (*(volatile uint32_t*)(FLASH_NS_BASE + 0x50u))

#define FLASH_KEY1      0x45670123u
#define FLASH_KEY2      0xCDEF89ABu
#define FLASH_SR_BSY    (1u << 0)
#define FLASH_SR_WBNE   (1u << 1)
#define FLASH_SR_DBNE   (1u << 3)
#define FLASH_SR_EOP    (1u << 16)
#define FLASH_SR_ERR    (0x1Fu << 17)
#define FLASH_CR_LOCK   (1u << 0)
#define FLASH_CR_PG     (1u << 1)
#define FLASH_CR_SER    (1u << 2)
#define FLASH_CR_BER    (1u << 3)
#define FLASH_CR_STRT   (1u << 5)
#define FLASH_CR_SNB    (0x7Fu << 6)
#define FLASH_CR_MER    (1u << 15)
#define FLASH_CR_BKSEL  (1u << 31)
#define FLASH_OPTSR_SWAP_BANK (1u << 31)

#define FLASH_BASE_ADDR 0x08000000u
#define FLASH_BANK2     0x08100000u
#define FLASH_END       0x081FFFFFu
#define SECTOR_SZ       0x2000u

static void wait_idle(void)
{
    while ((FLASH_SR & (FLASH_SR_BSY | FLASH_SR_WBNE | FLASH_SR_DBNE)) != 0u) {
    }
    FLASH_CCR = FLASH_SR_EOP | FLASH_SR_ERR;
}

static void unlock(void)
{
    if ((FLASH_CR & FLASH_CR_LOCK) != 0u) {
        FLASH_KEYR = FLASH_KEY1;
        FLASH_KEYR = FLASH_KEY2;
    }
}

static void lock(void)
{
    FLASH_CR |= FLASH_CR_LOCK;
}

int h5_flash_erase(uint32_t addr, size_t len)
{
    uint32_t p;
    uint32_t end = addr + (uint32_t)len;
    uint32_t reg;

    if ((addr < FLASH_BASE_ADDR) || (end - 1u > FLASH_END) || (len == 0u) ||
        ((addr & (SECTOR_SZ - 1u)) != 0u)) {
        return -1;
    }
    unlock();
    wait_idle();
    for (p = addr; p < end; p += SECTOR_SZ) {
        uint32_t base = FLASH_BASE_ADDR;
        uint32_t bank2 = 0u;
        if (p >= FLASH_BANK2) {
            base = FLASH_BANK2;
            bank2 = 1u;
        }
        if ((FLASH_OPTSR_CUR & FLASH_OPTSR_SWAP_BANK) != 0u) {
            bank2 = !bank2;
        }
        reg = FLASH_CR & ~(FLASH_CR_SNB | FLASH_CR_SER | FLASH_CR_BER |
                           FLASH_CR_PG | FLASH_CR_MER | FLASH_CR_BKSEL);
        reg |= (((p - base) / SECTOR_SZ) << 6) | FLASH_CR_SER;
        if (bank2) {
            reg |= FLASH_CR_BKSEL;
        }
        FLASH_CR = reg;
        __asm volatile ("isb");
        FLASH_CR |= FLASH_CR_STRT;
        wait_idle();
    }
    FLASH_CR &= ~FLASH_CR_SER;
    lock();
    return ((FLASH_SR & FLASH_SR_ERR) != 0u) ? -1 : 0;
}

/* 16-byte program words; a short tail is padded with erased bytes */
int h5_flash_write(uint32_t addr, const uint8_t* data, size_t len)
{
    uint32_t qword[4];
    volatile uint32_t* dst;
    size_t off = 0u;
    size_t n;
    int j;

    if ((addr < FLASH_BASE_ADDR) || ((addr & 0xFu) != 0u) || (data == NULL)) {
        return -1;
    }
    unlock();
    wait_idle();
    while (off < len) {
        n = len - off;
        if (n > 16u) {
            n = 16u;
        }
        memset(qword, 0xFF, sizeof(qword));
        memcpy(qword, data + off, n);
        dst = (volatile uint32_t*)(uintptr_t)(addr + off);
        FLASH_CR |= FLASH_CR_PG;
        for (j = 0; j < 4; j++) {
            dst[j] = qword[j];
            __asm volatile ("isb");
        }
        wait_idle();
        FLASH_CR &= ~FLASH_CR_PG;
        __asm volatile ("dsb");
        off += 16u;
    }
    lock();
    return (memcmp((const void*)(uintptr_t)addr, data, len) == 0) ? 0 : -1;
}

const WOLFFDO_FLASH_OPS h5FlashOps = { h5_flash_erase, h5_flash_write, NULL };
