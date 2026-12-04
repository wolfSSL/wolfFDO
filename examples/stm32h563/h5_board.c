/* h5_board.c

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

#include "h5_board.h"
#include "stm32_eth.h"

/* Non-secure aliases: wolfBoot's secure side owns the SAU, GTZC and TZSC
 * and left RCC, GPIO, RNG, SBS and ETH non-secure. */
#define RCC_BASE        0x44020C00u
#define RCC_CR          (*(volatile uint32_t*)(RCC_BASE + 0x00u))
#define RCC_CFGR1       (*(volatile uint32_t*)(RCC_BASE + 0x1Cu))
#define RCC_CFGR2       (*(volatile uint32_t*)(RCC_BASE + 0x20u))
#define RCC_PLL1CFGR    (*(volatile uint32_t*)(RCC_BASE + 0x28u))
#define RCC_PLL1DIVR    (*(volatile uint32_t*)(RCC_BASE + 0x34u))
#define RCC_PLL1FRACR   (*(volatile uint32_t*)(RCC_BASE + 0x38u))
#define RCC_AHB1RSTR    (*(volatile uint32_t*)(RCC_BASE + 0x60u))
#define RCC_AHB1ENR     (*(volatile uint32_t*)(RCC_BASE + 0x88u))
#define RCC_AHB2ENR     (*(volatile uint32_t*)(RCC_BASE + 0x8Cu))
#define RCC_APB1ENR     (*(volatile uint32_t*)(RCC_BASE + 0x9Cu))
#define RCC_APB3ENR     (*(volatile uint32_t*)(RCC_BASE + 0xA8u))
#define RCC_CCIPR5      (*(volatile uint32_t*)(RCC_BASE + 0xE8u))
#define RCC_CR_HSI48ON  (1u << 12)
#define RCC_CR_HSI48RDY (1u << 13)
#define RCC_AHB1RSTR_ETHRST (1u << 19)
#define RCC_AHB2ENR_RNGEN   (1u << 18)

#define GPIOA_BASE      0x42020000u
#define GPIOB_BASE      0x42020400u
#define GPIOC_BASE      0x42020800u
#define GPIOD_BASE      0x42020C00u
#define GPIOF_BASE      0x42021400u
#define GPIOG_BASE      0x42021800u
#define GPIO_MODER(b)   (*(volatile uint32_t*)((b) + 0x00u))
#define GPIO_OSPEEDR(b) (*(volatile uint32_t*)((b) + 0x08u))
#define GPIO_BSRR(b)    (*(volatile uint32_t*)((b) + 0x18u))
#define GPIO_AFRL(b)    (*(volatile uint32_t*)((b) + 0x20u))
#define GPIO_AFRH(b)    (*(volatile uint32_t*)((b) + 0x24u))

#define SBS_PMCR        (*(volatile uint32_t*)(0x44000400u + 0x100u))

/* 96-bit unique device ID; wolfBoot's SAU leaves 0x08FFF000-0x08FFFFFF
 * non-secure. It cannot be read through the instruction cache (the load
 * takes a bus fault), so the cache is off while it is copied. */
#define UID_BASE        0x08FFF800u
#define ICACHE_CR       (*(volatile uint32_t*)0x40030400u)
#define ICACHE_SR       (*(volatile uint32_t*)0x40030404u)
#define ICACHE_CR_EN    (1u << 0)
#define ICACHE_SR_BUSYF (1u << 0)

#define USART3_BASE     0x40004800u
#define USART3_CR1      (*(volatile uint32_t*)(USART3_BASE + 0x00u))
#define USART3_CR2      (*(volatile uint32_t*)(USART3_BASE + 0x04u))
#define USART3_CR3      (*(volatile uint32_t*)(USART3_BASE + 0x08u))
#define USART3_BRR      (*(volatile uint32_t*)(USART3_BASE + 0x0Cu))
#define USART3_PRESC    (*(volatile uint32_t*)(USART3_BASE + 0x2Cu))
#define USART3_ISR      (*(volatile uint32_t*)(USART3_BASE + 0x1Cu))
#define USART3_TDR      (*(volatile uint32_t*)(USART3_BASE + 0x28u))

#define RNG_BASE        0x420C0800u
#define RNG_CR          (*(volatile uint32_t*)(RNG_BASE + 0x00u))
#define RNG_SR          (*(volatile uint32_t*)(RNG_BASE + 0x04u))
#define RNG_DR          (*(volatile uint32_t*)(RNG_BASE + 0x08u))
#define RNG_CR_RNGEN    (1u << 2)
#define RNG_CR_CONDRST  (1u << 30)
#define RNG_SR_DRDY     (1u << 0)
#define RNG_SR_ERR      ((1u << 1) | (1u << 2) | (1u << 5) | (1u << 6))

#define SYST_CSR        (*(volatile uint32_t*)0xE000E010u)
#define SYST_RVR        (*(volatile uint32_t*)0xE000E014u)
#define SYST_CVR        (*(volatile uint32_t*)0xE000E018u)

#define HSI_SYSCLK_HZ   32000000u
#define HSE_HZ          8000000u    /* ST-LINK MCO */
#define LED2_PIN        4u

static volatile uint32_t msTick;
static uint32_t sysclkHz = HSI_SYSCLK_HZ;
static int pll1Running;

void SysTick_Handler(void)
{
    msTick++;
}

uint32_t board_ms(void)
{
    return msTick;
}

void board_delay_ms(uint32_t ms)
{
    uint32_t start = msTick;
    while ((msTick - start) < ms) {
    }
}

static void spin(uint32_t count)
{
    for (volatile uint32_t i = 0; i < count; i++) {
    }
}

/* wolfBoot hands over with PLL1 from HSE at about 250 MHz; board_init
 * and the Ethernet bring-up run from HSI 64 MHz / 2, and clock_to_pll1
 * returns to PLL1 afterwards. */
static void clock_to_hsi(void)
{
    uint32_t reg;
    uint32_t timeout = 100000u;

    pll1Running = (((RCC_CFGR1 >> 3) & 0x7u) == 3u) &&
                  ((RCC_CR & (1u << 25)) != 0u);
    reg = RCC_CFGR1 & ~0x7u;
    RCC_CFGR1 = reg;
    while (((RCC_CFGR1 & (0x7u << 3)) != 0u) && (timeout != 0u)) {
        timeout--;
    }
    reg = RCC_CR & ~(0x3u << 3);
    RCC_CR = reg | (0x1u << 3);
    timeout = 100000u;
    while (((RCC_CR & (1u << 5)) == 0u) && (timeout != 0u)) {
        timeout--;
    }
    RCC_CFGR2 = 0u;
}

static void led_init(void)
{
    RCC_AHB2ENR |= (1u << 5);
    spin(100);
    GPIO_MODER(GPIOF_BASE) = (GPIO_MODER(GPIOF_BASE) & ~(3u << (LED2_PIN * 2u)))
                             | (1u << (LED2_PIN * 2u));
}

void board_led(int on)
{
    GPIO_BSRR(GPIOF_BASE) = on ? (1u << LED2_PIN) : (1u << (LED2_PIN + 16u));
}

static void uart_init(void)
{
    RCC_AHB2ENR |= (1u << 3);
    RCC_APB1ENR |= (1u << 18);
    spin(100);
    GPIO_MODER(GPIOD_BASE) = (GPIO_MODER(GPIOD_BASE) & ~(3u << 16)) | (2u << 16);
    GPIO_OSPEEDR(GPIOD_BASE) |= (3u << 16);
    GPIO_AFRH(GPIOD_BASE) = (GPIO_AFRH(GPIOD_BASE) & ~0xFu) | 7u;
    USART3_CR1 = 0u;
    USART3_CR2 = 0u;
    USART3_CR3 = 0u;
    USART3_PRESC = 0u;
    USART3_BRR = sysclkHz / 115200u;
    USART3_CR1 = (1u << 3);
    spin(10);
    USART3_CR1 |= 1u;
    spin(100);
}

static void uart_putc(char c)
{
    while ((USART3_ISR & (1u << 7)) == 0u) {
    }
    USART3_TDR = (uint32_t)c;
}

void board_puts(const char* s)
{
    while (*s != '\0') {
        if (*s == '\n') {
            uart_putc('\r');
        }
        uart_putc(*s++);
    }
}

void board_puthex(uint32_t v)
{
    static const char hex[] = "0123456789abcdef";
    int i;

    board_puts("0x");
    for (i = 28; i >= 0; i -= 4) {
        uart_putc(hex[(v >> i) & 0xFu]);
    }
}

void board_putdec(uint32_t v)
{
    char buf[11];
    int i = 0;

    if (v == 0u) {
        uart_putc('0');
        return;
    }
    while ((v > 0u) && (i < 10)) {
        buf[i++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (i > 0) {
        uart_putc(buf[--i]);
    }
}

void board_putip4(ip4 ip)
{
    board_putdec((ip >> 24) & 0xFFu);
    uart_putc('.');
    board_putdec((ip >> 16) & 0xFFu);
    uart_putc('.');
    board_putdec((ip >> 8) & 0xFFu);
    uart_putc('.');
    board_putdec(ip & 0xFFu);
}

static void rng_init(void)
{
    uint32_t cr;
    uint32_t timeout = 100000u;

    RCC_CR |= RCC_CR_HSI48ON;
    while (((RCC_CR & RCC_CR_HSI48RDY) == 0u) && (timeout != 0u)) {
        timeout--;
    }
    RCC_CCIPR5 &= ~(3u << 4);          /* HSI48 as the RNG kernel clock */
    RCC_AHB2ENR |= RCC_AHB2ENR_RNGEN;
    spin(100);
    cr = RNG_CR;
    cr &= ~((0x1Fu << 20) | (0x7u << 16) | (0x3u << 13) | (0x7u << 8));
    cr |= (0x0Fu << 20) | (0x0Du << 8); /* NIST configuration for HSI48 */
    RNG_CR = RNG_CR_CONDRST | cr;
    timeout = 100000u;
    while (((RNG_CR & RNG_CR_CONDRST) == 0u) && (timeout != 0u)) {
        timeout--;
    }
    RNG_CR = cr | RNG_CR_RNGEN;
    timeout = 100000u;
    while (((RNG_SR & RNG_SR_DRDY) == 0u) && (timeout != 0u)) {
        timeout--;
    }
}

static int rng_word(uint32_t* out)
{
    uint32_t timeout = 100000u;

    while ((RNG_SR & RNG_SR_DRDY) == 0u) {
        if ((RNG_SR & RNG_SR_ERR) != 0u) {
            rng_init();
            timeout = 100000u;
            continue;
        }
        if (--timeout == 0u) {
            return -1;
        }
    }
    *out = RNG_DR;
    return 0;
}

int board_rand_block(unsigned char* out, unsigned int sz)
{
    uint32_t word;

    while (sz > 0u) {
        if (rng_word(&word) != 0) {
            return -1;
        }
        if (sz >= 4u) {
            out[0] = (unsigned char)word;
            out[1] = (unsigned char)(word >> 8);
            out[2] = (unsigned char)(word >> 16);
            out[3] = (unsigned char)(word >> 24);
            out += 4;
            sz -= 4u;
        }
        else {
            while (sz-- > 0u) {
                *out++ = (unsigned char)word;
                word >>= 8;
            }
        }
    }
    return 0;
}

uint32_t wolfIP_getrandom(void)
{
    uint32_t word = 0u;

    (void)rng_word(&word);
    return word;
}

static void systick_init(void)
{
    SYST_RVR = (sysclkHz / 1000u) - 1u;
    SYST_CVR = 0u;
    SYST_CSR = 7u;      /* processor clock, interrupt, enable */
}

/* Back to the PLL1 wolfBoot left running from HSE, with AHB and APB
 * undivided as clock_to_hsi left them. VCO = HSE / M * (N + FRACN / 8192). */
static void clock_to_pll1(void)
{
    uint32_t cfg = RCC_PLL1CFGR;
    uint32_t div = RCC_PLL1DIVR;
    uint32_t m = (cfg >> 8) & 0x3Fu;
    uint32_t frac = 0u;
    uint32_t hz;
    uint32_t timeout = 100000u;

    if (!pll1Running || ((cfg & 0x3u) != 3u) || (m == 0u)) {
        return;
    }
    if ((cfg & (1u << 4)) != 0u) {
        frac = (RCC_PLL1FRACR >> 3) & 0x1FFFu;
    }
    hz = (uint32_t)(((uint64_t)(HSE_HZ / m) *
                     ((((div & 0x1FFu) + 1u) << 13) + frac)) >> 13) /
         (((div >> 9) & 0x7Fu) + 1u);
    while ((USART3_ISR & (1u << 6)) == 0u) {
    }
    RCC_CFGR1 = (RCC_CFGR1 & ~0x7u) | 3u;
    while ((((RCC_CFGR1 >> 3) & 0x7u) != 3u) && (timeout != 0u)) {
        timeout--;
    }
    if (timeout == 0u) {
        return;
    }
    sysclkHz = hz;
    USART3_CR1 &= ~1u;
    USART3_BRR = sysclkHz / 115200u;
    USART3_CR1 |= 1u;
    systick_init();
}

uint32_t board_sysclk_hz(void)
{
    return sysclkHz;
}

void board_init(void)
{
    clock_to_hsi();
    led_init();
    board_led(1);
    uart_init();
    rng_init();
    systick_init();
}

static void eth_pin(uint32_t base, uint32_t pin)
{
    uint32_t pos2 = pin * 2u;

    GPIO_MODER(base) = (GPIO_MODER(base) & ~(3u << pos2)) | (2u << pos2);
    GPIO_OSPEEDR(base) |= (3u << pos2);
    if (pin < 8u) {
        GPIO_AFRL(base) = (GPIO_AFRL(base) & ~(0xFu << (pin * 4u)))
                          | (11u << (pin * 4u));
    }
    else {
        GPIO_AFRH(base) = (GPIO_AFRH(base) & ~(0xFu << ((pin - 8u) * 4u)))
                          | (11u << ((pin - 8u) * 4u));
    }
}

/* wolfIP's own default is one fixed MAC for every board of the family,
 * so two of them on a LAN share a lease and steal each other's unicast.
 * A locally administered MAC hashed (FNV-1a) from the unique ID instead,
 * or WOLFFDO_ETH_MAC, e.g. -DWOLFFDO_ETH_MAC=0x02,0x00,0x00,0x00,0x00,0x01 */
static void board_mac(uint8_t mac[6])
{
#ifdef WOLFFDO_ETH_MAC
    static const uint8_t fixed[6] = { WOLFFDO_ETH_MAC };
    uint32_t i;

    for (i = 0u; i < 6u; i++) {
        mac[i] = fixed[i];
    }
#else
    const volatile uint32_t* uid = (const volatile uint32_t*)UID_BASE;
    uint32_t icacheOn = ICACHE_CR & ICACHE_CR_EN;
    uint32_t id[3];
    uint32_t h = 2166136261u;
    uint32_t w;
    uint32_t i;

    if (icacheOn != 0u) {
        while ((ICACHE_SR & ICACHE_SR_BUSYF) != 0u) {
        }
        ICACHE_CR &= ~ICACHE_CR_EN;
        __asm volatile ("dsb sy\n isb sy" ::: "memory");
    }
    for (i = 0u; i < 3u; i++) {
        id[i] = uid[i];
    }
    if (icacheOn != 0u) {
        ICACHE_CR |= ICACHE_CR_EN;
        __asm volatile ("dsb sy\n isb sy" ::: "memory");
    }
    for (i = 0u; i < 12u; i++) {
        w = id[i / 4u];
        h = (h ^ ((w >> ((i % 4u) * 8u)) & 0xFFu)) * 16777619u;
    }
    mac[0] = 0x02u;
    for (i = 1u; i < 6u; i++) {
        h = (h ^ i) * 16777619u;
        mac[i] = (uint8_t)(h >> 24);
    }
#endif
}

int board_eth_init(struct wolfIP* stack)
{
    struct wolfIP_ll_dev* ll;
    uint8_t mac[6];
    int ret;

    RCC_AHB2ENR |= (1u << 0) | (1u << 1) | (1u << 2) | (1u << 6);
    RCC_APB3ENR |= (1u << 1);
    spin(10000);
    SBS_PMCR = (SBS_PMCR & ~(0x7u << 21)) | (0x4u << 21);   /* RMII */
    spin(1000);
    /* NUCLEO-H563ZI RMII: PA1 REF_CLK, PA2 MDIO, PA7 CRS_DV, PC1 MDC,
     * PC4 RXD0, PC5 RXD1, PB15 TXD1, PG11 TX_EN, PG13 TXD0 */
    eth_pin(GPIOA_BASE, 1u);
    eth_pin(GPIOA_BASE, 2u);
    eth_pin(GPIOA_BASE, 7u);
    eth_pin(GPIOC_BASE, 1u);
    eth_pin(GPIOC_BASE, 4u);
    eth_pin(GPIOC_BASE, 5u);
    eth_pin(GPIOB_BASE, 15u);
    eth_pin(GPIOG_BASE, 11u);
    eth_pin(GPIOG_BASE, 13u);

    RCC_AHB1ENR |= (1u << 19) | (1u << 20) | (1u << 21);
    spin(10000);
    RCC_AHB1RSTR |= RCC_AHB1RSTR_ETHRST;
    __asm volatile ("dsb sy" ::: "memory");
    spin(1000);
    RCC_AHB1RSTR &= ~RCC_AHB1RSTR_ETHRST;
    __asm volatile ("dsb sy" ::: "memory");
    /* the PHY leaves reset with the MCU and needs up to 167 ms before
     * REF_CLK runs; without it the DMA software reset never completes */
    board_delay_ms(250u);

    ll = wolfIP_getdev(stack);
    board_mac(mac);
    ret = stm32_eth_init(ll, mac);
    /* the PHY waits in stm32_eth.c count MDIO frames, which are sized for
     * MDC from a 32 MHz HCLK, so the faster clock comes after them */
    clock_to_pll1();
    return ret;
}
