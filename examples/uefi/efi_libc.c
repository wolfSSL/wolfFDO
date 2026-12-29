/* efi_libc.c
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

/* The C library functions wolfCrypt, wolfCOSE and wolfFDO call, for a
 * UEFI application linked without one. gnu-efi's libefi supplies memcpy
 * and memset. */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

void* memmove(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;

    if ((uintptr_t)d < (uintptr_t)s) {
        while (n-- > 0u) {
            *d++ = *s++;
        }
    }
    else if ((uintptr_t)d > (uintptr_t)s) {
        while (n-- > 0u) {
            d[n] = s[n];
        }
    }
    return dst;
}

int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    size_t i;

    for (i = 0u; i < n; i++) {
        if (x[i] != y[i]) {
            return (int)x[i] - (int)y[i];
        }
    }
    return 0;
}

size_t strlen(const char* s)
{
    size_t n = 0u;

    while (s[n] != '\0') {
        n++;
    }
    return n;
}

int strncmp(const char* a, const char* b, size_t n)
{
    size_t i;

    for (i = 0u; i < n; i++) {
        if ((a[i] != b[i]) || (a[i] == '\0')) {
            return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        }
    }
    return 0;
}

int strcmp(const char* a, const char* b)
{
    while ((*a != '\0') && (*a == *b)) {
        a++;
        b++;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

char* strchr(const char* s, int c)
{
    for (;; s++) {
        if (*s == (char)c) {
            return (char*)(size_t)s;
        }
        if (*s == '\0') {
            return NULL;
        }
    }
}

char* strncpy(char* dst, const char* src, size_t n)
{
    size_t i = 0u;

    for (; (i < n) && (src[i] != '\0'); i++) {
        dst[i] = src[i];
    }
    for (; i < n; i++) {
        dst[i] = '\0';
    }
    return dst;
}

void* memchr(const void* s, int c, size_t n)
{
    const unsigned char* p = (const unsigned char*)s;
    size_t i;

    for (i = 0u; i < n; i++) {
        if (p[i] == (unsigned char)c) {
            return (void*)(size_t)(p + i);
        }
    }
    return NULL;
}

char* strncat(char* dst, const char* src, size_t n)
{
    size_t d = strlen(dst);
    size_t i;

    for (i = 0u; (i < n) && (src[i] != '\0'); i++) {
        dst[d + i] = src[i];
    }
    dst[d + i] = '\0';
    return dst;
}

int strcasecmp(const char* a, const char* b)
{
    int x;
    int y;

    do {
        x = (unsigned char)*a++;
        y = (unsigned char)*b++;
        if ((x >= 'A') && (x <= 'Z')) {
            x += 0x20;
        }
        if ((y >= 'A') && (y <= 'Z')) {
            y += 0x20;
        }
    } while ((x == y) && (x != '\0'));
    return x - y;
}
