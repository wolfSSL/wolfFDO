/* visibility.h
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

#ifndef WOLFFDO_VISIBILITY_H
#define WOLFFDO_VISIBILITY_H

/* WOLFFDO_API marks the public functions; the library is built with
 * BUILDING_WOLFFDO (and -fvisibility=hidden where the compiler has it) so
 * that only those are exported from a shared object. A Windows DLL build
 * adds WOLFFDO_DLL on both sides; a static build leaves it out. */
#if (defined(_WIN32) || defined(__CYGWIN__)) && defined(WOLFFDO_DLL)
    #ifdef BUILDING_WOLFFDO
        #define WOLFFDO_API __declspec(dllexport)
    #else
        #define WOLFFDO_API __declspec(dllimport)
    #endif
    #define WOLFFDO_LOCAL
#elif defined(__GNUC__) && (__GNUC__ >= 4)
    #ifdef BUILDING_WOLFFDO
        #define WOLFFDO_API __attribute__((visibility("default")))
    #else
        #define WOLFFDO_API
    #endif
    #define WOLFFDO_LOCAL __attribute__((visibility("hidden")))
#else
    #define WOLFFDO_API
    #define WOLFFDO_LOCAL
#endif

#endif /* WOLFFDO_VISIBILITY_H */
