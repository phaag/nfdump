/*
 *  Copyright (c) 2021-2026, Peter Haag
 *  All rights reserved.
 *
 *  Redistribution and use in source and binary forms, with or without
 *  modification, are permitted provided that the following conditions are met:
 *
 *   * Redistributions of source code must retain the above copyright notice,
 *     this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright notice,
 *     this list of conditions and the following disclaimer in the documentation
 *     and/or other materials provided with the distribution.
 *   * Neither the name of the author nor the names of its contributors may be
 *     used to endorse or promote products derived from this software without
 *     specific prior written permission.
 *
 *  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 *  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 *  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 *  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
 *  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 *  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 *  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 *  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 *  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 *  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 *  POSSIBILITY OF SUCH DAMAGE.
 *
 */

#ifndef _TOR_H
#define _TOR_H 1

#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "config.h"

typedef struct interval_s {
    time_t firstSeen;
    time_t lastSeen;
} interval_t;

#define MAXINTERVALS 8

/* Tor node role bitmask — flags can be combined */
#define TOR_ROLE_GUARD (1U << 0)
#define TOR_ROLE_EXIT (1U << 1)
#define TOR_ROLE_HSDIR (1U << 2)
#define TOR_ROLE_AUTH (1U << 3)
#define TOR_ROLE_FAST (1U << 4)
#define TOR_ROLE_STABLE (1U << 5)
#define TOR_ROLE_MIDDLE (1U << 6)

typedef struct torV4Node_s {
    uint32_t ipaddr;
    uint16_t gaps;
    uint8_t intervalIndex;  // max MAXINTERVALS-1 = 7, fits in uint8_t
    uint8_t roles;          // TOR_ROLE_* bitmask
    time_t lastPublished;
    interval_t interval[MAXINTERVALS];
} torV4Node_t;
_Static_assert((sizeof(torV4Node_t) & 7) == 0, "torV4Node_t for 8 byte aligned");

typedef struct torV6Node_s {
    uint64_t network[2];  // IPv6 address: [0] high 64-bit, [1] low 64-bit, host byte order
    uint16_t gaps;
    uint16_t intervalIndex;
    uint16_t roles;  // TOR_ROLE_* bitmask
    uint16_t pad;    // alignment before time_t
    time_t lastPublished;
    interval_t interval[MAXINTERVALS];
} torV6Node_t;
_Static_assert((sizeof(torV6Node_t) & 7) == 0, "torV6Node_t for 8 byte aligned");

int Init_TorLookup(void);

void UpdateTorV4Node(torV4Node_t *torV4Node);

void UpdateTorV6Node(torV6Node_t *torV6Node);

int LoadTorTree(char *fileName);

int SaveTorTree(char *fileName);

void FreeTorTree(void);

int LookupV4Tor(uint32_t ip, uint64_t first, uint64_t last, char *torInfo);

int LookupV6Tor(uint64_t ip[2], uint64_t first, uint64_t last, char *torInfo);

void LookupIP(char *ipstring);

#endif