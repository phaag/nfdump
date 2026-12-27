/*
 *  Copyright (c) 2026, Peter Haag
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

#include "nfconvert.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "exporter.h"
#include "id.h"
#include "logging.h"
#include "nffileV2/nffileV2.h"
#include "nffileV2/nffileV2_def.h"
#include "nffileV2/nfxV3.h"
#include "nffileV2/uncompress.h"
#include "nffileV3/nffileV3.h"
#include "nfxV4.h"
#include "queue.h"
#include "util.h"

// V2 file header — local definition matching the on-disk format
typedef struct fileHeaderV2_s {
    uint16_t magic;
    uint16_t version;
    uint32_t nfdversion;
    time_t created;
    uint8_t compression;
    uint8_t encryption;
    uint16_t appendixBlocks;
    uint32_t creator;
    off_t offAppendix;
    uint32_t BlockSize;
    uint32_t NumBlocks;
} fileHeaderV2_t;

// V2 stat_record — identical layout to current stat_record_t
// but kept local to avoid type confusion with the V2 file's local typedef
typedef stat_record_t statRecordV2_t;

#define MAX_EXPORTERS 65535
// sysID index of the exporters. It points into exporter_table_t.entries and must
// follow the entries, when the table is expanded.
typedef struct exporter_array_s {
#define EXPORTER_BLOCK_SIZE 8
    uint32_t count;
    uint32_t capacity;
    exporter_entry_t **entries;
} exporter_array_t;

// Context passed to nfreaderV2 thread
typedef struct convertCtx_s {
    int fd;               // file descriptor (positioned after header)
    uint32_t numBlocks;   // number of data blocks (not appendix)
    uint8_t compression;  // V2 compression type
    uint32_t blockSize;   // max uncompressed block size
    nffileV3_t *nffile;   // output V3 handle (for processQueue)
    // exporters of this file - per file, as several V2 files may be converted at the same time
    exporter_table_t exporter_table;
    exporter_array_t exporter_array;
} convertCtx_t;

/*
 * V3 extension ID → V4 extension ID mapping table.
 * 0 means "not mapped" (extension dropped or handled specially).
 *
 * Notable merges:
 *   EX3bgpNextHopV4ID(8) + EX3ipNextHopV4ID(10) → EXasRoutingV4ID
 *   EX3bgpNextHopV6ID(9) + EX3ipNextHopV6ID(11) → EXasRoutingV6ID
 *   EX3nselCommonID(19)  + EX3natCommonID(25)    → EXnselCommonID
 *   EX3macAddrID(15) → EXinMacAddrID + EXoutMacAddrID (split)
 *
 * Notable drops:
 *   EX3samplerInfoID(18) — not in V4 (sampler info handled differently)
 *   EX3ipReceivedV4ID(12) → EXipReceivedV4ID (separate in V4, has align field)
 */
static const uint8_t mapV3toV4[MAXV3EXTENSIONS] = {
    [0] = 0,                                     // EXnull
    [EX3genericFlowID] = EXgenericFlowID,        // 1 → 1
    [EX3ipv4FlowID] = EXipv4FlowID,              // 2 → 2
    [EX3ipv6FlowID] = EXipv6FlowID,              // 3 → 3
    [EX3flowMiscID] = EXflowMiscID,              // 4 → 5 (interface split out)
    [EX3cntFlowID] = EXcntFlowID,                // 5 → 6
    [EX3vLanID] = EXvLanID,                      // 6 → 7
    [EX3asRoutingID] = EXasInfoID,               // 7 → 8
    [EX3bgpNextHopV4ID] = EXasRoutingV4ID,       // 8 → 9  (merged)
    [EX3bgpNextHopV6ID] = EXasRoutingV6ID,       // 9 → 10 (merged)
    [EX3ipNextHopV4ID] = EXasRoutingV4ID,        // 10 → 9  (merged)
    [EX3ipNextHopV6ID] = EXasRoutingV6ID,        // 11 → 10 (merged)
    [EX3ipReceivedV4ID] = EXipReceivedV4ID,      // 12 → 11
    [EX3ipReceivedV6ID] = EXipReceivedV6ID,      // 13 → 12
    [EX3mplsLabelID] = EXmplsID,                 // 14 → 13
    [EX3macAddrID] = EXinMacAddrID,              // 15 → 14 (split: also EXoutMacAddrID)
    [EX3asAdjacentID] = EXasAdjacentID,          // 16 → 16
    [EX3latencyID] = EXlatencyID,                // 17 → 17
    [EX3samplerInfoID] = 0,                      // 18 → dropped
    [EX3nselCommonID] = EXnselCommonID,          // 19 → 21 (merged with natCommon)
    [EX3natXlateIPv4ID] = EXnatXlateV4ID,        // 20 → 18
    [EX3natXlateIPv6ID] = EXnatXlateV6ID,        // 21 → 19
    [EX3natXlatePortID] = EXnatXlatePortID,      // 22 → 20
    [EX3nselAclID] = EXnselAclID,                // 23 → 22
    [EX3nselUserID] = EXnselUserID,              // 24 → 23
    [EX3natCommonID] = EXnselCommonID,           // 25 → 21 (merged)
    [EX3natPortBlockID] = EXnatPortBlockID,      // 26 → 24
    [EX3nbarAppID] = EXnbarAppID,                // 27 → 25
    [28] = 0,                                    // unused
    [EX3inPayloadID] = EXinPayloadID,            // 29 → 26
    [EX3outPayloadID] = EXoutPayloadID,          // 30 → 27
    [EX3tunIPv4ID] = EXtunnelV4ID,               // 31 → 28
    [EX3tunIPv6ID] = EXtunnelV6ID,               // 32 → 29
    [EX3observationID] = EXobservationID,        // 33 → 30
    [EX3inmonMetaID] = EXpacketMetaID,            // 34 → 31
    [EX3inmonFrameID] = EXpacketFrameID,          // 35 → 32
    [EX3vrfID] = EXvrfID,                        // 36 → 33
    [EX3pfinfoID] = EXpfinfoID,                  // 37 → 34
    [EX3layer2ID] = EXlayer2ID,                  // 38 → 35
    [EX3flowIdID] = EXflowIdID,                  // 39 → 36
    [EX3nokiaNatID] = EXnokiaNatID,              // 40 → 37
    [EX3nokiaNatStringID] = EXnokiaNatStringID,  // 41 → 38
    [EX3ipInfoID] = EXipInfoID,                  // 42 → 39
};

// Minimum element length (header + V3 data read by the conversion) of each converted V3
// extension. Var length extensions need the header only.
#define V3LEN(s) (sizeof(elementHeader_t) + sizeof(s))
static const uint16_t v3MinLength[MAXV3EXTENSIONS] = {
    [EX3genericFlowID] = V3LEN(EX3genericFlow_t),
    [EX3ipv4FlowID] = V3LEN(EX3ipv4Flow_t),
    [EX3ipv6FlowID] = V3LEN(EX3ipv6Flow_t),
    [EX3flowMiscID] = V3LEN(EX3flowMisc_t),
    [EX3cntFlowID] = V3LEN(EX3cntFlow_t),
    [EX3vLanID] = V3LEN(EX3vLan_t),
    [EX3asRoutingID] = V3LEN(EX3asRouting_t),
    [EX3bgpNextHopV4ID] = V3LEN(EX3bgpNextHopV4_t),
    [EX3bgpNextHopV6ID] = V3LEN(EX3bgpNextHopV6_t),
    [EX3ipNextHopV4ID] = V3LEN(EX3ipNextHopV4_t),
    [EX3ipNextHopV6ID] = V3LEN(EX3ipNextHopV6_t),
    [EX3ipReceivedV4ID] = V3LEN(EX3ipReceivedV4_t),
    [EX3ipReceivedV6ID] = V3LEN(EX3ipReceivedV6_t),
    [EX3mplsLabelID] = V3LEN(EX3mplsLabel_t),
    [EX3macAddrID] = V3LEN(EX3macAddr_t),
    [EX3asAdjacentID] = V3LEN(EX3asAdjacent_t),
    [EX3latencyID] = V3LEN(EX3latency_t),
    [EX3nselCommonID] = V3LEN(EX3nselCommon_t),
    [EX3natXlateIPv4ID] = V3LEN(EX3natXlateIPv4_t),
    [EX3natXlateIPv6ID] = V3LEN(EX3natXlateIPv6_t),
    [EX3natXlatePortID] = V3LEN(EX3natXlatePort_t),
    [EX3nselAclID] = V3LEN(EX3nselAcl_t),
    [EX3nselUserID] = V3LEN(EX3nselUser_t),
    [EX3natCommonID] = V3LEN(EX3natCommon_t),
    [EX3natPortBlockID] = V3LEN(EX3natPortBlock_t),
    [EX3nbarAppID] = sizeof(elementHeader_t),
    [EX3inPayloadID] = sizeof(elementHeader_t),
    [EX3outPayloadID] = sizeof(elementHeader_t),
    [EX3tunIPv4ID] = V3LEN(EX3tunIPv4_t),
    [EX3tunIPv6ID] = V3LEN(EX3tunIPv6_t),
    [EX3observationID] = V3LEN(EX3observation_t),
    [EX3inmonMetaID] = V3LEN(EX3inmonMeta_t),
    [EX3inmonFrameID] = sizeof(elementHeader_t),
    [EX3vrfID] = V3LEN(EX3vrf_t),
    [EX3pfinfoID] = V3LEN(EX3pfinfo_t),
    [EX3layer2ID] = V3LEN(EX3layer2_t),
    [EX3flowIdID] = V3LEN(EX3flowId_t),
    [EX3nokiaNatID] = V3LEN(EX3nokiaNat_t),
    [EX3nokiaNatStringID] = sizeof(elementHeader_t),
    [EX3ipInfoID] = V3LEN(EX3ipInfo_t),
};

// Copy var length data into a V4 var length extension (uint32_t length + data),
// zero the 8 byte alignment padding. Returns the extension size.
static inline uint32_t CopyVarExtension(uint8_t *ext, const uint8_t *data, uint32_t len) {
    memcpy(ext, &len, sizeof(uint32_t));
    memcpy(ext + sizeof(uint32_t), data, len);
    uint32_t extSize = ALIGN8(sizeof(uint32_t) + len);
    memset(ext + sizeof(uint32_t) + len, 0, extSize - sizeof(uint32_t) - len);
    return extSize;
}  // End of CopyVarExtension

static void freeTables(convertCtx_t *ctx) {
    free(ctx->exporter_array.entries);
    ctx->exporter_array = (exporter_array_t){0};

    exporter_table_t *tab = &ctx->exporter_table;
    for (uint32_t i = 0; i < tab->capacity; i++) {
        if (tab->entries[i].in_use) free(tab->entries[i].info);
    }
    free(tab->entries);
    *tab = (exporter_table_t){0};
}  // End of freeTables

// expand the exporter hash table and move the sysID index along with the entries
static void expand_exporter_table(convertCtx_t *ctx) {
    exporter_table_t *tab = &ctx->exporter_table;
    exporter_array_t *array = &ctx->exporter_array;
    uint32_t old_cap = tab->capacity;
    exporter_entry_t *old_entries = tab->entries;

    uint32_t new_cap = old_cap == 0 ? 8 : old_cap * 2;
    exporter_entry_t *new_entries = calloc(new_cap, sizeof(exporter_entry_t));
    if (!new_entries) {
        LogError("expand_exporter_table: calloc failed");
        return;
    }

    tab->entries = new_entries;
    tab->capacity = new_cap;
    tab->count = 0;

    for (uint32_t i = 0; i < old_cap; i++) {
        exporter_entry_t *e = &old_entries[i];
        if (!e->in_use) continue;

        uint32_t h = EXPORTERHASH(e->key);
        uint32_t mask = new_cap - 1;
        uint32_t j = h & mask;

        while (new_entries[j].in_use) j = (j + 1) & mask;

        new_entries[j] = *e;
        tab->count++;

        // the index still points to the old entry
        uint32_t sysID = e->info->sysID;
        if (sysID < array->capacity && array->entries[sysID] == e) array->entries[sysID] = &new_entries[j];
    }

    if (old_entries) free(old_entries);
}  // End of expand_exporter_table

static int AddV2ExporterStat(convertCtx_t *ctx, exporter_stats_record_t *stat_record) {
    exporter_array_t *array = &ctx->exporter_array;
    if (stat_record->size < sizeof(exporter_stats_record_t)) {
        LogError("Corrupt exporter record in %s line %d", __FILE__, __LINE__);
        return 0;
    }

    size_t expectedSize = sizeof(exporter_stats_record_t) + (stat_record->stat_count - 1) * sizeof(struct exporter_stat_s);
    if ((stat_record->stat_count == 0) || (stat_record->size != expectedSize)) {
        LogError("Corrupt exporter record in %s line %d", __FILE__, __LINE__);
        return 0;
    }

    for (unsigned i = 0; i < stat_record->stat_count; i++) {
        uint32_t sysID = stat_record->stat[i].sysid;
        if (sysID >= MAX_EXPORTERS || sysID >= array->capacity) {
            LogError("exporter ID %u out of range in %s line %d", sysID, __FILE__, __LINE__);
            return 0;
        }

        exporter_entry_t *e = array->entries[sysID];
        if (e) {
            e->sequence_failure += stat_record->stat[i].sequence_failure;
            e->info->sequence_failure += stat_record->stat[i].sequence_failure;
            e->packets += stat_record->stat[i].packets;
            e->info->packets += stat_record->stat[i].packets;
            e->flows += stat_record->stat[i].flows;
            e->info->flows += stat_record->stat[i].flows;
            dbg_printf("Update exporter stat for SysID: %i: Sequence failures: %u, packets: %" PRIu64 ", flows: %" PRIu64 "\n", sysID,
                       e->sequence_failure, e->packets, e->flows);
        } else {
            LogError("Exporter SysID: %u not found! - Skip stat record record", sysID);
        }
    }

    return 1;

}  // End of AddV2ExporterStat

static int AddV2ExporterInfo(convertCtx_t *ctx, exporter_info_record_t *exporter_record) {
    exporter_table_t *tab = &ctx->exporter_table;
    exporter_array_t *array = &ctx->exporter_array;
    if (exporter_record->size != sizeof(exporter_info_record_t)) {
        LogError("Corrupt exporter record in %s line %d", __FILE__, __LINE__);
        return 0;
    }

    ip128_t ipAddr = {0};
    memcpy(ipAddr.bytes, exporter_record->ip, sizeof(ip128_t));

    if (exporter_record->fill != 0) {
        // old sa_familiy information and IP address in host byte order
        uint64_t *u = (uint64_t *)ipAddr.bytes;
        u[0] = htonll(u[0]);
        u[1] = htonll(u[1]);
        if (exporter_record->fill == AF_INET) {
            ipAddr.bytes[10] = 0xFF;
            ipAddr.bytes[11] = 0xFF;
        }
        // convert to new representation
        memcpy(exporter_record->ip, ipAddr.bytes, sizeof(ip128_t));
        exporter_record->fill = 0;
    }

    // check for exhausted hash
    if ((tab->count * 4) >= (tab->capacity * 3)) {
        // expand exporter index
        expand_exporter_table(ctx);
        // expansion failed: keep a free slot for the probe loop
        if ((tab->count + 1) >= tab->capacity) return 0;
    }

    const exporter_key_t key = {.version = exporter_record->version, .id = exporter_record->id, .ip = ipAddr};

    uint32_t hash = EXPORTERHASH(key);
    uint32_t mask = tab->capacity - 1;
    uint32_t i = hash & mask;

    for (;;) {
        // check for key
        exporter_entry_t *e = &tab->entries[i];
        // key does not exists - insert new exporter
        if (!e->in_use) {
            // insert new exporter - allocate first, a used slot always has an info record
            uint32_t recordSize = sizeof(exporter_info_record_v4_t);
            e->info = malloc(recordSize);
            if (!e->info) {
                LogError("malloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
                return 0;
            }
            e->key = key;
            e->packets = 0;
            e->flows = 0;
            e->sequence_failure = 0;
            e->sequence = UINT32_MAX;
            e->in_use = 1;
            tab->count++;
            *(e->info) = (exporter_info_record_v4_t){
                .type = ExporterInfoRecordV4Type,
                .size = recordSize,
                .id = exporter_record->id,
                .sysID = exporter_record->sysid,
                .version = exporter_record->version,
            };
            memcpy(e->info->ip, exporter_record->ip, sizeof(exporter_record->ip));

            if (array->capacity <= exporter_record->sysid) {
                uint32_t newCapacity = array->capacity + EXPORTER_BLOCK_SIZE;
                // exporter_record->sysid with uint16_t - max 65535
                while (newCapacity <= exporter_record->sysid) newCapacity += EXPORTER_BLOCK_SIZE;

                exporter_entry_t **tmp = realloc(array->entries, newCapacity * sizeof(exporter_entry_t *));
                if (!tmp) {
                    LogError("realloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
                    return 0;
                }
                memset(tmp + array->capacity, 0, (newCapacity - array->capacity) * sizeof(exporter_entry_t *));
                array->entries = tmp;
                array->capacity = newCapacity;
            }
            array->entries[exporter_record->sysid] = e;

            return 1;
        }
        // slot already occupied - same exporter
        if (EXPORTER_KEY_EQUAL(e->key, key)) {
            // same exporter - skip
            dbg_printf("Insert same exporter with sysID %u skipped\n", exporter_record->sysid);
            return 1;
        }

        dbg_assert(tab->count < tab->capacity);
        i = (i + 1) & mask;
    }

    // unreached
    return 1;

}  // End of AddV2ExporterInfo

static int AddV2SamplerRecord(convertCtx_t *ctx, sampler_record_V3_t *sampler_record) {
    exporter_array_t *array = &ctx->exporter_array;
    if (sampler_record->size < sizeof(sampler_record_V3_t)) {
        LogError("Corrupt sampler record in %s line %d", __FILE__, __LINE__);
        return 0;
    }
    uint16_t sysID = sampler_record->exporter_sysid;

    if (sysID >= array->capacity) {
        LogError("exporter ID %u out of range in %s line %d", sysID, __FILE__, __LINE__);
        return 0;
    }

    exporter_entry_t *e = array->entries[sysID];
    if (e) {
        // 1.7.x files contain a sampler record for each update - update an existing sampler
        for (uint32_t i = 0; i < e->info->sampler_count; i++) {
            if (e->info->samplers[i].selectorID == sampler_record->id) {
                e->info->samplers[i].algorithm = sampler_record->algorithm;
                e->info->samplers[i].packetInterval = sampler_record->packetInterval;
                e->info->samplers[i].spaceInterval = sampler_record->spaceInterval;
                return 1;
            }
        }

        if ((e->info->sampler_count + 1) > e->info->sampler_capacity) {
            if (e->info->sampler_capacity >= MAX_SAMPLERS_PER_EXPORTER) {
                // keep the record size within its uint16_t size field
                static int warned = 0;
                if (!warned) {
                    warned = 1;
                    LogError("AddV2SamplerRecord(): sampler limit of %u reached for exporter sysID %u - skip further samplers",
                             MAX_SAMPLERS_PER_EXPORTER, sysID);
                }
                return 1;
            }
            // expand info record
            uint32_t numSampler = e->info->sampler_capacity == 0 ? 8 : 2 * e->info->sampler_capacity;
            if (numSampler > MAX_SAMPLERS_PER_EXPORTER) numSampler = MAX_SAMPLERS_PER_EXPORTER;
            size_t recordSize = sizeof(exporter_info_record_v4_t) + (numSampler * sizeof(sampler_record_v4_t));

            exporter_info_record_v4_t *newInfo = realloc(e->info, recordSize);
            if (!newInfo) {
                LogError("realloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
                return 0;
            }
            newInfo->sampler_capacity = numSampler;
            e->info = newInfo;
            e->info->size = recordSize;
        }
        uint32_t slot = e->info->sampler_count++;
        e->info->samplers[slot] = (sampler_record_v4_t){
            .inUse = 1,
            .algorithm = sampler_record->algorithm,
            .packetInterval = sampler_record->packetInterval,
            .spaceInterval = sampler_record->spaceInterval,
            .selectorID = sampler_record->id,
        };
    }

    return 1;
}  // End of AddV2SamplerRecord

static void AppendExporterBlock(convertCtx_t *ctx, nffileV3_t *nffile) {
    exporter_table_t *tab = &ctx->exporter_table;
    dbg_printf("Flush all exporters\n");
    if (tab->count == 0) return;
    expBlockV3_t *expBlock = NULL;
    InitDataBlock(expBlock, BLOCK_SIZE_V3);

    // push exporter info to exporter block
    uint32_t available = BLOCK_SIZE_V3 - expBlock->rawSize;
    uint8_t *p = ResetCursor(expBlock);
    for (unsigned i = 0; i < tab->capacity; i++) {
        // linear check for sysID exporter
        exporter_entry_t *e = &tab->entries[i];
        if (!e->in_use) continue;
        exporter_info_record_v4_t *exporter_info = e->info;

        if (available < exporter_info->size) {
            queue_push(nffile->processQueue, expBlock);
            expBlock = NULL;
            InitDataBlock(expBlock, BLOCK_SIZE_V3);
            p = ResetCursor(expBlock);
            available = BLOCK_SIZE_V3 - expBlock->rawSize;
        }
        dbg_printf("Dump exporter: %u\n", exporter_info->sysID);
        memcpy(p, (void *)exporter_info, exporter_info->size);
        p += exporter_info->size;
        expBlock->rawSize += exporter_info->size;
        expBlock->numExporter++;
        available -= exporter_info->size;
    }
    queue_push(nffile->processQueue, expBlock);

}  // End of AppendExporterBlock

// Convert a single V3 record to V4 format.  Writes into 'out' buffer, which ends at 'outEnd'.
// Returns pointer past the end of the written V4 record, or NULL if the record is corrupt
// or, with *full set, if the V4 record does not fit into the output buffer.
static uint8_t *ConvertRecordV3toV4(uint8_t *out, const uint8_t *outEnd, recordHeaderV3_t *v3, int *full) {
    uint8_t *p = (uint8_t *)(v3 + 1);
    uint8_t *end = (uint8_t *)v3 + v3->size;

    // Pass 1: verify the elements, build V4 bitmap and the V4 extension size
    uint64_t bitmap = 0;
    uint64_t mapped = 0;     // V4 extensions with a V3 contributor
    uint32_t numMapped = 0;  // number of V3 contributors
    uint32_t extSize = 0;    // upper bound of the V4 extension data

    // EX3flowMiscID contains both interface + misc → add EXinterfaceID too
    while (p < end) {
        elementHeader_t *eh = (elementHeader_t *)p;
        // element header and element must be within the record
        if ((size_t)(end - p) < sizeof(elementHeader_t) || eh->length < sizeof(elementHeader_t) || eh->length > (size_t)(end - p)) return NULL;
        uint16_t id = eh->type;
        if (id < MAXV3EXTENSIONS) {
            uint8_t v4id = mapV3toV4[id];
            if (v4id) {
                if (eh->length < v3MinLength[id]) return NULL;
                bitmap |= (1ULL << v4id);
                mapped |= (1ULL << v4id);
                numMapped++;
                // merged or duplicate contributors are counted again - an upper bound
                uint32_t size = extensionTable[v4id].size;
                extSize += size == VARLENGTH ? ALIGN8(sizeof(uint32_t) + eh->length - sizeof(elementHeader_t)) : ALIGN8(size);
            }
            // EX3flowMisc also produces EXinterface
            if (id == EX3flowMiscID) {
                bitmap |= (1ULL << EXinterfaceID);
                extSize += ALIGN8(EXinterfaceSize);
            }
            // EX3macAddr produces both in+out
            if (id == EX3macAddrID) {
                bitmap |= (1ULL << EXoutMacAddrID);
                extSize += ALIGN8(EXoutMacAddrSize);
            }
        }
        p += eh->length;
    }

    uint16_t numExt = __builtin_popcountll(bitmap);

    // the V4 record must fit into its uint16_t size and into the output buffer
    uint32_t maxV4Size = sizeof(recordHeaderV4_t) + ALIGN8(numExt * 2) + extSize;
    if (maxV4Size > UINT16_MAX) return NULL;
    if (maxV4Size > (size_t)(outEnd - out)) {
        *full = 1;
        return NULL;
    }

    // Build V4 header
    recordHeaderV4_t *h = AddV4Header(out);
    h->exporterID = v3->exporterID;
    h->engineType = v3->engineType;
    h->engineID = v3->engineID;
    h->nfVersion = v3->nfversion;
    h->flags = v3->flags;
    h->extBitmap = bitmap;
    h->numExtensions = numExt;

    // Offset table
    uint32_t actual = numExt * 2;
    uint32_t aligned = ALIGN8(actual);
    uint16_t *offsets = (uint16_t *)((uint8_t *)h + sizeof(recordHeaderV4_t));
    memset(offsets, 0, aligned);
    h->size += aligned;
    uint32_t nextOffset = h->size;

    // Pass 2: convert extensions
    // placed: V4 extensions already written for this record. A V4 extension is
    // written once; only the merged V4 extensions EXasRoutingV4/V6 (IP and BGP
    // next hop) and EXnselCommon (NSEL and NAT common) take a second V3 contributor.
    uint64_t placed = 0;
    // More contributors than distinct V4 extensions: merged extensions or
    // duplicates. Rare - all other records take the plain path without checks.
    int repeated = numMapped != (uint32_t)__builtin_popcountll(mapped);
    p = (uint8_t *)(v3 + 1);
    while (p < end) {
        elementHeader_t *eh = (elementHeader_t *)p;
        uint16_t id = eh->type;
        uint8_t *edata = p + sizeof(elementHeader_t);

        if (id < MAXV3EXTENSIONS) {
            uint8_t v4id = mapV3toV4[id];
            if (v4id) {
                uint32_t slot = __builtin_popcountll(bitmap & ((1ULL << v4id) - 1));
                int merge = 0;
                if (__builtin_expect(repeated, 0)) {
                    uint64_t bit = 1ULL << v4id;
                    merge = (placed & bit) != 0;
                    if (merge && v4id != EXasRoutingV4ID && v4id != EXasRoutingV6ID && v4id != EXnselCommonID) {
                        // duplicate V3 extension in one record - keep the first one
                        p += eh->length;
                        continue;
                    }
                    placed |= bit;
                }
                if (!merge) offsets[slot] = nextOffset;

                switch (v4id) {
                    case EXgenericFlowID: {
                        EXgenericFlow_t *g = (EXgenericFlow_t *)((uint8_t *)h + nextOffset);
                        memcpy(g, edata, sizeof(*g));
                        nextOffset += sizeof(*g);
                        h->size += sizeof(*g);
                        break;
                    }
                    case EXipv4FlowID: {
                        EXipv4Flow_t *f = (EXipv4Flow_t *)((uint8_t *)h + nextOffset);
                        EX3ipv4Flow_t *f3 = (EX3ipv4Flow_t *)edata;
                        f->srcAddr = f3->srcAddr;
                        f->dstAddr = f3->dstAddr;
                        nextOffset += sizeof(*f);
                        h->size += sizeof(*f);
                        break;
                    }
                    case EXipv6FlowID: {
                        EXipv6Flow_t *f = (EXipv6Flow_t *)((uint8_t *)h + nextOffset);
                        memcpy(f, edata, sizeof(*f));
                        nextOffset += sizeof(*f);
                        h->size += sizeof(*f);
                        break;
                    }
                    case EXflowMiscID: {
                        // V3 has interface+misc combined; V4 splits them
                        // First emit EXinterface (already in bitmap)
                        EX3flowMisc_t *m3 = (EX3flowMisc_t *)edata;
                        {
                            uint32_t ifSlot = __builtin_popcountll(bitmap & ((1ULL << EXinterfaceID) - 1));
                            offsets[ifSlot] = nextOffset;
                            EXinterface_t *iface = (EXinterface_t *)((uint8_t *)h + nextOffset);
                            iface->input = m3->input;
                            iface->output = m3->output;
                            nextOffset += sizeof(*iface);
                            h->size += sizeof(*iface);
                        }
                        // Now emit EXflowMisc
                        offsets[slot] = nextOffset;
                        EXflowMisc_t *m = (EXflowMisc_t *)((uint8_t *)h + nextOffset);
                        m->srcMask = m3->srcMask;
                        m->dstMask = m3->dstMask;
                        m->direction = m3->dir;
                        m->biFlowDir = m3->biFlowDir;
                        m->dstTos = m3->dstTos;
                        m->flowEndReason = m3->flowEndReason;
                        m->align = 0;
                        nextOffset += sizeof(*m);
                        h->size += sizeof(*m);
                        break;
                    }
                    case EXcntFlowID: {
                        EXcntFlow_t *c = (EXcntFlow_t *)((uint8_t *)h + nextOffset);
                        memcpy(c, edata, sizeof(*c));
                        nextOffset += sizeof(*c);
                        h->size += sizeof(*c);
                        break;
                    }
                    case EXvLanID: {
                        EXvLan_t *v4 = (EXvLan_t *)((uint8_t *)h + nextOffset);
                        EX3vLan_t *v3x = (EX3vLan_t *)edata;
                        v4->srcVlan = v3x->srcVlan;
                        v4->dstVlan = v3x->dstVlan;
                        nextOffset += sizeof(*v4);
                        h->size += sizeof(*v4);
                        break;
                    }
                    case EXasInfoID: {
                        EXasInfo_t *a = (EXasInfo_t *)((uint8_t *)h + nextOffset);
                        EX3asRouting_t *a3 = (EX3asRouting_t *)edata;
                        a->srcAS = a3->srcAS;
                        a->dstAS = a3->dstAS;
                        nextOffset += sizeof(*a);
                        h->size += sizeof(*a);
                        break;
                    }
                    case EXasRoutingV4ID: {
                        EXasRoutingV4_t *r = (EXasRoutingV4_t *)((uint8_t *)h + nextOffset);
                        // Merged: may be bgpNextHop or ipNextHop — fill the right field
                        if (merge) {
                            // Already placed by first contributor — update in place
                            r = (EXasRoutingV4_t *)((uint8_t *)h + offsets[slot]);
                        } else {
                            memset(r, 0, sizeof(*r));
                            nextOffset += sizeof(*r);
                            h->size += sizeof(*r);
                        }
                        if (id == EX3bgpNextHopV4ID) r->bgpNextHop = ((EX3bgpNextHopV4_t *)edata)->ip;
                        if (id == EX3ipNextHopV4ID) r->nextHop = ((EX3ipNextHopV4_t *)edata)->ip;
                        break;
                    }
                    case EXasRoutingV6ID: {
                        EXasRoutingV6_t *r = (EXasRoutingV6_t *)((uint8_t *)h + nextOffset);
                        if (merge) {
                            r = (EXasRoutingV6_t *)((uint8_t *)h + offsets[slot]);
                        } else {
                            memset(r, 0, sizeof(*r));
                            nextOffset += sizeof(*r);
                            h->size += sizeof(*r);
                        }
                        if (id == EX3bgpNextHopV6ID) memcpy(r->bgpNextHop, ((EX3bgpNextHopV6_t *)edata)->ip, 16);
                        if (id == EX3ipNextHopV6ID) memcpy(r->nextHop, ((EX3ipNextHopV6_t *)edata)->ip, 16);
                        break;
                    }
                    case EXipReceivedV4ID: {
                        EXipReceivedV4_t *x = (EXipReceivedV4_t *)((uint8_t *)h + nextOffset);
                        x->ip = ((EX3ipReceivedV4_t *)edata)->ip;
                        x->align = 0;
                        nextOffset += sizeof(*x);
                        h->size += sizeof(*x);
                        break;
                    }
                    case EXipReceivedV6ID: {
                        EXipReceivedV6_t *x = (EXipReceivedV6_t *)((uint8_t *)h + nextOffset);
                        memcpy(x->ip, ((EX3ipReceivedV6_t *)edata)->ip, 16);
                        nextOffset += sizeof(*x);
                        h->size += sizeof(*x);
                        break;
                    }
                    case EXmplsID: {
                        EXmpls_t *m = (EXmpls_t *)((uint8_t *)h + nextOffset);
                        memcpy(m->label, ((EX3mplsLabel_t *)edata)->mplsLabel, sizeof(m->label));
                        nextOffset += sizeof(*m);
                        h->size += sizeof(*m);
                        break;
                    }
                    case EXinMacAddrID: {
                        // V3 has all 4 MACs in one ext; V4 splits in+out
                        EX3macAddr_t *m3 = (EX3macAddr_t *)edata;
                        EXinMacAddr_t *mi = (EXinMacAddr_t *)((uint8_t *)h + nextOffset);
                        mi->inSrcMac = m3->inSrcMac;
                        mi->outDstMac = m3->outDstMac;
                        nextOffset += sizeof(*mi);
                        h->size += sizeof(*mi);
                        // Also emit EXoutMacAddr
                        uint32_t outSlot = __builtin_popcountll(bitmap & ((1ULL << EXoutMacAddrID) - 1));
                        offsets[outSlot] = nextOffset;
                        EXoutMacAddr_t *mo = (EXoutMacAddr_t *)((uint8_t *)h + nextOffset);
                        mo->inDstMac = m3->inDstMac;
                        mo->outSrcMac = m3->outSrcMac;
                        nextOffset += sizeof(*mo);
                        h->size += sizeof(*mo);
                        break;
                    }
                    case EXasAdjacentID: {
                        EXasAdjacent_t *a = (EXasAdjacent_t *)((uint8_t *)h + nextOffset);
                        EX3asAdjacent_t *a3 = (EX3asAdjacent_t *)edata;
                        a->nextAdjacentAS = a3->nextAdjacentAS;
                        a->prevAdjacentAS = a3->prevAdjacentAS;
                        nextOffset += sizeof(*a);
                        h->size += sizeof(*a);
                        break;
                    }
                    case EXlatencyID: {
                        EXlatency_t *l = (EXlatency_t *)((uint8_t *)h + nextOffset);
                        EX3latency_t *l3 = (EX3latency_t *)edata;
                        l->msecClientNwDelay = l3->usecClientNwDelay;
                        l->msecServerNwDelay = l3->usecServerNwDelay;
                        l->msecApplLatency = l3->usecApplLatency;
                        nextOffset += sizeof(*l);
                        h->size += sizeof(*l);
                        break;
                    }
                    case EXnatXlateV4ID: {
                        EXnatXlateV4_t *n = (EXnatXlateV4_t *)((uint8_t *)h + nextOffset);
                        EX3natXlateIPv4_t *n3 = (EX3natXlateIPv4_t *)edata;
                        n->xlateSrcAddr = n3->xlateSrcAddr;
                        n->xlateDstAddr = n3->xlateDstAddr;
                        nextOffset += sizeof(*n);
                        h->size += sizeof(*n);
                        break;
                    }
                    case EXnatXlateV6ID: {
                        EXnatXlateV6_t *n = (EXnatXlateV6_t *)((uint8_t *)h + nextOffset);
                        memcpy(n->xlateSrcAddr, ((EX3natXlateIPv6_t *)edata)->xlateSrcAddr, 16);
                        memcpy(n->xlateDstAddr, ((EX3natXlateIPv6_t *)edata)->xlateDstAddr, 16);
                        nextOffset += sizeof(*n);
                        h->size += sizeof(*n);
                        break;
                    }
                    case EXnatXlatePortID: {
                        EXnatXlatePort_t *n = (EXnatXlatePort_t *)((uint8_t *)h + nextOffset);
                        EX3natXlatePort_t *n3 = (EX3natXlatePort_t *)edata;
                        n->xlateSrcPort = n3->xlateSrcPort;
                        n->xlateDstPort = n3->xlateDstPort;
                        n->align = 0;
                        nextOffset += sizeof(*n);
                        h->size += sizeof(*n);
                        break;
                    }
                    case EXnselCommonID: {
                        // Merged: nselCommon + natCommon → single V4 ext
                        EXnselCommon_t *n = (EXnselCommon_t *)((uint8_t *)h + nextOffset);
                        if (merge) {
                            n = (EXnselCommon_t *)((uint8_t *)h + offsets[slot]);
                        } else {
                            memset(n, 0, sizeof(*n));
                            nextOffset += sizeof(*n);
                            h->size += sizeof(*n);
                        }
                        // Only one event time in V4: usually only one contributor sets it.
                        // Take the non-zero one, the first one if both are set.
                        // NSEL logging takes precedence over NAT for the type, independent of order.
                        if (id == EX3nselCommonID) {
                            EX3nselCommon_t *n3 = (EX3nselCommon_t *)edata;
                            if (n->msecEvent == 0) n->msecEvent = n3->msecEvent;
                            n->connID = n3->connID;
                            n->fwXevent = n3->fwXevent;
                            n->fwEvent = n3->fwEvent;
                            n->type = NSEL_LOGGING;
                        } else {
                            // EX3natCommonID
                            EX3natCommon_t *nc3 = (EX3natCommon_t *)edata;
                            if (n->msecEvent == 0) n->msecEvent = nc3->msecEvent;
                            if (n->type == 0) n->type = NSEL_NAT;
                            n->natEvent = nc3->natEvent;
                            n->natPoolID = nc3->natPoolID;
                        }
                        break;
                    }
                    case EXnselAclID: {
                        EXnselAcl_t *a = (EXnselAcl_t *)((uint8_t *)h + nextOffset);
                        memcpy(a->ingressAcl, ((EX3nselAcl_t *)edata)->ingressAcl, sizeof(a->ingressAcl));
                        memcpy(a->egressAcl, ((EX3nselAcl_t *)edata)->egressAcl, sizeof(a->egressAcl));
                        nextOffset += sizeof(*a);
                        h->size += sizeof(*a);
                        break;
                    }
                    case EXnselUserID: {
                        EXnselUser_t *u = (EXnselUser_t *)((uint8_t *)h + nextOffset);
                        // V3 username is shorter than the V4 one - zero the rest
                        _Static_assert(sizeof(u->username) > sizeof(((EX3nselUser_t *)0)->username), "V4 username shorter than V3");
                        memset(u->username, 0, sizeof(u->username));
                        memcpy(u->username, ((EX3nselUser_t *)edata)->username, sizeof(((EX3nselUser_t *)0)->username));
                        nextOffset += sizeof(*u);
                        h->size += sizeof(*u);
                        break;
                    }
                    case EXnatPortBlockID: {
                        EXnatPortBlock_t *b = (EXnatPortBlock_t *)((uint8_t *)h + nextOffset);
                        memcpy(b, edata, sizeof(*b));
                        nextOffset += sizeof(*b);
                        h->size += sizeof(*b);
                        break;
                    }
                    case EXnbarAppID:
                    case EXinPayloadID:
                    case EXoutPayloadID:
                    case EXpacketFrameID:
                    case EXnokiaNatStringID: {
                        // V3 var length data: application ID, payload, inmon frame or nat string - length from the element
                        uint32_t extSize = CopyVarExtension((uint8_t *)h + nextOffset, edata, eh->length - sizeof(elementHeader_t));
                        nextOffset += extSize;
                        h->size += extSize;
                        break;
                    }
                    case EXtunnelV4ID: {
                        EXtunnelV4_t *t = (EXtunnelV4_t *)((uint8_t *)h + nextOffset);
                        memset(t, 0, sizeof(*t));
                        nextOffset += sizeof(*t);
                        h->size += sizeof(*t);
                        EX3tunIPv4_t *t3 = (EX3tunIPv4_t *)edata;
                        t->srcAddr = t3->tunSrcAddr;
                        t->dstAddr = t3->tunDstAddr;
                        t->proto = t3->tunProto;
                        break;
                    }
                    case EXtunnelV6ID: {
                        EXtunnelV6_t *t = (EXtunnelV6_t *)((uint8_t *)h + nextOffset);
                        memset(t, 0, sizeof(*t));
                        nextOffset += sizeof(*t);
                        h->size += sizeof(*t);
                        EX3tunIPv6_t *t3 = (EX3tunIPv6_t *)edata;
                        memcpy(t->srcAddr, t3->tunSrcAddr, 16);
                        memcpy(t->dstAddr, t3->tunDstAddr, 16);
                        t->proto = t3->tunProto;
                        break;
                    }
                    case EXobservationID: {
                        EXobservation_t *o = (EXobservation_t *)((uint8_t *)h + nextOffset);
                        EX3observation_t *o3 = (EX3observation_t *)edata;
                        o->pointID = o3->pointID;
                        o->domainID = o3->domainID;
                        nextOffset += sizeof(*o);
                        h->size += sizeof(*o);
                        break;
                    }
                    case EXpacketMetaID: {
                        EXpacketMeta_t *m = (EXpacketMeta_t *)((uint8_t *)h + nextOffset);
                        EX3inmonMeta_t *m3 = (EX3inmonMeta_t *)edata;
                        m->frameSize = m3->frameSize;
                        m->linkType = m3->linkType;
                        m->align = 0;
                        nextOffset += sizeof(*m);
                        h->size += sizeof(*m);
                        break;
                    }
                    case EXvrfID: {
                        EXvrf_t *v = (EXvrf_t *)((uint8_t *)h + nextOffset);
                        EX3vrf_t *v3x = (EX3vrf_t *)edata;
                        v->egressVrf = v3x->egressVrf;
                        v->ingressVrf = v3x->ingressVrf;
                        nextOffset += sizeof(*v);
                        h->size += sizeof(*v);
                        break;
                    }
                    case EXpfinfoID: {
                        EXpfinfo_t *pf = (EXpfinfo_t *)((uint8_t *)h + nextOffset);
                        memcpy(pf, edata, sizeof(*pf));
                        nextOffset += sizeof(*pf);
                        h->size += sizeof(*pf);
                        break;
                    }
                    case EXlayer2ID: {
                        EXlayer2_t *l2 = (EXlayer2_t *)((uint8_t *)h + nextOffset);
                        memcpy(l2, edata, sizeof(*l2));
                        nextOffset += sizeof(*l2);
                        h->size += sizeof(*l2);
                        break;
                    }
                    case EXflowIdID: {
                        EXflowId_t *fid = (EXflowId_t *)((uint8_t *)h + nextOffset);
                        fid->flowId = ((EX3flowId_t *)edata)->flowId;
                        nextOffset += sizeof(*fid);
                        h->size += sizeof(*fid);
                        break;
                    }
                    case EXnokiaNatID: {
                        EXnokiaNat_t *nn = (EXnokiaNat_t *)((uint8_t *)h + nextOffset);
                        EX3nokiaNat_t *nn3 = (EX3nokiaNat_t *)edata;
                        nn->inServiceID = nn3->inServiceID;
                        nn->outServiceID = nn3->outServiceID;
                        nn->align = 0;
                        nextOffset += sizeof(*nn);
                        h->size += sizeof(*nn);
                        break;
                    }
                    case EXipInfoID: {
                        EXipInfo_t *ii = (EXipInfo_t *)((uint8_t *)h + nextOffset);
                        EX3ipInfo_t *ii3 = (EX3ipInfo_t *)edata;
                        ii->fragmentFlags = ii3->fragmentFlags;
                        ii->minTTL = ii3->minTTL;
                        ii->maxTTL = ii3->maxTTL;
                        ii->fill = 0;
                        ii->align = 0;
                        nextOffset += sizeof(*ii);
                        h->size += sizeof(*ii);
                        break;
                    }
                    default:
                        break;
                }
            }
        }
        p += eh->length;
    }

    return out + h->size;
}  // End of ConvertRecordV3toV4

// Convert an entire V2 data block (DATA_BLOCK_TYPE_3) of V3 records
// into a V3-format dataBlockV3_t filled with V4 records.
static flowBlockV3_t *convertV2V3(convertCtx_t *ctx, dataBlockV2_t *blockV2, uint32_t outBlockSize) {
    // Initialize as flow block
    flowBlockV3_t *outBlock = NewFlowBlock(outBlockSize);
    if (!outBlock) return NULL;

    // leave compression undefined - the writer applies its file default
    outBlock->compression = UNDEF_COMPRESSED;
    outBlock->encryption = NOT_ENCRYPTED;

    uint8_t *outPtr = (uint8_t *)outBlock + sizeof(flowBlockV3_t);
    uint8_t *outEnd = (uint8_t *)outBlock + outBlockSize;

    uint8_t *inPtr = (uint8_t *)blockV2 + sizeof(dataBlockV2_t);
    uint8_t *inEnd = inPtr + blockV2->size;
    uint32_t numRecords = 0;
    uint32_t corrupt = 0;
    int full = 0;

    while (inPtr < inEnd && !full) {
        recordHeader_t *recordHeader = (recordHeader_t *)inPtr;

        if ((size_t)(inEnd - inPtr) < sizeof(recordHeader_t) || recordHeader->size < sizeof(recordHeader_t) ||
            recordHeader->size > (size_t)(inEnd - inPtr))
            break;

        switch (recordHeader->type) {
            case V3Record: {
                recordHeaderV3_t *v3rec = (recordHeaderV3_t *)inPtr;
                if (v3rec->size < sizeof(recordHeaderV3_t)) {
                    corrupt++;
                    break;
                }

                uint8_t *next = ConvertRecordV3toV4(outPtr, outEnd, v3rec, &full);
                if (next) {
                    outPtr = next;
                    numRecords++;
                } else if (full) {
                    LogError("convertV2V3: output block full, skip remaining records of the block");
                } else {
                    corrupt++;
                }
            } break;
            case ExporterInfoRecordType:
                AddV2ExporterInfo(ctx, (exporter_info_record_t *)recordHeader);
                break;
            case ExporterStatRecordType:
                AddV2ExporterStat(ctx, (exporter_stats_record_t *)recordHeader);
                break;
            case SamplerRecordType:
                AddV2SamplerRecord(ctx, (sampler_record_V3_t *)recordHeader);
                break;
            default:
                LogInfo("convertV2V3: skip record type: %u", recordHeader->type);
        }
        // Skip non-V3Record types (ident, stat, slack — already handled in appendix)

        inPtr += recordHeader->size;
    }
    if (corrupt) LogError("convertV2V3: skipped %u corrupt V3 records", corrupt);

    // Finalize block header
    outBlock->rawSize = (uint32_t)(outPtr - (uint8_t *)outBlock);
    outBlock->discSize = outBlock->rawSize;  // uncompressed on-disk = raw
    outBlock->numRecords = numRecords;

    return outBlock;
}  // End of convertV2V3

// Read and decompress a single V2 data block from fd.
// Returns a malloc'd dataBlockV2_t, or NULL on error/EOF.
static dataBlockV2_t *ReadBlockV2(int fd, uint8_t compression) {
    dataBlockV2_t header;
    ssize_t ret = read(fd, &header, sizeof(dataBlockV2_t));
    if (ret <= 0) return NULL;
    if (ret != sizeof(dataBlockV2_t)) {
        LogError("ReadBlockV2: short header read: %zd", ret);
        return NULL;
    }

    if (header.size == 0 || header.size > (BUFFSIZE - sizeof(dataBlockV2_t))) {
        LogError("ReadBlockV2: invalid block size %u", header.size);
        return NULL;
    }

    // allocate the block size only - small blocks such as the appendix are common
    dataBlockV2_t *block = malloc(sizeof(dataBlockV2_t) + header.size);
    if (!block) return NULL;
    *block = header;

    // Read payload
    void *payload = (uint8_t *)block + sizeof(dataBlockV2_t);
    ret = read(fd, payload, block->size);
    if (ret != (ssize_t)block->size) {
        LogError("ReadBlockV2: short payload read: expected %u, got %zd", block->size, ret);
        free(block);
        return NULL;
    }

    // Determine effective compression
    int comp = compression;
    if (TestFlag(block->flags, FLAG_BLOCK_UNCOMPRESSED)) {
        comp = NOT_COMPRESSED_V2;
    }

    if (comp == NOT_COMPRESSED_V2) return block;

    // Decompress into a second buffer
    dataBlockV2_t *out = malloc(BUFFSIZE);
    if (!out) {
        free(block);
        return NULL;
    }

    int failed = 0;
    switch (comp) {
        case LZO_COMPRESSED_V2:
            if (Uncompress_BlockV2_LZO(block, out, BUFFSIZE) < 0) failed = 1;
            break;
        case LZ4_COMPRESSED_V2:
            if (Uncompress_BlockV2_LZ4(block, out, BUFFSIZE) < 0) failed = 1;
            break;
        case BZ2_COMPRESSED_V2:
            if (Uncompress_BlockV2_BZ2(block, out, BUFFSIZE) < 0) failed = 1;
            break;
        case ZSTD_COMPRESSED_V2:
            if (Uncompress_BlockV2_ZSTD(block, out, BUFFSIZE) < 0) failed = 1;
            break;
        default:
            LogError("ReadBlockV2: unknown compression %d", comp);
            failed = 1;
    }

    free(block);
    if (failed) {
        free(out);
        return NULL;
    }
    return out;
}  // End of ReadBlockV2

// Read appendix blocks (stat_record + ident) from V2 file
static int ReadAppendixV2(int fd, fileHeaderV2_t *hdr, stat_record_t *stat_record, char **ident) {
    if (hdr->appendixBlocks == 0) return 1;

    off_t curPos = lseek(fd, 0, SEEK_CUR);
    if (curPos < 0) return 0;

    if (lseek(fd, hdr->offAppendix, SEEK_SET) < 0) {
        LogError("ReadAppendixV2: lseek to appendix failed: %s", strerror(errno));
        return 0;
    }

    for (int i = 0; i < hdr->appendixBlocks; i++) {
        dataBlockV2_t *block = ReadBlockV2(fd, hdr->compression);
        if (!block) {
            LogError("ReadAppendixV2: failed to read appendix block %d", i);
            lseek(fd, curPos, SEEK_SET);
            return 0;
        }

        uint8_t *ptr = (uint8_t *)block + sizeof(dataBlockV2_t);
        size_t processed = 0;
        for (uint32_t j = 0; j < block->NumRecords; j++) {
            recordHeader_t *recordHeader = (recordHeader_t *)ptr;
            // record header and record must be within the block
            if ((block->size - processed) < sizeof(recordHeader_t) || recordHeader->size < sizeof(recordHeader_t) ||
                recordHeader->size > (block->size - processed))
                break;
            uint8_t *data = ptr + sizeof(recordHeader_t);
            uint16_t dataSize = recordHeader->size - sizeof(recordHeader_t);

            switch (recordHeader->type) {
                case TYPE_IDENT:
                    if (dataSize < IDENTLEN) {
                        if (*ident) free(*ident);
                        *ident = strndup((char *)data, dataSize);
                    }
                    break;
                case TYPE_STAT:
                    if (dataSize == sizeof(stat_record_t)) {
                        memcpy(stat_record, data, sizeof(stat_record_t));
                    }
                    break;
                default:
                    break;
            }
            processed += recordHeader->size;
            ptr += recordHeader->size;
            if (processed > block->size) break;
        }
        free(block);
    }

    lseek(fd, curPos, SEEK_SET);
    return 1;
}  // End of ReadAppendixV2

static void *nfreaderV2(void *arg) {
    convertCtx_t *ctx = (convertCtx_t *)arg;
    nffileV3_t *nffile = ctx->nffile;

    dbg_printf("nfreaderV2 enter: %p\n", (void *)pthread_self());

    // Block signals in worker thread
    sigset_t set = {0};
    sigfillset(&set);
    pthread_sigmask(SIG_SETMASK, &set, NULL);

    // V4 records are slightly larger per record due to offset tables.
    // Use 2x V2 block size to ensure output blocks never overflow.
    uint32_t outBlockSize = ctx->blockSize * 2;
    if (outBlockSize < BLOCK_SIZE_V3) outBlockSize = BLOCK_SIZE_V3;

    dbg(unsigned blockCount = 0);
    for (uint32_t i = 0; i < ctx->numBlocks && !atomic_load_explicit(&nffile->abortRequested, memory_order_acquire); i++) {
        dataBlockV2_t *v2block = ReadBlockV2(ctx->fd, ctx->compression);
        if (!v2block) {
            // V2 files have no block directory - the next block cannot be located reliably
            LogError("nfreaderV2: failed to read block %u in %s - skip remaining blocks", i, nffile->fileName);
            ReportReadError(nffile);
            break;
        }

        if (atomic_load_explicit(&nffile->abortRequested, memory_order_acquire)) {
            free(v2block);
            break;
        }

        // Only convert DATA_BLOCK_TYPE_3 — skip others
        if (v2block->type != DATA_BLOCK_TYPE_3) {
            free(v2block);
            continue;
        }

        flowBlockV3_t *v3block = convertV2V3(ctx, v2block, outBlockSize);
        free(v2block);

        if (!v3block) {
            LogError("nfreaderV2: conversion failed for block %u in %s", i, nffile->fileName);
            ReportReadError(nffile);
            break;
        }

        if (atomic_load_explicit(&nffile->abortRequested, memory_order_acquire)) {
            FreeDataBlock(v3block);
            break;
        }

        // Skip empty blocks
        if (v3block->rawSize <= sizeof(dataBlockV3_t)) {
            FreeDataBlock(v3block);
            continue;
        }

        if (queue_push(nffile->processQueue, (void *)v3block) == QUEUE_CLOSED) {
            FreeDataBlock(v3block);
            dbg_printf("nfreaderV2: processQueue closed\n");
            break;
        }
        dbg(blockCount++);
    }

    close(ctx->fd);

    if (!atomic_load_explicit(&nffile->abortRequested, memory_order_acquire) && ctx->exporter_table.count > 0) {
        // send exporter block
        AppendExporterBlock(ctx, nffile);
    }
    freeTables(ctx);
    free(ctx);
    queue_close(nffile->processQueue);

    dbg_printf("nfreaderV2 done - converted %u blocks\n", blockCount);
    pthread_exit(NULL);
}  // End of nfreaderV2

// Map V2 on-disk compression id to the V3 compression id
static uint16_t MapCompressionV2(uint8_t compression) {
    switch (compression) {
        case NOT_COMPRESSED_V2:
            return NOT_COMPRESSED;
        case LZO_COMPRESSED_V2:
            return LZO_COMPRESSED;
        case BZ2_COMPRESSED_V2:
            return BZ2_COMPRESSED;
        case LZ4_COMPRESSED_V2:
            return LZ4_COMPRESSED;
        case ZSTD_COMPRESSED_V2:
            return ZSTD_COMPRESSED;
        default:
            return NOT_COMPRESSED;
    }
}  // End of MapCompressionV2

nffileV3_t *StartConvertV2(nffileV3_t *nffile) {
    convertCtx_t *ctx = nffile->convertCtx;
    if (!ctx) return nffile;

    // the thread owns the context from now on
    nffile->convertCtx = NULL;
    int err = pthread_create(&nffile->worker[0], NULL, nfreaderV2, ctx);
    if (err) {
        LogError("StartConvertV2: pthread_create failed: %s", strerror(err));
        nffile->worker[0] = 0;
        close(ctx->fd);
        free(ctx);
        CloseFileV3(nffile);
        return NULL;
    }
    return nffile;
}  // End of StartConvertV2

void FreeConvertV2(nffileV3_t *nffile) {
    convertCtx_t *ctx = nffile->convertCtx;
    if (!ctx) return;
    nffile->convertCtx = NULL;
    close(ctx->fd);
    freeTables(ctx);
    free(ctx);
}  // End of FreeConvertV2

nffileV3_t *ConvertFileV2(const char *filename, int fd, off_t fileSize) {
    if (!filename || fd < 0) {
        if (fd >= 0) close(fd);
        return NULL;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        LogError("ConvertFileV2: lseek() failed for '%s': %s", filename, strerror(errno));
        close(fd);
        return NULL;
    }

    // Read V2 file header
    fileHeaderV2_t hdr;
    ssize_t ret = read(fd, &hdr, sizeof(hdr));
    if (ret != sizeof(hdr)) {
        LogError("ConvertFileV2: short read on header for '%s'", filename);
        close(fd);
        return NULL;
    }

    if (hdr.magic != MAGIC) {
        LogError("ConvertFileV2: bad magic 0x%X in '%s'", hdr.magic, filename);
        close(fd);
        return NULL;
    }
    if (hdr.version != LAYOUT_VERSION_2) {
        LogError("ConvertFileV2: unexpected version %u in '%s'", hdr.version, filename);
        close(fd);
        return NULL;
    }

    // Initialize V2 decompression library
    if (!InitUncompress_V2()) {
        LogError("ConvertFileV2: InitUncompress_V2 failed");
        close(fd);
        return NULL;
    }

    // sizes the V4 output blocks only - a V2 block never exceeds BUFFSIZE
    uint32_t blockSize = (hdr.BlockSize && hdr.BlockSize <= BUFFSIZE) ? hdr.BlockSize : WRITE_BUFFSIZE;

    // Read appendix (stat_record + ident)
    stat_record_t *stat_record = calloc(1, sizeof(stat_record_t));
    if (!stat_record) {
        close(fd);
        return NULL;
    }
    stat_record->msecFirstSeen = 0x7fffffffffffffff;

    char *ident = NULL;
    if (hdr.appendixBlocks && hdr.offAppendix < fileSize) {
        ReadAppendixV2(fd, &hdr, stat_record, &ident);
    }

    // Create V3 file handle (1 worker thread)
    nffileV3_t *nffile = NewFile(1, DefaultQueueSize);
    if (!nffile) {
        free(stat_record);
        free(ident);
        close(fd);
        return NULL;
    }

    // Populate the V3 handle
    nffile->fd = -1;  // nfreaderV2 owns the fd, not the handle
    nffile->fileName = strdup(filename);
    nffile->stat_record = stat_record;
    nffile->ident = ident;
    // expose the V2 file compression, so callers can preserve it on write
    nffile->compression = MapCompressionV2(hdr.compression);
    nffile->compressionLevel = 0;

    // Synthesize a minimal V3 file header for callers that inspect it
    fileHeaderV3_t *fakeHeader = calloc(1, sizeof(fileHeaderV3_t));
    if (!fakeHeader) {
        CloseFileV3(nffile);
        close(fd);
        return NULL;
    }
    fakeHeader->magic = HEADER_MAGIC_V3;
    fakeHeader->layoutVersion = LAYOUT_VERSION_2;  // flag: converted from V2
    fakeHeader->nfdVersion = hdr.nfdversion;
    fakeHeader->created = (uint64_t)hdr.created;
    fakeHeader->creator = hdr.creator;
    fakeHeader->compression = nffile->compression;
    fakeHeader->blockSize = blockSize * 2;  // V4 blocks can be larger
    nffile->fileHeader = fakeHeader;

    // Prepare conversion context
    convertCtx_t *ctx = malloc(sizeof(convertCtx_t));
    if (!ctx) {
        CloseFileV3(nffile);
        close(fd);
        return NULL;
    }
    *ctx = (convertCtx_t){
        .fd = fd,
        .numBlocks = hdr.NumBlocks,
        .compression = hdr.compression,
        .blockSize = blockSize,
        .nffile = nffile,
    };

    // The nfreaderV2 thread is started by StartConvertV2(), when the file is read
    nffile->convertCtx = ctx;

    dbg_printf("ConvertFileV2: opened '%s' (%u blocks, compression %u)\n", filename, hdr.NumBlocks, hdr.compression);
    return nffile;
}  // End of ConvertFileV2
