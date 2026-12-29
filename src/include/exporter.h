/*
 *  Copyright (c) 2012-2026, Peter Haag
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

#ifndef _EXPORTER_H
#define _EXPORTER_H 1

#include <stdint.h>
#include <sys/types.h>

#include "config.h"
#include "ip128.h"
#include "nffileV3/nffileV3.h"

#define SAMPLER_OVERWRITE -3
#define SAMPLER_DEFAULT -2
#define SAMPLER_GENERIC -1

// key into exporter hash
typedef struct exporter_key_s {
    ip128_t ip;        // IP address of exporter
    uint32_t version;  // NetFlow/IPFIX version
    uint32_t id;       // v1:0, v5/v7: engine_tag, v9: sourceID, ipfix: observationID
} exporter_key_t;

#define EXPORTERHASH(KEY)                                    \
    ({                                                       \
        const exporter_key_t *_k = &(KEY);                   \
        const uint32_t *_w = (const uint32_t *)_k->ip.bytes; \
        uint32_t _h = _w[0] ^ _w[1] ^ _w[2] ^ _w[3];         \
        _h ^= (_k->version * 0x9e3779b1u);                   \
        _h ^= _k->id;                                        \
        _h ^= _h >> 16;                                      \
        _h *= 0x7feb352du;                                   \
        _h ^= _h >> 15;                                      \
        _h *= 0x846ca68bu;                                   \
        _h ^= _h >> 16;                                      \
        _h;                                                  \
    })

#define EXPORTER_KEY_EQUAL(A, B)                                                                            \
    ({                                                                                                      \
        const exporter_key_t *_a = &(A);                                                                    \
        const exporter_key_t *_b = &(B);                                                                    \
        const uint64_t *_ipa = (const uint64_t *)_a->ip.bytes;                                              \
        const uint64_t *_ipb = (const uint64_t *)_b->ip.bytes;                                              \
        (_a->version == _b->version) && (_a->id == _b->id) && (_ipa[0] == _ipb[0]) && (_ipa[1] == _ipb[1]); \
    })

// sampler information record per sampler
typedef struct sampler_record_v2_s {
    int64_t selectorID;       // #302 or SAMPLER_* constants
    uint32_t packetInterval;  // #305 packet interval
    uint32_t spaceInterval;   // #306 packet space
    uint32_t algorithm;       // #304 sampling algorithm
    uint16_t inUse;           // use flag
    uint16_t lru;             // lru value for sampler cache
} sampler_record_v4_t;

typedef struct sampler_cache_entry_s {
    sampler_record_v4_t *ptr;
} sampler_cache_entry_t;

// v4 exporter information record, which includes all
// information, such as counter stats and sampler information
typedef struct exporter_info_record_v4_s {
    uint16_t type;  // type = ExporterInfoRecordV2
    uint16_t size;  // size of record

    uint8_t ip[16];    // exporter IP
    uint32_t version;  // NetFlow/IPFIX/sflow/nfd version
    uint32_t id;       // v1:0, v5/v7: engine_tag, v9: sourceID, ipfix: observationID

    uint32_t sysID;  // internal ID
    // stat counters
    uint64_t packets;           // number of packets sent by this exporter
    uint64_t flows;             // number of flow records sent by this exporter
    uint32_t sequence_failure;  // number of sequence failures

    uint16_t sampler_capacity;       // max number of available records
    uint16_t sampler_count;          // number of allocated records
    sampler_record_v4_t samplers[];  // var length array of samplers
} exporter_info_record_v4_t;

// Maximum number of samplers per exporter. Protects against memory exhaustion by
// network supplied sampler IDs and keeps the record size within its uint16_t size field.
#define MAX_SAMPLERS_PER_EXPORTER 1024u
_Static_assert(sizeof(exporter_info_record_v4_t) + MAX_SAMPLERS_PER_EXPORTER * sizeof(sampler_record_v4_t) <= UINT16_MAX,
               "exporter_info_record_v4_t with MAX_SAMPLERS_PER_EXPORTER samplers exceeds uint16_t size field");

// netflow specific exporter data
// netflow v1
typedef struct exporter_v1_s {
    uint32_t outRecordSize;  // fixed output record size
} exporter_v1_t;

// netflow v5
typedef struct exporter_v5_s {
    uint32_t last_count;     // sequence distance
    uint32_t outRecordSize;  // fixed output record size
} exporter_v5_t;

// netflow v9
typedef struct template_s template_t;
typedef struct exporter_v9_s {
    // exporter parameters
    uint32_t sysUptime;
    uint32_t unix_secs;

    // SysUptime if sent with #160
    uint64_t msecSysUpTime;  // in msec

    // statistics
    uint64_t DataRecords;      // stat counter
    uint32_t TemplateRecords;  // stat counter
    uint32_t droppedTemplates; // templates rejected after reaching the per-exporter limit
    uint32_t templateFields;   // sum of fields of all data templates - template field budget
    uint32_t droppedFields;    // data templates dropped due to the template field budget

    // often, many data records in sequence are sent for the
    // same template. Cache last template to speed up access
    uint32_t lastTemplateID;   // cache last template ID
    template_t *lastTemplate;  // cache last template pointer

// simple hash for all templates of this exporter
// defaults to 32 templates in hash
#define NUMTEMPLATES 32
// Maximum number of active NetFlow v9/IPFIX templates per exporter. The
// backing hash table may use twice this number of slots to keep lookups fast.
#define MAX_TEMPLATES_PER_EXPORTER 1024u
// template field budget - v9, ipfix data and option templates. The memory of a data
// template grows with its number of fields ( ~22 bytes per field ). In addition, each
// template has a fixed cost (table slot, pipeline header, implicit instructions or an
// option template), which is charged as TEMPLATE_BASE_COST fields. Limit the sum of
// the template costs per exporter and of all exporters of the collector.
#define TEMPLATE_BASE_COST 16u
#define MAX_TEMPLATE_FIELDS_PER_EXPORTER 65536u
#define MAX_TEMPLATE_FIELDS_TOTAL (8u * 1024u * 1024u)
#define EMPTY_SLOT 0
#define DELETED_SLOT 0xFFFFFFFF
    uint32_t templateCount;     // number of templates in list
    uint32_t templateCapacity;  // max available space in list
    uint32_t templateDeleted;   // number of templates deleted in list
    template_t *template;
} exporter_v9_t;

// ipfix
typedef struct exporter_ipfix_s {
    // exporter parameters
    uint32_t ExportTime;

    // Current sequence number
    uint32_t PacketSequence;

    // SysUptime if sent with #160
    uint64_t SysUpTime;  // in msec

    // statistics
    uint64_t DataRecords;      // stat counter
    uint32_t TemplateRecords;  // stat counter
    uint32_t droppedTemplates; // templates rejected after reaching the per-exporter limit
    uint32_t templateFields;   // sum of fields of all data templates - template field budget
    uint32_t droppedFields;    // data templates dropped due to the template field budget

    // often, many data records in sequence are sent for the
    // same template. Cache last template to speed up access
    uint32_t lastTemplateID;   // cache last template ID
    template_t *lastTemplate;  // cache last template pointer

    // list of all templates of this exporter
    template_t *template;
    uint32_t templateCount;     // number of templates in list
    uint32_t templateCapacity;  // max available space in list
    uint32_t templateDeleted;   // number of templates deleted in list
} exporter_ipfix_t;

typedef struct exporter_nfd_s {
    uint32_t empty;  // no extra data
} exporter_nfd_t;

typedef struct exporter_sflow_s {
    uint32_t extensionSize;  // size of pre-computed extension
    uint64_t bitMap;         // precomputed extension bitmap
    // uint16_t numExtensions;    // precomputed extension count
    // uint16_t offsetTableSize;  // precomputed offset table size
} exporter_sflow_t;

// exporter struct
typedef struct exporter_entry_s {
    exporter_key_t key;               // key to identify this exporter
    exporter_info_record_v4_t *info;  // common exporter struct to flush to backend
    uint64_t packets;                 // number of packets sent by this exporter
    uint64_t flows;                   // number of flow records sent by this exporter
    uint32_t sequence_failure;        // number of sequence failures
    uint32_t sequence;                // sequence counter
    // sampling information:

    // each flow source may have several sampler applied:
    // SAMPLER_OVERWRITE - supplied on cmd line -s -interval
    // SAMPLER_DEFAULT   - supplied on cmd line -s interval
    // SAMPLER_GENERIC   - sampling information tags #34 #35 or v5 header
    // samplerID         - sampling information tags #48, #49, #50 - mapped to
    // samplerID         - sampling information tags #302, #304, #305, #306

    // hot-path lookup cache
#define SAMPLER_CACHE_SIZE 4
    sampler_cache_entry_t sampler_cache[SAMPLER_CACHE_SIZE];
    uint16_t sampler_count;    // numer of samplers in backend exporter_info_record_v4_t
    uint32_t droppedSamplers;  // samplers dropped due to MAX_SAMPLERS_PER_EXPORTER

    int16_t in_use;  // entry in use
    uint32_t sysID;  // internal sysID

    union {
        exporter_v1_t v1;        // netflow v1 specific data
        exporter_v5_t v5;        // netflow v1 specific data
        exporter_v9_t v9;        // netflow v9 specific data
        exporter_ipfix_t ipfix;  // ipfix specific data
        exporter_nfd_t nfd;      // nfd specific data
        exporter_sflow_t sflow;  // sflow specific data
    };  // all exporter structs to all netflow/sflow versions
} exporter_entry_t;

static const uint32_t exS = sizeof(exporter_entry_t);

// collector wide limit of exporters - max_exporters in nfdump.conf. Each exporter key
// (IP, version, v9 source ID, IPFIX observation domain, sFlow agent sub ID) counts.
// Limits the memory a sender can allocate with exporter, template and sampler data.
#define DEFAULT_MAX_EXPORTERS 1024u
// exporter sysIDs are 16 bit
#define MAX_EXPORTERS_LIMIT 65535u
// number of times the exporter limit messages are logged
#define MAX_EXPORTER_WARNINGS 50u

// exporter table
typedef struct exporter_table_s {
    exporter_entry_t *entries;  // array of exporters
    // initial number of exporters
#define NUMEXPORTERS 16
    // hard cap of the table - the number of exporters is limited collector wide by
    // max_exporters, this cap holds MAX_EXPORTERS_LIMIT exporters at load factor 0.75
#define MAX_EXPORTERS_CAPACITY 131072u
    uint32_t capacity;  // always power of two, e.g. 128
    uint32_t count;     // max in use
} exporter_table_t;

int InitExporterList(void);

int AddExporterInfo(exporter_info_record_v4_t *exporter_record);

void ExportExporterList(nffileV3_t *nffile);

exporter_entry_t *GetExporterInfo(uint32_t sysID);

void PrintExporters(const char *fileName);

#endif  //_EXPORTER_H
