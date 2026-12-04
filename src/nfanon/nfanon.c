/*
 *  Copyright (c) 2009-2026, Peter Haag
 *  Copyright (c) 2004-2008, SWITCH - Teleinformatikdienste fuer Lehre und Forschung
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

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "bloom.h"
#include "config.h"
#include "exporter.h"
#include "flist.h"
#include "id.h"
#include "ip128.h"
#include "logging.h"
#include "nbar.h"
#include "nfconf.h"
#include "nfcommon.h"
#include "nffileV3/nffileV3.h"
#include "nfthread.h"
#include "nfxV4.h"
#include "panonymizer.h"
#include "util.h"
#include "version.h"

#define MAXANONWORKERS 8

typedef struct worker_param_s {
    int self;
    int numWorkers;
    int anon_src;
    int anon_dst;
    flowBlockV3_t **dataBlock;

    // sync barrier
    pthread_control_barrier_t *barrier;
} worker_param_t;

static const uint8_t prefix[12] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff};

/* Function Prototypes */
static void usage(char *name);

static inline void AnonExporterInfo(exporter_info_record_v4_t *exporter_record);

static int ValidateExporterInfo(const exporter_info_record_v4_t *exporter_record, size_t available);

static int ProcessExporterBlock(expBlockV3_t *expBlock);

static inline void AnonRecord(recordHeaderV4_t *v4Record, int anon_src, int anon_dst);

static int ValidateFlowBlock(const flowBlockV3_t *dataBlock);

/* METARecord is a container type. Only these metadata types contain hashes of
 * the original addresses and must be removed after anonymization. */
static int IsBloomMetadataType(uint16_t metaType);

/* Remove metadata derived from the original addresses. Returns the number of
 * bloom records removed, or -1 when the flow block is malformed. */
static int RemoveBloomMetadata(flowBlockV3_t *dataBlock);

static int process_data(char *wfile, int verbose, worker_param_t **workerList, int numWorkers, pthread_control_barrier_t *barrier,
                        flowBlockV3_t **dataBlockPtr, const crypto_ctx_t *crypto_ctx);

/* Functions */

#include "nffile_inline.c"

static void usage(char *name) {
    printf(
        "usage %s [options] \n"
        "-C <file>\tRead optional config file.\n"
        "-h\t\tthis text you see right here.\n"
        "-A <key>\tAnonymize IP addresses using CryptoPAn with key <key>. Required.\n"
        "-s\t\tPreserve source address.\n"
        "-d\t\tPreserve destination address. (-s and -d are not both allowed)\n"
        "-r <path>\tread input from single file or all files in directory. Required.\n"
        "-v level\tSet verbose level.\n"
        "-w <file>\tName of output file. Defaults to input file.\n"
        "-W <num>\tSet core limit to <num> CPU cores (0 = all online cores)\n"
        "-x <key>=<value>\tOverride a config parameter at runtime (repeatable).\n"
        "-V\t\tPrint version and exit.\n"
#ifdef HAVE_LIBSODIUM
        "-K[=passphrase|@keyfile]\tDecrypt encrypted input files (and encrypt output with -w). Passphrase from argument, key file, or interactive "
        "prompt.\n"
#endif
        ,
        name);
} /* usage */

static inline void AnonExporterInfo(exporter_info_record_v4_t *exporter_record) {
    int is_mapped_v4 = memcmp(exporter_record->ip, prefix, sizeof(prefix)) == 0;
    // anonymizing an IPv4/IPv6 combind record is more complicated,
    // the the anonimizer expects host order bytes and has seperate
    // functions for IPv4 and IPv6
    if (is_mapped_v4) {
        // anonymise IPv4
        uint32_t ipv4;
        __builtin_memcpy(&ipv4, exporter_record->ip + 12, sizeof(uint32_t));
        ipv4 = anonymize(ntohl(ipv4));
        ipv4 = htonl(ipv4);
        __builtin_memcpy(exporter_record->ip + 12, &ipv4, sizeof(uint32_t));
    } else {
        // anonymise IPv6
        uint8_t anon_ip[16];
        anonymize_v6(exporter_record->ip, anon_ip);
        memcpy(exporter_record->ip, anon_ip, 16);
    }

#ifdef DEVEL
    char s[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, exporter_record->ip, s, INET6_ADDRSTRLEN);
    printf("Exporter: %s\n", s);
#endif

}  // End of AnonExporterInfo

static int ValidateExporterInfo(const exporter_info_record_v4_t *exporter_record, size_t available) {
    if (available < sizeof(*exporter_record) || exporter_record->type != ExporterInfoRecordV4Type ||
        exporter_record->size < sizeof(*exporter_record) || exporter_record->size > available) {
        LogError("Corrupt exporter record header");
        return 0;
    }

    if (exporter_record->sampler_count > exporter_record->sampler_capacity) {
        LogError("Corrupt exporter record: sampler count exceeds capacity");
        return 0;
    }

    size_t expectedSize = sizeof(*exporter_record) + (size_t)exporter_record->sampler_capacity * sizeof(sampler_record_v4_t);
    if (exporter_record->size != expectedSize) {
        LogError("Corrupt exporter record: size %u does not match sampler capacity %u", exporter_record->size, exporter_record->sampler_capacity);
        return 0;
    }

    return 1;
}  // End of ValidateExporterInfo

static int ProcessExporterBlock(expBlockV3_t *expBlock) {
    if (expBlock->rawSize < sizeof(*expBlock)) {
        LogError("Corrupt exporter block: size %u is smaller than its header", expBlock->rawSize);
        return 0;
    }

    uint8_t *recordPtr = ResetCursor(expBlock);
    uint8_t *endPtr = (uint8_t *)expBlock + expBlock->rawSize;
    for (uint32_t i = 0; i < expBlock->numExporter; i++) {
        if ((size_t)(endPtr - recordPtr) < sizeof(exporter_info_record_v4_t) ||
            !ValidateExporterInfo((const exporter_info_record_v4_t *)recordPtr, (size_t)(endPtr - recordPtr))) {
            LogError("Corrupt exporter block: invalid record %u", i);
            return 0;
        }

        exporter_info_record_v4_t *exporterRecord = (exporter_info_record_v4_t *)recordPtr;
        AnonExporterInfo(exporterRecord);
        recordPtr += exporterRecord->size;
    }

    if (recordPtr != endPtr) {
        LogError("Corrupt exporter block: records do not fill block");
        return 0;
    }

    return 1;
}  // End of ProcessExporterBlock

static inline void AnonRecord(recordHeaderV4_t *v4Record, int anon_src, int anon_dst) {
    uint8_t *p = (void *)v4Record;

    if (v4Record->size < sizeof(recordHeaderV4_t)) {
        LogError("v4Record - unexpected size: '%u'", v4Record->size);
        return;
    }

    SetFlag(v4Record->flags, V4_FLAG_ANON);
    dbg_printf("Record announces %u extensions with total size %u\n", v4Record->numExtensions, v4Record->size);

    uint64_t bitMap = v4Record->extBitmap;
    uint8_t *recordBase = p;
    uint16_t *offset = (uint16_t *)(recordBase + sizeof(recordHeaderV4_t));
    while (bitMap) {
        uint64_t t = bitMap & -bitMap;
        uint32_t extID = __builtin_ctzll(bitMap);
        bitMap ^= t;

        uint8_t *extension = recordBase + *offset++;

        switch (extID) {
            case EXipv4FlowID: {
                EXipv4Flow_t *ipv4Flow = (EXipv4Flow_t *)extension;
                if (anon_src) ipv4Flow->srcAddr = anonymize(ipv4Flow->srcAddr);
                if (anon_dst) ipv4Flow->dstAddr = anonymize(ipv4Flow->dstAddr);
            } break;
            case EXipv6FlowID: {
                uint8_t anon_ip[16];
                EXipv6Flow_t *ipv6Flow = (EXipv6Flow_t *)extension;
                if (anon_src) {
                    uint64_t tmp[2] = {htonll(ipv6Flow->srcAddr[0]), htonll(ipv6Flow->srcAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    ipv6Flow->srcAddr[0] = ntohll(tmp[0]);
                    ipv6Flow->srcAddr[1] = ntohll(tmp[1]);
                }

                if (anon_dst) {
                    uint64_t tmp[2] = {htonll(ipv6Flow->dstAddr[0]), htonll(ipv6Flow->dstAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    ipv6Flow->dstAddr[0] = ntohll(tmp[0]);
                    ipv6Flow->dstAddr[1] = ntohll(tmp[1]);
                }
            } break;
            case EXasInfoID: {
                EXasInfo_t *asInfo = (EXasInfo_t *)extension;
                if (anon_src) asInfo->srcAS = 0;
                if (anon_dst) asInfo->dstAS = 0;
            } break;
            case EXasRoutingV4ID: {
                EXasRoutingV4_t *asRouting = (EXasRoutingV4_t *)extension;
                asRouting->nextHop = anonymize(asRouting->nextHop);
                asRouting->bgpNextHop = anonymize(asRouting->bgpNextHop);
            } break;
            case EXasRoutingV6ID: {
                EXasRoutingV6_t *asRouting = (EXasRoutingV6_t *)extension;
                uint8_t anon_ip[16];
                // convert host-order uint64_t[2] to network-order bytes for CryptoPAn
                uint64_t tmp[2] = {htonll(asRouting->nextHop[0]), htonll(asRouting->nextHop[1])};
                anonymize_v6((uint8_t *)tmp, anon_ip);
                __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                asRouting->nextHop[0] = ntohll(tmp[0]);
                asRouting->nextHop[1] = ntohll(tmp[1]);
                tmp[0] = htonll(asRouting->bgpNextHop[0]);
                tmp[1] = htonll(asRouting->bgpNextHop[1]);
                anonymize_v6((uint8_t *)tmp, anon_ip);
                __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                asRouting->bgpNextHop[0] = ntohll(tmp[0]);
                asRouting->bgpNextHop[1] = ntohll(tmp[1]);
            } break;
            case EXasAdjacentID: {
                EXasAdjacent_t *asAdjacent = (EXasAdjacent_t *)extension;
                asAdjacent->nextAdjacentAS = 0;
                asAdjacent->prevAdjacentAS = 0;
            } break;
            case EXipReceivedV4ID: {
                EXipReceivedV4_t *ipReceived = (EXipReceivedV4_t *)extension;
                ipReceived->ip = anonymize(ipReceived->ip);
            } break;
            case EXipReceivedV6ID: {
                EXipReceivedV6_t *ipReceivedV6 = (EXipReceivedV6_t *)extension;
                uint8_t anon_ip[16];
                // convert host-order uint64_t[2] to network-order bytes for CryptoPAn
                uint64_t tmp[2] = {htonll(ipReceivedV6->ip[0]), htonll(ipReceivedV6->ip[1])};
                anonymize_v6((uint8_t *)tmp, anon_ip);
                __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                ipReceivedV6->ip[0] = ntohll(tmp[0]);
                ipReceivedV6->ip[1] = ntohll(tmp[1]);
            } break;
            case EXnatXlateV4ID: {
                EXnatXlateV4_t *natXlateIPv4 = (EXnatXlateV4_t *)extension;
                if (anon_src) natXlateIPv4->xlateSrcAddr = anonymize(natXlateIPv4->xlateSrcAddr);
                if (anon_dst) natXlateIPv4->xlateDstAddr = anonymize(natXlateIPv4->xlateDstAddr);
            } break;
            case EXnatXlateV6ID: {
                EXnatXlateV6_t *natXlateIPv6 = (EXnatXlateV6_t *)extension;
                uint8_t anon_ip[16];
                if (anon_src) {
                    // convert host-order uint64_t[2] to network-order bytes for CryptoPAn
                    uint64_t tmp[2] = {htonll(natXlateIPv6->xlateSrcAddr[0]), htonll(natXlateIPv6->xlateSrcAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    natXlateIPv6->xlateSrcAddr[0] = ntohll(tmp[0]);
                    natXlateIPv6->xlateSrcAddr[1] = ntohll(tmp[1]);
                }
                if (anon_dst) {
                    uint64_t tmp[2] = {htonll(natXlateIPv6->xlateDstAddr[0]), htonll(natXlateIPv6->xlateDstAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    natXlateIPv6->xlateDstAddr[0] = ntohll(tmp[0]);
                    natXlateIPv6->xlateDstAddr[1] = ntohll(tmp[1]);
                }
            } break;
            case EXtunnelV4ID: {
                EXtunnelV4_t *tunnel = (EXtunnelV4_t *)extension;
                if (anon_src) {
                    tunnel->srcAddr = anonymize(tunnel->srcAddr);
                }
                if (anon_dst) {
                    tunnel->dstAddr = anonymize(tunnel->dstAddr);
                }
            } break;
            case EXtunnelV6ID: {
                EXtunnelV6_t *tunnel = (EXtunnelV6_t *)extension;
                uint8_t anon_ip[16];
                if (anon_src) {
                    uint64_t tmp[2] = {htonll(tunnel->srcAddr[0]), htonll(tunnel->srcAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    tunnel->srcAddr[0] = ntohll(tmp[0]);
                    tunnel->srcAddr[1] = ntohll(tmp[1]);
                }
                if (anon_dst) {
                    uint64_t tmp[2] = {htonll(tunnel->dstAddr[0]), htonll(tunnel->dstAddr[1])};
                    anonymize_v6((uint8_t *)tmp, anon_ip);
                    __builtin_memcpy(tmp, anon_ip, sizeof(tmp));
                    tunnel->dstAddr[0] = ntohll(tmp[0]);
                    tunnel->dstAddr[1] = ntohll(tmp[1]);
                }
            } break;
        }
    }

}  // End of AnonRecord

/* Validate all record boundaries before the workers modify a flow block.
 * VerifyV4Record() also checks the extension bitmap/popcount, offset table,
 * every extension offset and fixed or variable extension size. */
static int ValidateFlowBlock(const flowBlockV3_t *dataBlock) {
    if (dataBlock->rawSize < sizeof(*dataBlock)) {
        LogError("Corrupt flow block: size %u is smaller than its header", dataBlock->rawSize);
        return 0;
    }

    const uint8_t *recordPtr = ResetCursor((flowBlockV3_t *)dataBlock);
    const uint8_t *endPtr = (const uint8_t *)dataBlock + dataBlock->rawSize;
    for (uint32_t i = 0; i < dataBlock->numRecords; i++) {
        if ((size_t)(endPtr - recordPtr) < sizeof(recordHeader_t)) {
            LogError("Corrupt flow block: record header %u exceeds block size", i);
            return 0;
        }

        const recordHeader_t *record = (const recordHeader_t *)recordPtr;
        if (record->size < sizeof(*record) || record->size > (size_t)(endPtr - recordPtr)) {
            LogError("Corrupt flow block: invalid record %u size %u", i, record->size);
            return 0;
        }

        switch (record->type) {
            case V4Record:
                if (!VerifyV4Record((const recordHeaderV4_t *)record, record->size, V4RECORD_CHECK_EXTENSIONS)) {
                    LogError("Corrupt flow block: invalid V4 record %u", i);
                    return 0;
                }
                break;
            case ExporterInfoRecordV4Type:
                if (!ValidateExporterInfo((const exporter_info_record_v4_t *)record, record->size)) {
                    LogError("Corrupt flow block: invalid exporter record %u", i);
                    return 0;
                }
                break;
            default:
                break;
        }

        recordPtr += record->size;
    }

    if (recordPtr != endPtr) {
        LogError("Corrupt flow block: records do not fill block");
        return 0;
    }

    return 1;
}  // End of ValidateFlowBlock

static int IsBloomMetadataType(uint16_t metaType) {
    switch (metaType) {
        case META_TYPE_BLOOM_SRC_IPV4:
        case META_TYPE_BLOOM_DST_IPV4:
        case META_TYPE_BLOOM_SRC_IPV6:
        case META_TYPE_BLOOM_DST_IPV6:
            return 1;
        default:
            return 0;
    }
}  // End of IsBloomMetadataType

static int RemoveBloomMetadata(flowBlockV3_t *dataBlock) {
    if (dataBlock->rawSize < sizeof(*dataBlock)) {
        LogError("Corrupt flow block: size %u is smaller than its header", dataBlock->rawSize);
        return -1;
    }

    uint8_t *readPtr = ResetCursor(dataBlock);
    uint8_t *endPtr = (uint8_t *)dataBlock + dataBlock->rawSize;
    int removed = 0;

    /* Validate the complete block before modifying it in place. */
    for (uint32_t i = 0; i < dataBlock->numRecords; i++) {
        if ((size_t)(endPtr - readPtr) < sizeof(recordHeader_t)) {
            LogError("Corrupt flow block: record header exceeds block size");
            return -1;
        }

        recordHeader_t *record = (recordHeader_t *)readPtr;
        if (record->size < sizeof(*record) || record->size > (size_t)(endPtr - readPtr)) {
            LogError("Corrupt flow block: invalid record size %u", record->size);
            return -1;
        }

        if (record->type == METARecord) {
            if (record->size < sizeof(metaRecordHeader_t)) {
                LogError("Corrupt flow block: invalid metadata record size %u", record->size);
                return -1;
            }

            const metaRecordHeader_t *meta = (const metaRecordHeader_t *)record;
            if (IsBloomMetadataType(meta->metaType)) {
                if (record->size != sizeof(*meta) + sizeof(bloomFilter_t)) {
                    LogError("Corrupt flow block: invalid bloom metadata record size %u", record->size);
                    return -1;
                }
                removed++;
            }
        }
        readPtr += record->size;
    }

    if (readPtr != endPtr) {
        LogError("Corrupt flow block: record data does not fill block");
        return -1;
    }

    if (!removed) return 0;

    readPtr = ResetCursor(dataBlock);
    uint8_t *writePtr = readPtr;
    for (uint32_t i = 0; i < dataBlock->numRecords; i++) {
        recordHeader_t *record = (recordHeader_t *)readPtr;
        const int isBloom = record->type == METARecord && IsBloomMetadataType(((metaRecordHeader_t *)record)->metaType);
        if (!isBloom) {
            if (writePtr != readPtr) memmove(writePtr, readPtr, record->size);
            writePtr += record->size;
        }
        readPtr += record->size;
    }

    dataBlock->numRecords -= removed;
    dataBlock->rawSize = (uint32_t)(writePtr - (uint8_t *)dataBlock);

    return removed;
}  // End of RemoveBloomMetadata

static int process_data(char *wfile, int verbose, worker_param_t **workerList, int numWorkers, pthread_control_barrier_t *barrier,
                        flowBlockV3_t **dataBlockPtr, const crypto_ctx_t *crypto_ctx) {
    const char spinner[4] = {'|', '/', '-', '\\'};
    char outFile[MAXPATHLEN];
    char *cfile = NULL;

    int cnt = 1;
    nffileV3_t *nffile_r = NULL;
    nffileV3_t *nffile_w = NULL;

    flowBlockV3_t *nextBlock = NULL;
    // map datablock for workers - all workers
    // process the same block but different records
    // dataBlockPtr lives in the caller's frame (main()), which outlives every worker
    // thread - workers only stop dereferencing it once WaitWorkersDone() has joined them
    *dataBlockPtr = NULL;
    for (int i = 0; i < numWorkers; i++) {
        // set new datablock for all workers
        workerList[i]->dataBlock = dataBlockPtr;
    }

    // wait for workers ready to start
    pthread_controller_wait(barrier);

    int blk_count = 0;
    int bloomMetadataRemoved = 0;
    int success = 1;
    int done = 0;
    while (!done) {
        // get next data block
        *dataBlockPtr = nextBlock;
        if (*dataBlockPtr == NULL) {
            /* Without -w, finish and replace each input file separately.
             * With -w, keep the writer open and append every input file. */
            if (nffile_w && wfile == NULL && GetReadErrors(nffile_r)) {
                // never replace the original with a file missing unreadable blocks
                LogError("Read error: %u data block(s) of %s could not be read or were corrupt - file not replaced", GetReadErrors(nffile_r), cfile);
                FlushFileV3(nffile_w);
                DeleteFileV3(nffile_w);
                nffile_w = NULL;
                success = 0;
            } else if (nffile_w && wfile == NULL) {
                FlushFileV3(nffile_w);
                CloseFileV3(nffile_w);
                nffile_w = NULL;
                if (rename(outFile, cfile) < 0) {
                    LogError("rename() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
                    success = 0;
                    goto done;
                }
            }

            if (nffile_r) CloseFileV3(nffile_r);
            nffile_r = GetNextFile();
            if (nffile_r == NULL) {
                if (nffile_w) {
                    FlushFileV3(nffile_w);
                    CloseFileV3(nffile_w);
                    nffile_w = NULL;
                }
                if (GetNextFileFailed()) {
                    // A real file failed to open (bad/missing passphrase,
                    // corrupt file, ...) - must not be reported as success.
                    LogError("Aborting: a subsequent input file failed to open");
                    success = 0;
                }
                if (wfile && GetTotalReadErrors()) {
                    LogError("Read error: %u data block(s) could not be read or were corrupt and were skipped - %s is incomplete",
                             GetTotalReadErrors(), wfile);
                    success = 0;
                }
                done = 1;
                printf("\nDone\n");
                continue;
            }

            cfile = nffile_r->fileName;
            if (!cfile) {
                LogError("(NULL) input file name error in %s line %d", __FILE__, __LINE__);
                CloseFileV3(nffile_r);
                nffile_r = NULL;
                success = 0;
                goto done;
            }
            if (verbose) printf("  %i Processing %s\r", cnt++, cfile);

            if (wfile == NULL || nffile_w == NULL) {
                if (wfile == NULL) {
                    // prepare output file
                    snprintf(outFile, sizeof(outFile), "%s-tmp", cfile);
                } else {
                    snprintf(outFile, sizeof(outFile), "%s", wfile);
                }

                uint32_t compressType = nffile_r->compression;
                uint32_t compressLevel = nffile_r->compressionLevel;
                nffile_w = OpenNewFileV3(outFile, CREATOR_NFANON, compressType, compressLevel, crypto_ctx);
                if (!nffile_w) {
                    // can not create output file
                    CloseFileV3(nffile_r);
                    nffile_r = NULL;
                    success = 0;
                    goto done;
                }

                SetIdent(nffile_w, nffile_r->ident);
                __builtin_memcpy(nffile_w->stat_record, nffile_r->stat_record, sizeof(stat_record_t));
            } else {
                SumStatRecords(nffile_w->stat_record, nffile_r->stat_record);
            }

            // read first block from next file
            nextBlock = ReadBlockV3(nffile_r);
            continue;
        }

        if (verbose) {
            printf("\r%c", spinner[blk_count & 0x3]);
            blk_count++;
        }

        if ((*dataBlockPtr)->type != BLOCK_TYPE_FLOW) {
            if ((*dataBlockPtr)->type == BLOCK_TYPE_EXP) {
                // Exporter records carry the exporter's own IP address (exporter_info_record_v4_t,
                // the same layout AnonExporterInfo() already handles for records embedded inside
                // flow blocks). Anonymize them here too - otherwise the exporter IP is written to
                // the output file completely unmodified, leaking it from an "anonymized" file.
                if (!ProcessExporterBlock((expBlockV3_t *)*dataBlockPtr)) {
                    // never write exporter IPs, which could not be anonymized - skip the block
                    LogError("Corrupt exporter block in %s - skipped", cfile);
                    ReportReadError(nffile_r);
                    FreeDataBlock(*dataBlockPtr);
                    nextBlock = ReadBlockV3(nffile_r);
                    continue;
                }
            } else {
                LogError("Can't process block type %u. Write block unmodified", (*dataBlockPtr)->type);
            }
            PushBlockV3(nffile_w->processQueue, *dataBlockPtr);
            // note: *dataBlockPtr is unconditionally overwritten by the next loop iteration's
            // "*dataBlockPtr = nextBlock;" - do not InitDataBlock() a replacement here, it would
            // just leak the freshly allocated block.
            nextBlock = ReadBlockV3(nffile_r);
            continue;
        }

        dbg_printf("Next block: %d, Records: %u\n", blk_count, (*dataBlockPtr)->numRecords);
        if (!ValidateFlowBlock(*dataBlockPtr)) {
            // skip the corrupt block - its records can not be anonymized. It counts as a
            // read error: the original file is not replaced and -w output is incomplete
            LogError("Corrupt flow block in %s - skip %u records", cfile, (*dataBlockPtr)->numRecords);
            ReportReadError(nffile_r);
            FreeDataBlock(*dataBlockPtr);
            nextBlock = ReadBlockV3(nffile_r);
            continue;
        }

        // release workers from barrier
        pthread_control_barrier_release(barrier);

        // prefetch next block
        nextBlock = ReadBlockV3(nffile_r);

        // wait for all workers, work done on previous block
        pthread_controller_wait(barrier);

        int removed = RemoveBloomMetadata(*dataBlockPtr);
        if (removed < 0) {
            /* Do not emit a block whose record layout failed validation. */
            LogError("Corrupt flow block in %s - skip %u records", cfile, (*dataBlockPtr)->numRecords);
            ReportReadError(nffile_r);
            FreeDataBlock(*dataBlockPtr);
            continue;
        }
        if (removed > 0 && !bloomMetadataRemoved) {
            LogInfo("Removed IP bloom-filter metadata from anonymized output; run nfmeta to rebuild it.");
            bloomMetadataRemoved = 1;
        }

        // nfmeta may have emitted a block containing only its four bloom
        // records. Do not write an empty flow block after removing them.
        if ((*dataBlockPtr)->numRecords == 0) {
            FreeDataBlock(*dataBlockPtr);
            continue;
        }

        // write modified block
        PushBlockV3(nffile_w->processQueue, *dataBlockPtr);

    }  // while

done:
    if (!success) {
        if (nextBlock) FreeDataBlock(nextBlock);
        if (nffile_r) CloseFileV3(nffile_r);
        if (nffile_w) DeleteFileV3(nffile_w);
    }

    // done! - signal all workers to terminate
    *dataBlockPtr = NULL;
    pthread_control_barrier_release(barrier);

    if (verbose) LogError("Processed %i files", --cnt);

    return success;
}  // End of process_data

static void *worker_thread(void *arg) {
    worker_param_t *worker_param = (worker_param_t *)arg;

    uint32_t self = worker_param->self;
    uint32_t numWorkers = worker_param->numWorkers;

    // wait in barrier after launch
    pthread_control_barrier_wait(worker_param->barrier);

    while (*(worker_param->dataBlock)) {
        flowBlockV3_t *dataBlock = *(worker_param->dataBlock);
        dbg_printf("Worker %i working on %p\n", self, dataBlock);

        uint32_t recordCount = 0;

        uint32_t start = ((uint32_t)self * dataBlock->numRecords) / (uint32_t)numWorkers;
        uint32_t end = ((uint32_t)(self + 1) * dataBlock->numRecords) / (uint32_t)numWorkers;

        recordHeader_t *record_ptr = ResetCursor(dataBlock);
        uint32_t sumSize = 0;
        for (uint32_t i = 0; i < dataBlock->numRecords; i++) {
            if ((sumSize + record_ptr->size) > dataBlock->rawSize || (record_ptr->size < sizeof(recordHeader_t))) {
                LogError("Corrupt data file. Inconsistent block size in %s line %d", __FILE__, __LINE__);
                goto SKIP;
            }
            sumSize += record_ptr->size;

            if (i >= start && i < end) {
                recordCount++;
                switch (record_ptr->type) {
                    case V4Record:
                        AnonRecord((recordHeaderV4_t *)record_ptr, worker_param->anon_src, worker_param->anon_dst);
                        break;
                    case ExporterInfoRecordV4Type:
                        AnonExporterInfo((exporter_info_record_v4_t *)record_ptr);
                        break;
                    default: {
                        // Silently skip unknown records
                    }
                }
            }
            // Advance pointer by number of bytes for netflow record
            record_ptr = (recordHeader_t *)((void *)record_ptr + record_ptr->size);

            if (i + 1 >= end) break;  // done with our slice; remaining records belong to other workers

        }  // for all records

        dbg_printf("Worker %i: datablock completed. Records processed: %u\n", self, recordCount);
        (void)recordCount;

    SKIP:
        // Done
        // wait in barrier for next data record
        pthread_control_barrier_wait(worker_param->barrier);
    }

    dbg_printf("Worker %d done.\n", worker_param->self);
    free(worker_param);
    pthread_exit(NULL);
}  // End of worker_thread

static worker_param_t **LauchWorkers(pthread_t *tid, int numWorkers, int anon_src, int anon_dst, pthread_control_barrier_t *barrier) {
    worker_param_t **workerList = calloc(numWorkers, sizeof(worker_param_t *));
    if (!workerList) {
        LogError("calloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return NULL;
    }

    for (int i = 0; i < numWorkers; i++) {
        worker_param_t *worker_param = calloc(1, sizeof(worker_param_t));
        if (!worker_param) {
            LogError("calloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            return NULL;
        }

        worker_param->barrier = barrier;
        worker_param->self = i;
        worker_param->anon_src = anon_src;
        worker_param->anon_dst = anon_dst;
        worker_param->dataBlock = NULL;
        worker_param->numWorkers = numWorkers;
        workerList[i] = worker_param;

        int err = pthread_create(&(tid[i]), NULL, worker_thread, (void *)worker_param);
        if (err) {
            LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            return NULL;
        }
    }
    return workerList;

}  // End of LaunchWorkers

static void WaitWorkersDone(pthread_t *tid, int numWorkers) {
    // wait for all nfwriter threads to exit
    for (int i = 0; i < numWorkers; i++) {
        if (tid[i]) {
            int err = pthread_join(tid[i], NULL);
            if (err) {
                LogError("pthread_join() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            }
            tid[i] = 0;
        }
    }
}  // End of WaitWorkersDone

int main(int argc, char **argv) {
    char *wfile = NULL;
    char CryptoPAnKey[32] = {0};
    int keyProvided = 0;
    flist_t flist = {0};
    crypto_ctx_t *crypto_ctx = NULL;  // -K: backend (file) de/encryption

    char *configFile = NULL;
    int limitCores = 0;
    int verbose = -1;
    int anon_src = 1;
    int anon_dst = 1;
    int c;
    while ((c = getopt(argc, argv, "A:C:hsdK::r:v:Vw:W:x:")) != EOF) {
        switch (c) {
            case 'h':
                usage(argv[0]);
                exit(0);
                break;
            case 'C':
                CheckArgLen(optarg, MAXPATHLEN);
                if (strcmp(optarg, NOCONF) == 0) {
                    configFile = optarg;
                } else {
                    if (!CheckPath(optarg, S_IFREG)) exit(EXIT_FAILURE);
                    configFile = optarg;
                }
                break;
            case 'A':
                CheckArgLen(optarg, 66);
                if (!ParseCryptoPAnKey(optarg, CryptoPAnKey)) {
                    LogError("Invalid key '%s' for CryptoPAn", optarg);
                    exit(255);
                }
                keyProvided = 1;
                PAnonymizer_Init((uint8_t *)CryptoPAnKey);
                break;
            case 'K': {
                char *pp = ParsePassphrase(optarg, "Enter passphrase: ");
                if (!pp) exit(EXIT_FAILURE);
                crypto_ctx = NewCryptoCtx(pp);
                memset(pp, 0, strlen(pp));
                free(pp);
                if (!crypto_ctx) {
                    LogError("Failed to initialize encryption context");
                    exit(EXIT_FAILURE);
                }
                RegisterReadCryptoCtx(crypto_ctx);
                break;
            }
            case 's':
                anon_src = 0;
                break;
            case 'd':
                anon_dst = 0;
                break;
            case 'r':
                CheckArgLen(optarg, MAXPATHLEN);
                if (TestPath(optarg, S_IFREG) == PATH_OK) {
                    flist.single_file = strdup(optarg);
                } else if (TestPath(optarg, S_IFDIR) == PATH_OK) {
                    flist.multiple_files = strdup(optarg);
                } else {
                    LogError("%s is not a file or directory", optarg);
                    exit(EXIT_FAILURE);
                }
                break;
            case 'v':
                verbose = ParseVerbose(verbose, optarg);
                if (verbose < 0) {
                    exit(EXIT_FAILURE);
                }
                break;
            case 'V':
                printf("%s: %s\n", argv[0], versionString());
                exit(EXIT_SUCCESS);
                break;
            case 'w':
                CheckArgLen(optarg, MAXPATHLEN);
                wfile = optarg;
                break;
            case 'W':
                CheckArgLen(optarg, 16);
                if (!ParseCoreLimit(optarg, &limitCores)) {
                    LogError("-W: core limit must be a non-negative integer");
                    exit(EXIT_FAILURE);
                }
                if (limitCores > 0) {
                    long onlineCores = sysconf(_SC_NPROCESSORS_ONLN);
                    if (onlineCores > 0 && limitCores > (int)onlineCores)
                        LogInfo("-W %d exceeds %ld online cores; budget will be clamped to %ld", limitCores, onlineCores, onlineCores);
                }
                break;
            case 'x':
                CheckArgLen(optarg, 256);
                if (!ConfSetOverride(optarg)) exit(EXIT_FAILURE);
                break;
            default:
                usage(argv[0]);
                exit(0);
        }
    }

    if (!InitLog(NOSYSLOG, argv[0], NULL, verbose)) {
        exit(EXIT_FAILURE);
    }

    if (!keyProvided) {
        LogError("Expect -A <key>");
        usage(argv[0]);
        exit(255);
    }

    if (!flist.single_file && !flist.multiple_files) {
        LogError("Expect -r <path>");
        usage(argv[0]);
        exit(255);
    }

    if ((anon_src + anon_dst) == 0) {
        LogError("Preserving src IP and dst IP does not make sense for nfanon");
        usage(argv[0]);
        exit(255);
    }

    if (ConfOpen(configFile, "nfanon", NULL) < 0) exit(EXIT_FAILURE);

    // Compression is read from each input file; pass UNDEF so GetThreadConfig
    // assumes LZ4 (the most common codec) for the startup I/O split.
    threadPipeline_t pipeline = {
        .role = TC_ROLE_TRANSFORM,
        .hasReaders = true,  // nffile reader threads decompress input
        .hasWriters = true,  // nffile writer threads compress output
        .hasWorkers = true,  // anonymization worker threads
        .fixedThreads = 1,   // main process_data() loop thread
    };
    threadConfig_t threadConfig = GetThreadConfig(limitCores, UNDEF_COMPRESSED, pipeline);
    int numWorkers = (int)threadConfig.workers;

    queue_t *fileList = SetupInputFileSequence(&flist);
    if (!fileList || !Init_nffile(threadConfig, fileList)) exit(255);

    pthread_control_barrier_t *barrier = pthread_control_barrier_init(numWorkers);
    if (!barrier) exit(255);

    pthread_t *tid = calloc(numWorkers, sizeof(pthread_t));
    if (!tid) {
        LogError("calloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        exit(EXIT_FAILURE);
    }
    dbg_printf("Launch Workers\n");
    worker_param_t **workerList = LauchWorkers(tid, numWorkers, anon_src, anon_dst, barrier);
    if (!workerList) {
        LogError("Failed to launch workers");
        exit(255);
    }

    // make stdout unbuffered for progress pointer
    setvbuf(stdout, (char *)NULL, _IONBF, 0);
    // dataBlock for all workers
    flowBlockV3_t *dataBlock = NULL;
    int processOK = process_data(wfile, verbose, workerList, numWorkers, barrier, &dataBlock, crypto_ctx);

    WaitWorkersDone(tid, numWorkers);
    pthread_control_barrier_destroy(barrier);

    free(tid);
    free(workerList);
    RegisterReadCryptoCtx(NULL);
    FreeCryptoCtx(crypto_ctx);

    return processOK ? EXIT_SUCCESS : EXIT_FAILURE;
}
