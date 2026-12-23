/*
 *  Copyright (c) 2025-2026, Peter Haag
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

#include "pcap_gzip.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "logging.h"
#include "packet_pcap.h"
#include "util.h"
#include "zlib.h"

static void *payload_handle(PktBatch_t *batch, size_t idx) {
    // return aligned payload for index idx
    return batch->payload_slab + (ptrdiff_t)idx * (ptrdiff_t)batch->payload_size;
}  // End of payload_handle

#ifndef swap16
static uint16_t swap16(uint16_t v) { return (uint16_t)((v << 8) | (v >> 8)); }
#endif

static void swap_pcap_file_header(struct pcap_file_header *header) {
    header->version_major = swap16(header->version_major);
    header->version_minor = swap16(header->version_minor);
    header->thiszone = (int32_t)swap32((uint32_t)header->thiszone);
    header->sigfigs = swap32(header->sigfigs);
    header->snaplen = swap32(header->snaplen);
    header->linktype = swap32(header->linktype);
}

int OpenZIPfile(readerParam_t *readerParam, struct pcap_file_header *fileHeader, const char *fileName) {
    gzFile gz = gzopen(fileName, "rb");
    if (!gz) {
        LogError("Reading pcapd file: not a compressed file");
        return 0;
    }
    if (gzread(gz, fileHeader, sizeof(struct pcap_file_header)) != sizeof(struct pcap_file_header)) {
        LogError("Reading compressed pcapd file: failed to read header");
        gzclose(gz);
        return 0;
    }

    if (fileHeader->magic != 0xd4c3b2a1 && fileHeader->magic != 0xa1b2c3d4) {
        LogError("Reading compressed pcapd file: MAGIC missmatch - not a pcap file");
        gzclose(gz);
        return 0;
    }

    if (fileHeader->magic == 0xd4c3b2a1) {
        readerParam->swapped = 1;
        swap_pcap_file_header(fileHeader);
    }

    readerParam->gz = 1;
    readerParam->gzfp = gz;
    readerParam->snaplen = fileHeader->snaplen;
    readerParam->linkType = fileHeader->linktype;
    // use fix batch size, as we need payload memory as well
    readerParam->batch_size = 64;

    if (readerParam->snaplen <= 0 || (uint32_t)readerParam->snaplen > MAX_PCAP_SNAPLEN) {
        LogError("Invalid snaplen in pcap file header");
        gzclose(gz);
        return 0;
    }
    return 1;

}  // End of OpenGZIPfile

int reader_gz_run(readerParam_t *readerParam) {
    dbg_printf("(%s) enter\n", __func__);
    gzFile gz = readerParam->gzfp;
    size_t batch_size = readerParam->batch_size;
    int swapped = readerParam->swapped;

    // make sure we have a snaplen, as we need extra memory for the payload
    if (readerParam->snaplen == 0) {
        LogError("snaplen 0 in pcap file");
        return -1;
    }

    // header already processed
    PktBatch_t *batch = batch_alloc(batch_size, readerParam->snaplen);
    if (!batch) return -1;

    uint32_t cnt = 0;
    int rc = 0;
    struct pcaprec_hdr rh;
    int done = atomic_load_explicit(readerParam->done, memory_order_relaxed);
    for (;;) {
        int header_bytes = gzread(gz, &rh, sizeof(rh));
        if (header_bytes == 0 || done) break;
        if (header_bytes != sizeof(rh)) {
            LogError("Truncated pcap record header %u: read %d of %zu bytes", cnt + 1, header_bytes, sizeof(rh));
            rc = -1;
            break;
        }

        cnt++;
        /* reference into mmap region */
        PacketRef pr;
        if (swapped) {
            pr.hdr.ts.tv_sec = swap32(rh.ts_sec);
            pr.hdr.ts.tv_usec = swap32(rh.ts_usec);
            pr.hdr.caplen = swap32(rh.incl_len);
            pr.hdr.len = swap32(rh.orig_len);
        } else {
            pr.hdr.ts.tv_sec = rh.ts_sec;
            pr.hdr.ts.tv_usec = rh.ts_usec;
            pr.hdr.caplen = rh.incl_len;
            pr.hdr.len = rh.orig_len;
        }
        size_t incl = pr.hdr.caplen;

        if (pr.hdr.ts.tv_usec >= 1000000 || incl > (size_t)readerParam->snaplen || incl > pr.hdr.len) {
            LogError("Malformed pcap record %u: ts_usec=%ld, caplen=%u, orig_len=%u, snaplen=%d", cnt, (long)pr.hdr.ts.tv_usec,
                     pr.hdr.caplen, pr.hdr.len, readerParam->snaplen);
            rc = -1;
            break;
        }

        // get new payload handle
        void *buf = payload_handle(batch, batch->count);

        int got = gzread(gz, buf, (unsigned)incl);
        if (got != (int)incl) {
            LogError("Truncated pcap record %u payload: read %d of %zu bytes", cnt, got, incl);
            rc = -1;
            break;
        }

        pr.data = buf;
        // apply filter if present
        if (readerParam->have_filter) {
            if (!pcap_offline_filter(&readerParam->prog, &pr.hdr, pr.data)) {
                // packet doesn't match; skip
                continue;
            }
        }

        batch->pkts[batch->count++] = pr;

        if (batch->count == batch->capacity) {
            dbg_printf("(%s) reader - Push full batch\n", __func__);
            if (queue_push(readerParam->batchQueue, batch) == QUEUE_CLOSED) {
                dbg_printf("(%s) batchQueue closed\n", __func__);
                batch_free(batch);
                return -1;
            }

            batch = batch_alloc(batch_size, readerParam->snaplen);
            if (!batch) {
                LogError("batch_alloc() failed in %s:%d", __FILE__, __LINE__);
                return -1;
            }
        }
        // check for user interrupt - SIGINTR SIGTERM
        done = atomic_load_explicit(readerParam->done, memory_order_relaxed);
    }
    dbg_printf("(%s) exit packet loop. Processed %u packets. Done state: %u\n", __func__, cnt, done);

    if (!done && batch->count > 0) {
        if (queue_push(readerParam->batchQueue, batch) == QUEUE_CLOSED) {
            batch_free(batch);
            return -1;
        }
        batch = NULL;
    } else {
        batch_free(batch);
    }

    dbg_printf("(%s) exit\n", __func__);
    return rc;
}  // End of reader_gz_run
