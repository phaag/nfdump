/*
 *  Copyright (c) 2004-2026, Peter Haag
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

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <arpa/inet.h>
#include <assert.h>

#include "nffile.h"

#ifdef HAVE_BZ2
#include <bzlib.h>
#endif

#ifdef HAVE_ZSTD
#include <zstd.h>
#endif

#ifdef HAVE_LZ4
#include <lz4.h>
#include <lz4hc.h>
#endif

#ifdef HAVE_LIBBSD
#include <bsd/stdlib.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef HAVE_LZ4
#include "lz4.h"
#include "lz4hc.h"
#endif
#include "minilzo.h"
#include "nfdump.h"
#include "nfdump_1_6_x.h"
#include "nffileV2.h"
#include "util.h"

// LZO params
#define HEAP_ALLOC(var, size) lzo_align_t __LZO_MMODEL var[((size) + (sizeof(lzo_align_t) - 1)) / sizeof(lzo_align_t)]

#define InitDataBlock(a) \
    (a)->NumRecords = 0; \
    (a)->size = 0;       \
    (a)->flags = 0;      \
    (a)->type = DATA_BLOCK_TYPE_3;

#define COMPRESSION_TYPE(c) ((c) & 0xFFFF)
#define COMPRESSION_LEVEL(c) (((c) >> 16) & 0xFFFF)

static const char *nf_creator[MAX_CREATOR] = {"unknown", "nfcapd",    "nfpcapd",   "sfcapd",    "nfdump",
                                              "nfanon",  "nfprofile", "geolookup", "ft2nfdump", "torlookup"};

static uint32_t NumWorkers = 0;

/* function prototypes */
static int LZO_initialize(void);

static int LZ4_initialize(void);

static int BZ2_initialize(void);

static int ZSTD_initialize(void);

static int Compress_Block_LZO(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static int Uncompress_Block_LZO(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static int Compress_Block_LZ4(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size, int level);

static int Uncompress_Block_LZ4(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static int Compress_Block_BZ2(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static int Compress_Block_ZSTD(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size, int level);

static int Uncompress_Block_ZSTD(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static int Uncompress_Block_BZ2(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size);

static dataBlock_t *nfread(nffile_t *nffile);

static void *nfwriter(void *arg);

static void *nfreader(void *arg);

static int nfwrite(nffile_t *nffile, dataBlock_t *block_header);

static int ReadAppendix(nffile_t *nffile);

static int WriteAppendix(nffile_t *nffile);

static void joinWorkers(nffile_t *nffile);

static void TerminateWorkers(nffile_t *nffile);

static nffile_t *NewFile(uint32_t num_workers);

static int QueryFileV1(int fd, fileHeaderV2_t *fileHeaderV2);

static queue_t *fileQueue = NULL;

/* function definitions */

#define QueueSize 4

static _Atomic int blocksInUse;

int Init_nffile(uint32_t workers, queue_t *fileList) {
    fileQueue = fileList;
    if (!LZO_initialize()) {
        LogError("Failed to initialize LZO");
        return 0;
    }
    if (!LZ4_initialize()) {
        LogError("Failed to initialize LZ4");
        return 0;
    }
    if (!BZ2_initialize()) {
        LogError("Failed to initialize BZ2");
        return 0;
    }
    if (!ZSTD_initialize()) {
        LogError("Failed to initialize ZSTD");
        return 0;
    }

    atomic_init(&blocksInUse, 0);

    NumWorkers = workers;

    return 1;

}  // End of Init_nffile

int ParseCompression(char *arg) {
    if (arg == NULL) {
        return LZO_COMPRESSED;
    }

    if (arg[0] == '=') arg++;

    if (strlen(arg) > 16) {
        return -1;
    }

    int level = 0;
    char *s = strchr(arg, ':');
    if (s) {
        *s++ = '\0';
        while (*s && isdigit((unsigned char)*s)) {
            level = 10 * level + (*s++ - 0x30);
        }
        if (*s) {
            LogError("Invalid compression level: %s", s);
            return -1;
        }
        if (level > 100) {
            LogError("Invalid compression level: %u", level);
            return -1;
        }
    }

    for (int i = 0; arg[i]; i++) {
        arg[i] = tolower((unsigned char)arg[i]);
    }

    if (strcmp(arg, "0") == 0) return NOT_COMPRESSED;
    if (strcmp(arg, "lzo") == 0 || strcmp(arg, "1") == 0) return LZO_COMPRESSED;
    if (strcmp(arg, "lz4") == 0 || strcmp(arg, "3") == 0) {
        if (level <= LZ4HC_CLEVEL_MAX) {
            return (level << 16) | LZ4_COMPRESSED;
        } else {
            LogError("LZ4 max compression level is %d", LZ4HC_CLEVEL_MAX);
            return -1;
        }
    }

    if (strcmp(arg, "bz2") == 0 || strcmp(arg, "bzip2") == 0 || strcmp(arg, "2") == 0) {
#ifdef HAVE_BZ2
        return BZ2_COMPRESSED;
    }
#else
        LogError("BZIP2 compression not compiled in");
        return -1;
    }
#endif

    if (strcmp(arg, "zstd") == 0 || strcmp(arg, "4") == 0) {
#ifdef HAVE_ZSTD
        if (level <= ZSTD_maxCLevel()) {
            return (level << 16) | ZSTD_COMPRESSED;
        } else {
            LogError("ZSTD max compression level is %d", ZSTD_maxCLevel());
            return -1;
        }
    }
#else
        LogError("ZSTD compression not compiled in");
        return -1;
    }
#endif

    // anything else is invalid
    return -1;

}  // End of ParseCompression

int ReportBlocks(void) {
    int inUse = atomic_load(&blocksInUse);
    return inUse;
}

static int LZO_initialize(void) {
    if (lzo_init() != LZO_E_OK) {
        // this usually indicates a compiler bug - try recompiling
        // without optimizations, and enable `-DLZO_DEBUG' for diagnostics
        LogError("Compression lzo_init() failed.");
        return 0;
    }

    return 1;

}  // End of LZO_initialize

static int LZ4_initialize(void) {
    int lz4_buff_size = LZ4_compressBound(WRITE_BUFFSIZE);
    if (lz4_buff_size > (int)(BUFFSIZE - sizeof(dataBlock_t))) {
        LogError("LZ4_compressBound() error in %s line %d: Buffer too small", __FILE__, __LINE__);
        return 0;
    }
    return 1;

}  // End of LZ4_initialize

static int BZ2_initialize(void) { return 1; }  // End of BZ2_initialize

static int ZSTD_initialize(void) {
#ifdef HAVE_ZSTD
    size_t const cBuffSize = ZSTD_compressBound(WRITE_BUFFSIZE);
    if (cBuffSize > (BUFFSIZE - sizeof(dataBlock_t))) {
        LogError("ZSTD_compressBound() error in %s line %d: Buffer too small", __FILE__, __LINE__);
        return 0;
    }
    return 1;
#else
    return 1;
#endif
}  // End of ZSTD_initialize

static int Compress_Block_LZO(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
    unsigned char __LZO_MMODEL *in;
    unsigned char __LZO_MMODEL *out;
    int r;

    in = (unsigned char __LZO_MMODEL *)((void *)in_block + sizeof(dataBlock_t));
    out = (unsigned char __LZO_MMODEL *)((void *)out_block + sizeof(dataBlock_t));
    lzo_uint in_len = in_block->size;
    lzo_uint out_len = 0;

    // lzo1x_1_compress() has no output bound - check the worst case expansion
    if ((in_len + in_len / 16 + 64 + 3) > (block_size - sizeof(dataBlock_t))) {
        LogError("Compress_Block_LZO() error block size %lu too large in %s line %d", (unsigned long)in_len, __FILE__, __LINE__);
        return -1;
    }

    lzo_align_t *wrkmem = (lzo_align_t *)malloc(LZO1X_1_MEM_COMPRESS);
    if (wrkmem == NULL) {
        LogError("Compress_Block_LZO() error malloc failed in %s line %d", __FILE__, __LINE__);
        return -1;
    }
    r = lzo1x_1_compress(in, in_len, out, &out_len, wrkmem);
    free(wrkmem);

    if (r != LZO_E_OK) {
        LogError("Compress_Block_LZO() error compression failed in %s line %d: LZO : %d", __FILE__, __LINE__, r);
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = out_len;

    return 1;

}  // End of Compress_Block_LZO

static int Uncompress_Block_LZO(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
    unsigned char __LZO_MMODEL *in;
    unsigned char __LZO_MMODEL *out;
    lzo_uint in_len;
    lzo_uint out_len;
    int r;

    in = (unsigned char __LZO_MMODEL *)((void *)in_block + sizeof(dataBlock_t));
    out = (unsigned char __LZO_MMODEL *)((void *)out_block + sizeof(dataBlock_t));
    in_len = in_block->size;
    out_len = block_size - sizeof(dataBlock_t);

    if (in_len == 0) {
        LogError("Uncompress_Block_LZO() header length error in %s line %d", __FILE__, __LINE__);
        return -1;
    }
    r = lzo1x_decompress_safe(in, in_len, out, &out_len, NULL);
    if (r != LZO_E_OK) {
        LogError("Uncompress_Block_LZO() error decompression failed in %s line %d: LZO error: %d", __FILE__, __LINE__, r);
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = out_len;

    return 1;

}  // End of Uncompress_Block_LZO

static int Compress_Block_LZ4(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size, int level) {
    const char *in = (const char *)((void *)in_block + sizeof(dataBlock_t));
    char *out = (char *)((void *)out_block + sizeof(dataBlock_t));
    int in_len = (int)in_block->size;

    int out_len;
    if (level > LZ4HC_CLEVEL_MIN)
        out_len = LZ4_compress_HC(in, out, in_len, block_size - sizeof(dataBlock_t), level);
    else
        out_len = LZ4_compress_default(in, out, in_len, block_size - sizeof(dataBlock_t));

    if (out_len == 0) {
        LogError("Compress_Block_LZ4() error compression aborted in %s line %d: LZ4 : buffer too small", __FILE__, __LINE__);
        return -1;
    }
    if (out_len < 0) {
        LogError("Compress_Block_LZ4() error compression failed in %s line %d: LZ4 : %d", __FILE__, __LINE__, out_len);
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = (uint32_t)out_len;

    return 1;

}  // End of Compress_Block_LZ4

static int Uncompress_Block_LZ4(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
    const char *in = (const char *)((void *)in_block + sizeof(dataBlock_t));
    char *out = (char *)((void *)out_block + sizeof(dataBlock_t));
    int in_len = in_block->size;

    int out_len = LZ4_decompress_safe(in, out, in_len, block_size - sizeof(dataBlock_t));
    if (out_len == 0) {
        LogError("LZ4_decompress_safe() error decompression aborted in %s line %d: LZ4 : buffer too small", __FILE__, __LINE__);
        return -1;
    }
    if (out_len < 0) {
        LogError("LZ4_decompress_safe() error decompression failed in %s line %d: LZ4 : %d", __FILE__, __LINE__, out_len);
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = out_len;

    return 1;

}  // End of Uncompress_Block_LZ4

static int Compress_Block_BZ2(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
#ifdef HAVE_BZ2
    bz_stream bs = {0};

    BZ2_bzCompressInit(&bs, 9, 0, 0);

    bs.next_in = (char *)((void *)in_block + sizeof(dataBlock_t));
    bs.next_out = (char *)((void *)out_block + sizeof(dataBlock_t));
    bs.avail_in = in_block->size;
    bs.avail_out = block_size - sizeof(dataBlock_t);

    for (;;) {
        int r = BZ2_bzCompress(&bs, BZ_FINISH);
        if (r == BZ_FINISH_OK) continue;
        if (r != BZ_STREAM_END) {
            LogError("Compress_Block_BZ2() error compression failed in %s line %d: BZ2 : %d", __FILE__, __LINE__, r);
            BZ2_bzCompressEnd(&bs);
            return -1;
        }
        break;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = bs.total_out_lo32;

    BZ2_bzCompressEnd(&bs);

    return 1;
#else
    return 0;
#endif
}  // End of Compress_Block_BZ2

static int Uncompress_Block_BZ2(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
#ifdef HAVE_BZ2
    bz_stream bs = {0};

    BZ2_bzDecompressInit(&bs, 0, 0);

    bs.next_in = (char *)((void *)in_block + sizeof(dataBlock_t));
    bs.next_out = (char *)((void *)out_block + sizeof(dataBlock_t));
    bs.avail_in = in_block->size;
    bs.avail_out = block_size - sizeof(dataBlock_t);

    for (;;) {
        unsigned int avail = bs.avail_in + bs.avail_out;
        int r = BZ2_bzDecompress(&bs);
        // BZ_OK without progress: truncated stream or output buffer full
        if (r == BZ_OK && (bs.avail_in + bs.avail_out) < avail) {
            continue;
        } else if (r != BZ_STREAM_END) {
            LogError("Uncompress_Block_BZ2() error decompression failed in %s line %d: BZ2 : %d", __FILE__, __LINE__, r);
            BZ2_bzDecompressEnd(&bs);
            return -1;
        } else {
            break;
        }
    }

    // copy header
    *out_block = *in_block;
    out_block->size = bs.total_out_lo32;

    BZ2_bzDecompressEnd(&bs);

    return 1;
#else
    return 0;
#endif

}  // End of Uncompress_Block_BZ2

static int Compress_Block_ZSTD(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size, int level) {
#ifdef HAVE_ZSTD
    const char *in = (const char *)((void *)in_block + sizeof(dataBlock_t));
    char *out = (char *)((void *)out_block + sizeof(dataBlock_t));
    int in_len = in_block->size;

    if (level == 0) level = ZSTD_CLEVEL_DEFAULT;
    int out_len = ZSTD_compress(out, block_size - sizeof(dataBlock_t), in, in_len, level);

    if (ZSTD_isError(out_len)) {
        LogError("Compress_Block_ZSTD() error compression aborted in %s line %d: ZSTD : buffer too small", __FILE__, __LINE__);
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = out_len;

    return 1;
#else
    return 0;
#endif

}  // End of Compress_Block_ZSTD

static int Uncompress_Block_ZSTD(dataBlock_t *in_block, dataBlock_t *out_block, size_t block_size) {
#ifdef HAVE_ZSTD
    const char *in = (const char *)((void *)in_block + sizeof(dataBlock_t));
    char *out = (char *)((void *)out_block + sizeof(dataBlock_t));
    int in_len = in_block->size;

    size_t out_len = ZSTD_decompress(out, block_size - sizeof(dataBlock_t), in, in_len);
    if (ZSTD_isError(out_len)) {
        LogError("ZSTD_decompress() error decompression aborted in %s line %d: ZSTD : %s", __FILE__, __LINE__, ZSTD_getErrorName(out_len));
        return -1;
    }

    // copy header
    *out_block = *in_block;
    out_block->size = out_len;

    return 1;
#else
    return 0;
#endif
}  // End of Uncompress_Block_ZSTD

dataBlock_t *NewDataBlock(void) {
    dbg_printf("Call NewDataBlock\n");
    dataBlock_t *dataBlock = malloc(BUFFSIZE);
    if (!dataBlock) {
        LogError("malloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return NULL;
    }
    InitDataBlock(dataBlock);
    atomic_fetch_add(&blocksInUse, 1);
    return dataBlock;

}  // End of NewDataBlock

void FreeDataBlock(dataBlock_t *dataBlock) {
    // Release block
    if (dataBlock) {
        dbg_printf("Call FreeDataBlock\n");
        free((void *)dataBlock);
        atomic_fetch_sub(&blocksInUse, 1);
    }
}  // End of FreeDataBlock

static int ReadAppendix(nffile_t *nffile) {
    dbg_printf("Process appendix ..\n");
    off_t currentPos = lseek(nffile->fd, 0, SEEK_CUR);
    if (currentPos < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }

    // seek to Appendix
    if (lseek(nffile->fd, nffile->file_header->offAppendix, SEEK_SET) < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }

    dbg_printf("Num of appendix blocks: %u\n", nffile->file_header->appendixBlocks);
    for (int i = 0; i < nffile->file_header->appendixBlocks; i++) {
        size_t processed = 0;
        dataBlock_t *block_header = nfread(nffile);
        if (!block_header) {
            LogError("Unable to read appendix block of file: %s", nffile->fileName);
            lseek(nffile->fd, currentPos, SEEK_SET);
            return 0;
        }
        void *buff_ptr = (void *)((void *)block_header + sizeof(dataBlock_t));

        // fast-reject a NumRecords that can't possibly fit
        // when the block declares an absurd record count
        if (block_header->NumRecords > block_header->size / sizeof(record_header_t)) {
            LogError("Error processing appendix records: NumRecords %u exceeds block size %u", block_header->NumRecords, block_header->size);
            FreeDataBlock(block_header);
            return 0;
        }

        for (int j = 0; j < (int)block_header->NumRecords; j++) {
            if (processed + sizeof(record_header_t) > block_header->size) {
                LogError("Error processing appendix records: record header exceeds block size");
                FreeDataBlock(block_header);
                return 0;
            }
            record_header_t *record_header = (record_header_t *)buff_ptr;

            // sanity check
            if (record_header->size < sizeof(record_header_t) || processed + record_header->size > block_header->size) {
                LogError("Error processing appendix records: invalid record size %u", record_header->size);
                FreeDataBlock(block_header);
                return 0;
            }
            void *data = (void *)record_header + sizeof(record_header_t);
            uint16_t dataSize = record_header->size - sizeof(record_header_t);
            dbg_printf("appendix record: %u - type: %u, size: %u\n", j, record_header->type, record_header->size);
            switch (record_header->type) {
                case TYPE_IDENT:
                    dbg_printf("Read ident from appendix block\n");
                    if (nffile->ident) free(nffile->ident);
                    // require the string to be NUL-terminated within its own declared data,
                    // otherwise strdup() would read past this record looking for one
                    if (record_header->size < IDENTLEN && dataSize > 0 && memchr(data, '\0', dataSize)) {
                        nffile->ident = strdup(data);
                    } else {
                        nffile->ident = NULL;
                        LogError("Error processing appendix ident record");
                    }
                    break;
                case TYPE_STAT:
                    dbg_printf("Read stat record from appendix block\n");
                    if (dataSize == sizeof(stat_record_t)) {
                        memcpy(nffile->stat_record, data, sizeof(stat_record_t));
                    } else {
                        LogError("Error processing appendix stat record");
                    }
                    break;
                default:
                    LogError("Error process appendix record type: %u", record_header->type);
            }
            processed += record_header->size;
            buff_ptr += record_header->size;
        }
        FreeDataBlock(block_header);
    }

    // seek back to currentPos
    off_t backPosition = lseek(nffile->fd, currentPos, SEEK_SET);
    dbg_printf("Reset position to %lld -> %lld\n", (long long)currentPos, (long long)backPosition);
    if (backPosition < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }
    return 1;

}  // End of ReadAppendix

// Write appendix - assume current file pos is end of data blocks
static int WriteAppendix(nffile_t *nffile) {
    dbg_printf("Write Appendix\n");
    // add appendix to end of data
    off_t currentPos = lseek(nffile->fd, 0, SEEK_CUR);
    if (currentPos < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }

    // set appendix info
    nffile->file_header->offAppendix = currentPos;
    nffile->file_header->appendixBlocks = 1;

    // make sure ident is set
    if (nffile->ident == NULL) nffile->ident = strdup("none");

    dataBlock_t *block_header = NewDataBlock();
    void *buff_ptr = (void *)((void *)block_header + sizeof(dataBlock_t));

    // write ident
    recordHeader_t *recordHeader = (recordHeader_t *)buff_ptr;
    char *data = (char *)recordHeader + sizeof(recordHeader_t);

    size_t len = strlen(nffile->ident);
    size_t align = 0;
    if ((len + 1) & 0x1) {
        align = 1;
    }
    recordHeader->type = TYPE_IDENT;
    recordHeader->size = sizeof(recordHeader_t) + len + align + 1;
    strcpy(data, nffile->ident);
    data[len] = '\0';

    block_header->NumRecords++;
    block_header->size += recordHeader->size;
    buff_ptr += recordHeader->size;

    // write stat record
    recordHeader = (recordHeader_t *)buff_ptr;
    data = (void *)recordHeader + sizeof(recordHeader_t);

    recordHeader->type = TYPE_STAT;
    recordHeader->size = sizeof(recordHeader_t) + sizeof(stat_record_t);
    // in case of an empty stat record
    if (nffile->stat_record->msecFirstSeen == 0x7fffffffffffffffLL) nffile->stat_record->msecFirstSeen = 0;
    memcpy(data, nffile->stat_record, sizeof(stat_record_t));

    block_header->NumRecords++;
    block_header->size += recordHeader->size;
    buff_ptr += recordHeader->size;

    nfwrite(nffile, block_header);
    FreeDataBlock(block_header);

    // NumBlocks are plain data blocks - subtract appendix blocks
    nffile->file_header->NumBlocks -= nffile->file_header->appendixBlocks;

    return 1;

}  // End of WriteAppendix

static nffile_t *NewFile(uint32_t num_workers) {
    int compression = 0;
    int encryption = 0;

    dbg_printf("NewFile() %d workers\n", num_workers);
    size_t alloc_size = sizeof(nffile_t) + num_workers * sizeof(pthread_t);

    // Create struct
    nffile_t *nffile = calloc(1, alloc_size);
    if (!nffile) {
        LogError("malloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return NULL;
    }
    nffile->numWorkers = num_workers;

    // Init file header
    nffile->file_header = calloc(1, sizeof(fileHeaderV2_t));
    if (!nffile->file_header) {
        LogError("malloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        free(nffile);
        return NULL;  // file_header allocation failed; nffile itself is freed
    }

    nffile->stat_record = calloc(1, sizeof(stat_record_t));
    if (!nffile->stat_record) {
        LogError("malloc() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        free(nffile->file_header);
        free(nffile);
        return NULL;
    }

    // init data buffer
    nffile->buff_size = BUFFSIZE;

    //
    nffile->processQueue = queue_init(QueueSize);
    if (!nffile->processQueue) {
        free(nffile->file_header);
        free(nffile->stat_record);
        free(nffile);
        return NULL;
    }

    nffile->file_header->magic = MAGIC;
    nffile->file_header->version = LAYOUT_VERSION_2;
    nffile->file_header->compression = compression;
    nffile->file_header->encryption = encryption;

    nffile->fd = 0;

    nffile->stat_record->msecFirstSeen = 0x7fffffffffffffff;

    pthread_mutex_init(&nffile->wlock, NULL);
    return nffile;

}  // End of NewFile

static nffile_t *OpenFileStatic(const char *filename, unsigned workerSlots) {
    if (filename == NULL) return NULL;

    int fd = open(filename, O_RDONLY);
    if (fd < 0) {
        LogError("Error open file: %s", strerror(errno));
        return NULL;
    }

    struct stat stat_buf;
    if (fstat(fd, &stat_buf) < 0) {
        LogError("fstat() '%s': %s", filename, strerror(errno));
        return NULL;
    }

    // initialise and/or allocate new nffile handle
    nffile_t *nffile = NewFile(workerSlots);
    if (nffile == NULL) {
        return NULL;
    }
    nffile->fd = fd;
    nffile->fileName = strdup(filename);

    // assume file layout V2
    ssize_t ret = read(nffile->fd, (void *)nffile->file_header, sizeof(fileHeaderV2_t));
    if (ret < 1) {
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        DisposeFile(nffile);
        return NULL;
    }

    if (ret != sizeof(fileHeaderV2_t)) {
        LogError("Short read from file: %s", filename);
        DisposeFile(nffile);
        return NULL;
    }

    if (nffile->file_header->magic != MAGIC) {
        LogError("Open file '%s': bad magic: 0x%X", filename ? filename : "<stdin>", nffile->file_header->magic);
        DisposeFile(nffile);
        return NULL;
    }

    if (nffile->file_header->version != LAYOUT_VERSION_2) {
        if (nffile->file_header->version == LAYOUT_VERSION_1) {
            if (Convert_v1fileHeader(nffile, filename, &stat_buf) == 0) return NULL;
        } else {
            LogError("Open file %s: bad version: %u", filename, nffile->file_header->version);
            DisposeFile(nffile);
            return NULL;
        }
    }

    if (FILE_ENCRYPTION(nffile)) {
        LogError("Open file %s: Can not handle encrypted files", filename);
        DisposeFile(nffile);
        return NULL;
    }

#ifndef HAVE_ZSTD
    if (nffile->file_header->compression == ZSTD_COMPRESSED) {
        LogError("ZSTD compression not compiled in. Skip file: %s", filename);
        DisposeFile(nffile);
        return NULL;
    }
#endif

#ifndef HAVE_BZ2
    if (nffile->file_header->compression == BZ2_COMPRESSED) {
        LogError("BZIP2 compression not compiled in. Skip file: %s", filename);
        DisposeFile(nffile);
        return NULL;
    }
#endif

    if (nffile->file_header->appendixBlocks) {
        if (nffile->file_header->offAppendix < stat_buf.st_size) {
            ReadAppendix(nffile);
        } else {
            LogError("Open file %s: appendix offset error", filename);
            DisposeFile(nffile);
            return NULL;
        }
    }

    return nffile;

}  // End of OpenFileStatic

nffile_t *OpenFile(const char *filename) {
    dbg_printf("OpenFile: %s\n", filename);
    nffile_t *nffile = OpenFileStatic(filename, 1);  // Open the file
    if (!nffile) {
        return NULL;
    }

    // kick off nfreader
    // there is only 1 reader thread -> slot 0
    pthread_t tid;
    int err = pthread_create(&tid, NULL, nfreader, (void *)nffile);
    if (err) {
        nffile->worker[0] = 0;
        LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
        return NULL;
    }
    nffile->worker[0] = tid;
    return nffile;

}  // End of OpenFile

// Create a new nffile
//  filename   : full path of file to create
//  nffile     : Use nffile handle and initialize it accordingly. If NULL a new handle is allocated
//  creator    : Creator ID
//  compress   : Compression algorithm and level. Lower 16bit: algo. Upper 16bit level
//  encryption : Encryption algorithm used.
nffile_t *OpenNewFile(const char *filename, unsigned creator, unsigned compress, unsigned encryption) {
    int fd;

#ifndef HAVE_ZSTD
    if ((compress & 0xFFFF) == ZSTD_COMPRESSED) {
        LogError("OpenNewFile: ZSTD compression not compiled in");
        return NULL;
    }
#endif

#ifndef HAVE_BZ2
    if ((compress & 0xFFFF) == BZ2_COMPRESSED) {
        LogError("OpenNewFile: BZIP2 compression not compiled in");
        return NULL;
    }
#endif

    fd = open(filename, O_CREAT | O_RDWR | O_TRUNC, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (fd < 0) {
        LogError("Failed to open file %s: '%s'", filename, strerror(errno));
        return NULL;
    }

    unsigned compression = COMPRESSION_TYPE(compress);
    // if file is not compressed, 2 workers are fine.
    unsigned NumThreads = compression == 0 ? 2 : NumWorkers;

    // Allocate/Init nffile struct
    nffile_t *nffile = NewFile(NumThreads);
    if (nffile == NULL) {
        return NULL;
    }
    nffile->fd = fd;
    nffile->fileName = strdup(filename);

    *nffile->file_header = (fileHeaderV2_t){.magic = MAGIC,
                                            .version = LAYOUT_VERSION_2,
                                            .nfdversion = NFDVERSION,
                                            .creator = creator,
                                            .created = time(NULL),
                                            .compression = compression,
                                            .encryption = encryption};

    nffile->compression_level = COMPRESSION_LEVEL(compress);

    if (write(nffile->fd, (void *)nffile->file_header, sizeof(fileHeaderV2_t)) < (ssize_t)sizeof(fileHeaderV2_t)) {
        LogError("write() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        close(nffile->fd);
        nffile->fd = 0;
        unlink(filename);
        DisposeFile(nffile);
        return NULL;
    }

    dbg_printf("OpenNewFile: %s, compression: %d, level: %d, workers: %u\n", filename, nffile->file_header->compression, nffile->compression_level,
               NumThreads);
    // kick off nfwriter
    for (int i = 0; i < (int)NumThreads; i++) {
        pthread_t tid;
        int err = pthread_create(&tid, NULL, nfwriter, (void *)nffile);
        if (err) {
            nffile->worker[i] = 0;
            LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            DisposeFile(nffile);
            return NULL;
        }
        nffile->worker[i] = tid;
    }
    return nffile;

} /* End of OpenNewFile */

nffile_t *AppendFile(const char *filename) {
    nffile_t *nffile;

    // try to open the existing file
    nffile = OpenFileStatic(filename, NumWorkers);
    if (!nffile) return NULL;

    // file is valid - re-open the file mode RDWR
    close(nffile->fd);
    nffile->fd = open(filename, O_RDWR, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (nffile->fd < 0) {
        LogError("Failed to open file (rw) %s: '%s'", filename, strerror(errno));
        DisposeFile(nffile);
        return NULL;
    }

    if (nffile->file_header->offAppendix) {
        // seek to  end of data blocks => append new blocks
        if (lseek(nffile->fd, nffile->file_header->offAppendix, SEEK_SET) < 0) {
            LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            DisposeFile(nffile);
            return NULL;
        }
        // cut off old appendix
        if (ftruncate(nffile->fd, nffile->file_header->offAppendix) < 0) {
            LogError("ftruncate() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            DisposeFile(nffile);
            return NULL;
        }

    } else {
        // if no appendix
        if (lseek(nffile->fd, 0, SEEK_END) < 0) {
            LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            DisposeFile(nffile);
            return NULL;
        }
    }

    // kick off NumWorkers nfwriter threads
    unsigned NumThreads = nffile->file_header->compression == 0 ? 1 : NumWorkers;
    for (int i = 0; i < (int)NumThreads; i++) {
        pthread_t tid;
        int err = pthread_create(&tid, NULL, nfwriter, (void *)nffile);
        if (err) {
            nffile->worker[i] = 0;
            LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            DisposeFile(nffile);
            return NULL;
        }
        nffile->worker[i] = tid;
    }
    return nffile;

} /* End of AppendFile */

int RenameAppend(const char *oldName, const char *newName) {
    // Attempt rename directly to avoid TOCTOU race between pre-check and use.
    if (rename(oldName, newName) == 0) {
        return 0;
    }

    if (errno == ENOENT) {
        // oldName does not exist
        return -1;
    }

    // rename failed for another reason (e.g. cross-device) - fall back to
    // manual append: open destination, copy blocks from source, then remove source.
    nffile_t *nffile_w = AppendFile(newName);
    if (!nffile_w) return -1;

    nffile_t *nffile_r = OpenFile(oldName);
    if (!nffile_r) return 0;

    // append data blocks
    while (1) {
        dataBlock_t *block_header = queue_pop(nffile_r->processQueue);
        if (block_header == QUEUE_CLOSED)  // EOF
            break;
        queue_push(nffile_w->processQueue, block_header);
    }
    SumStatRecords(nffile_w->stat_record, nffile_r->stat_record);
    DisposeFile(nffile_r);

    FlushFile(nffile_w);
    DisposeFile(nffile_w);

    return unlink(oldName);

}  // End of RenameAppend

// close writing file
int FlushFile(nffile_t *nffile) {
    // done - close queue
    queue_close(nffile->processQueue);

    // wait for queue to be empty
    queue_sync(nffile->processQueue);

    // writers terminate, on queue closed and empty
    joinWorkers(nffile);

    fsync(nffile->fd);

    if (!WriteAppendix(nffile)) {
        LogError("Failed to write appendix");
    }

    if (lseek(nffile->fd, 0, SEEK_SET) < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        close(nffile->fd);
        nffile->fd = 0;
        return 0;
    }

    if (write(nffile->fd, (void *)nffile->file_header, sizeof(fileHeaderV2_t)) <= 0) {
        LogError("write() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        close(nffile->fd);
        nffile->fd = 0;
        return 0;
    }

    if (lseek(nffile->fd, 0, SEEK_END) < 0) {
        LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        close(nffile->fd);
        nffile->fd = 0;
        return 0;
    }

    return 1;

} /* End of FlushFile */

// close reading file
void CloseFile(nffile_t *nffile) {
    if (!nffile) return;

    if (nffile->fd) {
        dbg_printf("Terminate nffile: %s\n", nffile->fileName);
        // make sure all workers are gone
        TerminateWorkers(nffile);

        close(nffile->fd);
        nffile->fd = 0;
    }

    // Free all pending blocks even if queue was aborted
    queue_clear(nffile->processQueue, (void (*)(void *))FreeDataBlock);

    nffile->file_header->NumBlocks = 0;
}  // End of CloseFile

// destroy nffile handle: free up all resources
void DisposeFile(nffile_t *nffile) {
    if (nffile == NULL) return;

    // close file if not yet done
    if (nffile->fd > 0) CloseFile(nffile);
    // free memory
    if (nffile->file_header) free(nffile->file_header);
    if (nffile->stat_record) free(nffile->stat_record);
    if (nffile->ident) free(nffile->ident);
    if (nffile->fileName) free(nffile->fileName);

    queue_free(nffile->processQueue);
    free(nffile);

}  // End of DisposeFile

void DeleteFile(nffile_t *nffile) {
    if (nffile == NULL) return;

    if (nffile->fd) {
        TerminateWorkers(nffile);
        close(nffile->fd);
        nffile->fd = 0;
        unlink(nffile->fileName);
    }
    DisposeFile(nffile);

}  // End of DeleteFile

nffile_t *GetNextFile(void) {
    if (!fileQueue) {
        LogError("GetNextFile() no file queue to process");
        return NULL;
    }

    while (1) {
        char *nextFile = queue_pop(fileQueue);
        if (nextFile == QUEUE_CLOSED) {
            // no or no more files available
            return NULL;
        }

        dbg_printf("Process: '%s'\n", nextFile);
        nffile_t *nffile = OpenFile(nextFile);  // Open the file
        free(nextFile);
        return nffile;
    }

    /* NOTREACHED */

}  // End of GetNextFile

dataBlock_t *ReadBlock(nffile_t *nffile, dataBlock_t *dataBlock) {
    if (dataBlock) FreeDataBlock(dataBlock);
    dataBlock = queue_pop(nffile->processQueue);
    if (dataBlock == QUEUE_CLOSED) {  // EOF
        return NULL;
    }

    dbg_printf("ReadBlock - read: %u\n", dataBlock->size);

    return dataBlock;

}  // End of ReadBlock

// generic read und uncompress a data block from current position
static dataBlock_t *nfread(nffile_t *nffile) {
    dataBlock_t *buff = NewDataBlock();
    ssize_t ret = read(nffile->fd, buff, sizeof(dataBlock_t));
    if (ret == 0) {  // EOF
        FreeDataBlock(buff);
        return NULL;
    }

    if (ret == -1) {  // Error
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        FreeDataBlock(buff);
        return NULL;
    }

    // Check for sane buffer size
    if (ret != sizeof(dataBlock_t)) {
        // this is most likely a corrupt file
        LogError("Corrupt data file: Read %zd bytes, requested %lu", ret, sizeof(dataBlock_t));
        FreeDataBlock(buff);
        return NULL;
    }

    dbg_printf("ReadBlock - type: %u, size: %u, numRecords: %u, flags: %u\n", buff->type, buff->size, buff->NumRecords, buff->flags);

    if (buff->size > (BUFFSIZE - sizeof(dataBlock_t)) || buff->size == 0 || buff->NumRecords == 0) {
        // this is most likely a corrupt file
        LogError("Corrupt data file: Error buffer size %u", buff->size);
        FreeDataBlock(buff);
        return NULL;
    }

    int compression = nffile->file_header->compression;

    void *p = (void *)((void *)buff + sizeof(dataBlock_t));
    dbg_printf("ReadBlock - read: %u\n", buff->size);
    ret = read(nffile->fd, p, buff->size);
    if (ret == buff->size) {
        dataBlock_t *block_header = NULL;
        int failed = 0;
        // we have the whole record and are done for now
        switch (compression) {
            case NOT_COMPRESSED:
                block_header = buff;
                break;
            case LZO_COMPRESSED:
                block_header = NewDataBlock();
                if (Uncompress_Block_LZO(buff, block_header, nffile->buff_size) < 0) failed = 1;
                FreeDataBlock(buff);
                break;
            case LZ4_COMPRESSED:
                block_header = NewDataBlock();
                if (Uncompress_Block_LZ4(buff, block_header, nffile->buff_size) < 0) failed = 1;
                FreeDataBlock(buff);
                break;
            case BZ2_COMPRESSED:
                block_header = NewDataBlock();
                if (Uncompress_Block_BZ2(buff, block_header, nffile->buff_size) < 0) failed = 1;
                FreeDataBlock(buff);
                break;
            case ZSTD_COMPRESSED:
                block_header = NewDataBlock();
                if (Uncompress_Block_ZSTD(buff, block_header, nffile->buff_size) < 0) failed = 1;
                FreeDataBlock(buff);
                break;
            default:
                failed = 1;
                LogError("Unknown compression type: %u - skip block", compression);
        }

        if (failed) {
            FreeDataBlock(block_header);
            return NULL;
        }
        // success - done
        return block_header;

    } else if (ret == 0) {
        LogError("ReadBlock() Corrupt data file: Unexpected EOF while reading data block");
    } else if (ret == -1) {  // ERROR
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
    } else {
        LogError("read() error: Short read: Expected: %u, received: %zd\n", buff->size, ret);
    }

    FreeDataBlock(buff);
    return NULL;

}  // End of nfread

static void *nfreader(void *arg) {
    nffile_t *nffile = (nffile_t *)arg;

    dbg_printf("nfreader enter: %p\n", (void *)pthread_self());
    /* Signal handling */
    sigset_t set = {0};
    sigfillset(&set);
    pthread_sigmask(SIG_SETMASK, &set, NULL);

    unsigned blockCount = 0;
    dataBlock_t *block_header = NULL;
    while (blockCount < nffile->file_header->NumBlocks) {
        block_header = nfread(nffile);
        if (!block_header) {
            dbg_printf("block_header == NULL\n");
            break;
        }

        if (queue_push(nffile->processQueue, (void *)block_header) == QUEUE_CLOSED) {
            FreeDataBlock(block_header);
            dbg_printf("nfreader - processQueue closed\n");
            break;
        } else {
            blockCount++;
            dbg_printf("ReadBlock - expanded: %u\n", block_header->size);
            dbg_printf("Blocks: %u\n", blockCount);
        }
    }

    // eof or error ends processing
    queue_close(nffile->processQueue);

    dbg_printf("nfreader done - read %u blocks\n", blockCount);
    dbg_printf("nfreader exit: %p\n", (void *)pthread_self());

    pthread_exit(NULL);

}  // End of nfreader

dataBlock_t *WriteBlock(nffile_t *nffile, dataBlock_t *dataBlock) {
    if (dataBlock == NULL) {
        dataBlock = NewDataBlock();
    } else if (dataBlock->size != 0) {
        // empty blocks need not to be written
        dbg_printf("WriteBlock - push block with size: %u\n", dataBlock->size);
        queue_push(nffile->processQueue, dataBlock);
        dataBlock = NewDataBlock();
    } else {
        // re-init empty block
        InitDataBlock(dataBlock);
    }
    return dataBlock;

}  // End of WriteBlock

void FlushBlock(nffile_t *nffile, dataBlock_t *dataBlock) {
    if (dataBlock != NULL) {
        if (dataBlock->size != 0 && dataBlock->NumRecords != 0) {
            queue_push(nffile->processQueue, dataBlock);
        } else {
            FreeDataBlock(dataBlock);
        }
    }
}  // End of FlushBlock

static int nfwrite(nffile_t *nffile, dataBlock_t *block_header) {
    if (block_header->size == 0) {
        return 1;
    }

    dbg_printf("nfwrite - write: %u\n", block_header->size);

    dataBlock_t *buff = NULL;
    dataBlock_t *wptr = NULL;
    int failed = 0;
    // compress according file compression
    int compression = nffile->file_header->compression;
    int level = nffile->compression_level;
    dbg_printf("nfwrite - compression: %u\n", compression);
    switch (compression) {
        case NOT_COMPRESSED:
            wptr = block_header;
            break;
        case LZO_COMPRESSED:
            buff = NewDataBlock();
            if (Compress_Block_LZO(block_header, buff, nffile->buff_size) < 0) failed = 1;
            wptr = buff;
            break;
        case LZ4_COMPRESSED:
            buff = NewDataBlock();
            if (Compress_Block_LZ4(block_header, buff, nffile->buff_size, level) < 0) failed = 1;
            wptr = buff;
            break;
        case BZ2_COMPRESSED:
            buff = NewDataBlock();
            if (Compress_Block_BZ2(block_header, buff, nffile->buff_size) < 0) failed = 1;
            wptr = buff;
            break;
        case ZSTD_COMPRESSED:
            buff = NewDataBlock();
            if (Compress_Block_ZSTD(block_header, buff, nffile->buff_size, level) < 0) failed = 1;
            wptr = buff;
            break;
        default:
            LogError("Unknown compression type: %u - use no compression", compression);
            wptr = block_header;
            break;
    }

    if (failed) {  // error
        FreeDataBlock(buff);
        return 0;
    }

    dbg_printf("WriteBlock - type: %u, size: %u, compressed: %u, numRecords: %u, flags: %u\n", wptr->type, block_header->size, compression,
               wptr->NumRecords, wptr->flags);

    pthread_mutex_lock(&nffile->wlock);
    ssize_t ret = write(nffile->fd, (void *)wptr, sizeof(dataBlock_t) + wptr->size);
    FreeDataBlock(buff);
    if (ret < 0) {
        pthread_mutex_unlock(&nffile->wlock);
        LogError("write() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }

    nffile->file_header->NumBlocks++;
    pthread_mutex_unlock(&nffile->wlock);
    return 1;

}  // End of nfwrite

static void *nfwriter(void *arg) {
    nffile_t *nffile = (nffile_t *)arg;

    dbg_printf("nfwriter %p enter\n", (void *)pthread_self());
    /* disable signal handling */
    sigset_t set = {0};
    sigfillset(&set);
    pthread_sigmask(SIG_SETMASK, &set, NULL);

    dataBlock_t *block_header;
    while (1) {
        block_header = queue_pop(nffile->processQueue);
        if (block_header == QUEUE_CLOSED) break;

        int ok = 1;
        if (block_header->size) {
            // block with data
            dbg_printf("nfwriter %p write\n", (void *)pthread_self());
            ok = nfwrite(nffile, block_header);
        }
        FreeDataBlock(block_header);

        if (!ok) break;
    }

    dbg_printf("nfwriter %p exit\n", (void *)pthread_self());
    pthread_exit(NULL);

    /* UNREACHED */

}  // End of nfwriter

static void joinWorkers(nffile_t *nffile) {
    for (int i = 0; i < (int)nffile->numWorkers; i++) {
        if (nffile->worker[i]) {
            dbg_printf("Join worker %d:%p for %s\n", i, (void *)nffile->worker[i], nffile->fileName);
            int err = pthread_join(nffile->worker[i], NULL);
            if (err && err != ESRCH) {
                LogError("pthread_join() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            }
            nffile->worker[i] = 0;
        }
    }

}  // End of joinWorkers

static void TerminateWorkers(nffile_t *nffile) {
    // closing the queue signals the workers to terminate
    queue_close(nffile->processQueue);
    joinWorkers(nffile);
}  // End of TerminateWorkers

void SetIdent(nffile_t *nffile, char *Ident) {
    if (Ident && strlen(Ident) > 0) {
        if (nffile->ident) free(nffile->ident);
        nffile->ident = strdup(Ident);
    }

}  // End of SetIdent

int CheckIdent(const char *s) {
    int len = 0;
    for (; *s; s++, len++) {
        if (len >= IDENTLEN) return 0;
        if (*s <= 32 || *s > 126) return 0;
    }
    return 1;
}  // End of CheckIdent

int ChangeIdent(char *filename, char *Ident) {
    nffile_t *nffile = OpenFileStatic(filename, 0);
    if (!nffile) {
        return 0;
    }

    // file is valid - re-open the file mode RDWR
    close(nffile->fd);
    nffile->fd = open(filename, O_RDWR, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (nffile->fd < 0) {
        LogError("Failed to open file %s: '%s'", filename, strerror(errno));
        DisposeFile(nffile);
        return 0;
    }

    printf("%s ident: %s -> %s\n", filename, nffile->ident ? nffile->ident : "<null>", Ident);
    SetIdent(nffile, Ident);

    // seek to end of data
    if (nffile->file_header->offAppendix) {
        // seek to  end of data blocks
        if (lseek(nffile->fd, nffile->file_header->offAppendix, SEEK_SET) < 0) {
            LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            close(nffile->fd);
            DisposeFile(nffile);
            return 0;
        }
        // remove old appendix block
        nffile->file_header->NumBlocks--;
    } else {
        // if no appendix
        if (lseek(nffile->fd, 0, SEEK_END) < 0) {
            LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            close(nffile->fd);
            DisposeFile(nffile);
            return 0;
        }
    }

    if (!WriteAppendix(nffile)) {
        LogError("Failed to write appendix");
    }

    if (close(nffile->fd) < 0) {
        LogError("close() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }
    nffile->fd = 0;

    DisposeFile(nffile);

    return 1;

}  // End of ChangeIdent

// set unique tmp file name for nfcapd.current.XXXXXX"
char *SetUniqueTmpName(char *fname) {
    dbg_printf("SetUniqueTmpName() for: %s\n", fname);
    size_t len = strlen(fname);
    if (len < 7) return fname;

    char *c = fname + len - 7;
    if (*c != '.') return fname;
    c++;

    uint32_t randValue = arc4random() & 0xFFFFFF;
    for (int i = 0; i < 6; i++) {
        uint8_t v = randValue & 0xF;
        randValue = randValue >> 4;
        if (v < 10)
            *c++ = v + '0';
        else
            *c++ = v + 'A' - 10;
    }

    dbg_printf("SetUniqueTmpName() %s\n", fname);

    return fname;

}  // End of SetUniqueTmpName

void ModifyCompressFile(unsigned compress) {
    while (1) {
        nffile_t *nffile_r = GetNextFile();

        // last file
        if (nffile_r == NULL) break;

        if (nffile_r->file_header->compression == COMPRESSION_TYPE(compress)) {
            printf("File %s is already same compression method\n", nffile_r->fileName);
            continue;
        }

        // tmp filename for new output file
        char outfile[MAXPATHLEN];
        snprintf(outfile, MAXPATHLEN, "%s-tmp", nffile_r->fileName);
        outfile[MAXPATHLEN - 1] = '\0';

        // allocate output file
        nffile_t *nffile_w = OpenNewFile(outfile, FILE_CREATOR(nffile_r), compress, NOT_ENCRYPTED);
        if (!nffile_w) {
            DisposeFile(nffile_r);
            break;
        }

        SetIdent(nffile_w, nffile_r->ident);

        // swap stat records :)
        stat_record_t *_s = nffile_r->stat_record;
        nffile_r->stat_record = nffile_w->stat_record;
        nffile_w->stat_record = _s;

        // push blocks to new file
        while (1) {
            dataBlock_t *block_header = queue_pop(nffile_r->processQueue);
            if (block_header == QUEUE_CLOSED)  // EOF
                break;
            queue_push(nffile_w->processQueue, block_header);
        }

        printf("File %s compression changed\n", nffile_r->fileName);
        if (!FlushFile(nffile_w)) {
            CloseFile(nffile_w);
            unlink(outfile);
        } else {
            CloseFile(nffile_r);
            CloseFile(nffile_w);
            if (unlink(nffile_r->fileName)) {
                LogError("unlink() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            } else if (rename(outfile, nffile_r->fileName)) {
                LogError("rename() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            }
        }

        DisposeFile(nffile_r);
        DisposeFile(nffile_w);
    }

}  // End of ModifyCompressFile

int QueryFile(char *filename, int verbose) {
    dbg_printf("Query mode verbose: %d\n", verbose);
    if (!Init_nffile(1, NULL)) return 0;

    uint32_t totalRecords, numBlocks, type1, type2, type3, type4;
    type1 = type2 = type3 = type4 = 0;
    totalRecords = numBlocks = 0;

    if (access(filename, R_OK) < 0) {
        LogError("Can't read '%s': %s", filename, strerror(errno));
        return 0;
    }

    int fd = open(filename, O_RDONLY);
    if (fd < 0) {
        LogError("Error open file: %s", strerror(errno));
        return 0;
    }

    struct stat stat_buf;
    if (fstat(fd, &stat_buf)) {
        LogError("stat() error on '%s': %s", filename, strerror(errno));
        return 0;
    }

    // assume fileHeaderV2_t
    fileHeaderV2_t fileHeader;
    ssize_t ret = read(fd, (void *)&fileHeader, sizeof(fileHeaderV2_t));
    if (ret < 1) {
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        close(fd);
        return 0;
    }

    if (fileHeader.magic != MAGIC) {
        LogError("Open file '%s': bad magic: 0x%X", filename, fileHeader.magic);
        close(fd);
        return 0;
    }

    printf("File       : %s\n", filename);
    printf("Size       : %" PRIi64 "\n", (int64_t)stat_buf.st_size);
    if (fileHeader.version == LAYOUT_VERSION_1) {
        if (lseek(fd, 0, SEEK_SET) < 0) {
            LogError("lseek() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            close(fd);
            return 0;
        }
        if (!QueryFileV1(fd, &fileHeader)) {
            close(fd);
            return 0;
        }
    } else {
        if (fileHeader.version != LAYOUT_VERSION_2) {
            LogError("Unknown layout version: %u", fileHeader.version);
            close(fd);
            return 0;
        }

        if (fileHeader.compression > ZSTD_COMPRESSED) {
            LogError("Unknown compression: %u", fileHeader.compression);
            close(fd);
            return 0;
        }

        printf("Version    : %u - %s\n", fileHeader.version,
               fileHeader.compression == LZO_COMPRESSED    ? "lzo compressed"
               : fileHeader.compression == LZ4_COMPRESSED  ? "lz4 compressed"
               : fileHeader.compression == ZSTD_COMPRESSED ? "zstd compressed"
               : fileHeader.compression == BZ2_COMPRESSED  ? "bz2 compressed"
                                                           : "not compressed");

        if (fileHeader.encryption != NOT_ENCRYPTED) {
            LogError("Unknown encryption: %u", fileHeader.encryption);
            close(fd);
            return 0;
        }

        if (fileHeader.creator >= MAX_CREATOR) {
            LogError("Creator ID %u out of range - set creator to unknown.", fileHeader.creator);
            fileHeader.creator = CREATOR_UNKNOWN;
        }

        struct tm tbuff;
        localtime_r(&fileHeader.created, &tbuff);
        char t1[64];
        strftime(t1, 63, "%Y-%m-%d %H:%M:%S", &tbuff);
        printf("Created    : %s\n", t1);
        printf("Created by : %s\n", nf_creator[fileHeader.creator]);
        printf("nfdump     : %x\n", fileHeader.nfdversion);
        printf("encryption : %s\n", fileHeader.encryption ? "yes" : "no");
        printf("Appdx blks : %u\n", fileHeader.appendixBlocks);
        printf("Data blks  : %u\n", fileHeader.NumBlocks);

        if (verbose) {
            printf("Blocksize  : %u\n", fileHeader.BlockSize);
            printf("OffsetApp  : %lld\n", (long long)fileHeader.offAppendix);
        }

        if (fileHeader.offAppendix >= stat_buf.st_size) {
            LogError("Invalid appendix offset: %lld, file size: %lld", (long long)fileHeader.offAppendix, stat_buf.st_size);
            close(fd);
            return 0;
        }
    }

#ifndef HAVE_ZSTD
    if (fileHeader.compression == ZSTD_COMPRESSED) {
        LogError("ZSTD compression not compiled in. Skip checking.");
        close(fd);
        return 0;
    }
#endif
#ifndef HAVE_BZ2
    if (fileHeader.compression == BZ2_COMPRESSED) {
        LogError("BZIP2 compression not compiled in. Skip checking.");
        close(fd);
        return 0;
    }
#endif

    // first check ok - abstract nffile level
    nffile_t *nffile = NewFile(1);
    if (!nffile) {
        close(fd);
        return 0;
    }
    nffile->fd = fd;
    nffile->fileName = strdup(filename);
    memcpy(nffile->file_header, &fileHeader, sizeof(fileHeader));

    // read buffer
    dataBlock_t *readBlock = NewDataBlock();
    // tmp uncompress buffer
    dataBlock_t *buff = NewDataBlock();

    printf("Checking data blocks\n");
    if (verbose == 0) setvbuf(stdout, (char *)NULL, _IONBF, 0);

    for (int i = 0; i < (int)(fileHeader.NumBlocks + fileHeader.appendixBlocks); i++) {
        if (verbose == 0) {
            char spinner[] = {'|', '/', '-', '\\'};
            if (verbose == 0 && ((numBlocks & 0x7) == 0)) printf(" %c\r", spinner[(numBlocks >> 3) & 0x2]);
        }
        off_t fpos = lseek(fd, 0, SEEK_CUR);
        if ((fpos + sizeof(dataBlock_t)) > stat_buf.st_size) {
            LogError("Unexpected read beyond EOF! File corrupted");
            LogError("Expected %u blocks, counted %i", fileHeader.NumBlocks, i);
            break;
        }
        ret = read(fd, readBlock, sizeof(dataBlock_t));
        if (ret < 0) {
            LogError("Error reading block %i: %s", numBlocks, strerror(errno));
            FreeDataBlock(readBlock);
            close(fd);
            return 0;
        }

        // Should never happen, as caught already in first check, but test it anyway ..
        if (ret == 0) {
            LogError("Unexpected eof. Expected %u blocks, counted %i", fileHeader.NumBlocks, i);
            close(fd);
            return 0;
        }
        if (ret < (ssize_t)sizeof(dataBlock_t)) {
            LogError("Short read: Expected %lu bytes, read: %zd", sizeof(dataBlock_t), ret);
            close(fd);
            return 0;
        }
        numBlocks++;

        switch (readBlock->type) {
            case DATA_BLOCK_TYPE_1:
                type1++;
                break;
            case DATA_BLOCK_TYPE_2:
                type2++;
                break;
            case DATA_BLOCK_TYPE_3:
                type3++;
                break;
            case DATA_BLOCK_TYPE_4:
                type4++;
                break;
            default:
                printf("block %i has unknown type %u\n", numBlocks, readBlock->type);
                close(fd);
                return 0;
        }

        if ((readBlock->size) > (BUFFSIZE - sizeof(dataBlock_t))) {
            LogError("Expected to seek beyond EOF! File corrupted");
            close(fd);
            return 0;
        }

        if ((fpos + sizeof(dataBlock_t) + readBlock->size) > stat_buf.st_size) {
            LogError("Expected to seek beyond EOF! File corrupted");
            close(fd);
            return 0;
        }

        if (verbose) {
            printf("Checking block %i, offset: %lld, type: %u, size: %u, flags: 0x%x, records: %u\n", numBlocks, (long long)fpos, readBlock->type,
                   readBlock->size, readBlock->flags, readBlock->NumRecords);
        }
        int compression = nffile->file_header->compression;
        if (TestFlag(readBlock->flags, FLAG_BLOCK_UNCOMPRESSED)) {
            compression = NOT_COMPRESSED;
        }

        void *read_ptr = GetCursor(readBlock);
        ret = read(nffile->fd, read_ptr, readBlock->size);
        if (ret < 0) {
            LogError("Error reading block %i: %s", numBlocks, strerror(errno));
            close(fd);
            return 0;
        }

        if (ret == 0) {
            LogError("Unexpected eof. Expected %u blocks, counted %i", fileHeader.NumBlocks, numBlocks);
            close(fd);
            return 0;
        }
        if (ret != readBlock->size) {
            LogError("Short read: Expected %u bytes, read: %zd", readBlock->size, ret);
            close(fd);
            return 0;
        }

        int failed = 0;
        switch (compression) {
            case NOT_COMPRESSED:
                break;
            case LZO_COMPRESSED: {
                dataBlock_t *b = readBlock;
                readBlock = buff;
                buff = b;
                if (Uncompress_Block_LZO(buff, readBlock, nffile->buff_size) < 0) {
                    LogError("LZO decompress failed");
                    failed = 1;
                }
            } break;
            case LZ4_COMPRESSED: {
                dataBlock_t *b = readBlock;
                readBlock = buff;
                buff = b;
                if (Uncompress_Block_LZ4(buff, readBlock, nffile->buff_size) < 0) {
                    LogError("LZ4 decompress failed");
                    failed = 1;
                }
            } break;
            case BZ2_COMPRESSED: {
                dataBlock_t *b = readBlock;
                readBlock = buff;
                buff = b;
                if (Uncompress_Block_BZ2(buff, readBlock, nffile->buff_size) < 0) {
                    LogError("Bzip2 decompress failed");
                    failed = 1;
                }
            } break;
            case ZSTD_COMPRESSED: {
                dataBlock_t *b = readBlock;
                readBlock = buff;
                buff = b;
                if (Uncompress_Block_ZSTD(buff, readBlock, nffile->buff_size) < 0) {
                    LogError("Zstd decompress failed");
                    failed = 1;
                }
            } break;
            default:
                LogError("Unknown compression ID: %d", compression);
                failed = 1;
        }

        if (failed) continue;

        if (verbose)
            printf("Uncompressed block %i, type: %u, size: %u, flags: 0x%x, records: %u\n", numBlocks, readBlock->type, readBlock->size,
                   readBlock->flags, readBlock->NumRecords);

        read_ptr = GetCursor(readBlock);

        // record counting
        unsigned blockSize = 0;
        unsigned numRecords = 0;
        if (readBlock->type == DATA_BLOCK_TYPE_4) {  // array block
            while (blockSize < readBlock->size) {
                if ((blockSize + sizeof(recordHeader_t)) > readBlock->size) {
                    LogError("Record header exceeds block size: %u", readBlock->size);
                    close(fd);
                    return 0;
                }
                recordHeader_t *recordHeader = (recordHeader_t *)(read_ptr + blockSize);
                numRecords++;

                // sanity check
                if (recordHeader->size < sizeof(recordHeader_t) || (blockSize + recordHeader->size) > readBlock->size) {
                    LogError("Record size %u extends beyond block size: %u", recordHeader->size, readBlock->size);
                    close(fd);
                    return 0;
                }
                if (verbose)
                    printf("Array record %u, type: %u, size: %u - block offset: %u\n", numRecords, recordHeader->type, recordHeader->size, blockSize);
                blockSize += recordHeader->size;
            }
            if (blockSize != readBlock->size) {
                LogError("Error in block: %u, counted array size: %u != header size: %u\n", numBlocks, blockSize, readBlock->size);
                close(fd);
                return 0;
            }
        } else {
            while (blockSize < readBlock->size) {
                recordHeader_t *recordHeader = (recordHeader_t *)read_ptr;
                numRecords++;
                if ((blockSize + recordHeader->size) > readBlock->size) {
                    LogError("Record size %u extends beyond block size: %u", blockSize + recordHeader->size, readBlock->size);
                    close(fd);
                    return 0;
                }

                if (recordHeader->type != SlackRecord && recordHeader->type > MaxRecordID && recordHeader->type < 32767) {
                    LogError("Unknown record type %u", recordHeader->type);
                }

                if (verbose) {
                    printf("Record %i, type: %u, size: %u - block offset: %u", numRecords, recordHeader->type, recordHeader->size, blockSize);
                    if (recordHeader->type == V3Record) {
                        if (VerifyV3Record((recordHeaderV3_t *)recordHeader) == 0) {
                            printf(" ** malformed **");
                        }
                    }
                    if (recordHeader->type == V4Record) {
                        printf(" skip V4 record");
                    }
                    if (recordHeader->type == TYPE_IDENT) {
                        char *ident = (char *)((char *)recordHeader + sizeof(record_header_t));
                        size_t len = strlen(ident);
                        if (len > IDENTLEN) {
                            printf(" ** malformed ident with len: %zu **", len);
                        } else {
                            printf("  Ident: %s", ident);
                        }
                    }
                    if (recordHeader->type == SlackRecord) {
                        printf(" slack record");
                    }

                    printf("\n");
                }
                blockSize += recordHeader->size;

                if (recordHeader->size < sizeof(recordHeader_t)) {
                    LogError("Error in block: %u, record: %u: record size %u below header size", numBlocks, numRecords, recordHeader->size);
                    LogError("Record %i, type: %u, size: %u - block size: %u\n", numRecords, recordHeader->type, recordHeader->size, blockSize);
                    close(fd);
                    return 0;
                }
                read_ptr += recordHeader->size;
            }
        }
        if (numRecords != readBlock->NumRecords) {
            LogError("Block %u num records %u != counted records: %u", i, readBlock->NumRecords, numRecords);
            close(fd);
            return 0;
        }
        totalRecords += numRecords;

        if (blockSize != readBlock->size) {
            LogError("block size %u != sum record size: %u", blockSize, readBlock->size);
            close(fd);
            return 0;
        }

        if (i + 1 == (int)fileHeader.NumBlocks) {
            off_t fsize = lseek(fd, 0, SEEK_CUR);
            if (fileHeader.appendixBlocks && fsize != fileHeader.offAppendix) {
                LogError("Invalid appendix offset - Expected: %ld, found: %ld", fileHeader.offAppendix, fsize);
                close(fd);
                return 0;
            }
            if (fileHeader.appendixBlocks) printf("Checking appendix blocks\n");
        }
    }

    FreeDataBlock(readBlock);
    FreeDataBlock(buff);

    off_t fsize = lseek(fd, 0, SEEK_CUR);
    if (fsize < stat_buf.st_size) {
        LogError("Extra data detected after regular blocks: %ld bytes", stat_buf.st_size - fsize);
    }

    printf("\nTotal\n");
    if (type1) printf("Type 1 blocks : %u\n", type1);
    if (type2) printf("Type 2 blocks : %u\n", type2);
    if (type3) printf("Type 3 blocks : %u\n", type3);
    if (type4) printf("Type 4 blocks : %u\n", type4);
    printf("Records       : %u\n", totalRecords);

    DisposeFile(nffile);

    return 1;

}  // End of QueryFile

static int QueryFileV1(int fd, fileHeaderV2_t *fileHeaderV2) {
    struct stat stat_buf;

    if (fstat(fd, &stat_buf)) {
        LogError("Can't fstat: %s", strerror(errno));
        return 0;
    }

    fileHeaderV1_t fileHeader;
    // set file size to current position ( file header )
    ssize_t ret = read(fd, (void *)&fileHeader, sizeof(fileHeaderV1_t));
    if (ret < 1) {
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }

    // magic and version already checked
    fileHeaderV2->version = fileHeader.version;
    fileHeaderV2->magic = fileHeader.magic;
    fileHeaderV2->encryption = NOT_ENCRYPTED;
    fileHeaderV2->appendixBlocks = 0;
    fileHeaderV2->offAppendix = 0;
    fileHeaderV2->NumBlocks = fileHeader.NumBlocks;

    int anon = TestFlag(fileHeader.flags, FLAG_ANONYMIZED);
    ClearFlag(fileHeader.flags, FLAG_ANONYMIZED);

    if ((TestFlag(fileHeader.flags, FLAG_LZO_COMPRESSED) + TestFlag(fileHeader.flags, FLAG_LZ4_COMPRESSED) +
         TestFlag(fileHeader.flags, FLAG_BZ2_COMPRESSED)) > FLAG_LZ4_COMPRESSED) {
        LogError("Multiple v1 compression flags: 0x%x", fileHeader.flags & COMPRESSION_MASK);
        return 0;
    }
    int compression = NOT_COMPRESSED;
    char *s = "not compressed";
    if (TestFlag(fileHeader.flags, FLAG_LZO_COMPRESSED)) {
        compression = LZO_COMPRESSED;
        s = "lzo compressed";
    }
    if (TestFlag(fileHeader.flags, FLAG_LZ4_COMPRESSED)) {
        compression = LZ4_COMPRESSED;
        s = "lz4 compressed";
    }
    if (TestFlag(fileHeader.flags, FLAG_BZ2_COMPRESSED)) {
        compression = BZ2_COMPRESSED;
        s = "bz2 compressed";
    }
    fileHeaderV2->compression = compression;

    printf("Version    : %u - %s %s\n", fileHeader.version, s, anon ? "anonymized" : "");
    printf("Blocks     : %u\n", fileHeader.NumBlocks);

    stat_recordV1_t stat_recordV1;
    ret = read(fd, (void *)&stat_recordV1, sizeof(stat_recordV1_t));
    if (ret < 0) {
        LogError("read() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return 0;
    }
    if (ret != sizeof(stat_recordV1_t)) {
        LogError("Error reading v1 stat record - short read. Expected: %lu, get %zd", sizeof(stat_recordV1_t), ret);
        return 0;
    }

    return 1;
}  // End of QueryFileV1

// simple interface to get a stat record
int GetStatRecord(char *filename, stat_record_t *stat_record) {
    nffile_t *nffile = OpenFileStatic(filename, 0);
    if (!nffile) {
        return 0;
    }

    memcpy((void *)stat_record, nffile->stat_record, sizeof(stat_record_t));
    DisposeFile(nffile);

    return 1;

}  // End of GetStatRecord

void PrintStat(stat_record_t *s, char *ident) {
    if (s == NULL) return;

    // format info: make compiler happy with conversion to (unsigned long long),
    // which does not change the size of the parameter
    printf("Ident: %s\n", ident);
    printf("Flows: %llu\n", (unsigned long long)s->numflows);
    printf("Flows_tcp: %llu\n", (unsigned long long)s->numflows_tcp);
    printf("Flows_udp: %llu\n", (unsigned long long)s->numflows_udp);
    printf("Flows_icmp: %llu\n", (unsigned long long)s->numflows_icmp);
    printf("Flows_other: %llu\n", (unsigned long long)s->numflows_other);
    printf("Packets: %llu\n", (unsigned long long)s->numpackets);
    printf("Packets_tcp: %llu\n", (unsigned long long)s->numpackets_tcp);
    printf("Packets_udp: %llu\n", (unsigned long long)s->numpackets_udp);
    printf("Packets_icmp: %llu\n", (unsigned long long)s->numpackets_icmp);
    printf("Packets_other: %llu\n", (unsigned long long)s->numpackets_other);
    printf("Bytes: %llu\n", (unsigned long long)s->numbytes);
    printf("Bytes_tcp: %llu\n", (unsigned long long)s->numbytes_tcp);
    printf("Bytes_udp: %llu\n", (unsigned long long)s->numbytes_udp);
    printf("Bytes_icmp: %llu\n", (unsigned long long)s->numbytes_icmp);
    printf("Bytes_other: %llu\n", (unsigned long long)s->numbytes_other);
    printf("First: %llu\n", s->msecFirstSeen / 1000LL);
    printf("Last: %llu\n", s->msecLastSeen / 1000LL);
    printf("msec_first: %llu\n", s->msecFirstSeen % 1000LL);
    printf("msec_last: %llu\n", s->msecLastSeen % 1000LL);
    printf("Sequence failures: %llu\n", (unsigned long long)s->sequence_failure);
}  // End of PrintStat

void SumStatRecords(stat_record_t *s1, stat_record_t *s2) {
    s1->numflows += s2->numflows;
    s1->numbytes += s2->numbytes;
    s1->numpackets += s2->numpackets;
    s1->numflows_tcp += s2->numflows_tcp;
    s1->numflows_udp += s2->numflows_udp;
    s1->numflows_icmp += s2->numflows_icmp;
    s1->numflows_other += s2->numflows_other;
    s1->numbytes_tcp += s2->numbytes_tcp;
    s1->numbytes_udp += s2->numbytes_udp;
    s1->numbytes_icmp += s2->numbytes_icmp;
    s1->numbytes_other += s2->numbytes_other;
    s1->numpackets_tcp += s2->numpackets_tcp;
    s1->numpackets_udp += s2->numpackets_udp;
    s1->numpackets_icmp += s2->numpackets_icmp;
    s1->numpackets_other += s2->numpackets_other;
    s1->sequence_failure += s2->sequence_failure;

    // a stat record without flows has no time window: msecFirstSeen is 0 for an
    // empty collector file, or the unset sentinel of a new file
    if (!StatHasTimeWindow(s2)) return;
    if (!StatHasTimeWindow(s1) || s2->msecFirstSeen < s1->msecFirstSeen) {
        s1->msecFirstSeen = s2->msecFirstSeen;
    }
    if (s2->msecLastSeen > s1->msecLastSeen) {
        s1->msecLastSeen = s2->msecLastSeen;
    }

}  // End of SumStatRecords

void PrintGNUplotSumStat(nffile_t *nffile) {
    char *dateString = strstr(nffile->fileName, "nfcapd.");
    if (dateString) {
        dateString += 7;
        time_t when = ISO2UNIX(dateString);
        struct tm ts;
        localtime_r(&when, &ts);
        char datestr[64];
        strftime(datestr, 63, "%Y-%m-%d %H:%M:%S", &ts);
        printf("%s,%llu,%llu,%llu\n", datestr, (long long unsigned)nffile->stat_record->numflows, (long long unsigned)nffile->stat_record->numpackets,
               (long long unsigned)nffile->stat_record->numbytes);
    } else {
        printf("No datestring\n");
    }
}  // End of PrintGNUplotSumStat