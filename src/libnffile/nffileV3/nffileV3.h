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

#ifndef _NFFILEV3_H
#define _NFFILEV3_H 1

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "nfcommon.h"
#include "nfthread.h"
#include "queue.h"

/*
 * The file format v3 of nffile is based on the previous v2 format.
 * In order to gain more flexibility and future proof stability,
 * the v3 format is still a container based format as v2.
 * The goal is to preserve datablocks, compression, heterogeneous
 * block types, while modernizing the metadata, block headers, and
 * options for indexing so that analytics and an optional V4 columnar
 * conversion becomes dramatically faster and simpler.
 *
 * File layout:
 * +-----------+-------------+-------------+-----+------------------+---------+
 * | Header    | DataBlocks  | ...         | ... | Block Directory  | Footer  |
 * +-----------+-------------+-------------+-----+------------------+---------+
 *
 * The header and footer have a pointer to the directory
 *
 * Metadata region (appendix 2.0) - optionall follows after datablocks
 * The metadata region may stores data along the record data such es:
 * - exporter table
 * - statistics
 * - schema versions
 * - optional columnar summaries
 *
 * The block directory lists the number, type and offsets of blocks
 *
 */

typedef struct fileHeaderV3_s {
#define HEADER_MAGIC_V3 0xA50C
    uint16_t magic;
#define LAYOUT_VERSION_3 3
    uint16_t layoutVersion;  // layout version
    uint32_t nfdVersion;     // version of nfdump that wrote this file

    uint64_t created;      // file creation timestamp
    uint16_t creator;      // program created this file
    uint16_t compression;  // default compression for flow blocks

    uint32_t flags;      // flags - future use
    uint32_t blockSize;  // max uncompressed block size

    uint32_t dirSize;       // size of directory
    uint64_t offDirectory;  // offset to block directory
    uint64_t reserved;      // reserved for future use
} fileHeaderV3_t;
_Static_assert((sizeof(fileHeaderV3_t) & 7) == 0, "fileHeaderV3_t for 8 byte aligned");

enum {
    CREATOR_UNKNOWN = 0,
    CREATOR_NFCAPD,
    CREATOR_NFPCAPD,
    CREATOR_SFCAPD,
    CREATOR_NFDUMP,
    CREATOR_NFANON,
    CREATOR_NFPROFILE,
    CREATOR_GEOLOOKUP,
    CREATOR_FT2NFDUMP,
    CREATOR_TORLOOKUP,
    MAX_CREATOR
};

/*
 * Required footer:
 * Redundant entry to block directory.
 * fileMac[32] is all-zero for unencrypted files; holds BLAKE2b-256 MAC for encrypted files.
 */
typedef struct fileFooterV3_s {
    uint32_t magic;  // FOOTER_MAGIC
#define FOOTER_MAGIC_V3 0xA50F
    uint32_t dirSize;       // size of directory
    uint64_t offDirectory;  // offset to block directory
    uint64_t checksum;      // optional checksum xxHash64
                            // checksum covers the directory region from offDirectory to offDirectory + dirSize
    uint8_t fileMac[32];    // BLAKE2b-256 file-structure MAC for encrypted files;
                            // all-zero = no MAC present (unencrypted file)
} fileFooterV3_t;
_Static_assert(sizeof(fileFooterV3_t) == 56, "fileFooterV3_t size");
_Static_assert((sizeof(fileFooterV3_t) & 7) == 0, "fileFooterV3_t for 8 byte aligned");

/*
 * directory entry:
 * for each datablock, a directory entry exists.
 */
typedef struct directoryEntryV3_s {
    uint32_t type;    // type of datablock
    uint32_t size;    // on-disk size of datablock, raw or compressed
    uint64_t offset;  // offset of this datablock
} directoryEntryV3_t;

typedef struct blockDirectoryV3_s {
#define DIRECTORY_MAGIC 0xB10CB10C
    uint32_t magic;       // magic for the directory block
    uint32_t numEntries;  // number of entries

    directoryEntryV3_t entries[];
} blockDirectoryV3_t;

// block array while writing a file
typedef struct blockListV3_s {
    uint32_t count;
    uint32_t capacity;

    directoryEntryV3_t *entries;
} blockListV3_t;

/*
 * Generic block header for each data block, independant of the type
 */
#define BLOCKHEADER                                                        \
    struct {                                                               \
        uint32_t type;        /* Block type */                             \
        uint32_t discSize;    /* on-disc payload size with this header */  \
        uint32_t rawSize;     /* uncompressed payload size with header */  \
        uint16_t compression; /* block-level compression */                \
        uint16_t encryption;  /* block-level encryption */                 \
        uint64_t checksum;    /* XXH3_64bits over on-disk payload bytes;   \
                               * covers [sizeof(dataBlockV3_t), discSize). \
                               * 0 = checksum disabled or not present */   \
    }

#define MESSAGEHEADER                         \
    struct {                                  \
        uint32_t type;   /* message type */   \
        uint32_t length; /* message length */ \
    }

/*
 * possible compression methods
 * UNDEF_COMPRESSED (0) is the default for fresh blocks (memset/calloc).
 * nfwrite() applies the file-level default compression for UNDEF blocks.
 * Any other value overrides the file default on a per-block basis.
 */
#define UNDEF_COMPRESSED 0
#define NOT_COMPRESSED 1
#define LZO_COMPRESSED 2
#define BZ2_COMPRESSED 3
#define LZ4_COMPRESSED 4
#define ZSTD_COMPRESSED 5

#define LEVEL_0 0

/*
 * possible encryption methods
 */
#define NOT_ENCRYPTED 0
#define CHACHA20_POLY1305 1 /* ChaCha20-Poly1305 IETF (RFC 8439), requires libsodium */

/* File-level flag: at least one encrypted data block exists */
#define FILE_FLAG_ENCRYPTED 0x0001u

/* KDF identifiers stored in cryptoHeaderBlock_t */
#define KDF_PBKDF2_SHA256 1 /* PKCS#5 PBKDF2 with HMAC-SHA-256, OpenSSL EVP */

/*
 * Crypto meta-block (BLOCK_TYPE_META, NOT_COMPRESSED, NOT_ENCRYPTED).
 * Written as the first block of every encrypted file.
 * Carries all per-file key-derivation and nonce material.
 * The block header (BLOCKHEADER) precedes this struct on disk.
 *
 * keyCheck: ChaCha20-Poly1305 encryption of 16 zero bytes under the derived
 *           key with nonce = rootNonce.  Lets the reader detect a wrong
 *           passphrase immediately without processing any data blocks.
 */
typedef struct cryptoHeaderBlock_s {
    BLOCKHEADER;  // type=BLOCK_TYPE_META, NOT_COMPRESSED, NOT_ENCRYPTED
#define CRYPTO_HEADER_V1 1
    uint32_t version;        // version of crypto header
    uint16_t algorithm;      // encryption algorithm: CHACHA20_POLY1305
    uint16_t kdfType;        // KDF_PBKDF2_SHA256
    uint32_t kdfIterations;  // PBKDF2 iteration count, e.g. 200000
    uint8_t salt[32];        // random per-file KDF salt
    uint8_t rootNonce[12];   // random per-file base nonce
    uint8_t keyCheck[16];    // AEAD tag of encrypting 16 zero bytes
} cryptoHeaderBlock_t;
_Static_assert((sizeof(cryptoHeaderBlock_t) & 7) == 0, "cryptoHeaderBlock_t 8-byte aligned");
// sizeof(dataBlockV3_t)(24) + version(4) + algorithm(2) + kdfType(2) + kdfIterations(4) + salt(32) + rootNonce(12) + keyCheck(16) = 96
_Static_assert(sizeof(cryptoHeaderBlock_t) == 96, "cryptoHeaderBlock_t size check");

/*
 * Generic data block
 */
typedef struct dataBlockV3_s {
    BLOCKHEADER;
} dataBlockV3_t;
_Static_assert((sizeof(dataBlockV3_t) & 7) == 0, "dataBlockV3_t for 8 byte aligned");

enum {
    BLOCK_TYPE_NULL = 0,  // unused - undefined
    BLOCK_TYPE_FLOW,      // V4 flow records (heterogeneous sizes)
    BLOCK_TYPE_ARRAY,     // homogeneous fixed-size elements
    BLOCK_TYPE_STATS,     // stat_record_t
    BLOCK_TYPE_IDENT,     // source identifier
    BLOCK_TYPE_META,      // metadata (schema, exporter table, etc.)
    BLOCK_TYPE_MSG,       // message block
    BLOCK_TYPE_EXP,       // exporter meta data
    BLOCK_TYPE_INDEX,     // reserved: block index (per-block time window, bloom filters)
    BLOCK_MAX_TYPES       // max + 1 block types
};

/*
 * BLOCK_TYPE_INDEX is reserved for a future block index, which summarises
 * the flow blocks of a file, so readers may skip blocks without decoding them.
 * It is advisory: readers treat it as a metadata block and do not pass it
 * to consumers. Tools which rewrite blocks drop it, as its block offsets
 * no longer match the rewritten file.
 */

/*
 * generic data record.
 * Store NumRecords of v4 flow records. Each may have a different length
 * The max size of dataBlockV3_t uncompressed is blockSize of fileHeaderV3_t
 */
typedef struct flowBlockV3_s {
    BLOCKHEADER;

    uint32_t numRecords;       // number of flow records in this block
    uint32_t align;            // 8 byte alignment
    uint64_t extensionBitmap;  // or'ed bitmask of extID values present in this block
    uint64_t msecFirst;        // earliest first seen record timestamp
    uint64_t msecLast;         // latest last seen record timestamp
} flowBlockV3_t;
_Static_assert((sizeof(flowBlockV3_t) & 7) == 0, "flowBlockV3_t for 8 byte aligned");

enum {
    META_TYPE_NULL = 0,        // unused - undefined
    META_TYPE_BLOOM_SRC_IPV4,  // bloom filter src IPv4
    META_TYPE_BLOOM_DST_IPV4,  // bloom filter dst IPv4
    META_TYPE_BLOOM_SRC_IPV6,  // bloom filter src IPv6
    META_TYPE_BLOOM_DST_IPV6,  // bloom filter dst IPv6
    META_MAX_TYPES             // max + 1 block types
};

/*
 * meta record header definition
 * right after the flow block header, one or more meta records can follow
 * containing block meta and index information such as bloom filters per block etc.
 */
typedef struct metaRecordHeader_s {
    uint16_t type;      // meta header ID
    uint16_t size;      // size of meta block
    uint16_t metaType;  // type of meta header
    uint16_t align;
} metaRecordHeader_t;

/*
 * array block header
 * Stores numElements, each of elementSize.
 * Example - type: nbar, ifname, vrf name, geo db, tor db records etc.
 */
typedef struct arrayBlock_s {
    BLOCKHEADER;

    uint32_t numElements;  // number of elements in array block
    uint16_t elementSize;  // size of each element
    uint16_t elementType;  // type of element
} arrayBlockV3_t;
_Static_assert((sizeof(arrayBlockV3_t) & 7) == 0, "arrayBlockV3_t for 8 byte aligned");

/*
 * message block to transport messages
 */
typedef struct msgBlock_s {
    BLOCKHEADER;

    uint32_t numMessages;  // number of elements in array block
    uint32_t align;        // 8-bytes alignment
} msgBlockV3_t;
_Static_assert((sizeof(msgBlockV3_t) & 7) == 0, "msgBlockV3_t for 8 byte aligned");

/*
 * message block to transport messages
 */
typedef struct expBlock_s {
    BLOCKHEADER;

    uint32_t numExporter;  // number of elements in array block
    uint32_t align;        // 8-bytes alignment
} expBlockV3_t;
_Static_assert((sizeof(expBlockV3_t) & 7) == 0, "expBlockV3_t for 8 byte aligned");

/*
 * Per-file runtime crypto state.
 * Allocated by InitNewFileV3 (write path) or mmapFileV3 (read path).
 * NULL inside nffileV3_t means the file is not encrypted.
 * Contains no libsodium types — plain uint8_t arrays only.
 */
typedef struct nffile_crypto_s {
    uint32_t algorithm;    /* CHACHA20_POLY1305 etc. (mirrors crypto_algo_t) */
    uint8_t encKey[32];    /* derived 256-bit session key                    */
    uint8_t rootNonce[12]; /* per-file base nonce                            */
} nffile_crypto_t;

/* Decode one block from a mapped V3 file. The returned block is heap allocated
 * and must be released with FreeDataBlock(). The helper is shared by normal
 * readers and the file checker so both enforce identical wire-format rules. */
dataBlockV3_t *DecodeBlockV3(const uint8_t *map, size_t mapSize, uint32_t blockSize, const directoryEntryV3_t *entry, const nffile_crypto_t *crypto);

// file handle for v3 type file
typedef struct nffileV3_s {
    const uint8_t *map;  // mmap base pointer
    size_t mapSize;      // file size = mapping length
    int fd;              // fd open while mapped
    char *fileName;      // filename

    // Read file : pointers into the mapped region (read-only)
    // Write file: pointers to allocated memory or NULL
    fileHeaderV3_t *fileHeader;          // file header
    blockDirectoryV3_t *blockDirectory;  // block directory
    fileFooterV3_t *fileFooter;          // footer

    blockListV3_t blockList;  // to write a file, keep blockupdates

    // metadata copied out of the mapping
    stat_record_t *stat_record;
    char *ident;

    uint32_t numWorkers;         // number of workers for this handle
    uint32_t compression;        // default type of compression
    uint32_t compressionLevel;   // default compression level, if available.
    uint32_t xxHash;             // non-zero: calculate per-block and directory xxHash checksum
    atomic_bool abortRequested;  // cancellation requested: finish current block, then stop workers
    nffile_crypto_t *crypto;     // per-file crypto state; NULL = not encrypted
    _Atomic off_t blockOffset;   // atomic block I/O offset (read: mmap scan pos, write: pwrite pos)
    queue_t *processQueue;       // blocks ready to be processed. Connects consumer/producer threads
    pthread_mutex_t rlock;       // publish decoded blocks in directory order
    pthread_cond_t rcond;
    uint32_t nextReadIndex;
    _Atomic uint32_t readErrors;  // data blocks which could not be read and were skipped
    void *convertCtx;             // legacy V2 file: conversion context until the conversion thread starts
    pthread_mutex_t wlock;       // writer lock
    pthread_t worker[];          // nfread/nfwrite worker thread;
} nffileV3_t;

#define DefaultQueueSize 8

#define ONE_MB 1048576
#define BLOCK_SIZE_V3 4 * ONE_MB  // 1MB total allocation

#define DIR_INIT_CAPACITY 256

#ifdef __CPPCHECK__
// cppcheck 2.13 cannot parse _Generic and skips every file using these macros
#define InitDataBlock(ptr, size) ((ptr) = NewGenericDataBlock(size, BLOCK_TYPE_NULL, sizeof(*(ptr))))
#define ResetCursor(ptr) ((void *)((uint8_t *)(ptr) + sizeof(*(ptr))))
#else
#define InitDataBlock(ptr, size)                                                                \
    ((ptr) = _Generic((ptr),                                                                    \
         dataBlockV3_t *: NewGenericDataBlock(size, BLOCK_TYPE_NULL, sizeof(dataBlockV3_t)),    \
         flowBlockV3_t *: NewGenericDataBlock(size, BLOCK_TYPE_FLOW, sizeof(flowBlockV3_t)),    \
         arrayBlockV3_t *: NewGenericDataBlock(size, BLOCK_TYPE_ARRAY, sizeof(arrayBlockV3_t)), \
         msgBlockV3_t *: NewGenericDataBlock(size, BLOCK_TYPE_MSG, sizeof(msgBlockV3_t)),       \
         expBlockV3_t *: NewGenericDataBlock(size, BLOCK_TYPE_EXP, sizeof(expBlockV3_t))))

#define ResetCursor(ptr)                                                       \
    _Generic((ptr),                                                            \
        dataBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(dataBlockV3_t)),   \
        flowBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(flowBlockV3_t)),   \
        arrayBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(arrayBlockV3_t)), \
        msgBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(msgBlockV3_t)),     \
        expBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(expBlockV3_t)),     \
        const expBlockV3_t *: (void *)((uint8_t *)(ptr) + sizeof(expBlockV3_t)))
#endif

#define GetCursor(block) ((uint8_t *)(block) + ((dataBlockV3_t *)(block))->rawSize)

#define IsAvailable(block, blockSize, requested) (((block)->rawSize + (requested)) <= (blockSize))

int Init_nffile(threadConfig_t tc, queue_t *fileList);

nffileV3_t *GetNextFile(void);

/*
 * Optional file-level pre-filter for GetNextFile().
 * The filter is called after a file's metadata (stat record, ident) is loaded
 * and before its reader threads are started. Return 0 to skip the file
 * entirely - none of its data blocks are read. Return non-zero to process it.
 * Pass NULL to remove the filter. GetNextFileMetadata() is not filtered.
 */
typedef int (*fileFilter_t)(const nffileV3_t *nffile, void *arg);

void SetFileFilter(fileFilter_t filter, void *arg);

// Number of files skipped by the file filter so far
uint32_t GetSkippedFiles(void);

/*
 * Read error accounting. A data block which cannot be read or decoded is
 * skipped and counted, the remaining blocks of the file are still delivered.
 * GetReadErrors() returns the number of such blocks of one file. Check it
 * after ReadBlockV3() returned NULL - all readers have finished by then.
 * GetTotalReadErrors() returns the sum over all files since Init_nffile().
 * A tool must not replace an original file, if blocks could not be read.
 */
void ReportReadError(nffileV3_t *nffile);

uint32_t GetReadErrors(const nffileV3_t *nffile);

uint32_t GetTotalReadErrors(void);

// Open the next input file and load only its mapped metadata. No V3 reader
// threads are started; intended for statistics-only operations.
nffileV3_t *GetNextFileMetadata(void);

// Returns 1 if the most recent GetNextFile() call returned NULL because
// OpenFileV3() failed on a real file (bad passphrase, corrupt file,
// permission error, ...), 0 if it returned NULL because the queue was
// simply exhausted (normal end of input) or on the next successful open.
int GetNextFileFailed(void);

int ReportBlocks(void);

nffileV3_t *NewFile(uint32_t num_workers, uint32_t queueSize);

void *NewGenericDataBlock(uint32_t blockSize, uint32_t blockType, uint32_t headerSize);

dataBlockV3_t *NewDataBlock(uint32_t blockSize);

flowBlockV3_t *NewFlowBlock(uint32_t blockSize);

// Release a block from NewGenericDataBlock(), NewDataBlock() or NewFlowBlock() - never
// pass other memory. Blocks of BLOCK_SIZE_V3 are kept in a small pool for reuse.
void FreeDataBlock(void *dataBlock);

int AddBlock(blockListV3_t *blockList, uint32_t type, uint64_t offset, uint32_t diskSize);

int PreallocateDirectory(blockListV3_t *blockList, uint32_t expectedBlocks);

void joinWorkers(nffileV3_t *nffile);

// Request cancellation of the workers for this handle. Any worker blocked on
// the queue is woken; readers finish at most their current decode block before
// releasing it. The caller remains responsible for CloseFileV3().
void AbortWorkers(nffileV3_t *nffile);

void TerminateWorkers(nffileV3_t *nffile);

void SetIdent(nffileV3_t *nffile, char *Ident);

// A stat record has a time window only if it saw flows: an empty collector file
// stores msecFirstSeen 0, a new file the unset sentinel 0x7fffffffffffffff.
static inline int StatHasTimeWindow(const stat_record_t *stat) {
    return stat->msecFirstSeen != 0 && stat->msecFirstSeen != 0x7fffffffffffffffLL && stat->msecLastSeen != 0;
}

void SumStatRecords(stat_record_t *s1, stat_record_t *s2);

void CloseFileV3(nffileV3_t *nffile);

void DeleteFileV3(nffileV3_t *nffile);

int RenameAppendV3(const char *oldName, const char *newName);

void ModifyCompressFile(uint32_t compressType, uint32_t compressLevel);

// nfread.c
nffileV3_t *mmapFileV3(const char *filename);

// Like mmapFileV3(), but a legacy V2 file does not start its conversion
// thread yet: only the metadata (stat record, ident) is loaded. The thread
// starts with StartReadersV3(). Used to check a file before reading it.
nffileV3_t *mmapFileMetadataV3(const char *filename);

nffileV3_t *OpenFileV3(const char *filename);

nffileV3_t *StartReadersV3(nffileV3_t *nffile);

void *ReadBlockV3(nffileV3_t *nffile);

const expBlockV3_t *getNextExporter(nffileV3_t *nffile, uint32_t *nextOffset);

// nfcrypto.c — see nfcrypto.h for full API (always compiled, stubs when no libsodium)
#include "nfcrypto.h"

// nfwrite.c
nffileV3_t *OpenNewFileV3(const char *filename, uint32_t creator, uint16_t compression, uint16_t compressionLevel, const crypto_ctx_t *crypto_ctx);

nffileV3_t *OpenNewFileTmpV3(const char *tmplate, uint32_t creator, uint16_t compression, uint16_t compressionLevel, const crypto_ctx_t *crypto_ctx);

void PushBlockV3(queue_t *queue, void *blockHeader);

void FlushBlockV3(nffileV3_t *nffile, void *blockHeader);

int FlushFileV3(nffileV3_t *nffile);

int ChangeIdent(const char *filename, const char *ident);

// nfcheck.c
int VerifyFileV3(const char *filename, int verbose);

// Verify only the stored xxHash checksums of a cleanly closed V3 file.
// Returns failure when checksums are absent, incomplete, or do not match.
int VerifyHashesV3(const char *filename);

int ReWriteV3(const char *filename);

#endif
