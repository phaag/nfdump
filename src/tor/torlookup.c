/*
 *  Copyright (c) 2024-2026, Peter Haag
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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "config.h"

#ifdef HAVE_FTS_H
#include <fts.h>
#else
#include "nffts_compat.h"
#define fts_children fts_children_compat
#define fts_close fts_close_compat
#define fts_open fts_open_compat
#define fts_read fts_read_compat
#define fts_set fts_set_compat
#endif

#include "conf/nfconf.h"
#include "logging.h"
#include "nffileV3/nffileV3.h"
#include "nfthread.h"
#include "tor/tor.h"
#include "util.h"

#define TAG_EXITNODE "ExitNode"
#define TAG_PUBLISHED "Published"
#define TAG_LASTSTATUS "LastStatus"
#define TAG_EXITADDRESS "ExitAddress"
#define TAG_ROLE "Role"

static void usage(char *name);

static int traverseTree(char *const argv[]);

#if defined __FreeBSD__
static int compare(const FTSENT *const *f1, const FTSENT *const *f2);
#else
static int compare(const FTSENT **f1, const FTSENT **f2);
#endif

static int epoch_days(int y, int m, int d);

static time_t hms_to_time(int h, int m, int s);

static time_t ReadTime(char *timestring);

static int scanLine(char *line, torV4Node_t *torV4Node, torV6Node_t *torV6Node);

static int processFile(char *torFile);

static int traverseTree(char *const argv[]);

static void usage(char *name) {
    printf(
        "usage %s [options] \n"
        "-h\t\tthis text you see right here.\n"
        "-H <nodeDB>\ttor nodeDB in nfdump format to lookup tor info.\n"
        "-d <dir>\tDirectory containing ascii tor info files to be convert into nfdump tor nodeDB.\n"
        "-w <file>\tName of nfdump torDB file.\n",
        name);
}  // End of usage

// parse integer from string, up to eos char
// update string after reading; sets *timeString to NULL on any parse error
// so subsequent chained calls short-circuit instead of dereferencing NULL
static int inline getNumber(char **timeString, char eos) {
    int number = 0;
    char *s = *timeString;
    if (s == NULL) return 0;

    char *eosp = strchr(s, eos);
    if (eosp) *eosp++ = '\0';
    // cap digit count well under INT_MAX/10 to avoid signed overflow (UB) on
    // a malformed/corrupted field with an excessive run of digits
    int digits = 0;
    while (*s != '\0') {
        if (*s >= '0' && *s <= '9' && digits < 9) {
            number = 10 * number + (*s - 0x30);
            digits++;
        } else {
            *timeString = NULL;
            return 0;
        }
        s++;
    }
    *timeString = eosp;
    return number;
}

/*
 * we would need timegm(), but that function is not portable and too slow
 * so we take a local implementation to convert a time string to UNIX epoch
 */
static int epoch_days(int y, int m, int d) {
    const uint32_t year_base = 4800; /* Before min year, multiple of 400. */
    const uint32_t m_adj = m - 3;    /* March-based month. */
    const uint32_t carry = m_adj > (uint32_t)m ? 1 : 0;
    const uint32_t adjust = carry ? 12 : 0;
    const uint32_t y_adj = y + year_base - carry;
    const uint32_t month_days = ((m_adj + adjust) * 62719 + 769) / 2048;
    const uint32_t leap_days = y_adj / 4 - y_adj / 100 + y_adj / 400;
    return y_adj * 365 + leap_days + month_days + (d - 1) - 2472632;
}

static time_t hms_to_time(int h, int m, int s) { return (h * 3600) + (m * 60) + s; }

// expected tie format "%Y-%m-%d %H:%M:%S"
// example: 2010-12-28 07:35:55
static time_t ReadTime(char *timestring) {
    time_t epoch = 0;

    int year = getNumber(&timestring, '-');
    int mon = getNumber(&timestring, '-');
    int mday = getNumber(&timestring, ' ');
    int hour = getNumber(&timestring, ':');
    int min = getNumber(&timestring, ':');
    int sec = getNumber(&timestring, '\n');
    epoch = 86400 * epoch_days(year, mon, mday);
    epoch += hms_to_time(hour, min, sec);

    return epoch;
}

// Return a pointer to the text following "<tag> " within line, or NULL if
// line is too short to safely skip past the tag + its separator byte.
// A bare strncmp() match only guarantees the tag's own bytes are present -
// not that anything follows it - so this must be checked before doing
// line + strlen(tag) + 1 pointer arithmetic on a getline() buffer.
static char *tagArg(char *line, const char *tag) {
    size_t tagLen = strlen(tag);
    if (strlen(line) <= tagLen) return NULL;
    return line + tagLen + 1;
}

static int scanLine(char *line, torV4Node_t *torV4Node, torV6Node_t *torV6Node) {
    char *tagPos;
    if (strncmp(line, TAG_EXITNODE, strlen(TAG_EXITNODE)) == 0) {
        /* Signal processFile to commit the previous block and reset state */
        return -1;
    } else if (strncmp(line, TAG_PUBLISHED, strlen(TAG_PUBLISHED)) == 0) {
        char *timestring = tagArg(line, TAG_PUBLISHED);
        if (!timestring) return 0;
        time_t lastPublished = ReadTime(timestring);
        torV4Node->lastPublished = lastPublished;
        torV4Node->interval[0].firstSeen = lastPublished;
    } else if (strncmp(line, TAG_LASTSTATUS, strlen(TAG_LASTSTATUS)) == 0) {
        char *timestring = tagArg(line, TAG_LASTSTATUS);
        if (!timestring) return 0;
        time_t lastStatus = ReadTime(timestring);
        if (lastStatus > torV4Node->interval[0].lastSeen) torV4Node->interval[0].lastSeen = lastStatus;
    } else if (strncmp(line, TAG_EXITADDRESS, strlen(TAG_EXITADDRESS)) == 0) {
        char *ipstring = tagArg(line, TAG_EXITADDRESS);
        if (!ipstring) return 0;
        char *timestring = strchr(ipstring, ' ');
        if (!timestring) return 0;
        *timestring++ = '\0';
        // try IPv4
        uint32_t ip4 = 0;
        if (inet_pton(PF_INET, ipstring, &ip4) == 1) {
            torV4Node->ipaddr = htonl(ip4);
            time_t lastSeen = ReadTime(timestring);
            if (lastSeen > torV4Node->interval[0].lastSeen) torV4Node->interval[0].lastSeen = lastSeen;
            return 1;
        }
        // try IPv6
        struct in6_addr ip6;
        if (inet_pton(AF_INET6, ipstring, &ip6) == 1) {
            const uint8_t *b = ip6.s6_addr;
            torV6Node->network[0] = ((uint64_t)b[0] << 56) | ((uint64_t)b[1] << 48) | ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) |
                                    ((uint64_t)b[4] << 24) | ((uint64_t)b[5] << 16) | ((uint64_t)b[6] << 8) | (uint64_t)b[7];
            torV6Node->network[1] = ((uint64_t)b[8] << 56) | ((uint64_t)b[9] << 48) | ((uint64_t)b[10] << 40) | ((uint64_t)b[11] << 32) |
                                    ((uint64_t)b[12] << 24) | ((uint64_t)b[13] << 16) | ((uint64_t)b[14] << 8) | (uint64_t)b[15];
            // copy timing state from the shared torV4Node accumulators
            torV6Node->lastPublished = torV4Node->lastPublished;
            torV6Node->interval[0].firstSeen = torV4Node->interval[0].firstSeen;
            time_t lastSeen = ReadTime(timestring);
            if (lastSeen > torV4Node->interval[0].lastSeen) torV4Node->interval[0].lastSeen = lastSeen;
            torV6Node->interval[0].lastSeen = torV4Node->interval[0].lastSeen;
            return 2;
        }
        LogError("Unparseable IP address: %s", ipstring);
    } else if ((tagPos = strstr(line, TAG_ROLE)) != NULL) {
        /* Parse comma-separated role tokens and set bitmask on both nodes.
         * Known roles: Guard Exit HSDir Auth Fast Stable Middle
         * TAG_ROLE is matched with strstr() (may occur anywhere in the
         * line), unlike the other tags which are matched with strncmp()
         * at offset 0 - so the argument must be computed from the actual
         * match position (tagPos), not from the start of the line. */
        char *roles = tagArg(tagPos, TAG_ROLE);
        if (!roles) return 0;
        uint8_t mask = 0;
        char *tok = strtok(roles, ",\n\r");
        while (tok) {
            while (*tok == ' ') tok++; /* trim leading space */
            if (strcmp(tok, "Guard") == 0)
                mask |= TOR_ROLE_GUARD;
            else if (strcmp(tok, "Exit") == 0)
                mask |= TOR_ROLE_EXIT;
            else if (strcmp(tok, "HSDir") == 0)
                mask |= TOR_ROLE_HSDIR;
            else if (strcmp(tok, "Auth") == 0)
                mask |= TOR_ROLE_AUTH;
            else if (strcmp(tok, "Fast") == 0)
                mask |= TOR_ROLE_FAST;
            else if (strcmp(tok, "Stable") == 0)
                mask |= TOR_ROLE_STABLE;
            else if (strcmp(tok, "Middle") == 0)
                mask |= TOR_ROLE_MIDDLE;
            tok = strtok(NULL, ",\n\r");
        }
        torV4Node->roles = mask;
        torV6Node->roles = mask;
    }
    return 0;
}

static int processFile(char *torFile) {
    FILE *fp;
    char *line = NULL;
    size_t len = 0;
    ssize_t read;

    fp = fopen(torFile, "r");
    if (fp == NULL) return errno;

    torV4Node_t torV4Node = {0};
    torV6Node_t torV6Node = {0};
    while ((read = getline(&line, &len, fp)) != -1) {
        int result = scanLine(line, &torV4Node, &torV6Node);
        if (result == -1) {
            /* New ExitNode block starting — commit any pending node from previous block.
             * If no Role line was seen, default to Exit-only. */
            if (torV4Node.ipaddr) {
                if (!torV4Node.roles) torV4Node.roles = TOR_ROLE_EXIT;
                UpdateTorV4Node(&torV4Node);
            }
            if (torV6Node.network[0] || torV6Node.network[1]) {
                if (!torV6Node.roles) torV6Node.roles = TOR_ROLE_EXIT;
                UpdateTorV6Node(&torV6Node);
            }
            memset(&torV4Node, 0, sizeof(torV4Node));
            memset(&torV6Node, 0, sizeof(torV6Node));
        }
    }
    /* Flush the last block in the file */
    if (torV4Node.ipaddr) {
        if (!torV4Node.roles) torV4Node.roles = TOR_ROLE_EXIT;
        UpdateTorV4Node(&torV4Node);
    }
    if (torV6Node.network[0] || torV6Node.network[1]) {
        if (!torV6Node.roles) torV6Node.roles = TOR_ROLE_EXIT;
        UpdateTorV6Node(&torV6Node);
    }

    fclose(fp);
    if (line) free(line);

    return 0;
}  // End of processFile

#if defined __FreeBSD__
static int compare(const FTSENT *const *f1, const FTSENT *const *f2) { return strcmp((*f1)->fts_name, (*f2)->fts_name); }  // End of compare
#else
static int compare(const FTSENT **f1, const FTSENT **f2) { return strcmp((*f1)->fts_name, (*f2)->fts_name); }  // End of compare
#endif

/*
 * returns ok
 */
static int traverseTree(char *const argv[]) {
    const char spinner[4] = {'|', '/', '-', '\\'};
    FTS *ftsp;
    FTSENT *p, *chp;
    int fts_options = FTS_COMFOLLOW | FTS_LOGICAL | FTS_NOCHDIR;
    int cnt = 0;

    // make stdout unbuffered for progress pointer
    setvbuf(stdout, (char *)NULL, _IONBF, 0);

    if ((ftsp = fts_open(argv, fts_options, compare)) == NULL) {
        LogError("fts_open(): %s:", strerror(errno));
        return 0;
    }
    /* Initialize ftsp with as many argv[] parts as possible. */
    chp = fts_children(ftsp, 0);
    if (chp == NULL) {
        LogError("fts_open(): %s:", "No files found");
        return 0; /* no files to traverse */
    }
    while ((p = fts_read(ftsp)) != NULL) {
        switch (p->fts_info) {
            case FTS_D:
                dbg_printf("d %s\n", p->fts_path);
                break;
            case FTS_F:
                printf("\r%c", spinner[cnt & 0x3]);
                cnt++;
                dbg_printf(" f %s\n", p->fts_path);
                int err = processFile(p->fts_path);
                if (err) return err;
                break;
            default:
                break;
        }
    }
    fts_close(ftsp);
    return 1;
}

// Return a pointer to the trimmed string
static char *string_trim(char *s) {
    while (isspace((unsigned char)*s)) s++;
    if (*s) {
        char *p = s;
        while (*p) p++;
        while (isspace((unsigned char)*(--p)));
        p[1] = '\0';
    }

    return s;
}  // end of string_trim

int main(int argc, char **argv) {
    char *dirName = NULL;
    char *torFileDB = getenv("NFTORDB");
    char *wfile = "torDB.nf";
    int c;
    while ((c = getopt(argc, argv, "hd:H:w:")) != EOF) {
        switch (c) {
            case 'h':
                usage(argv[0]);
                exit(0);
                break;
            case 'd':
                if (!CheckPath(optarg, S_IFDIR)) exit(EXIT_FAILURE);
                dirName = strdup(optarg);
                break;
            case 'w':
                wfile = optarg;
                break;
            case 'H':
                if (!CheckPath(optarg, S_IFREG)) exit(EXIT_FAILURE);
                torFileDB = strdup(optarg);
                break;
            default:
                usage(argv[0]);
                exit(0);
        }
    }

    // Set thread pipeline according the mode: Build torDB or lookup IP
    int buildMode = (dirName != NULL);
    threadPipeline_t pipeline = {
        .role = buildMode ? TC_ROLE_WRITE_ONLY : TC_ROLE_ANALYZE,
        .hasReaders = !buildMode,
        .hasWriters = buildMode,
        .hasWorkers = false,
        .fixedThreads = 1,  // main thread
    };
    threadConfig_t threadConfig = GetThreadConfig(0, UNDEF_COMPRESSED, pipeline);
    if (!Init_nffile(threadConfig, NULL)) exit(EXIT_FAILURE);

    if (dirName && wfile) {
        char *pathList[2] = {dirName, NULL};
        Init_TorLookup();
        if (traverseTree(pathList) == 0 || SaveTorTree(wfile) == 0) {
            exit(EXIT_FAILURE);
        }
        exit(EXIT_SUCCESS);
    }

    if (torFileDB == NULL) {
        if (ConfOpen(NULL, "nfdump", NULL) < 0) exit(EXIT_FAILURE);
        torFileDB = ConfGetString("tordb.path");
    } else {
        ConfOpen(NULL, "nfdump", NULL);
    }

    if (torFileDB == NULL) {
        LogError("Missing nfdump tor DB. -T or NFTORDB env required");
        exit(EXIT_FAILURE);
    }

    if (!LoadTorTree(torFileDB)) {
        LogError("Failed to load nfdump tor DB");
        exit(EXIT_FAILURE);
    }

    if (argc - optind > 0) {
        while (argc - optind > 0) {
            char *arg = argv[optind++];
            uint32_t t4;
            struct in6_addr t6;
            if (inet_pton(AF_INET, arg, &t4) == 1 || inet_pton(AF_INET6, arg, &t6) == 1) {
                LookupIP(arg);
            } else {
                LogError("Not a valid IPv4 or IPv6: %s", arg);
                exit(EXIT_FAILURE);
            }
        }
    } else {
        char *line = NULL;
        size_t linecap = 0;
        ssize_t lineLen;
        // read each line - trimm \n
        while ((lineLen = getline(&line, &linecap, stdin)) > 0) {
            if (lineLen > 1024) {
                LogError("Line length error");
                exit(EXIT_FAILURE);
            }
            char *eol = strchr(line, '\n');
            *eol = '\0';

            // split ' ' separated words and check, if it's an IPv4/v6
            char *sep = " (";
            char *word, *brkt;
            word = strtok_r(line, sep, &brkt);
            while (word) {
                char *w = string_trim(word);
                uint32_t t4;
                struct in6_addr t6;
                if (inet_pton(AF_INET, w, &t4) == 1 || inet_pton(AF_INET6, w, &t6) == 1) LookupIP(w);
                word = strtok_r(NULL, sep, &brkt);
            }
        }
    }

    exit(EXIT_SUCCESS);
}
