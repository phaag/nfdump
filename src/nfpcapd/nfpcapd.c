/*
 *  Copyright (c) 2013-2026, Peter Haag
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
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <libgen.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <pcap.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "backend/filter_stage.h"
#include "backend/nffile_backend.h"
#include "backend/remote_backend.h"
#include "bookkeeper.h"
#include "compress/nfcompress.h"
#include "conf/nfconf.h"
#include "nfthread.h"

#ifdef HAVE_LIBSODIUM
#include <sodium.h>
#endif
#include "config.h"
#include "filter/filter.h"
#include "flist.h"
#include "flowdump.h"
#include "flowhash.h"
#include "id.h"
#include "ip_frag.h"
#include "logging.h"
#include "metric.h"
#include "network/nfd_udp_crypto.h"
#include "network/nfnet.h"
#include "network/repeater.h"
#include "nfcommon.h"
#include "nffileV3/nffileV3.h"
#include "pcapdump.h"
#include "pcaproc.h"
#include "process/daemon.h"
#include "process/pidfile.h"
#include "util.h"
#include "version.h"

#ifdef HAVE_ZLIB
#include "pcap_gzip.h"
#endif

#define TIME_WINDOW 300
#define PROMISC 1
#define TIMEOUT 500
#define FILTER "ip"
#define NFPCAPD_UDP_BLOCK_FLUSH 1200u
/* Margin above NFPCAPD_UDP_BLOCK_FLUSH for one more max-size record before the
 * threshold check fires (payload capture up to MAX_FLOW_PAYLOAD=4096 bytes,
 * plus record header/extension-directory overhead). */
#define NFPCAPD_UDP_BLOCK_HEADROOM 8192u

// global static var: used by interrupt routine
static _Atomic uint32_t done = 0;

static option_t nfpcapdConfig[] = {
    {.type = CONF_BOOL, .key = "opt.fat", .valBool = false},
    {.type = CONF_BOOL, .key = "opt.payload", .valBool = false},
    {.type = CONF_BOOL, .key = "xxhash", .valBool = false},
    {.type = CONF_UINT64, .key = "flowcache.expireinterval", .valUint64 = 5},
    {.type = CONF_UINT64, .key = "flowcache.max_nodes", .valUint64 = 262144},
    {.type = CONF_UINT64, .key = "flowcache.max_payload_bytes", .valUint64 = 64ULL * 1024ULL * 1024ULL},
    {.type = CONF_UINT64, .key = "flowcache.max_output_nodes", .valUint64 = 65536},
    {.type = CONF_UINT64, .key = "buffSize", .valUint64 = 0},  // 0 = platform default, see MINBUFFSIZE below
    {.key = NULL},
};

/*
 * Function prototypes
 */
static void usage(char *name);

static void WaitDone(void);

/*
 * Functions
 */

static void usage(char *name) {
    printf(
        "usage %s [options] [\"pcap filter\"]\n"
        "-h\t\tthis text you see right here\n"
        "-u userid\tChange user to username\n"
        "-g groupid\tChange group to groupname\n"
        "-i interface\tread packets from interface\n"
        "-r pcapfile\tread packets from file\n"
        "-B num\tset the initial node cache size. (default 8192 nodes)\n"
        "-d\t\tDe-duplicate packets with window size 8.\n"
        "-s snaplen\tset the snapshot length - default 1522\n"
        "-e active,inactive\tset the active,inactive flow expire time (s) - default 300,60\n"
        "-o options \tAdd flow options, separated with ','. Available: 'fat', 'payload'\n"
        "-w flowdir \tset the flow output directory. (no default) \n"
        "-F filter\tApply a post-decode record filter before storing/forwarding flows.\n"
        "\t\tPlain field/IP/port/time filters only - geo, tor, tz, payload,\n"
        "\t\tDNS, SSL, JA3/JA4 and regex are rejected at compile time.\n"
        "-C <file>\tRead optional config file.\n"
        "-x <key>=<value>\tOverride a config parameter at runtime (repeatable).\n"
        "-H host[/port]\tSend flows to host or IP address/port. Default port 9995.\n"
        "-m socket\t\tEnable metric exporter on socket.\n"
        "-p pcapdir \tset the pcapdir directory. (optional) \n"
        "-S subdir\tSub directory format. see nfcapd(1) for format\n"
        "-I Ident\tset the ident string for stat file. (default 'none')\n"
        "-P pidfile\tset the PID file\n"
        "-t time frame\tset the time window to rotate pcap/nfcapd file\n"
        "-W <num>\tSet core limit to <num> CPU cores (0 = all online cores)\n"
        "-v level\tSet verbose level.\n"
        "-z=lzo\t\tLZO compress flows in output file.\n"
        "-z=bz2\t\tBZIP2 compress flows in output file.\n"
        "-z=lz4[:level]\tLZ4 compress flows in output file.\n"
        "-z=zstd[:level]\tZSTD compress flows in output file.\n"
        "-D\t\tdetach from terminal (daemonize)\n"
        "-V\t\tPrint version and exit.\n"
#ifdef HAVE_LIBSODIUM
        "-K[=passphrase|@keyfile]\tEncrypt output files (backend). Passphrase from argument, key file, or interactive prompt.\n"
        "-k[=passphrase|@keyfile]\tAuthenticate/encrypt UDP transport to -H host. Passphrase from argument, key file, or interactive prompt.\n"
#endif
        ,
        name);
}  // End of usage

// loop for main thread - wait for signals
static void WaitDone(void) {
    sigset_t signal_set;
#ifdef DEVEL
    pthread_t tid = pthread_self();
    printf("[%lu] WaitDone() waiting\n", (long unsigned)tid);
#endif

    sigemptyset(&signal_set);
    sigaddset(&signal_set, SIGINT);
    sigaddset(&signal_set, SIGHUP);
    sigaddset(&signal_set, SIGTERM);
    sigaddset(&signal_set, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &signal_set, NULL);

    atomic_store_explicit(&done, 0, memory_order_relaxed);
    while (!atomic_load_explicit(&done, memory_order_relaxed)) {
        int sig;
        sigwait(&signal_set, &sig);
        dbg_printf("[%lu] WaitDone() signal %i\n", (long unsigned)tid, sig);
        switch (sig) {
            case SIGHUP:
                break;
            case SIGINT:
            case SIGTERM:
                atomic_store_explicit(&done, 1, memory_order_relaxed);
                break;
            case SIGUSR1:
                // child signals end of job
                atomic_store_explicit(&done, 2, memory_order_relaxed);
                break;
                // default:
                // empty
        }
    }

    dbg_printf("WaitDone() exit with done: %u\n", atomic_load_explicit(&done, memory_order_relaxed));

}  // End of WaitDone

int main(int argc, char *argv[]) {
    sigset_t signal_set;
    unsigned snaplen, bufflen, do_daemonize, doDedup;
    unsigned subdir_index, expire, cache_size;
    unsigned activeTimeout, inactiveTimeout, metricInterval;
    int verbose, limitCores;
    repeater_t *sendHost;
    time_t t_win;
    char *device, *pcapfile, *filter, *datadir, *pcap_datadir, *pidfile, *configFile, *options;
    char *Ident, *userid, *groupid, *metricsocket;
    char *time_extension;
    char *nfFilterString = NULL;  // -F: post-decode record filter (distinct from -r's pcap filter)

    uint32_t compressType = UNDEF_COMPRESSED;
    uint32_t compressLevel = LEVEL_0;
    int compressionOption = 0;
    crypto_ctx_t *crypto_ctx = NULL;    // -K: backend (file) encryption
    crypto_ctx_t *transfer_ctx = NULL;  // -k: UDP transport encryption
    uint8_t *udpSessionKey = NULL;
    snaplen = 1522U;
    bufflen = 0;
    do_daemonize = 0;
    doDedup = 0;
    device = NULL;
    pcapfile = NULL;
    filter = FILTER;
    pidfile = NULL;
    t_win = TIME_WINDOW;
    datadir = NULL;
    pcap_datadir = NULL;
    options = NULL;
    sendHost = NULL;
    metricsocket = NULL;
    metricInterval = 60;
    userid = groupid = NULL;
    configFile = NULL;
    Ident = "none";
    time_extension = "%Y%m%d%H%M";
    subdir_index = 0;
    verbose = -1;
    expire = 0;
    cache_size = 0;
    activeTimeout = 0;
    inactiveTimeout = 0;
    limitCores = 0;

    int c = 0;
    while ((c = getopt(argc, argv, "b:B:C:dDe:F:g:hH:I:i:K::k::m:o:p:P:r:s:S:t:u:v:Vw:W:x:z::")) != EOF) {
        switch (c) {
            case 'h':
                usage(argv[0]);
                exit(EXIT_SUCCESS);
                break;
            case 'u':
                userid = optarg;
                break;
            case 'g':
                groupid = optarg;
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
            case 'x':
                CheckArgLen(optarg, 256);
                if (!ConfSetOverride(optarg)) exit(EXIT_FAILURE);
                break;
            case 'd':
                doDedup = 1;
                break;
            case 'D':
                do_daemonize = 1;
                break;
            case 'B': {
                int i;
                if (!ParseInt(optarg, "-B", 1, INT32_MAX, &i)) exit(EXIT_FAILURE);
                cache_size = (unsigned)i;
            } break;
            case 'I':
                if (strlen(optarg) < 128) {
                    Ident = strdup(optarg);
                } else {
                    LogError("ERROR: Ident length > 128");
                    exit(EXIT_FAILURE);
                }
                break;
            case 'm':
                if (strlen(optarg) > MAXPATHLEN) {
                    LogError("ERROR: Path too long!");
                    exit(EXIT_FAILURE);
                }
                metricsocket = strdup(optarg);
                break;
            case 'H': {
                if (sendHost) {
                    LogError("ERROR: Host to send flows already defined.");
                    exit(EXIT_FAILURE);
                }
                CheckArgLen(optarg, 255);
                sendHost = calloc(1, sizeof(repeater_t));
                if (!sendHost) {
                    LogError("Unable to allocate flow send target");
                    exit(EXIT_FAILURE);
                }
                char *port;
                char *sep = strchr(optarg, '/');
                if (sep) {
                    *sep = '\0';
                    port = sep + 1;
                } else {
                    port = "9995";
                }
                sendHost->hostname = strdup(optarg);
                sendHost->port = strdup(port);
            } break;
            case 'i':
                device = optarg;
                break;
            case 'w':
                if (!CheckPath(optarg, S_IFDIR)) {
                    LogError("No valid directory: %s", optarg);
                    exit(EXIT_FAILURE);
                }
                datadir = optarg;
                break;
            case 'F':
                CheckArgLen(optarg, 4096);
                nfFilterString = strdup(optarg);
                break;
            case 'o':
                CheckArgLen(optarg, 64);
                options = strdup(optarg);
                break;
            case 'p':
                if (!CheckPath(optarg, S_IFDIR)) {
                    LogError("No valid directory: %s", optarg);
                    exit(EXIT_FAILURE);
                }
                pcap_datadir = optarg;
                break;
            case 'r':
                if (!CheckPath(optarg, S_IFREG)) {
                    LogError("Not a valid file: %s", optarg);
                    exit(EXIT_FAILURE);
                }
                pcapfile = optarg;
                break;
            case 's': {
                int i;
                // ethernet, IP, TCP, no payload
                if (!ParseInt(optarg, "-s", 14 + 20 + 20, INT32_MAX, &i)) exit(EXIT_FAILURE);
                snaplen = (unsigned)i;
            } break;
            case 'e': {
                CheckArgLen(optarg, 16);
                char *s = strdup(optarg);
                char *sep = strchr(s, ',');
                if (!sep) {
                    LogError("ERROR: timeout values format error");
                    free(s);
                    exit(EXIT_FAILURE);
                }
                *sep = '\0';
                sep++;
                int a, i;
                int ok = ParseInt(s, "-e (active)", 1, 3600, &a) && ParseInt(sep, "-e (inactive)", 1, 3600, &i);
                free(s);
                if (!ok) exit(EXIT_FAILURE);
                activeTimeout = (unsigned)a;
                inactiveTimeout = (unsigned)i;
            } break;
            case 't': {
                int t;
                if (!ParseInt(optarg, "-t", 2, INT32_MAX, &t)) exit(EXIT_FAILURE);
                t_win = (time_t)t;
                if (t_win < 60) {
                    time_extension = "%Y%m%d%H%M%S";
                }
            } break;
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
            case 'z':
                compressionOption = 1;
                CheckArgLen(optarg, 32);
                if (compressType != UNDEF_COMPRESSED) {
                    LogError("Use one compression: -z for LZO, -j for BZ2 or -y for LZ4 compression");
                    exit(EXIT_FAILURE);
                }
                if (optarg == NULL) {
                    compressType = LZO_COMPRESSED;
                } else {
                    if (!ParseCompression(optarg, &compressType, &compressLevel)) {
                        LogError("Usage for option -z: set -z=lzo, -z=lz4, -z=bz2 or z=zstd for valid compression formats");
                        exit(EXIT_FAILURE);
                    }
                }
                break;
            case 'P':
                pidfile = verify_pid(optarg);
                if (!pidfile) {
                    exit(EXIT_FAILURE);
                }
                break;
            case 'S': {
                CheckArgLen(optarg, 16);
                int s;
                if (!ParseInt(optarg, "-S", 0, 99, &s)) exit(EXIT_FAILURE);
                subdir_index = (unsigned)s;
            } break;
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
            case 'K': {
                char *pp = ParsePassphrase(optarg, "Enter backend encryption passphrase: ");
                if (!pp) exit(EXIT_FAILURE);
                crypto_ctx = NewCryptoCtx(pp);
                memset(pp, 0, strlen(pp));
                free(pp);
                if (!crypto_ctx) {
                    LogError("Failed to initialize backend encryption context");
                    exit(EXIT_FAILURE);
                }
                break;
            }
            case 'k': {
                char *pp = ParsePassphrase(optarg, "Enter UDP transfer passphrase: ");
                if (!pp) exit(EXIT_FAILURE);
                transfer_ctx = NewCryptoCtx(pp);
                memset(pp, 0, strlen(pp));
                free(pp);
                if (!transfer_ctx) {
                    LogError("Failed to initialize UDP transfer encryption context");
                    exit(EXIT_FAILURE);
                }
                break;
            }
            default:
                usage(argv[0]);
                exit(EXIT_FAILURE);
        }
    }

    if (argc - optind > 1) {
        usage(argv[0]);
        exit(EXIT_FAILURE);
    } else {
        /* user specified a pcap filter */
        filter = argv[optind];
    }

    if (argc == 1) {
        usage(argv[0]);
        exit(EXIT_SUCCESS);
    }

    if (!InitLog(do_daemonize, argv[0], SYSLOG_FACILITY, verbose)) {
        exit(EXIT_FAILURE);
    }
    // a remote sender may trigger log messages - limit the log rate
    LogRateLimit(LOG_RATE_LIMIT);

    if (ConfOpen(configFile, "nfpcapd", nfpcapdConfig) < 0) exit(EXIT_FAILURE);

    if (filter) {
        filter = strdup(filter);
        if (!filter) {
            LogError("strdup() error in %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            exit(EXIT_FAILURE);
        }
    }

    if ((device && pcapfile) || (!device && !pcapfile)) {
        LogError("Specify either a device or a pcapfile");
        usage(argv[0]);
        exit(EXIT_FAILURE);
    }

    threadPipeline_t pipeline = {
        .role = TC_ROLE_WRITE_ONLY,
        .hasReaders = false,
        .hasWriters = datadir != NULL,
        .hasWorkers = false,
        .fixedThreads = 2 + (pcapfile != NULL ? 1 : 0) + (pcap_datadir != NULL ? 1 : 0),
    };
    threadConfig_t tc = GetThreadConfig(limitCores, compressType, pipeline);

    flushParam_t flushParam = {.extensionFormat = time_extension};
    flowParam_t flowParam = {
    };
    packetParam_t packetParam = {0};
    readerParam_t readerParam = {0};
    packetParam.doDedup = doDedup;

    if (scanOptions(nfpcapdConfig, options) == 0) {
        exit(EXIT_FAILURE);
    }
    flowParam.extendedFlow = ConfGetBool("opt.fat");
    flowParam.addPayload = ConfGetBool("opt.payload");

    int64_t confExpireInterval = ConfGetValue("flowcache.expireinterval");
    if (confExpireInterval < 1 || confExpireInterval > 60) {
        LogError("nfpcapd: flowcache.expireinterval %" PRId64 " out of range [1, 60]", confExpireInterval);
        exit(EXIT_FAILURE);
    }
    uint32_t expireInterval = (uint32_t)confExpireInterval;

    int64_t confMaxNodes = ConfGetValue("flowcache.max_nodes");
    if (confMaxNodes < 8192 || (uint64_t)confMaxNodes > UINT32_MAX) {
        LogError("nfpcapd: flowcache.max_nodes %" PRId64 " out of range [8192, %u]", confMaxNodes, UINT32_MAX);
        exit(EXIT_FAILURE);
    }
    uint32_t maxNodes = (uint32_t)confMaxNodes;

    int64_t confMaxPayloadBytes = ConfGetValue("flowcache.max_payload_bytes");
    if (confMaxPayloadBytes < 0) {
        LogError("nfpcapd: flowcache.max_payload_bytes must not be negative");
        exit(EXIT_FAILURE);
    }
    uint64_t maxPayloadBytes = (uint64_t)confMaxPayloadBytes;

    int64_t confMaxOutputNodes = ConfGetValue("flowcache.max_output_nodes");
    if (confMaxOutputNodes < 1 || (uint64_t)confMaxOutputNodes > maxNodes) {
        LogError("nfpcapd: flowcache.max_output_nodes %" PRId64 " out of range [1, %u]", confMaxOutputNodes, maxNodes);
        exit(EXIT_FAILURE);
    }
    uint32_t maxOutputNodes = (uint32_t)confMaxOutputNodes;

    if ((datadir && sendHost) || (!datadir && !sendHost)) {
        LogError("Specify either a local directory or a remote host to dump flows.");
        exit(EXIT_FAILURE);
    }

    if (sendHost) {
        int p = atoi(sendHost->port);
        if (p <= 0 || p > 65535) {
            LogError("ERROR: Port to send flows is not a regular port.");
            exit(EXIT_FAILURE);
        }
        sendHost->sockfd = Unicast_send_socket(sendHost->hostname, sendHost->port, AF_UNSPEC, bufflen, &(sendHost->addr), &(sendHost->addrlen));
        if (sendHost->sockfd <= 0) exit(EXIT_FAILURE);
        dbg_printf("Replay flows to host: %s port: %s\n", sendHost->hostname, sendHost->port);
        if (compressionOption) {
            LogInfo("-z compression applies only to nffile output and is ignored with -H UDP forwarding");
        }
        /* Derive UDP transport key if a passphrase was provided via -k.
         * When -H is active, -k means UDP transport encryption. */
        if (transfer_ctx) {
            const char *confSalt = ConfGetString("crypt.salt");
            if (confSalt) SetUdpSalt(confSalt);
            udpSessionKey = DeriveUdpSessionKey(transfer_ctx);
            if (!udpSessionKey) {
                LogError("Failed to derive UDP session key — aborting");
                exit(EXIT_FAILURE);
            }
            // Read rekey interval from nfdump.conf [common] section.
            // crypt.rekeyIntervalSecs = 0 or missing -> rekeying disabled (single session key).
            uint32_t rekeyIntervalSecs = REKEY_INTERVALSECS_DEFAULT;
            int64_t confRekey = ConfGetValue("crypt.rekeyIntervalSecs");
            if (confRekey < 0 || confRekey > 86400 * 7) {
                LogError("nfpcapd: nfdump.conf crypt.rekeyIntervalSecs %" PRId64 " out of range [0, 604800]; using default %ds", confRekey,
                         REKEY_INTERVALSECS_DEFAULT);
            } else {
                rekeyIntervalSecs = (uint32_t)confRekey;
            }
            SetUdpRekeyInterval(rekeyIntervalSecs);
            LogInfo("UDP transport encryption enabled (XChaCha20-Poly1305)");
        }
    }

#ifdef __FreeBSD__
    size_t buffsize = 4 * 1024 * 1024;
#else
    size_t buffsize = 1 * 1024 * 1024;
#endif

#define MINBUFFSIZE 32 * 1024
    int64_t confBuffSize = ConfGetValue("buffSize");
    if (confBuffSize > (MINBUFFSIZE)) buffsize = (size_t)confBuffSize;

    int ret = 0;
    int input_failed = 0;
    void *(*packet_thread)(void *) = NULL;
    if (pcapfile) {
        packetParam.live = 0;
        readerParam.done = &done;
        ret = pcap_file_reader_start(&packetParam, &readerParam, pcapfile, filter);
        packet_thread = pcap_file_packet_thread;
    } else {
        packetParam.live = 1;
#ifdef USE_BPFSOCKET
        ret = setup_bpf_live(&packetParam, device, filter, snaplen, buffsize);
        packet_thread = bpf_packet_thread;
#elif USE_TPACKETV3
        (void)buffsize;
        ret = setup_linux_live(&packetParam, device, filter, snaplen);
        packet_thread = linux_packet_thread;
#else
        ret = -1;
        LogError("No suitable method BPF/TPACKETV3 for packet capure available");
#endif
    }
    if (ret < 0) {
        LogError("Setup failed. Exit");
        exit(EXIT_FAILURE);
    }

    SetPriv(userid, groupid);

    void *filterEngine = NULL;
    if (nfFilterString) {
        filterEngine = CompileFilter(nfFilterString);
        if (!filterEngine) {
            LogError("Failed to compile -F filter: '%s'", nfFilterString);
            exit(EXIT_FAILURE);
        }
        free(nfFilterString);
    }

    FlowSource_t *fs = NULL;
    if (datadir) {
        if (!Init_nffile(tc, NULL)) exit(EXIT_FAILURE);

        if (pcap_datadir && access(pcap_datadir, W_OK) < 0) {
            LogError("access() failed for %s: %s", pcap_datadir, strerror(errno));
            exit(EXIT_FAILURE);
        }

        if (access(datadir, W_OK) < 0) {
            LogError("access() failed for %s: %s", datadir, strerror(errno));
            exit(EXIT_FAILURE);
        }

        fs = newFlowSource(Ident, datadir, subdir_index);
        if (fs == NULL) {
            LogError("Failed to add default data collector directory");
            exit(EXIT_FAILURE);
        }

        if (!CheckSubDir(subdir_index)) {
            if (packetParam.live && packetParam.pcap_dev) pcap_close(packetParam.pcap_dev);
            exit(EXIT_FAILURE);
        }

        const nffile_backend_ctx_t nffile_backend_ctx = {
            .creator = CREATOR_NFPCAPD,
            .compressType = compressType,
            .compressLevel = compressLevel,
            .crypto_ctx = crypto_ctx,
            .subdir = subdir_index,
            .time_extension = time_extension,
        };

        if (Init_nffile_backend(fs, &nffile_backend_ctx) != 0) {
            LogError("initialize nffile backend failed.");
            exit(EXIT_FAILURE);
        }
    } else {
        fs = newSendFlowSource(Ident);
        if (!fs) {
            LogError("Failed to create UDP flow source");
            exit(EXIT_FAILURE);
        }
        if (Init_udpsend_backend(fs, sendHost, udpSessionKey) != 0) {
            LogError("Failed to initialise UDP send backend");
            exit(EXIT_FAILURE);
        }
    }

    if (!Init_FilterStage(fs, filterEngine, fs->isNffileBackend)) {
        LogError("Failed to initialise filter stage");
        exit(EXIT_FAILURE);
    }

    if (!Init_FlowHash(cache_size, activeTimeout, inactiveTimeout, expireInterval, maxNodes, maxPayloadBytes)) {
        LogError("Init_FlowHash() failed");
        exit(EXIT_FAILURE);
    }

    if (do_daemonize) {
        daemonize();
    }

    if (pidfile) {
        if (check_pid(pidfile) != 0 || write_pid(pidfile) == 0) {
            if (packetParam.live && packetParam.pcap_dev) pcap_close(packetParam.pcap_dev);
            exit(EXIT_FAILURE);
        }
    }

    if (metricsocket && !OpenMetric(metricsocket, metricInterval)) {
        exit(EXIT_FAILURE);
    }

    LogInfo("Startup nfpcapd.");
    // prepare signal mask for all threads
    // block signals, as they are handled by the main thread
    // mask is inherited by all threads
    sigemptyset(&signal_set);
    sigaddset(&signal_set, SIGINT);
    sigaddset(&signal_set, SIGHUP);
    sigaddset(&signal_set, SIGTERM);
    sigaddset(&signal_set, SIGUSR1);
    sigaddset(&signal_set, SIGPIPE);
    pthread_sigmask(SIG_BLOCK, &signal_set, NULL);

    // fire pcap dump flush thread
    if (pcap_datadir) {
        flushParam.linkType = packetParam.linktype;
        flushParam.snaplen = packetParam.snaplen;
        flushParam.archivedir = pcap_datadir;
        flushParam.subdir_index = subdir_index;
        if (InitFlushParam(&flushParam) < 0) {
            exit(EXIT_FAILURE);
        }
        packetParam.bufferQueue = flushParam.bufferQueue;
        packetParam.flushQueue = flushParam.flushQueue;
        flushParam.parent = pthread_self();

        int err = pthread_create(&flushParam.tid, NULL, flush_thread, (void *)&flushParam);
        if (err) {
            LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
            exit(EXIT_FAILURE);
        }
        dbg_printf("Started flush thread[%lu]", (long unsigned)flushParam.tid);
    }

    // fire off flow handling thread
    flowParam.done = &done;
    flowParam.fs = fs;
    flowParam.t_win = t_win;
    flowParam.blockFlushThreshold = sendHost ? NFPCAPD_UDP_BLOCK_FLUSH : 0;
    flowParam.blockAllocSize = sendHost ? (NFPCAPD_UDP_BLOCK_FLUSH + NFPCAPD_UDP_BLOCK_HEADROOM) : BLOCK_SIZE_V3;
    flowParam.parent = pthread_self();
    flowParam.NodeList = NewNodeList(maxOutputNodes);
    if (!flowParam.NodeList) {
        LogError("Unable to allocate flow queue");
        exit(EXIT_FAILURE);
    }
    flowParam.printRecord = (do_daemonize == 0) && (verbose > 2);
    int err = 0;
    if (sendHost) {
        if (!Launch_udpsend_backend(fs)) {
            LogError("Failed to start UDP send backend");
            exit(EXIT_FAILURE);
        }
    } else if (!Launch_nffile_backend(fs)) {
        LogError("Failed to start nffile backend");
        exit(EXIT_FAILURE);
    }

    err = pthread_create(&flowParam.tid, NULL, flow_thread, (void *)&flowParam);
    if (err) {
        LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
        exit(EXIT_FAILURE);
    }
    dbg_printf("Started flow thread[%lu]", (long unsigned)flowParam.tid);

    packetParam.parent = pthread_self();
    packetParam.NodeList = flowParam.NodeList;
    packetParam.extendedFlow = flowParam.extendedFlow;
    packetParam.addPayload = flowParam.addPayload;
    packetParam.t_win = t_win;
    packetParam.done = &done;
    err = pthread_create(&packetParam.tid, NULL, packet_thread, (void *)&packetParam);
    if (err) {
        LogError("pthread_create() error in %s line %d: %s", __FILE__, __LINE__, strerror(err));
        exit(EXIT_FAILURE);
    }
    dbg_printf("Started packet thread[%lu]\n", (long unsigned)packetParam.tid);

    // Wait till done
    WaitDone();

    pthread_join(packetParam.tid, NULL);
    dbg_printf("Packet thread joined\n");

    // The packet thread exclusively owns fragment reassembly state.
    DisposeIPFragments();

    if (pcap_datadir) {
        pthread_join(flushParam.tid, NULL);
        dbg_printf("Pcap flush thread joined\n");
    }

    /* Cleanup file reader / libpcap handle depending on startup choice */
    if (packetParam.live == 0) {
        input_failed = pcap_file_reader_stop(&readerParam) != 0;
        if (input_failed) {
            LogError("PCAP input processing failed; output contains only packets processed before the failure");
        }
    } else if (packetParam.pcap_dev) {
        pcap_close(packetParam.pcap_dev);
    }

    dbg_printf("Flush flow hash\n");
    Hash_Flush(flowParam.NodeList, packetParam.t_win);

    // // flow thread terminates on end of node queue
    pthread_join(flowParam.tid, NULL);
    dbg_printf("Flow thread joined\n");

    DisposeNodeList(flowParam.NodeList);

    Dispose_FlowTree();

    Close_FilterStage(fs);
    if (sendHost) {
        Close_udpsend_backend(fs);
    } else {
        close_nffile_backend(fs, expire);
    }
    if (filterEngine) DisposeFilter(filterEngine);

    CloseMetric();

    LogInfo("Total: Processed packets: %" PRIu64 ", bytes: %" PRIu64 ", decode errors: %u, short caplen: %u, skipped: %u, unknown: %u, duplicates: %u\n",
            packetParam.proc_stat.packets, packetParam.proc_stat.bytes, packetParam.proc_stat.decoding_errors, packetParam.proc_stat.short_snap,
            packetParam.proc_stat.skipped, packetParam.proc_stat.unknown, packetParam.proc_stat.duplicates);

    if (pidfile) remove_pid(pidfile);

    LogInfo("Terminating nfpcapd.");
    FreeUdpSessionKey(udpSessionKey);
    FreeCryptoCtx(transfer_ctx);
    FreeCryptoCtx(crypto_ctx);
    EndLog();

    exit(input_failed ? EXIT_FAILURE : EXIT_SUCCESS);
} /* End of main */
