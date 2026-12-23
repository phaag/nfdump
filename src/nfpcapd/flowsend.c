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

#include "flowsend.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "bookkeeper.h"
#include "collector.h"
#include "config.h"
#include "exporter.h"
#include "flowdump.h"
#include "metric.h"
#include "nfd_raw.h"
#include "nfdump.h"
#include "nffile.h"
#include "nfnet.h"
#include "nfxV3.h"
#include "output_short.h"
#include "queue.h"
#include "util.h"

static int printRecord = 0;
#include "nffile_inline.c"

#define UpdateRecordSize(s) \
    recordSize += (s);      \
    if (recordSize > availableSize) continue;

static void *sendBuffer = NULL;
static uint32_t sequence = 0;

static int ProcessFlow(flowParam_t *flowParam, struct FlowNode *Node);

static int SendFlow(repeater_t *sendHost, nfd_header_t *pcapd_header) {
    dbg_printf("Sending %u records\n", pcapd_header->numRecord);
    uint32_t length = pcapd_header->length;
    pcapd_header->length = htons(pcapd_header->length);
    pcapd_header->lastSequence = htonl(sequence++);
    pcapd_header->numRecord = htonl(pcapd_header->numRecord);
    // send buffer
    ssize_t len = sendto(sendHost->sockfd, pcapd_header, length, 0, (struct sockaddr *)&(sendHost->addr), sendHost->addrlen);
    if (len < 0) {
        LogError("ERROR: sendto() failed: %s", strerror(errno));
        return len;
    }

    // init new header
    pcapd_header->length = sizeof(nfd_header_t);
    pcapd_header->numRecord = 0;

    return 0;

}  // End of SendFlow

static int ProcessFlow(flowParam_t *flowParam, struct FlowNode *Node) {
    repeater_t *sendHost = flowParam->sendHost;

    dbg_printf("Send Flow node\n");

    nfd_header_t *pcapd_header = (nfd_header_t *)sendBuffer;
    void *buffPtr = sendBuffer + pcapd_header->length;
    uint32_t recordSize = 0;
    do {
        size_t availableSize = 65535 - pcapd_header->length;
        if (recordSize > availableSize || availableSize < 150) {
            if (SendFlow(sendHost, pcapd_header) < 0) return 0;
            continue;
        }
        recordSize = 0;

        // map output record to memory buffer
        UpdateRecordSize(V3HeaderRecordSize);
        AddV3Header(buffPtr, recordHeader);

        // header data
        recordHeader->nfversion = 0x41;
        recordHeader->engineType = 0x11;
        recordHeader->engineID = 1;
        recordHeader->exporterID = 0;

        // pack V3 record
        UpdateRecordSize(EXgenericFlowSize);
        PushExtension(recordHeader, EXgenericFlow, genericFlow);
        genericFlow->msecFirst = (1000 * Node->hotNode.t_first.tv_sec) + Node->hotNode.t_first.tv_usec / 1000;
        genericFlow->msecLast = (1000 * Node->hotNode.t_last.tv_sec) + Node->hotNode.t_last.tv_usec / 1000;

        struct timeval now;
        gettimeofday(&now, NULL);
        genericFlow->msecReceived = now.tv_sec * 1000L + now.tv_usec / 1000;

        genericFlow->inPackets = Node->hotNode.packets;
        genericFlow->inBytes = Node->hotNode.bytes;

        genericFlow->tcpFlags = Node->hotNode.flags;
        genericFlow->proto = Node->hotNode.flowKey.proto;
        genericFlow->srcPort = Node->hotNode.flowKey.src_port;
        genericFlow->dstPort = Node->hotNode.flowKey.dst_port;

        if (Node->hotNode.flowKey.version == AF_INET6) {
            UpdateRecordSize(EXipv6FlowSize);
            PushExtension(recordHeader, EXipv6Flow, ipv6Flow);
            uint64_t *src = (uint64_t *)Node->hotNode.flowKey.src_addr.bytes;
            uint64_t *dst = (uint64_t *)Node->hotNode.flowKey.dst_addr.bytes;
            ipv6Flow->srcAddr[0] = ntohll(src[0]);
            ipv6Flow->srcAddr[1] = ntohll(src[1]);
            ipv6Flow->dstAddr[0] = ntohll(dst[0]);
            ipv6Flow->dstAddr[1] = ntohll(dst[1]);
        } else {
            UpdateRecordSize(EXipv4FlowSize);
            PushExtension(recordHeader, EXipv4Flow, ipv4Flow);
            uint32_t ipv4;
            memcpy(&ipv4, Node->hotNode.flowKey.src_addr.bytes + 12, 4);
            ipv4Flow->srcAddr = ntohl(ipv4);
            memcpy(&ipv4, Node->hotNode.flowKey.dst_addr.bytes + 12, 4);
            ipv4Flow->dstAddr = ntohl(ipv4);
        }

        if (flowParam->extendedFlow) {
            if (Node->coldNode.vlanID) {
                UpdateRecordSize(EXvLanSize);
                PushExtension(recordHeader, EXvLan, vlan);
                vlan->dstVlan = Node->coldNode.vlanID;
            }

            UpdateRecordSize(EXmacAddrSize);
            PushExtension(recordHeader, EXmacAddr, macAddr);
            macAddr->inSrcMac = ntohll(Node->coldNode.srcMac) >> 16;
            macAddr->outDstMac = ntohll(Node->coldNode.dstMac) >> 16;
            macAddr->inDstMac = 0;
            macAddr->outSrcMac = 0;

            if (Node->coldNode.mpls[0]) {
                UpdateRecordSize(EXmplsLabelSize);
                PushExtension(recordHeader, EXmplsLabel, mplsLabel);
                for (int i = 0; Node->coldNode.mpls[i] != 0; i++) {
                    mplsLabel->mplsLabel[i] = ntohl(Node->coldNode.mpls[i]) >> 8;
                }
            }

            if (Node->hotNode.flowKey.proto == IPPROTO_TCP) {
                UpdateRecordSize(EXlatencySize);
                PushExtension(recordHeader, EXlatency, latency);
                latency->usecClientNwDelay = Node->coldNode.latency.client;
                latency->usecServerNwDelay = Node->coldNode.latency.server;
                latency->usecApplLatency = Node->coldNode.latency.application;
            }
        }

        if (flowParam->addPayload) {
            if (Node->coldNode.payloadSize) {
                // Cap so a single record can never need more than fits in a freshly
                // flushed buffer (65535 - sizeof(nfd_header_t)).
                uint32_t maxRecordSize = 65535 - (uint32_t)sizeof(nfd_header_t);
                uint32_t reserved = recordSize + (uint32_t)EXinPayloadSize;
                uint32_t headroom = maxRecordSize > reserved ? maxRecordSize - reserved : 0;
                uint32_t payloadSize = Node->coldNode.payloadSize > headroom ? headroom : (uint32_t)Node->coldNode.payloadSize;

                if (payloadSize > 0) {
                    UpdateRecordSize(EXinPayloadSize + payloadSize);
                    PushVarLengthPointer(recordHeader, EXinPayload, inPayload, payloadSize);
                    memcpy(inPayload, Node->coldNode.payload, payloadSize);
                }
            }
        }

        if (printRecord) {
            flow_record_short(stdout, recordHeader);
        }

        // update file record size ( -> output buffer size )
        pcapd_header->numRecord++;
        pcapd_header->length += recordHeader->size;

        dbg_printf("Record size: %u, header size: %u\n", recordSize, recordHeader->size);

        assert(recordHeader->size == recordSize);
        break;

    } while (1);

    if (pcapd_header->length > 1200) {
        // send buffer - prevent fragmentation for next packet
        if (SendFlow(sendHost, pcapd_header) < 0) return 0;
    }

    return 1;

} /* End of ProcessFlow */

static inline int CloseSender(flowParam_t *flowParam, time_t timestamp) {
    repeater_t *sendHost = flowParam->sendHost;

    return close(sendHost->sockfd);

}  // end of CloseFlowFile

__attribute__((noreturn)) void *sendflow_thread(void *thread_data) {
    // argument dispatching
    flowParam_t *flowParam = (flowParam_t *)thread_data;

    sendBuffer = malloc(65535);
    nfd_header_t *pcapd_header = (nfd_header_t *)sendBuffer;
    memset((void *)pcapd_header, 0, sizeof(nfd_header_t));
    pcapd_header->version = htons(VERSION_NFDUMP);
    pcapd_header->length = sizeof(nfd_header_t);
    pcapd_header->lastSequence = 1;

    printRecord = flowParam->printRecord;
    int done = 0;
    while (!done) {
        struct FlowNode *Node = Pop_Node(flowParam->NodeList);
        switch (Node->nodeType) {
            case FLOW_NODE:
                ProcessFlow(flowParam, Node);
                break;
            case SIGNAL_NODE_SYNC:
                // skip
                break;
            case SIGNAL_NODE_DONE:
                CloseSender(flowParam, Node->timestamp);
                done = 1;
                break;
            default:
                LogError("Unknown node type: %u\n", Node->nodeType);
        }
        Free_Node(Node);
    }

    LogInfo("Terminating flow sending");
    dbg_printf("End flow sendthread[%lu]\n", (long unsigned)flowParam->tid);

    pthread_exit((void *)flowParam);
    /* NOTREACHED */

}  // End of p_flow_thread
