/*
 *  Copyright (c) 2012-2026, Peter Haag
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

#include "ipfix.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "bookkeeper.h"
#include "collector.h"
#include "config.h"
#include "exporter.h"
#include "fnf.h"
#include "metric.h"
#include "nbar.h"
#include "nfdump.h"
#include "nffile.h"
#include "nfnet.h"
#include "nfxV3.h"
#include "output_short.h"
#include "util.h"

// define stack slots
enum {
    STACK_NONE = 0,
    STACK_ICMP,
    STACK_ICMPTYPE,
    STACK_ICMPCODE,
    STACK_DSTPORT,
    STACK_SAMPLER,
    STACK_SECFIRST,
    STACK_SECLAST,
    STACK_NTPFIRST,
    STACK_NTPLAST,
    STACK_MSECFIRST,
    STACK_MSECLAST,
    STACK_DELTAFIRST,
    STACK_DELTALAST,
    STACK_DURATION,
    STACK_MSEC,
    STACK_SYSUPTIME,
    STACK_ENGINETYPE,
    STACK_ENGINEID,
    STACK_MAX
};

static int ExtensionsEnabled[MAXEXTENSIONS];

static const struct ipfixTranslationMap_s {
    uint16_t id;  // IPFIX element id
#define Stack_ONLY 0
    uint16_t outputLength;  // output length in extension ID
    uint16_t copyMode;      // number or byte copy
    uint16_t extensionID;   // extension ID
    uint32_t offsetRel;     // offset rel. to extension start of struct
    uint32_t stackID;       // save value in stack slot, if needed
    char *name;             // name of element as string
} ipfixTranslationMap[] = {
    {IPFIX_octetDeltaCount, SIZEinBytes, NumberCopy, EXgenericFlowID, OFFinBytes, STACK_NONE, "octetDeltaCount"},
    {IPFIX_packetDeltaCount, SIZEinPackets, NumberCopy, EXgenericFlowID, OFFinPackets, STACK_NONE, "packetDeltaCount"},
    {IPFIX_initiatorPackets, SIZEinPackets, NumberCopy, EXgenericFlowID, OFFinPackets, STACK_NONE, "initiator packets"},
    {IPFIX_deltaFlowCount, SIZEflows, NumberCopy, EXcntFlowID, OFFflows, STACK_NONE, "deltaFlowCount"},
    {IPFIX_protocolIdentifier, SIZEproto, NumberCopy, EXgenericFlowID, OFFproto, STACK_NONE, "proto"},
    {IPFIX_ipClassOfService, SIZEsrcTos, NumberCopy, EXgenericFlowID, OFFsrcTos, STACK_NONE, "src tos"},
    {IPFIX_forwardingStatus, SIZEfwdStatus, NumberCopy, EXgenericFlowID, OFFfwdStatus, STACK_NONE, "forwarding status"},
    {IPFIX_tcpControlBits, SIZEtcpFlags, NumberCopy, EXgenericFlowID, OFFtcpFlags, STACK_NONE, "TCP flags"},
    {IPFIX_SourceTransportPort, SIZEsrcPort, NumberCopy, EXgenericFlowID, OFFsrcPort, STACK_NONE, "src port"},
    {IPFIX_udpSourcePort, SIZEsrcPort, NumberCopy, EXgenericFlowID, OFFsrcPort, STACK_NONE, "src port"},
    {IPFIX_tcpSourcePort, SIZEsrcPort, NumberCopy, EXgenericFlowID, OFFsrcPort, STACK_NONE, "src port"},
    {IPFIX_SourceIPv4Address, SIZEsrc4Addr, NumberCopy, EXipv4FlowID, OFFsrc4Addr, STACK_NONE, "src IPv4"},
    {IPFIX_SourceIPv4PrefixLength, SIZEsrcMask, NumberCopy, EXflowMiscID, OFFsrcMask, STACK_NONE, "src mask IPv4"},
    {IPFIX_ingressInterface, SIZEinput, NumberCopy, EXflowMiscID, OFFinput, STACK_NONE, "input interface"},
    {IPFIX_DestinationTransportPort, SIZEdstPort, NumberCopy, EXgenericFlowID, OFFdstPort, STACK_DSTPORT, "dst port"},
    {IPFIX_udpDestinationPort, SIZEdstPort, NumberCopy, EXgenericFlowID, OFFdstPort, STACK_DSTPORT, "dst port"},
    {IPFIX_tcpDestinationPort, SIZEdstPort, NumberCopy, EXgenericFlowID, OFFdstPort, STACK_DSTPORT, "dst port"},
    {IPFIX_DestinationIPv4Address, SIZEdst4Addr, NumberCopy, EXipv4FlowID, OFFdst4Addr, STACK_NONE, "dst IPv4"},
    {IPFIX_DestinationIPv4PrefixLength, SIZEdstMask, NumberCopy, EXflowMiscID, OFFdstMask, STACK_NONE, "dst mask IPv4"},
    {IPFIX_egressInterface, SIZEoutput, NumberCopy, EXflowMiscID, OFFoutput, STACK_NONE, "output interface"},
    {IPFIX_ipNextHopIPv4Address, SIZENextHopV4IP, NumberCopy, EXipNextHopV4ID, OFFNextHopV4IP, STACK_NONE, "IPv4 next hop"},
    {IPFIX_bgpSourceAsNumber, SIZEsrcAS, NumberCopy, EXasRoutingID, OFFsrcAS, STACK_NONE, "src AS"},
    {IPFIX_bgpDestinationAsNumber, SIZEdstAS, NumberCopy, EXasRoutingID, OFFdstAS, STACK_NONE, "dst AS"},
    {IPFIX_bgpNextHopIPv4Address, SIZEbgp4NextIP, NumberCopy, EXbgpNextHopV4ID, OFFbgp4NextIP, STACK_NONE, "IPv4 bgp next hop"},
    {IPFIX_flowStartSeconds, Stack_ONLY, NumberCopy, EXnull, 0, STACK_SECFIRST, "sec first seen"},
    {IPFIX_flowEndSeconds, Stack_ONLY, NumberCopy, EXnull, 0, STACK_SECLAST, "sec last seen"},
    {IPFIX_flowStartNanoseconds, Stack_ONLY, NumberCopy, EXgenericFlowID, 0, STACK_NTPFIRST, "NTP first seen"},
    {IPFIX_flowEndNanoseconds, Stack_ONLY, NumberCopy, EXgenericFlowID, 0, STACK_NTPLAST, "NTP last seen"},
    {IPFIX_flowEndSysUpTime, Stack_ONLY, NumberCopy, EXnull, 0, STACK_MSECLAST, "msec last SysupTime"},
    {IPFIX_flowStartSysUpTime, Stack_ONLY, NumberCopy, EXnull, 0, STACK_MSECFIRST, "msec first SysupTime"},
    {IPFIX_SystemInitTimeMiliseconds, Stack_ONLY, NumberCopy, EXnull, 0, STACK_SYSUPTIME, "SysupTime msec"},
    {IPFIX_postOctetDeltaCount, SIZEoutBytes, NumberCopy, EXcntFlowID, OFFoutBytes, STACK_NONE, "output bytes delta counter"},
    {IPFIX_postPacketDeltaCount, SIZEoutPackets, NumberCopy, EXcntFlowID, OFFoutPackets, STACK_NONE, "output packet delta counter"},
    {IPFIX_responderPackets, SIZEoutPackets, NumberCopy, EXcntFlowID, OFFoutPackets, STACK_NONE, "responder packets"},
    {IPFIX_newconnections, SIZEflows, NumberCopy, EXcntFlowID, OFFflows, STACK_NONE, "connections"},
    {IPFIX_SourceIPv6Address, SIZEsrc6Addr, NumberCopy, EXipv6FlowID, OFFsrc6Addr, STACK_NONE, "IPv6 src addr"},
    {IPFIX_DestinationIPv6Address, SIZEdst6Addr, NumberCopy, EXipv6FlowID, OFFdst6Addr, STACK_NONE, "IPv6 dst addr"},
    {IPFIX_SourceIPv6PrefixLength, SIZEsrcMask, NumberCopy, EXflowMiscID, OFFsrcMask, STACK_NONE, "src mask bits"},
    {IPFIX_DestinationIPv6PrefixLength, SIZEdstMask, NumberCopy, EXflowMiscID, OFFdstMask, STACK_NONE, "dst mask bits"},
    {IPFIX_icmpTypeCodeIPv4, SIZEdstPort, NumberCopy, EXgenericFlowID, OFFdstPort, STACK_ICMP, "icmp v4 type/code"},
    {IPFIX_icmpTypeCodeIPv6, SIZEdstPort, NumberCopy, EXgenericFlowID, OFFdstPort, STACK_ICMP, "icmp v6 type/code"},
    {IPFIX_icmpTypeV4, SIZEicmpCode, Stack_ONLY, EXgenericFlowID, OFFicmpType, STACK_ICMPTYPE, "icmp v4 type"},
    {IPFIX_icmpCodeV4, SIZEicmpType, Stack_ONLY, EXgenericFlowID, OFFicmpCode, STACK_ICMPCODE, "icmp v4 code"},
    {IPFIX_icmpTypeV6, SIZEicmpCode, Stack_ONLY, EXgenericFlowID, OFFicmpType, STACK_ICMPTYPE, "icmp v6 type"},
    {IPFIX_icmpCodeV6, SIZEicmpType, Stack_ONLY, EXgenericFlowID, OFFicmpCode, STACK_ICMPCODE, "icmp v6 code"},
    {IPFIX_MIN_TTL, SIZEminTTL, NumberCopy, EXipInfoID, OFFminTTL, STACK_NONE, "flow min TTL"},
    {IPFIX_MAX_TTL, SIZEmaxTTL, NumberCopy, EXipInfoID, OFFmaxTTL, STACK_NONE, "flow max TTL"},
    {IPFIX_postIpClassOfService, SIZEdstTos, NumberCopy, EXflowMiscID, OFFdstTos, STACK_NONE, "post IP class of Service"},
    {IPFIX_SourceMacAddress, SIZEinSrcMac, NumberCopy, EXmacAddrID, OFFinSrcMac, STACK_NONE, "in src MAC addr"},
    {IPFIX_postDestinationMacAddress, SIZEoutDstMac, NumberCopy, EXmacAddrID, OFFoutDstMac, STACK_NONE, "out dst MAC addr"},
    {IPFIX_vlanId, SIZEvlanID, NumberCopy, EXvLanID, OFFvlanID, STACK_NONE, "src VLAN ID"},
    {IPFIX_postVlanId, SIZEpostVlanID, NumberCopy, EXvLanID, OFFpostVlanID, STACK_NONE, "dst VLAN ID"},
    {IPFIX_dot1qVlanId, SIZEvlanID, NumberCopy, EXlayer2ID, OFFvlanID, STACK_NONE, "dot1q VLAN ID"},
    {IPFIX_postDot1qVlanId, SIZEpostVlanID, NumberCopy, EXlayer2ID, OFFpostVlanID, STACK_NONE, "dot1q post VLAN ID"},
    {IPFIX_dot1qCustomerVlanId, SIZEcustomerVlanId, NumberCopy, EXlayer2ID, OFFcustomerVlanId, STACK_NONE, "dot1q customer VLAN ID"},
    {IPFIX_postDot1qCustomerVlanId, SIZEpostCustomerVlanId, NumberCopy, EXlayer2ID, OFFpostCustomerVlanId, STACK_NONE, "dot1q post customer VLAN ID"},
    {IPFIX_ingressPhysicalInterface, SIZEphysIngress, NumberCopy, EXlayer2ID, OFFphysIngress, STACK_NONE, "ingress physical interface ID"},
    {IPFIX_egressPhysicalInterface, SIZEphysEgress, NumberCopy, EXlayer2ID, OFFphysEgress, STACK_NONE, "egress physical interface ID"},
    {IPFIX_ipVersion, SIZEipVersion, NumberCopy, EXlayer2ID, OFFipVersion, STACK_NONE, "ip version"},
    {IPFIX_flowDirection, SIZEdir, NumberCopy, EXflowMiscID, OFFdir, STACK_NONE, "flow direction"},
    {IPFIX_biflowDirection, SIZEbiFlowDir, NumberCopy, EXflowMiscID, OFFbiFlowDir, STACK_NONE, "biFlow direction"},
    {IPFIX_flowEndReason, SIZEflowEndReason, NumberCopy, EXflowMiscID, OFFflowEndReason, STACK_NONE, "Flow end reason"},
    {IPFIX_ipTTL, SIZEminTTL, NumberCopy, EXipInfoID, OFFminTTL, STACK_NONE, "flow min TTL"},
    {IPFIX_fragmentFlags, SIZEfragmentFlags, NumberCopy, EXipInfoID, OFFfragmentFlags, STACK_NONE, "IP fragment flags"},
    {IPFIX_ipNextHopIPv6Address, SIZENextHopV6IP, NumberCopy, EXipNextHopV6ID, OFFNextHopV6IP, STACK_NONE, "IPv6 next hop IP"},
    {IPFIX_bgpNextHopIPv6Address, SIZEbgp6NextIP, NumberCopy, EXbgpNextHopV6ID, OFFbgp6NextIP, STACK_NONE, "IPv6 bgp next hop IP"},
    {IPFIX_mplsTopLabelStackSection, SIZEmplsLabel1, NumberCopy, EXmplsLabelID, OFFmplsLabel1, STACK_NONE, "mpls label 1"},
    {IPFIX_mplsLabelStackSection2, SIZEmplsLabel2, NumberCopy, EXmplsLabelID, OFFmplsLabel2, STACK_NONE, "mpls label 2"},
    {IPFIX_mplsLabelStackSection3, SIZEmplsLabel3, NumberCopy, EXmplsLabelID, OFFmplsLabel3, STACK_NONE, "mpls label 3"},
    {IPFIX_mplsLabelStackSection4, SIZEmplsLabel4, NumberCopy, EXmplsLabelID, OFFmplsLabel4, STACK_NONE, "mpls label 4"},
    {IPFIX_mplsLabelStackSection5, SIZEmplsLabel5, NumberCopy, EXmplsLabelID, OFFmplsLabel5, STACK_NONE, "mpls label 5"},
    {IPFIX_mplsLabelStackSection6, SIZEmplsLabel6, NumberCopy, EXmplsLabelID, OFFmplsLabel6, STACK_NONE, "mpls label 6"},
    {IPFIX_mplsLabelStackSection7, SIZEmplsLabel7, NumberCopy, EXmplsLabelID, OFFmplsLabel7, STACK_NONE, "mpls label 7"},
    {IPFIX_mplsLabelStackSection8, SIZEmplsLabel8, NumberCopy, EXmplsLabelID, OFFmplsLabel8, STACK_NONE, "mpls label 8"},
    {IPFIX_mplsLabelStackSection9, SIZEmplsLabel9, NumberCopy, EXmplsLabelID, OFFmplsLabel9, STACK_NONE, "mpls label 9"},
    {IPFIX_mplsLabelStackSection10, SIZEmplsLabel10, NumberCopy, EXmplsLabelID, OFFmplsLabel10, STACK_NONE, "mpls label 10"},
    {IPFIX_DestinationMacAddress, SIZEinDstMac, NumberCopy, EXmacAddrID, OFFinDstMac, STACK_NONE, "in dst MAC addr"},
    {IPFIX_postSourceMacAddress, SIZEoutSrcMac, NumberCopy, EXmacAddrID, OFFoutSrcMac, STACK_NONE, "out src MAC addr"},
    {IPFIX_octetTotalCount, SIZEinBytes, NumberCopy, EXgenericFlowID, OFFinBytes, STACK_NONE, "input octetTotalCount"},
    {IPFIX_packetTotalCount, SIZEinPackets, NumberCopy, EXgenericFlowID, OFFinPackets, STACK_NONE, "input packetTotalCount"},
    {IPFIX_flowStartMilliseconds, SIZEmsecFirst, NumberCopy, EXgenericFlowID, OFFmsecFirst, STACK_NONE, "msec first"},
    {IPFIX_flowEndMilliseconds, SIZEmsecLast, NumberCopy, EXgenericFlowID, OFFmsecLast, STACK_NONE, "msec last"},
    {IPFIX_flowStartDeltaMicroseconds, SIZEmsecFirst, NumberCopy, EXgenericFlowID, OFFmsecFirst, STACK_DELTAFIRST, "delta usec first"},
    {IPFIX_flowEndDeltaMicroseconds, SIZEmsecLast, NumberCopy, EXgenericFlowID, OFFmsecLast, STACK_DELTALAST, "delta usec last"},
    {IPFIX_flowDurationMilliseconds, Stack_ONLY, NumberCopy, EXnull, 0, STACK_DURATION, "duration msec"},
    {LOCAL_IPv4Received, SIZEReceived4IP, NumberCopy, EXipReceivedV4ID, OFFReceived4IP, STACK_NONE, "IPv4 exporter"},
    {LOCAL_IPv6Received, SIZEReceived6IP, NumberCopy, EXipReceivedV6ID, OFFReceived6IP, STACK_NONE, "IPv6 exporter"},
    {LOCAL_msecTimeReceived, SIZEmsecReceived, NumberCopy, EXgenericFlowID, OFFmsecReceived, STACK_NONE, "msec time received"},
    {IPFIX_postOctetTotalCount, SIZEoutBytes, NumberCopy, EXcntFlowID, OFFoutBytes, STACK_NONE, "output octetTotalCount"},
    {IPFIX_postPacketTotalCount, SIZEoutPackets, NumberCopy, EXcntFlowID, OFFoutPackets, STACK_NONE, "output packetTotalCount"},
    {IPFIX_engineType, Stack_ONLY, NumberCopy, EXnull, 0, STACK_ENGINETYPE, "engine type"},
    {IPFIX_engineId, Stack_ONLY, NumberCopy, EXnull, 0, STACK_ENGINEID, "engine ID"},
    {NBAR_APPLICATION_ID, SIZEnbarAppID, ByteCopy, EXnbarAppID, OFFnbarAppID, STACK_NONE, "nbar application ID"},
    {IPFIX_observationDomainId, SIZEdomainID, NumberCopy, EXobservationID, OFFdomainID, STACK_NONE, "observation domainID"},
    {IPFIX_observationPointId, SIZEpointID, NumberCopy, EXobservationID, OFFpointID, STACK_NONE, "observation pointID"},
    // sampling
    {IPFIX_samplerId, SIZEsampID, NumberCopy, EXsamplerInfoID, OFFsampID, STACK_SAMPLER, "sampler ID"},
    {IPFIX_selectorId, SIZEsampID, NumberCopy, EXsamplerInfoID, OFFsampID, STACK_SAMPLER, "sampler ID"},
    {IPFIX_INGRESS_VRFID, SIZEingressVrf, NumberCopy, EXvrfID, OFFingressVrf, STACK_NONE, "ingress VRF ID"},
    {IPFIX_EGRESS_VRFID, SIZEegressVrf, NumberCopy, EXvrfID, OFFegressVrf, STACK_NONE, "egress VRF ID"},
    // NAT
    {IPFIX_observationTimeMilliseconds, SIZEmsecEvent, NumberCopy, EXnatCommonID, OFFmsecEvent, STACK_MSEC, "msec time event"},
    {IPFIX_natEvent, SIZEnatEvent, NumberCopy, EXnatCommonID, OFFnatEvent, STACK_NONE, "NAT event"},
    {IPFIX_postNATSourceIPv4Address, SIZExlateSrc4Addr, NumberCopy, EXnatXlateIPv4ID, OFFxlateSrc4Addr, STACK_NONE, "xlate src addr"},
    {IPFIX_postNATDestinationIPv4Address, SIZExlateDst4Addr, NumberCopy, EXnatXlateIPv4ID, OFFxlateDst4Addr, STACK_NONE, "xlate dst addr"},
    {IPFIX_postNAPTSourceTransportPort, SIZExlateSrcPort, NumberCopy, EXnatXlatePortID, OFFxlateSrcPort, STACK_NONE, "xlate src port"},
    {IPFIX_postNAPTDestinationTransportPort, SIZExlateDstPort, NumberCopy, EXnatXlatePortID, OFFxlateDstPort, STACK_NONE, "xlate dst port"},
    {IPFIX_flowId, SIZEflowId, NumberCopy, EXflowIdID, OFFflowId, STACK_NONE, "flow ID"},
    // cgNAT
    {IPFIX_NATPOOL_ID, SIZEnatPoolID, NumberCopy, EXnatCommonID, OFFnatPoolID, STACK_NONE, "nat pool ID"},
    {IPFIX_PORT_BLOCK_START, SIZEnelblockStart, NumberCopy, EXnatPortBlockID, OFFnelblockStart, STACK_NONE, "NAT block start"},
    {IPFIX_PORT_BLOCK_END, SIZEnelblockEnd, NumberCopy, EXnatPortBlockID, OFFnelblockEnd, STACK_NONE, "NAT block end"},
    {IPFIX_PORT_BLOCK_STEP, SIZEnelblockStep, NumberCopy, EXnatPortBlockID, OFFnelblockStep, STACK_NONE, "NAT block step"},
    {IPFIX_PORT_BLOCK_SIZE, SIZEnelblockSize, NumberCopy, EXnatPortBlockID, OFFnelblockSize, STACK_NONE, "NAT block size"},
    // inline-monitoring inmon
    {IPFIX_dataLinkFrameSize, SIZEframeSize, NumberCopy, EXinmonMetaID, OFFframeSize, STACK_NONE, "inmon frame size"},
    {IPFIX_dataLinkFrameType, SIZElinkType, NumberCopy, EXinmonMetaID, OFFlinkType, STACK_NONE, "inmon link type"},
    {IPFIX_dataLinkFrameSection, SIZEpacket, ByteCopy, EXinmonFrameID, OFFpacket, STACK_NONE, "inmon packet content"},

    // payload
    {LOCAL_inPayload, VARLENGTH, ByteCopy, EXinPayloadID, 0, STACK_NONE, "in payload"},
    {LOCAL_outPayload, VARLENGTH, ByteCopy, EXoutPayloadID, 0, STACK_NONE, "out payload"},

    // Nokia
    {NOKIA_InsideServiceId, SIZEinServiceID, NumberCopy, EXnokiaNatID, OFFinServiceID, STACK_NONE, "Nokia inside service ID"},
    {NOKIA_OutsideServiceId, SIZEoutServiceID, NumberCopy, EXnokiaNatID, OFFoutServiceID, STACK_NONE, "Nokia outside service ID"},
    {NOKIA_NatSubString, SIZEnatSubString, ByteCopy, EXnokiaNatStringID, OFFnatSubString, STACK_NONE, "Nokia nat substring"},

    // End of table
    {0, 0, 0, 0, 0, STACK_NONE, NULL},

};

// map for corresponding reverse element, if enterprise ID = IPFIX_ReverseInformationElement
static const struct ipfixReverseMap_s {
    uint16_t ID;         // IPFIX element id
    uint16_t reverseID;  // reverse IPFIX element id
} ipfixReverseMap[] = {
    {IPFIX_octetTotalCount, IPFIX_postOctetTotalCount},
    {IPFIX_packetTotalCount, IPFIX_postPacketTotalCount},
    {IPFIX_octetDeltaCount, IPFIX_postOctetDeltaCount},
    {IPFIX_packetDeltaCount, IPFIX_postPacketDeltaCount},
    {LOCAL_inPayload, LOCAL_outPayload},
    {0, 0},
};

// module limited globals
static uint32_t processed_records;
static int printRecord;
int32_t defaultSampling;

// prototypes
static void InsertSampler(FlowSource_t *fs, exporter_entry_t *exporter_entry, sampler_record_t *sampler_record);

static exporter_entry_t *getExporter(FlowSource_t *fs, uint32_t ObservationDomain);

static void Process_ipfix_templates(exporter_entry_t *exporter_entry, void *flowset_header, uint32_t size_left);

static void Process_ipfix_template_add(exporter_entry_t *exporter_entry, void *DataPtr, uint32_t size_left);

static void Process_ipfix_template_withdraw(exporter_entry_t *exporter_entry, void *DataPtr, uint32_t size_left);

static void Process_ipfix_option_templates(exporter_entry_t *exporter_entry, void *option_template_flowset);

static void ProcessOptionFlowset(exporter_entry_t *exporter_entry, FlowSource_t *fs, templateList_t *template, void *data_flowset);

static void Process_ifvrf_option_data(exporter_entry_t *exporter_entry, FlowSource_t *fs, int type, templateList_t *template, void *data_flowset);

static void Process_ipfix_data(exporter_entry_t *exporter_entry, uint32_t ExportTime, void *data_flowset, FlowSource_t *fs, dataTemplate_t *template);

static int LookupElement(uint16_t type, uint32_t EnterpriseNumber);

#include "inline.c"
#include "nffile_inline.c"

#define NTP_UNIX_EPOCH_OFFSET 2208988800ULL

static inline uint64_t NTP64ToMilliseconds(uint64_t ntpTimestamp) {
    uint64_t seconds = ntpTimestamp >> 32;
    uint64_t fraction = ntpTimestamp & 0xFFFFFFFFULL;

    if (seconds < NTP_UNIX_EPOCH_OFFSET) return 0;

    return (seconds - NTP_UNIX_EPOCH_OFFSET) * 1000ULL + ((fraction * 1000ULL) >> 32);
}

int Init_IPFIX(int verbose, int32_t sampling, char *extensionList) {
    printRecord = verbose > 2;

    defaultSampling = sampling;

    if (extensionList) {
        // Disable all extensions
        for (int i = 0; i < MAXEXTENSIONS; i++) {
            ExtensionsEnabled[i] = 0;
        }

        // get enabled extensions from string
        int extID = ScanExtension(extensionList);
        while (extID > 0) {
            dbg_printf("Enable extension %d\n", extID);
            ExtensionsEnabled[extID] = 1;
            extID = ScanExtension(NULL);
        }

        if (extID == -1) {
            LogError("Failed to scan extension list.");
            return 0;
        }

        // make sure extension 1 is enabled
        ExtensionsEnabled[1] = 1;

    } else {
        // Enable all extensions
        dbg_printf("Enable all extensions\n");
        for (int i = 0; i < MAXEXTENSIONS; i++) {
            ExtensionsEnabled[i] = 1;
        }
    }

    int tagsEnabled = 0;
    for (int i = 0; ipfixTranslationMap[i].name != NULL; i++) {
        int extID = ipfixTranslationMap[i].extensionID;
        if (ExtensionsEnabled[extID]) tagsEnabled++;
    }

    if (sampling < 0) {
        LogInfo("Init IPFIX: Max number of ipfix tags enabled: %u, overwrite sampling: %d", tagsEnabled, -defaultSampling);
        dbg_printf("Init ipfix: Overwrite sampling: %d\n", -defaultSampling);
    } else {
        LogInfo("Init IPFIX: Max number of ipfix tags enabled: %u, default sampling: %d", tagsEnabled, defaultSampling);
        dbg_printf("Init ipfix: Default sampling: %d\n", defaultSampling);
    }

    return 1;

}  // End of Init_IPFIX

static int LookupElement(uint16_t type, uint32_t EnterpriseNumber) {
    switch (EnterpriseNumber) {
        case 0:  // no Enterprise value
            break;
        case 9:  // CiscoSystem
            switch (type) {
                case 12236:  // client ipv4 address
                    dbg_printf(" CISCO enterprise client IP type: %u\n", type);
                    type = IPFIX_SourceIPv4Address;
                    break;
                case 12237:  // server ipv4 address
                    dbg_printf(" CISCO enterprise server IP type: %u\n", type);
                    type = IPFIX_DestinationIPv4Address;
                    break;
                case 12241:  // server transport port
                    dbg_printf(" CISCO enterprise server port type: %u\n", type);
                    type = IPFIX_DestinationTransportPort;
                    break;
                case 8337:  //  server counter bytes network
                    dbg_printf(" CISCO enterprise server bytes type: %u\n", type);
                    type = IPFIX_octetDeltaCount;
                    break;
                case 8338:  //  client counter bytes network
                    dbg_printf(" CISCO enterprise client bytes type: %u\n", type);
                    type = IPFIX_postOctetDeltaCount;
                    break;
            }
            break;
        case 637:  // Nokia
            switch (type) {
                case 91:  // InsideServiceId
                    dbg_printf(" NOKIA enterprise InsideServiceId: %u\n", type);
                    type = NOKIA_InsideServiceId;
                    break;
                case 92:  // OutsideServiceId
                    dbg_printf(" NOKIA enterprise OutsideServiceId: %u\n", type);
                    type = NOKIA_OutsideServiceId;
                    break;
                case 93:  // NatSubString
                    dbg_printf(" NOKIA enterprise NatSubString: %u\n", type);
                    type = NOKIA_NatSubString;
                    break;
            }
            break;
        case 6871:  // yaf CERT Coordination Centre
            // map yaf types here
            switch (type) {
                case YAF_payload:
                    type = LOCAL_inPayload;
                    break;
                case 16402:  // VENDOR_BIT_REVERSE | 18
                    type = LOCAL_outPayload;
                    break;
                default:
                    dbg_printf(" Skip yaf CERT Coordination Centre\n");
                    return -1;
            }
            break;
        case IPFIX_ReverseInformationElement:
            for (int i = 0; ipfixReverseMap[i].ID != 0; i++) {
                if (ipfixReverseMap[i].ID == type) {
                    type = ipfixReverseMap[i].reverseID;
                    dbg_printf(" Reverse mapped element type: %u\n", type);
                    break;
                }
            }
            break;
        default:
            dbg_printf(" Skip enterprise id: %u\n", EnterpriseNumber);
            return -1;
    }

    int i = 0;
    while (ipfixTranslationMap[i].name != NULL) {
        if (ipfixTranslationMap[i].id == type) {
            int extID = ipfixTranslationMap[i].extensionID;
            if (ExtensionsEnabled[extID]) {
                return i;
            } else {
                dbg_printf("Extension %d not enabled\n", extID);
                return -1;
            }
        }
        i++;
    }

    dbg_printf(" No mapping for enterprise: %u, type: %u\n", EnterpriseNumber, type);
    return -1;

}  // End of LookupElement

static exporter_entry_t *getExporter(FlowSource_t *fs, uint32_t ObservationDomain) {
    const exporter_key_t key = {.version = VERSION_IPFIX, .id = ObservationDomain, .ip = fs->ipAddr};

    // Fast cache
    if (fs->last_exp && EXPORTER_KEY_EQUAL(fs->last_key, key)) {
        return fs->last_exp;
    }

    exporter_table_t *tab = &fs->exporters;
    // Check load factor in case we need a new slot
    if ((tab->count * 4) >= (tab->capacity * 3)) {
        // expand exporter index
        expand_exporter_table(fs);
        tab = &fs->exporters;
    }

    // not found - search in hash table
    uint32_t hash = EXPORTERHASH(key);
    uint32_t mask = tab->capacity - 1;
    uint32_t i = hash & mask;

    for (uint32_t probes = 0; probes < tab->capacity; probes++) {
        exporter_entry_t *e = &tab->entries[i];
        // key does not exists - create new exporter
        if (!e->in_use) {
            // exporter limit reached - drop data of this exporter
            if (ExporterLimitReached()) return NULL;
            // create new exporter
            e->key = key;
            e->packets = 0;
            e->flows = 0;
            e->sequence_failure = 0;
            e->sequence = UINT32_MAX;
            e->in_use = 1;
            tab->count++;

            e->info = (exporter_info_record_t){.header = (record_header_t){.type = ExporterInfoRecordType, .size = sizeof(exporter_info_record_t)},
                                               .version = key.version,
                                               .id = key.id,
                                               .fill = 0,
                                               .sysid = 0};
            memcpy(e->info.ip, fs->ipAddr.bytes, 16);

            e->version.ipfix = (exporter_ipfix_t){0};
            FlushInfoExporter(fs, &e->info);

            if (defaultSampling < 0) {
                // map hard overwrite sampling into a static sampler
                sampler_record_t sampler_record;
                sampler_record.id = SAMPLER_OVERWRITE;
                sampler_record.packetInterval = 1;
                sampler_record.algorithm = 0;
                sampler_record.spaceInterval = (-defaultSampling) - 1;
                InsertSampler(fs, e, &sampler_record);
                dbg_printf("Add static sampler for overwrite sampling: %d\n", -defaultSampling);
            } else if (defaultSampling > 1) {
                // map default sampling > 1 into a static sampler
                sampler_record_t sampler_record;
                sampler_record.id = SAMPLER_DEFAULT;
                sampler_record.packetInterval = 1;
                sampler_record.algorithm = 0;
                sampler_record.spaceInterval = defaultSampling - 1;
                InsertSampler(fs, e, &sampler_record);
                dbg_printf("Add static sampler for default sampling: %u\n", defaultSampling);
            }

            char ipstr[INET6_ADDRSTRLEN];
            LogInfo("Process_ipfix: New ipfix exporter: SysID: %u, Observation domain %u from: %s", e->info.sysid, ObservationDomain,
                    ip128_2_str(&fs->ipAddr, ipstr));

            fs->last_key = key;
            fs->last_exp = e;
            return e;
        }
        if (EXPORTER_KEY_EQUAL(e->key, key)) {
            fs->last_key = key;
            fs->last_exp = e;
            return e;
        }

        dbg_assert(tab->count < tab->capacity);
        // next slot
        i = (i + 1) & mask;
    }

    static int warnedFull = 0;
    if (!warnedFull) {
        warnedFull = 1;
        LogError("Process_ipfix: exporter table is full - drop data of further new exporters");
    }
    return NULL;

}  // End of getExporter

static void InsertSampler(FlowSource_t *fs, exporter_entry_t *exporter_entry, sampler_record_t *sampler_record) {
    dbg_printf("[%u] Insert Sampler: Exporter is 0x%p\n", exporter_entry->info.id, (void *)exporter_entry);
    if (!exporter_entry->sampler) {
        // no samplers so far
        sampler_t *sampler = (sampler_t *)malloc(sizeof(sampler_t));
        if (!sampler) {
            LogError("Process_ipfix: Panic! malloc(): %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            return;
        }

        sampler->record = *sampler_record;
        sampler->record.type = SamplerRecordType;
        sampler->record.size = sizeof(sampler_record_t);
        sampler->record.exporter_sysid = exporter_entry->info.sysid;
        sampler->next = NULL;
        exporter_entry->sampler = sampler;
        exporter_entry->numSamplers = 1;

        fs->dataBlock = AppendToBuffer(fs->nffile, fs->dataBlock, &(sampler->record), sampler->record.size);
        LogInfo("Add new sampler id: %" PRId64 ", algorithm: %u, packet interval: %u, packet space: %u", sampler_record->id,
                sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);
        dbg_printf("Add new sampler id: %" PRId64 ", algorithm: %u, packet interval: %u, packet space: %u\n", sampler_record->id,
                   sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);

    } else {
        sampler_t *sampler = exporter_entry->sampler;
        while (sampler) {
            // test for update of existing sampler
            if (sampler->record.id == sampler_record->id) {
                // found same sampler id - update record if changed
                if (sampler_record->algorithm != sampler->record.algorithm || sampler_record->packetInterval != sampler->record.packetInterval ||
                    sampler_record->spaceInterval != sampler->record.spaceInterval) {
                    sampler->record.algorithm = sampler_record->algorithm;
                    sampler->record.packetInterval = sampler_record->packetInterval;
                    sampler->record.spaceInterval = sampler_record->spaceInterval;
                    fs->dataBlock = AppendToBuffer(fs->nffile, fs->dataBlock, &(sampler->record), sampler->record.size);
                    LogInfo("Update existing sampler id: %" PRId64 ", algorithm: %u, packet interval: %u, packet space: %u", sampler_record->id,
                            sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);
                    dbg_printf("Update existing sampler id: %" PRId64 " , algorithm: %u, packet interval: %u, packet space: %u\n", sampler_record->id,
                               sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);
                } else {
                    dbg_printf("Sampler unchanged!\n");
                }

                break;
            }

            // test for end of chain
            if (sampler->next == NULL) {
                // end of sampler chain - insert new sampler, if limit not reached
                if (exporter_entry->numSamplers >= MAX_SAMPLERS_PER_EXPORTER) {
                    if (exporter_entry->droppedSamplers++ == 0) {
                        LogError("Process_ipfix: [%u] sampler limit of %u reached for exporter; discarding sampler id %" PRId64
                                 " and further new samplers",
                                 exporter_entry->info.id, MAX_SAMPLERS_PER_EXPORTER, sampler_record->id);
                    }
                    return;
                }
                sampler->next = (sampler_t *)malloc(sizeof(sampler_t));
                if (!sampler->next) {
                    LogError("Process_ipfix: Panic! malloc(): %s line %d: %s", __FILE__, __LINE__, strerror(errno));
                    return;
                }
                exporter_entry->numSamplers++;
                sampler = sampler->next;
                sampler->record = *sampler_record;
                sampler->record.type = SamplerRecordType;
                sampler->record.size = sizeof(sampler_record_t);
                sampler->record.exporter_sysid = exporter_entry->info.sysid;
                sampler->next = NULL;

                fs->dataBlock = AppendToBuffer(fs->nffile, fs->dataBlock, &(sampler->record), sampler->record.size);
                LogInfo("Append new sampler id: %" PRId64 ", algorithm: %u, packet interval: %u, packet space: %u", sampler_record->id,
                        sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);
                dbg_printf("Append new sampler id: %" PRId64 ", algorithm: %u, packet interval: %u, packet space: %u\n", sampler_record->id,
                           sampler_record->algorithm, sampler_record->packetInterval, sampler_record->spaceInterval);
                break;
            }

            // advance
            sampler = sampler->next;
        }
    }

}  // End of InsertSampler

static templateList_t *getTemplate(exporter_entry_t *exporter_entry, uint16_t id) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

#ifdef DEVEL
    {
        if (exporter_ipfix->currentTemplate) {
            printf("Get template - current template: %u\n", exporter_ipfix->currentTemplate->id);
        }
        printf("Get template - available templates for exporter: %u\n", exporter_entry->info.id);
        templateList_t *template = exporter_ipfix->template;
        while (template) {
            printf(" ID: %u, type: %u\n", template->id, template->type);
            template = template->next;
        }
        if (exporter_ipfix->currentTemplate && (exporter_ipfix->currentTemplate->id == id))
            printf("Get template - current template match: %u\n", exporter_ipfix->currentTemplate->id);
    }
#endif

    if (exporter_ipfix->currentTemplate && (exporter_ipfix->currentTemplate->id == id)) return exporter_ipfix->currentTemplate;

    templateList_t *template = exporter_ipfix->template;
    while (template) {
        if (template->id == id) {
            exporter_ipfix->currentTemplate = template;
            dbg_printf("[%u] Get template - found %u\n", exporter_entry->info.id, id);
            return template;
        }
        template = template->next;
    }

    dbg_printf("[%u] Get template - not found %u\n", exporter_entry->info.id, id);

    exporter_ipfix->currentTemplate = NULL;
    return NULL;

}  // End of getTemplate

// number of sequences of an installed data template with this id - 0 if none.
// The template field budget accounts the sequencer size of a data template
static uint32_t templateFieldCount(const exporter_ipfix_t *exporter_ipfix, uint16_t id) {
    for (const templateList_t *template = exporter_ipfix->template; template; template = template->next) {
        if (template->id == id) return template->type == DATA_TEMPLATE ? ((dataTemplate_t *)template->data)->sequencer.numSequences : 0;
    }
    return 0;
}  // End of templateFieldCount

static templateList_t *newTemplate(exporter_entry_t *exporter_entry, uint16_t id) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);
    if (exporter_ipfix->numTemplates >= MAX_TEMPLATES_PER_EXPORTER) {
        if (exporter_ipfix->droppedTemplates++ == 0) {
            LogError("Process_ipfix: [%u] template limit of %u reached for exporter; discarding template %u and further new templates",
                     exporter_entry->info.id, MAX_TEMPLATES_PER_EXPORTER, id);
        }
        return NULL;
    }

    templateList_t *template = (templateList_t *)calloc(1, sizeof(templateList_t));
    if (!template) {
        LogError("Process_ipfix: Panic! calloc() %s line %d: %s", __FILE__, __LINE__, strerror(errno));
        return NULL;
    }

    // init the new template
    exporter_ipfix->numTemplates++;
    template->next = exporter_ipfix->template;
    template->updated = time(NULL);
    template->id = id;
    template->data = NULL;

    exporter_ipfix->template = template;
    dbg_printf("[%u] Add new template ID %u\n", exporter_entry->info.id, id);

    return template;

}  // End of newTemplate

static void removeTemplate(exporter_entry_t *exporter_entry, uint16_t id) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

    templateList_t *parent = NULL;
    templateList_t *template = exporter_ipfix->template;
    while (template && (template->id != id)) {
        parent = template;
        template = template->next;
    }

    if (template == NULL) {
        dbg_printf("[%u] Remove template id: %i - template not found\n", exporter_entry->info.id, id);
        return;
    } else {
        dbg_printf("[%u] Remove template ID: %u\n", exporter_entry->info.id, id);
    }

    // clear table cache, if this is the table to delete
    if (exporter_ipfix->currentTemplate == template) exporter_ipfix->currentTemplate = NULL;

    if (parent) {
        // remove temeplate from list
        parent->next = template->next;
    } else {
        // last temeplate removed
        exporter_ipfix->template = template->next;
    }
    exporter_ipfix->numTemplates--;

    if (template->type == DATA_TEMPLATE) {
        dataTemplate_t *dataTemplate = (dataTemplate_t *)template->data;
        TemplateFieldsRelease(&exporter_ipfix->templateFields, dataTemplate->sequencer.numSequences);
        ClearSequencer(&(dataTemplate->sequencer));
        if (dataTemplate->extensionList) free(dataTemplate->extensionList);
    }
    free(template->data);
    free(template);

}  // End of removeTemplate

static void removeAllTemplates(exporter_entry_t *exporter_entry) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

    LogInfo("Process_ipfix: Withdraw all templates from observation domain %u\n", exporter_entry->info.id);

    templateList_t *template = exporter_ipfix->template;
    while (template) {
        templateList_t *next;
        next = template->next;

        dbg_printf("\n[%u] Withdraw template ID: %u\n", exporter_entry->info.id, template->id);

        if (template->type == DATA_TEMPLATE) {
            dataTemplate_t *dataTemplate = (dataTemplate_t *)template->data;
            TemplateFieldsRelease(&exporter_ipfix->templateFields, dataTemplate->sequencer.numSequences);
            ClearSequencer(&(dataTemplate->sequencer));
            if (dataTemplate->extensionList) free(dataTemplate->extensionList);
        }
        free(template->data);
        free(template);

        template = next;
    }

    exporter_ipfix->template = NULL;
    exporter_ipfix->currentTemplate = NULL;
    exporter_ipfix->numTemplates = 0;

}  // End of removeAllTemplates

static void relinkSequencerList(exporter_entry_t *exporter_entry) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

    templateList_t *template = exporter_ipfix->template;
    while (template && template->type != DATA_TEMPLATE) template = template->next;

    if (!template) return;

    dataTemplate_t *dataTemplate = (dataTemplate_t *)template->data;
    sequencer_t *sequencer = &(dataTemplate->sequencer);
    sequencer_t *loop = sequencer;
    dbg_printf("Chain seqencer list\n");

    do {
        template = template->next;
        while (template && template->type != DATA_TEMPLATE) template = template->next;

        if (!template) break;

        dataTemplate_t *dataTemplate = (dataTemplate_t *)template->data;
        sequencer->next = &(dataTemplate->sequencer);
        sequencer = sequencer->next;
    } while (1);

    sequencer->next = loop;

#ifdef DEVEL
    template = exporter_ipfix->template;
    while (template && template->type != DATA_TEMPLATE) template = template->next;

    dataTemplate = (dataTemplate_t *)template->data;
    sequencer = &(dataTemplate->sequencer);
    loop = sequencer;
    do {
        dbg_printf(" sequencer id: %u\n", sequencer->templateID);
        sequencer = sequencer->next;
    } while (sequencer != loop);
#endif

}  // End of relinkSequencerList

static void Process_ipfix_templates(exporter_entry_t *exporter_entry, void *flowset_header, uint32_t size_left) {
    // A template record starts with its 4-byte {template ID, field count}
    // header.  The caller has only established that the flowset is larger
    // than its own 4-byte header, so reject short payloads before reading the
    // field count below.
    if (size_left < 8) {
        LogError("Process_ipfix: [%u] template flowset too short: %u", exporter_entry->info.id, size_left);
        return;
    }
    size_left -= 4;  // subtract message header
    void *DataPtr = flowset_header + 4;

    // FieldCount is the second uint16_t, at offset 2.
    uint32_t count = Get_val16((const uint8_t *)DataPtr + 2);

    if (count == 0) {
        // withdraw template
        Process_ipfix_template_withdraw(exporter_entry, DataPtr, size_left);
    } else {
        // refresh/add templates
        Process_ipfix_template_add(exporter_entry, DataPtr, size_left);
    }

}  // End of Process_ipfix_templates

static inline unsigned SetSequence(sequence_t *sequenceTable, uint32_t numSequences, uint16_t Type, uint16_t Length, uint16_t EnterpriseNumber) {
    unsigned found = 0;
    int index = LookupElement(Type, EnterpriseNumber);
    if (index < 0) {  // not found - enter skip sequence
        if ((EnterpriseNumber == 0) && (Type == IPFIX_subTemplateList || Type == IPFIX_subTemplateMultiList)) {
            sequenceTable[numSequences].inputType = Type;
            dbg_printf(" Add sequence for sub template type: %u, enterprise: %u, length: %u\n", Type, EnterpriseNumber, Length);
            found = 1;
        } else {
            sequenceTable[numSequences].inputType = 0;
            dbg_printf(" Skip sequence for unknown type: %u, enterprise: %u, length: %u\n", Type, EnterpriseNumber, Length);
        }

        sequenceTable[numSequences].inputLength = Length;
        sequenceTable[numSequences].extensionID = EXnull;
        sequenceTable[numSequences].outputLength = 0;
        sequenceTable[numSequences].copyMode = 0;
        sequenceTable[numSequences].offsetRel = 0;
        sequenceTable[numSequences].stackID = STACK_NONE;
    } else {
        found = 1;
        sequenceTable[numSequences].inputType = ipfixTranslationMap[index].id;
        sequenceTable[numSequences].inputLength = Length;
        sequenceTable[numSequences].extensionID = ipfixTranslationMap[index].extensionID;
        sequenceTable[numSequences].outputLength = ipfixTranslationMap[index].outputLength;
        sequenceTable[numSequences].copyMode = ipfixTranslationMap[index].copyMode;
        sequenceTable[numSequences].offsetRel = ipfixTranslationMap[index].offsetRel;
        sequenceTable[numSequences].stackID = ipfixTranslationMap[index].stackID;
        dbg_printf(" Map type: %u, length: %u to Extension %u - '%s' - output length: %u\n", ipfixTranslationMap[index].id, Length,
                   ipfixTranslationMap[index].extensionID, ipfixTranslationMap[index].name, ipfixTranslationMap[index].outputLength);
    }
    return found;

}  // End of SetSequence

static void Process_ipfix_template_add(exporter_entry_t *exporter_entry, void *DataPtr, uint32_t size_left) {
    // a template flowset can contain multiple records ( templates )
    while (size_left) {
        uint32_t id, count, size_required;
        if (size_left < 4) {
            LogError("Process_ipfix [%u] Template size error at %s line %u", exporter_entry->info.id, __FILE__, __LINE__, strerror(errno));
            size_left = 0;
            continue;
        }

        // map next record. DataPtr is a raw pointer into the packet
        // receive buffer, not guaranteed aligned for a struct with a
        // uint32_t member - read the two uint16_t header fields via the
        // project's unaligned-read helper instead of a typed struct pointer.
        id = Get_val16((const uint8_t *)DataPtr);
        count = Get_val16((const uint8_t *)DataPtr + 2);
        size_left -= 4;

        dbg_printf("\n[%u] Template ID: %u\n", exporter_entry->info.id, id);
        dbg_printf("FieldCount: %u buffersize: %u\n", count, size_left);

        // assume all elements in template are std elements. correct this value, if we find an
        // enterprise element
        size_required = 4 * count;
        if (size_left < size_required) {
            // if we fail this check, this flowset must be skipped.
            LogError("Process_ipfix: [%u] Not enough data for template elements! required: %i, left: %u", exporter_entry->info.id, size_required,
                     size_left);
            dbg_printf("ERROR: Not enough data for template elements! required: %i, left: %u", size_required, size_left);
            return;
        }

        // limit the number of fields to protect memory. The template size is unknown
        // without walking all elements (enterprise fields) - skip the rest of this set
        if (count > MAX_TEMPLATE_FIELDS) {
            LogError("Process_ipfix: [%u] template %u field count %u exceeds maximum %u - skip", exporter_entry->info.id, id, count,
                     MAX_TEMPLATE_FIELDS);
            return;
        }

        sequence_t *sequenceTable = (sequence_t *)malloc((count + 4) * sizeof(sequence_t));  // + 2 for IP and time received
        if (!sequenceTable) {
            LogError("Process_ipfix: malloc(): %s line %d: %s", __FILE__, __LINE__, strerror(errno));
            return;
        }

        uint32_t numSequences = 0;
        uint32_t commonFound = 0;
        // process all elements in this record. Walk via a raw byte pointer
        // and Get_val16()/Get_val32() rather than ipfix_template_elements_
        // {std,e}_t pointers - both of those struct types carry a uint32_t
        // member and so require 4 byte alignment that a wire-buffer offset
        // does not guarantee.
        const uint8_t *NextElement = (const uint8_t *)DataPtr + 4;
        for (int i = 0; i < count; i++) {
            uint16_t Type = Get_val16(NextElement);
            uint16_t Length = Get_val16(NextElement + 2);
            int Enterprise = Type & 0x8000 ? 1 : 0;
            Type = Type & 0x7FFF;

            uint32_t EnterpriseNumber = 0;
            if (Enterprise) {
                size_required += 4;  // ad 4 for enterprise value
                if (size_left < size_required) {
                    LogError(
                        "Process_ipfix: [%u] Not enough data for template elements! required: %i, "
                        "left: %u",
                        exporter_entry->info.id, size_required, size_left);
                    dbg_printf("ERROR: Not enough data for template elements! required: %i, left: %u", size_required, size_left);
                    free(sequenceTable);
                    return;
                }
                EnterpriseNumber = Get_val32(NextElement + 4);
                if (EnterpriseNumber == IPFIX_ReverseInformationElement) {
                    dbg_printf("[%i] Enterprise: 1, Type: %u, Length %u Reverse Information Element: %u\n", i, Type, Length, EnterpriseNumber);
                } else {
                    dbg_printf("[%i] Enterprise: 1, Type: %u, Length %u EnterpriseNumber: %u\n", i, Type, Length, EnterpriseNumber);
                }
                NextElement += 8;
            } else {
                dbg_printf("[%i] Enterprise: 0, Type: %u, Length %u\n", i, Type, Length);
                NextElement += 4;
            }

            commonFound += SetSequence(sequenceTable, numSequences, Type, Length, EnterpriseNumber);
            numSequences++;
        }

        dbg_printf("Processed: %u, common found: %u\n", size_required, commonFound);
        // data sets use IDs >= 256 - a template with a lower ID can never be used
        if (id < IPFIX_MIN_RECORD_FLOWSET_ID) {
            LogError("Process_ipfix: [%u] invalid template ID %u - skip", exporter_entry->info.id, id);
            commonFound = 0;
        }
        if (commonFound == 0) {
            size_left -= size_required;
            DataPtr = DataPtr + size_required + 4;  // +4 for header
            dbg_printf("Template does not contain common elements - skip\n");
            free(sequenceTable);
            sequenceTable = NULL;
            // the template ID is redefined - an existing template with this ID must not be used any more
            if (id >= IPFIX_MIN_RECORD_FLOWSET_ID) {
                removeTemplate(exporter_entry, id);
                relinkSequencerList(exporter_entry);
            }
            continue;
        }

        // template field budget - an existing template with the same ID gets replaced
        exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);
        int budget = TemplateFieldsAvailable(exporter_ipfix->templateFields, templateFieldCount(exporter_ipfix, id), numSequences);
        if (budget != TEMPLATE_BUDGET_OK) {
            if (exporter_ipfix->droppedFields++ == 0) {
                LogError("Process_ipfix: [%u] template field limit of %u reached for %s; discarding template %u and further new templates",
                         exporter_entry->info.id, budget == TEMPLATE_BUDGET_EXPORTER ? MAX_TEMPLATE_FIELDS_PER_EXPORTER : MAX_TEMPLATE_FIELDS_TOTAL,
                         budget == TEMPLATE_BUDGET_EXPORTER ? "exporter" : "all exporters", id);
            }
            free(sequenceTable);
            // the template ID is redefined - an existing template with this ID must not be used any more
            removeTemplate(exporter_entry, id);
            relinkSequencerList(exporter_entry);
            size_left -= size_required;
            DataPtr = DataPtr + size_required + 4;  // +4 for header
            if (size_left < 4) size_left = 0;       // padding
            continue;
        }

        removeTemplate(exporter_entry, id);
        relinkSequencerList(exporter_entry);
        templateList_t *template = newTemplate(exporter_entry, id);
        if (!template) {
            // newTemplate() logs the reason (template limit: once per exporter)
            dbg_printf("Process_ipfix: abort template add: %s line %d\n", __FILE__, __LINE__);
            free(sequenceTable);
            return;
        }
        dataTemplate_t *dataTemplate = (dataTemplate_t *)calloc(1, sizeof(dataTemplate_t));
        if (!dataTemplate) {
            LogError("Error calloc(): %s in %s:%d", strerror(errno), __FILE__, __LINE__);
            free(sequenceTable);
            return;
        }
        template->data = dataTemplate;
        dataTemplate->extensionList = SetupSequencer(&(dataTemplate->sequencer), sequenceTable, numSequences);
        dataTemplate->sequencer.templateID = id;
        TemplateFieldsAdd(&exporter_ipfix->templateFields, dataTemplate->sequencer.numSequences);

        SetFlag(template->type, DATA_TEMPLATE);

        relinkSequencerList(exporter_entry);
#ifdef DEVEL
        printf("Added/Updated Sequencer to template\n");
        PrintSequencer(&(dataTemplate->sequencer));
#endif

        // update size left of this flowset
        size_left -= size_required;
        DataPtr = DataPtr + size_required + 4;  // +4 for header
        if (size_left < 4) {
            // padding
            dbg_printf("Skip %u bytes padding\n", size_left);
            size_left = 0;
        }
    }

}  // End of Process_ipfix_template_add

static void Process_ipfix_template_withdraw(exporter_entry_t *exporter_entry, void *DataPtr, uint32_t size_left) {
    // a template flowset can contain multiple records ( templates )
    if (size_left < 4) {
        return;
    }
    while (size_left) {
        // map next record. DataPtr is a raw buffer pointer, not guaranteed
        // aligned for ipfix_template_record_t - see Process_ipfix_templates().
        uint32_t id = Get_val16((const uint8_t *)DataPtr);
        size_left -= 4;

        if (id == IPFIX_TEMPLATE_FLOWSET_ID) {
            // withdraw all templates
            removeAllTemplates(exporter_entry);
        } else {
            removeTemplate(exporter_entry, id);
        }
        relinkSequencerList(exporter_entry);

        DataPtr = DataPtr + 4;
        if (size_left < 4) {
            // padding
            dbg_printf("Skip %u bytes padding\n", size_left);
            size_left = 0;
        }
    }

}  // End of Process_ipfix_template_withdraw

static void Process_ipfix_option_templates(exporter_entry_t *exporter_entry, void *option_template_flowset) {
    uint8_t *option_template;
    uint32_t size_left, size_required;
    // uint32_t nr_scopes, nr_options;
    uint16_t tableID, field_count, scope_field_count;

    size_left = GET_FLOWSET_LENGTH(option_template_flowset) - 4;  // -4 for flowset header -> id and length
    if (size_left < 6) {
        LogError(
            "Process_ipfix: [%u] option template length error: size left %u too small for an "
            "options template",
            exporter_entry->info.id, size_left);
        return;
    }

    option_template = option_template_flowset + 4;
    tableID = GET_OPTION_TEMPLATE_ID(option_template);
    field_count = GET_OPTION_TEMPLATE_FIELD_COUNT(option_template);
    scope_field_count = GET_OPTION_TEMPLATE_SCOPE_FIELD_COUNT(option_template);
    option_template += 6;
    size_left -= 6;

    dbg_printf("Decode Option Template. tableID: %u, field count: %u, scope field count: %u\n", tableID, field_count, scope_field_count);

    if (scope_field_count == 0) {
        LogError("Process_ipfix: [%u] scope field count error: length must not be zero", exporter_entry->info.id);
        dbg_printf("scope field count error: length must not be zero\n");
        return;
    }

    size_required = 2 * field_count * sizeof(uint16_t);
    dbg_printf("Size left: %u, size required: %u\n", size_left, size_required);
    if (size_left < size_required) {
        LogError(
            "Process_ipfix: [%u] option template length error: size left %u too small for %u "
            "scopes length and %u options length",
            exporter_entry->info.id, size_left, field_count, scope_field_count);
        dbg_printf("option template length error: size left %u too small for field_count %u\n", size_left, field_count);
        return;
    }

    // data sets use IDs >= 256 - a template with a lower ID can never be used
    if (tableID < IPFIX_MIN_RECORD_FLOWSET_ID) {
        LogError("Process_ipfix: [%u] invalid option template ID %u - skip", exporter_entry->info.id, tableID);
        return;
    }

    removeTemplate(exporter_entry, tableID);
    relinkSequencerList(exporter_entry);
    optionTemplate_t *optionTemplate = (optionTemplate_t *)calloc(1, sizeof(optionTemplate_t));
    if (!optionTemplate) {
        LogError("Error calloc(): %s in %s:%d", strerror(errno), __FILE__, __LINE__);
        return;
    }

    struct samplerOption_s *samplerOption = &(optionTemplate->samplerOption);
    struct nbarOptionList_s *nbarOption = &(optionTemplate->nbarOption);
    struct nameOptionList_s *ifnameOptionList = &(optionTemplate->ifnameOption);
    struct nameOptionList_s *vrfnameOptionList = &(optionTemplate->vrfnameOption);

    uint16_t scopeSize = 0;
    uint16_t offset = 0;
    for (int i = 0; i < field_count; i++) {
        uint32_t enterprise_value;
        uint16_t type, length;
        unsigned Enterprise;

        // keep compiler happy
        UNUSED(enterprise_value);

        // check size_left against the actual remaining buffer
        if (size_left < 4) {
            LogError("Process_ipfix: [%u] option template length error: size left %u too small for field %u", exporter_entry->info.id, size_left, i);
            free(optionTemplate);
            return;
        }
        type = Get_val16(option_template);
        option_template += 2;
        length = Get_val16(option_template);
        option_template += 2;
        size_left -= 4;

        // option records are decoded with fixed field offsets and a fixed record size. A variable
        // length field makes the record layout record dependent - such an option template is not
        // supported. The old template with the same ID is already removed. Log once, as an exporter
        // repeats its option templates.
        if (length == VARLENGTH) {
            static int varLengthLogged = 0;
            if (varLengthLogged == 0) {
                varLengthLogged = 1;
                LogInfo("Process_ipfix: [%u] option template %u: variable length field type %u not supported - skip template. Further messages suppressed",
                        exporter_entry->info.id, tableID, type & 0x7FFF);
            }
            free(optionTemplate);
            return;
        }

        if (length > (UINT16_MAX - offset)) {
            LogError("Process_ipfix: [%u] option template field length exceeds uint16 range", exporter_entry->info.id);
            free(optionTemplate);
            return;
        }
        if (i < scope_field_count) {
            if (length > (UINT16_MAX - scopeSize)) {
                LogError("Process_ipfix: [%u] option template scope field length exceeds uint16 range", exporter_entry->info.id);
                free(optionTemplate);
                return;
            }
            scopeSize += length;
            dbg_printf("Scope field Type: %u, offset: %u, length %u\n", type, offset, length);
        } else {
            dbg_printf("Option field Type: %u, offset: %u, length %u\n", type, offset, length);
        }

        Enterprise = type & 0x8000 ? 1 : 0;
        if (Enterprise) {
            if (size_left < 4) {
                LogError("Process_ipfix: [%u] option template length error: size left %u too small for enterprise number of field %u",
                         exporter_entry->info.id, size_left, i);
                dbg_printf("option template length error: size left %u too small\n", size_left);
                free(optionTemplate);
                return;
            }
            type &= 0x7FFF;
            enterprise_value = Get_val32(option_template);
            option_template += 4;
            size_left -= 4;
            dbg_printf(" [%i] Enterprise: 1, offset: %u, option type: %u, option length %u enterprise value: %u\n", i, offset, type, length,
                       enterprise_value);
        } else {
            dbg_printf(" [%i] Enterprise: 0, offset: %u, option type: %u, option length %u\n", i, offset, type, length);
        }

        switch (type) {
            // Old std sampling tags
            case IPFIX_samplingInterval:  // #34
                samplerOption->spaceInterval.length = length;
                samplerOption->spaceInterval.offset = offset;
                SetFlag(optionTemplate->flags, STDSAMPLING34);
                dbg_printf(" Sampling tag #34 option found\n");
                break;
            case IPFIX_samplingAlgorithm:  // #35
                samplerOption->algorithm.length = length;
                samplerOption->algorithm.offset = offset;
                SetFlag(optionTemplate->flags, STDSAMPLING35);
                dbg_printf(" Sampling #35 found\n");
                break;

            // New std sampling, individual sammplers (sampling ID)
            // Map old individual samplers
            case IPFIX_samplerId:  // #48 deprecated - fall through
                dbg_printf(" Sampling #48 map to #302\n");
            case IPFIX_selectorId:  // #302
                samplerOption->id.length = length;
                samplerOption->id.offset = offset;
                SetFlag(optionTemplate->flags, SAMPLER302);
                dbg_printf(" Sampling #302 found\n");
                break;
            case IPFIX_samplerMode:  // #49 deprecated - fall through
                dbg_printf(" Sampling #49 found\n");
            case IPFIX_selectorAlgorithm:  // #304
                samplerOption->algorithm.length = length;
                samplerOption->algorithm.offset = offset;
                SetFlag(optionTemplate->flags, SAMPLER304);
                dbg_printf(" Sampling #304 found\n");
                break;
            case IPFIX_samplingPacketInterval:  // #305
                samplerOption->packetInterval.length = length;
                samplerOption->packetInterval.offset = offset;
                SetFlag(optionTemplate->flags, SAMPLER305);
                dbg_printf(" Sampling #305 found\n");
                break;
            case IPFIX_samplerRandomInterval:  // #50 deprecated - fall through
                dbg_printf(" Sampling #50 found\n");
            case IPFIX_samplingPacketSpace:  // #306
                samplerOption->spaceInterval.length = length;
                samplerOption->spaceInterval.offset = offset;
                SetFlag(optionTemplate->flags, SAMPLER306);
                dbg_printf(" Sampling #306 found\n");
                break;

            // nbar application information
            case NBAR_APPLICATION_DESC:
                nbarOption->desc.length = length;
                nbarOption->desc.offset = offset;
                SetFlag(optionTemplate->flags, NBAROPTIONS);
                dbg_printf(" Nbar option found\n");
                break;
            case NBAR_APPLICATION_ID:
                nbarOption->id.length = length;
                nbarOption->id.offset = offset;
                SetFlag(optionTemplate->flags, NBAROPTIONS);
                dbg_printf(" Nbar option found\n");
                break;
            case NBAR_APPLICATION_NAME:
                nbarOption->name.length = length;
                nbarOption->name.offset = offset;
                SetFlag(optionTemplate->flags, NBAROPTIONS);
                dbg_printf(" Nbar option found\n");
                break;

            // ifname
            case IPFIX_ingressInterface:
                ifnameOptionList->ingress.length = length;
                ifnameOptionList->ingress.offset = offset;
                SetFlag(optionTemplate->flags, IFNAMEOPTION);
                dbg_printf(" Ifname ingress option found\n");
                break;
            case IPFIX_interfaceDescription:
                ifnameOptionList->name.length = length;
                ifnameOptionList->name.offset = offset;
                SetFlag(optionTemplate->flags, IFNAMEOPTION);
                dbg_printf(" Ifname name option found\n");
                break;

            // vrfname
            case IPFIX_INGRESS_VRFID:
                vrfnameOptionList->ingress.length = length;
                vrfnameOptionList->ingress.offset = offset;
                SetFlag(optionTemplate->flags, VRFNAMEOPTION);
                dbg_printf(" Vrfname ingress option found\n");
                break;
            case IPFIX_VRFname:
                vrfnameOptionList->name.length = length;
                vrfnameOptionList->name.offset = offset;
                SetFlag(optionTemplate->flags, VRFNAMEOPTION);
                dbg_printf(" Vrfname name option found\n");
                break;

            // SysUpTime information
            case IPFIX_SystemInitTimeMiliseconds:
                optionTemplate->SysUpOption.length = length;
                optionTemplate->SysUpOption.offset = offset;
                SetFlag(optionTemplate->flags, SYSUPOPTION);
                dbg_printf(" SysUpTime option found\n");
                break;

            default:
                dbg_printf(" Skip this type: %u, length %u\n", type, length);
        }
        offset += length;
    }
    optionTemplate->optionSize = offset;

    // nbar requires the app ID as lookup key and at least a name or a description
    if (TestFlag(optionTemplate->flags, NBAROPTIONS)) {
        if (nbarOption->id.length == 0) {
            LogError("Process_ipfix: [%u] nbar option missing mandatory ID field - skip", exporter_entry->info.id);
            ClearFlag(optionTemplate->flags, NBAROPTIONS);
        } else if ((nbarOption->name.length + nbarOption->desc.length) == 0) {
            LogError("Process_ipfix: [%u] nbar option without name and description field - skip", exporter_entry->info.id);
            ClearFlag(optionTemplate->flags, NBAROPTIONS);
        }
    }

    dbg_printf("\n[%u] Option size: %" PRIu64 ", flags: %" PRIx64 "\n", exporter_entry->info.id, optionTemplate->optionSize, optionTemplate->flags);
    if (optionTemplate->flags) {
        // if it exists - remove old template on exporter with same ID
        templateList_t *template = newTemplate(exporter_entry, tableID);
        if (!template) {
            // newTemplate() logs the reason (template limit: once per exporter)
            dbg_printf("Process_ipfix: abort template add: %s line %d\n", __FILE__, __LINE__);
            free(optionTemplate);
            return;
        }
        template->data = optionTemplate;

        if ((optionTemplate->flags & SAMPLERFLAGS) == SAMPLERFLAGS) {
            dbg_printf("[%u] New Sampler information found\n", exporter_entry->info.id);
            SetFlag(template->type, SAMPLER_TEMPLATE);
        } else if ((optionTemplate->flags & SAMPLERSTDFLAGS) == SAMPLERSTDFLAGS) {
            dbg_printf("[%u] New std sampling information found\n", exporter_entry->info.id);
            SetFlag(template->type, SAMPLER_TEMPLATE);
        } else if ((optionTemplate->flags & STDMASK) == STDFLAGS) {
            dbg_printf("[%u] Old std sampling information found\n", exporter_entry->info.id);
            SetFlag(template->type, SAMPLER_TEMPLATE);
        } else if ((optionTemplate->flags & STDSAMPLING34) == STDSAMPLING34) {
            dbg_printf("[%u] Old std sampling information found - missing algorithm\n", exporter_entry->info.id);
            samplerOption->algorithm.length = 0;
            samplerOption->algorithm.offset = 0;
            SetFlag(template->type, SAMPLER_TEMPLATE);
        } else {
            dbg_printf("[%u] No Sampling information found\n", exporter_entry->info.id);
        }

        if (TestFlag(optionTemplate->flags, NBAROPTIONS)) {
            dbg_printf("[%u] found nbar options\n", exporter_entry->info.id);
            dbg_printf("[%u] id   length: %u, offset: %u\n", exporter_entry->info.id, nbarOption->id.length, nbarOption->id.offset);
            dbg_printf("[%u] name length: %u, offset: %u\n", exporter_entry->info.id, nbarOption->name.length, nbarOption->name.offset);
            dbg_printf("[%u] desc length: %u, offset: %u\n", exporter_entry->info.id, nbarOption->desc.length, nbarOption->desc.offset);
            optionTemplate->nbarOption.scopeSize = scopeSize;
            SetFlag(template->type, NBAR_TEMPLATE);
        } else {
            dbg_printf("[%u] No nbar information found\n", exporter_entry->info.id);
        }

        if (TestFlag(optionTemplate->flags, IFNAMEOPTION)) {
            dbg_printf("[%u] found ifname option\n", exporter_entry->info.id);
            dbg_printf("[%u] ingess length: %u\n", exporter_entry->info.id, optionTemplate->ifnameOption.ingress.length);
            dbg_printf("[%u] name length  : %u\n", exporter_entry->info.id, optionTemplate->ifnameOption.name.length);
            optionTemplate->ifnameOption.scopeSize = scopeSize;
            SetFlag(template->type, IFNAME_TEMPLATE);
        } else {
            dbg_printf("[%u] No ifname information found\n", exporter_entry->info.id);
        }

        if (TestFlag(optionTemplate->flags, VRFNAMEOPTION)) {
            dbg_printf("[%u] found vrfname option\n", exporter_entry->info.id);
            dbg_printf("[%u] ingess length: %u\n", exporter_entry->info.id, optionTemplate->vrfnameOption.ingress.length);
            dbg_printf("[%u] name length  : %u\n", exporter_entry->info.id, optionTemplate->vrfnameOption.name.length);
            optionTemplate->vrfnameOption.scopeSize = scopeSize;
            SetFlag(template->type, VRFNAME_TEMPLATE);
        } else {
            dbg_printf("[%u] No vrfname information found\n", exporter_entry->info.id);
        }

        if (TestFlag(optionTemplate->flags, SYSUPOPTION)) {
            dbg_printf("[%u] SysUp information found. length: %u\n", exporter_entry->info.id, optionTemplate->SysUpOption.length);
            SetFlag(template->type, SYSUPTIME_TEMPLATE);
        } else {
            dbg_printf("[%u] No SysUp information found\n", exporter_entry->info.id);
        }
        dbg_printf("\n[%u] template type: %x\n", exporter_entry->info.id, template->type);

    } else {
        free(optionTemplate);
    }

    processed_records++;
    dbg_printf("\n");

}  // End of Process_ipfix_option_templates

static void Process_ipfix_data(exporter_entry_t *exporter_entry, uint32_t ExportTime, void *data_flowset, FlowSource_t *fs,
                               dataTemplate_t *template) {
    uint32_t size_left = GET_FLOWSET_LENGTH(data_flowset) - 4;  // -4 for data flowset header -> id and length
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

    // map input buffer as a byte array
    uint8_t *inBuff = (uint8_t *)(data_flowset + 4);  // skip flowset header

    sequencer_t *sequencer = &(template->sequencer);

    dbg_printf("[%u] Process data flowset size: %u\n", exporter_entry->info.id, size_left);

    // reserve space in output stream for EXipReceivedVx
    uint32_t receivedSize = 0;
    if (fs->sa_family == PF_INET6)
        receivedSize = ExtensionsEnabled[EXipReceivedV6ID] ? EXipReceivedV6Size : 0;
    else
        receivedSize = ExtensionsEnabled[EXipReceivedV4ID] ? EXipReceivedV4Size : 0;

    while (size_left > 0) {
        if (size_left < 4) {  // rounding pads
            size_left = 0;
            continue;
        }

        // check for enough space in output buffer
        uint32_t outRecordSize = CalcOutRecordSize(sequencer, inBuff, size_left);

        if (!IsAvailable(fs->dataBlock, sizeof(recordHeaderV3_t) + outRecordSize + receivedSize)) {
            // flush block - get an empty one
            fs->dataBlock = WriteBlock(fs->nffile, fs->dataBlock);
        }

        unsigned buffAvail = BlockAvailable(fs->dataBlock);
        if (buffAvail == 0) {
            // this should really never occur, because the buffer gets flushed earlier
            LogError("Process_ipfix: output buffer size error. Skip ipfix record processing");
            dbg_printf("Process_ipfix: output buffer size error. Skip ipfix record processing");
            return;
        }

        void *outBuff;
        int redone = 0;
    REDO:
        // map file record to output buffer
        outBuff = GetCurrentCursor(fs->dataBlock);

        dbg_printf("[%u] Process data record: %u addr: %p, size_left: %u buff_avail: %u\n", exporter_entry->info.id, processed_records,
                   (void *)((ptrdiff_t)inBuff - (ptrdiff_t)data_flowset), size_left, buffAvail);

        // process record
        AddV3Header(outBuff, recordHeaderV3);

        // header data
        recordHeaderV3->nfversion = 10;
        recordHeaderV3->exporterID = exporter_entry->info.sysid;

        uint64_t stack[STACK_MAX];
        memset((void *)stack, 0, sizeof(stack));
        // A zero ICMP type/code is valid (for example, an echo reply). Use a
        // sentinel so it remains distinguishable from an absent IE.
        stack[STACK_ICMP] = UINT64_MAX;
        stack[STACK_ICMPTYPE] = UINT64_MAX;
        stack[STACK_ICMPCODE] = UINT64_MAX;
        // copy record data
        // keep space for the EXipReceived extension, which is added after the sequencer run
        size_t outAvail = (uint32_t)buffAvail > receivedSize ? (uint32_t)buffAvail - receivedSize : 0;
        int ret = SequencerRun(sequencer, inBuff, size_left, outBuff, outAvail, stack);
        switch (ret) {
            case SEQ_OK:
                break;
            case SEQ_ERROR:
                LogError("Process ipfix: Sequencer run error. Skip record processing");
                return;
                break;
            case SEQ_MEM_ERR:
                if (buffAvail == WRITE_BUFFSIZE) {
                    LogError("Process ipfix: Sequencer run error. buffer size too small");
                    return;
                }

                // request new and empty buffer
                dbg_printf("Process ipfix: Sequencer run - resize output buffer\n");
                // request new and empty buffer
                fs->dataBlock = WriteBlock(fs->nffile, fs->dataBlock);
                if (fs->dataBlock == NULL) {
                    return;
                }

                buffAvail = BlockAvailable(fs->dataBlock);
                if (buffAvail == 0) {
                    // this should really never occur, because the buffer gets flushed earlier
                    LogError("Process_ipfix: output buffer size error. Skip ipfix record processing");
                    dbg_printf("Process_ipfix: output buffer size error. Skip ipfix record processing");
                    return;
                }
                redone++;
                if (redone > 2) {
                    LogError("Process_ipfix: Redone loop - output buffer size error. Skip ipfix record processing");
                    return;
                }
                goto REDO;
                break;
        }

        // sanity check - prevent loop forever without ever consuming size_left
        if (sequencer->inLength == 0) {
            LogError("Process_ipfix: [%u] zero length data record. Skip record processing", exporter_entry->info.id);
            return;
        }

        dbg_printf("New record added with %u elements and size: %u, sequencer inLength: %zu, outLength: %zu\n", recordHeaderV3->numElements,
                   recordHeaderV3->size, sequencer->inLength, sequencer->outLength);

        recordHeaderV3->engineType = stack[STACK_ENGINETYPE];
        recordHeaderV3->engineID = stack[STACK_ENGINEID];

        // add router IP
        if (fs->sa_family == PF_INET6) {
            if (ExtensionsEnabled[EXipReceivedV6ID]) {
                PushExtension(recordHeaderV3, EXipReceivedV6, ipReceivedV6);
                uint64_t *ipv6 = (uint64_t *)fs->ipAddr.bytes;
                ipReceivedV6->ip[0] = ntohll(ipv6[0]);
                ipReceivedV6->ip[1] = ntohll(ipv6[1]);
                dbg_printf("Add IPv6 route IP extension\n");
            } else {
                dbg_printf("IPv6 route IP extension not enabled\n");
            }
        } else {
            if (ExtensionsEnabled[EXipReceivedV4ID]) {
                PushExtension(recordHeaderV3, EXipReceivedV4, ipReceivedV4);
                uint32_t ipv4;
                memcpy(&ipv4, fs->ipAddr.bytes + 12, 4);
                ipReceivedV4->ip = ntohl(ipv4);
                dbg_printf("Add IPv4 route IP extension\n");
            } else {
                dbg_printf("IPv4 route IP extension not enabled\n");
            }
        }

        dbg_printf("Record: %u elements, size: %u\n", recordHeaderV3->numElements, recordHeaderV3->size);

        outBuff += recordHeaderV3->size;
        inBuff += sequencer->inLength;
        size_left -= sequencer->inLength;

        processed_records++;
        exporter_ipfix->PacketSequence++;

        // handle sampling
        uint64_t packetInterval = 1;
        uint64_t spaceInterval = 0;
        uint64_t intervalTotal = 0;
        // either 0 for no sampler or announced samplerID
        uint32_t sampler_id = stack[STACK_SAMPLER];
        sampler_t *sampler = exporter_entry->sampler;
        sampler_t *overwriteSampler = NULL;
        sampler_t *defaultSampler = NULL;
        sampler_t *genericSampler = NULL;
        while (sampler) {
            if (sampler->record.id == sampler_id) break;
            if (sampler->record.id == SAMPLER_OVERWRITE) overwriteSampler = sampler;
            if (sampler->record.id == SAMPLER_DEFAULT) defaultSampler = sampler;
            if (sampler->record.id == SAMPLER_GENERIC) genericSampler = sampler;
            sampler = sampler->next;
        }

        EXsamplerInfo_t *samplerInfo = (EXsamplerInfo_t *)sequencer->offsetCache[EXsamplerInfoID];
        if (samplerInfo) {
            samplerInfo->exporter_sysid = exporter_entry->info.sysid;
        }

        if (overwriteSampler) {
            // hard overwrite sampling
            packetInterval = overwriteSampler->record.packetInterval;
            spaceInterval = overwriteSampler->record.spaceInterval;
            SetFlag(recordHeaderV3->flags, V3_FLAG_SAMPLED);
            dbg_printf("[%u] Overwrite sampling - packet interval: %" PRIu64 ", packet space: %" PRIu64 "\n", exporter_entry->info.id, packetInterval,
                       spaceInterval);
        } else if (sampler) {
            // individual assigned sampler ID
            packetInterval = sampler->record.packetInterval;
            spaceInterval = sampler->record.spaceInterval;
            SetFlag(recordHeaderV3->flags, V3_FLAG_SAMPLED);
            dbg_printf("[%u] Found assigned sampler ID %u - packet interval: %" PRIu64 ", packet space: %" PRIu64 "\n", exporter_entry->info.id,
                       sampler_id, packetInterval, spaceInterval);
        } else if (genericSampler) {
            // global sampler ID
            packetInterval = genericSampler->record.packetInterval;
            spaceInterval = genericSampler->record.spaceInterval;
            SetFlag(recordHeaderV3->flags, V3_FLAG_SAMPLED);
            dbg_printf("[%u] Found generic sampler - packet interval: %" PRIu64 ", packet space: %" PRIu64 "\n", exporter_entry->info.id,
                       packetInterval, spaceInterval);
        } else if (defaultSampler) {
            // static default sampler
            packetInterval = defaultSampler->record.packetInterval;
            spaceInterval = defaultSampler->record.spaceInterval;
            SetFlag(recordHeaderV3->flags, V3_FLAG_SAMPLED);
            dbg_printf("[%u] Found static default sampler - packet interval: %" PRIu64 ", packet space: %" PRIu64 "\n", exporter_entry->info.id,
                       packetInterval, spaceInterval);
        }
        intervalTotal = packetInterval + spaceInterval;

        // update first_seen, last_seen
        EXgenericFlow_t *genericFlow = sequencer->offsetCache[EXgenericFlowID];
        if (genericFlow) {
            // add time received
            genericFlow->msecReceived = ((uint64_t)fs->received.tv_sec * 1000LL) + (uint64_t)((uint64_t)fs->received.tv_usec / 1000LL);

            // map duration to msecLast
            if (genericFlow->msecFirst && genericFlow->msecLast == 0 && stack[STACK_DURATION])
                genericFlow->msecLast = genericFlow->msecFirst + stack[STACK_DURATION];

            // if timestamps relative to sysupTime
            // record sysuptime overwrites option template sysuptime
            if (stack[STACK_SYSUPTIME] && stack[STACK_MSECFIRST]) {
                dbg_printf("Calculate first/last from record SysUpTime\n");
                genericFlow->msecFirst = stack[STACK_SYSUPTIME] + stack[STACK_MSECFIRST];
                genericFlow->msecLast = stack[STACK_SYSUPTIME] + stack[STACK_MSECLAST];
            } else if (exporter_ipfix->SysUpTime && stack[STACK_MSECFIRST]) {
                dbg_printf("Calculate first/last from option SysUpTime\n");
                genericFlow->msecFirst = exporter_ipfix->SysUpTime + stack[STACK_MSECFIRST];
                genericFlow->msecLast = exporter_ipfix->SysUpTime + stack[STACK_MSECLAST];
            } else if (stack[STACK_NTPFIRST]) {
                dbg_printf("first/last NTP abs.\n");
                genericFlow->msecFirst = NTP64ToMilliseconds(stack[STACK_NTPFIRST]);
                genericFlow->msecLast = NTP64ToMilliseconds(stack[STACK_NTPLAST]);
            } else if (stack[STACK_SECFIRST]) {
                dbg_printf("first/last sec abs.\n");
                genericFlow->msecFirst = stack[STACK_SECFIRST] * (uint64_t)1000;
                genericFlow->msecLast = stack[STACK_SECLAST] * (uint64_t)1000;
            } else if (stack[STACK_DELTAFIRST]) {
                dbg_printf("delta first/last usec.\n");
                genericFlow->msecFirst = (uint64_t)ExportTime * (uint64_t)1000 - stack[STACK_DELTAFIRST] / (uint64_t)1000;
                genericFlow->msecLast = (uint64_t)ExportTime * (uint64_t)1000 - stack[STACK_DELTALAST] / (uint64_t)1000;
            }

            UpdateFirstLast(fs->nffile, genericFlow->msecFirst, genericFlow->msecLast);
            dbg_printf("msecFirst: %" PRIu64 "\n", genericFlow->msecFirst);
            dbg_printf("msecLast : %" PRIu64 "\n", genericFlow->msecLast);
            dbg_printf("packets : %" PRIu64 "\n", genericFlow->inPackets);
            dbg_printf("bytes : %" PRIu64 "\n", genericFlow->inBytes);

            if (spaceInterval > 0) {
                genericFlow->inPackets = genericFlow->inPackets * intervalTotal / (uint64_t)packetInterval;
                genericFlow->inBytes = genericFlow->inBytes * intervalTotal / (uint64_t)packetInterval;
            }

            switch (genericFlow->proto) {
                case IPPROTO_ICMPV6:
                case IPPROTO_ICMP:
                    fs->nffile->stat_record->numflows_icmp++;
                    fs->nffile->stat_record->numpackets_icmp += genericFlow->inPackets;
                    fs->nffile->stat_record->numbytes_icmp += genericFlow->inBytes;
                    // fix odd CISCO behaviour for ICMP port/type in src port
                    if (genericFlow->srcPort != 0) {
                        uint8_t *s1 = (uint8_t *)&(genericFlow->srcPort);
                        uint8_t *s2 = (uint8_t *)&(genericFlow->dstPort);
                        s2[0] = s1[1];
                        s2[1] = s1[0];
                        genericFlow->srcPort = 0;
                    }
                    if (stack[STACK_ICMP] != UINT64_MAX) {
                        genericFlow->dstPort = stack[STACK_ICMP];
                    } else if (stack[STACK_ICMPTYPE] != UINT64_MAX || stack[STACK_ICMPCODE] != UINT64_MAX) {
                        uint64_t type = stack[STACK_ICMPTYPE] == UINT64_MAX ? 0 : stack[STACK_ICMPTYPE];
                        uint64_t code = stack[STACK_ICMPCODE] == UINT64_MAX ? 0 : stack[STACK_ICMPCODE];
                        genericFlow->dstPort = (type << 8) + code;
                    }
                    break;
                case IPPROTO_TCP:
                    fs->nffile->stat_record->numflows_tcp++;
                    fs->nffile->stat_record->numpackets_tcp += genericFlow->inPackets;
                    fs->nffile->stat_record->numbytes_tcp += genericFlow->inBytes;
                    genericFlow->dstPort = stack[STACK_DSTPORT];
                    break;
                case IPPROTO_UDP:
                    fs->nffile->stat_record->numflows_udp++;
                    fs->nffile->stat_record->numpackets_udp += genericFlow->inPackets;
                    fs->nffile->stat_record->numbytes_udp += genericFlow->inBytes;
                    genericFlow->dstPort = stack[STACK_DSTPORT];
                    break;
                default:
                    fs->nffile->stat_record->numflows_other++;
                    fs->nffile->stat_record->numpackets_other += genericFlow->inPackets;
                    fs->nffile->stat_record->numbytes_other += genericFlow->inBytes;
            }

            exporter_entry->flows++;
            fs->nffile->stat_record->numflows++;
            fs->nffile->stat_record->numpackets += genericFlow->inPackets;
            fs->nffile->stat_record->numbytes += genericFlow->inBytes;

            uint32_t exporterIdent = MetricExporterID(recordHeaderV3);
            UpdateMetric(fs->nffile->ident, exporterIdent, genericFlow);
        }

        EXcntFlow_t *cntFlow = sequencer->offsetCache[EXcntFlowID];
        if (cntFlow) {
            // sampling > 1
            if (spaceInterval > 0) {
                cntFlow->outPackets = cntFlow->outPackets * intervalTotal / (uint64_t)packetInterval;
                cntFlow->outBytes = cntFlow->outBytes * intervalTotal / (uint64_t)packetInterval;
            }
            if (cntFlow->flows == 0) cntFlow->flows++;
            fs->nffile->stat_record->numpackets += cntFlow->outPackets;
            fs->nffile->stat_record->numbytes += cntFlow->outBytes;
        }

        // if observation extension is used but no domainID, take it from the ipfix header
        EXobservation_t *observation = sequencer->offsetCache[EXobservationID];
        if (observation) {
            if (observation->domainID == 0) observation->domainID = exporter_entry->info.id;
        }

        // XXX decode packet content
        EXinmonFrame_t *inmonFrame = sequencer->offsetCache[EXinmonFrameID];
        if (inmonFrame) {
            // XXX todo
            // decode packet
        }

        if (printRecord) {
            flow_record_short(stdout, recordHeaderV3);
        }

        fs->dataBlock->size += recordHeaderV3->size;
        fs->dataBlock->NumRecords++;

        // buffer size sanity check
        if (fs->dataBlock->size > WRITE_BUFFSIZE) {
            // should never happen
            LogError("### Software error ###: %s line %d", __FILE__, __LINE__);
            LogError("Process ipfix: Output buffer overflow! Flush buffer and skip records.");
            LogError("Buffer size: %u > %u", fs->dataBlock->size, WRITE_BUFFSIZE);

            // reset buffer
            fs->dataBlock->size = 0;
            fs->dataBlock->NumRecords = 0;
            return;
        }
    }

}  // End of Process_ipfix_data

static inline void Process_ipfix_sampler_option_data(exporter_entry_t *exporter_entry, FlowSource_t *fs, templateList_t *template,
                                                     void *data_flowset) {
    uint32_t size_left = GET_FLOWSET_LENGTH(data_flowset) - 4;  // -4 for data flowset header -> id and length
    dbg_printf("[%u] Process sampler option data flowset size: %u\n", exporter_entry->info.id, size_left);

    // map input buffer as a byte array
    uint8_t *in = (uint8_t *)(data_flowset + 4);  // skip flowset header

    optionTemplate_t *optionTemplate = (optionTemplate_t *)template->data;
    struct samplerOption_s *samplerOption = &(optionTemplate->samplerOption);

    if ((optionTemplate->flags & SAMPLERSTDFLAGS) != 0) {
        sampler_record_t sampler_record = {0};

        if (CHECK_OPTION_DATA(size_left, samplerOption->id)) {
            sampler_record.id = Get_val(in, samplerOption->id.offset, samplerOption->id.length);
        }
        if (CHECK_OPTION_DATA(size_left, samplerOption->algorithm)) {
            sampler_record.algorithm = Get_val(in, samplerOption->algorithm.offset, samplerOption->algorithm.length);
        }
        if (CHECK_OPTION_DATA(size_left, samplerOption->packetInterval)) {
            sampler_record.packetInterval = Get_val(in, samplerOption->packetInterval.offset, samplerOption->packetInterval.length);
        }
        if (CHECK_OPTION_DATA(size_left, samplerOption->spaceInterval)) {
            sampler_record.spaceInterval = Get_val(in, samplerOption->spaceInterval.offset, samplerOption->spaceInterval.length);
        }

        if (sampler_record.packetInterval == 0) {
            // map plain interval data into packet space/interval
            sampler_record.packetInterval = 1;
            if (sampler_record.spaceInterval) {
                sampler_record.spaceInterval--;
            } else {
                LogError("Process_ipfix_option: Zero sampling interval -> sampling == 1", __FILE__, __LINE__);
            }
        }

        dbg_printf("Extracted Sampler data:\n");
        if (sampler_record.id == 0) {
            sampler_record.id = SAMPLER_GENERIC;
            dbg_printf("New std sampler: algorithm : %u, packet interval: %u, packet space: %u\n", sampler_record.algorithm,
                       sampler_record.packetInterval, sampler_record.spaceInterval);
        } else {
            dbg_printf("ID : %" PRId64 ", algorithm : %u, packet interval: %u, packet space: %u\n", sampler_record.id, sampler_record.algorithm,
                       sampler_record.packetInterval, sampler_record.spaceInterval);
        }

        InsertSampler(fs, exporter_entry, &sampler_record);
        return;
    }

    if ((optionTemplate->flags & STDMASK) != 0) {
        sampler_record_t sampler_record = {0};

        // map plain interval data into packet space/interval
        sampler_record.id = SAMPLER_GENERIC;
        sampler_record.packetInterval = 1;
        if (CHECK_OPTION_DATA(size_left, samplerOption->algorithm)) {
            sampler_record.algorithm = Get_val(in, samplerOption->algorithm.offset, samplerOption->algorithm.length);
        }
        if (CHECK_OPTION_DATA(size_left, samplerOption->spaceInterval)) {
            sampler_record.spaceInterval = Get_val(in, samplerOption->spaceInterval.offset, samplerOption->spaceInterval.length);
            if (sampler_record.spaceInterval) {
                sampler_record.spaceInterval--;
            } else {
                LogError("Process_ipfix_option: Zero sampling interval -> sampling == 1", __FILE__, __LINE__);
            }
        }
        dbg_printf("ID : %" PRId64 ", algorithm : %u, packet interval: %u, packet space: %u\n", sampler_record.id, sampler_record.algorithm,
                   sampler_record.packetInterval, sampler_record.spaceInterval);

        InsertSampler(fs, exporter_entry, &sampler_record);
    }
    processed_records++;

}  // End of Process_ipfix_sampler_option_data

static void Process_ipfix_nbar_option_data(exporter_entry_t *exporter_entry, FlowSource_t *fs, templateList_t *template, void *data_flowset) {
    uint32_t size_left = GET_FLOWSET_LENGTH(data_flowset) - 4;  // -4 for data flowset header -> id and length
    dbg_printf("[%u] Process nbar option data flowset size: %u\n", exporter_entry->info.id, size_left);

    optionTemplate_t *optionTemplate = (optionTemplate_t *)template->data;
    struct nbarOptionList_s *nbarOption = &(optionTemplate->nbarOption);

    // map input buffer as a byte array
    uint8_t *inBuff = (uint8_t *)(data_flowset + 4);  // skip flowset header
    // data size
    size_t data_size = nbarOption->id.length + nbarOption->name.length + nbarOption->desc.length;
    // size of record
    size_t option_size = optionTemplate->optionSize;
    if (option_size == 0 || option_size > size_left) {
        LogError("Process_nbar_option: nbar option size error: option size: %zu, size left: %u", option_size, size_left);
        return;
    }
    // number of records in data
    unsigned numRecords = size_left / option_size;
    dbg_printf("[%u] nbar option data - records: %u, size: %zu\n", exporter_entry->info.id, numRecords, option_size);

    if (numRecords == 0) {
        LogError("Process_nbar_option: nbar option size error: option size: %zu, size left: %u", option_size, size_left);
        return;
    }
    if (nbarOption->name.length == 0 && nbarOption->desc.length == 0) {
        LogInfo("Process_nbar_option: nbar name and description length 0 - skip data");
        return;
    }

    size_t elementSize = data_size;
    size_t align = elementSize & 0x3;
    if (align) {
        elementSize += 4 - align;
    }

    // at least one element must fit into the uint16_t sized array record
    if (elementSize == 0 || elementSize > (UINT16_MAX - sizeof(arrayRecordHeader_t) - sizeof(NbarAppInfo_t))) {
        LogError("Process_nbar_option: [%u] invalid nbar element size: %zu", exporter_entry->info.id, elementSize);
        return;
    }

    size_t maxRecords = (UINT16_MAX - sizeof(arrayRecordHeader_t) - sizeof(NbarAppInfo_t)) / elementSize;
    if (numRecords > maxRecords) {
        LogError("Process_nbar_option: [%u] nbar record count %u would overflow array header - truncating to %zu", exporter_entry->info.id,
                 numRecords, maxRecords);
        numRecords = maxRecords;
        size_left = (uint32_t)(numRecords * option_size);
    }

    size_t total_size = sizeof(arrayRecordHeader_t) + sizeof(NbarAppInfo_t) + numRecords * elementSize;
    dbg_printf("nbar elementSize: %zu, totalSize: %zu\n", elementSize, total_size);

    // output buffer size check for all expected records
    if (!IsAvailable(fs->dataBlock, total_size)) {
        // flush block - get an empty one
        fs->dataBlock = WriteBlock(fs->nffile, fs->dataBlock);
    }

    void *outBuff = GetCurrentCursor(fs->dataBlock);
    // push nbar header
    AddArrayHeader(outBuff, nbarHeader, NbarRecordType, elementSize);

    // put array info descriptor next
    NbarAppInfo_t *NbarInfo = (NbarAppInfo_t *)(outBuff + sizeof(arrayRecordHeader_t));
    nbarHeader->size += sizeof(NbarAppInfo_t);

    // info record for each element in array
    NbarInfo->app_id_length = nbarOption->id.length;
    NbarInfo->app_name_length = nbarOption->name.length;
    NbarInfo->app_desc_length = nbarOption->desc.length;
    dbg_printf("NBAR idLength: %u, nameLength: %u, descLength: %u\n", nbarOption->id.length, nbarOption->name.length, nbarOption->desc.length);

    dbg(int cnt = 0);
    while (size_left >= option_size) {
        // push nbar app info record
        uint8_t *p;
        PushArrayNextElement(nbarHeader, p, uint8_t);
        // copy data
        // id octet array
        memcpy(p, inBuff + nbarOption->id.offset, nbarOption->id.length);
        p += nbarOption->id.length;

        // name string
        memcpy(p, inBuff + nbarOption->name.offset, nbarOption->name.length);
        uint32_t state = UTF8_ACCEPT;
        int err = 0;
        if (validate_utf8(&state, (char *)p, nbarOption->name.length) == UTF8_REJECT) {
            LogError("Process_nbar_option: validate_utf8() %s line %d: %s", __FILE__, __LINE__, "invalid utf8 nbar name");
            err = 1;
        }
        if (nbarOption->name.length) p[nbarOption->name.length - 1] = '\0';
        p += nbarOption->name.length;

        // description string
        memcpy(p, inBuff + nbarOption->desc.offset, nbarOption->desc.length);
        state = UTF8_ACCEPT;
        if (validate_utf8(&state, (char *)p, nbarOption->desc.length) == UTF8_REJECT) {
            LogError("Process_nbar_option: validate_utf8() %s line %d: %s", __FILE__, __LINE__, "invalid utf8 nbar description");
            err = 1;
        }
        if (nbarOption->desc.length) p[nbarOption->desc.length - 1] = '\0';
#ifdef DEVEL
        cnt++;
        if (err == 0) {
            printf("nbar record: %d, ", cnt);
            uint8_t *u = (uint8_t *)(p - nbarOption->name.length - nbarOption->id.length);
            for (int i = 0; i < nbarOption->id.length; i++) printf("%02X ", *((uint8_t *)u++));

            printf("nbar record: %d, ", cnt);
            if (nbarOption->name.length)
                printf("name: %s, ", p - nbarOption->name.length);
            else
                printf("name: <empty>");
            if (nbarOption->desc.length)
                printf("desc: %s\n", p);
            else
                printf("desc: <empty>\n");
        } else {
            printf("Invalid nbar information - skip record\n");
        }
#endif

        // in case of an err we do no store this record
        if (err != 0) {
            nbarHeader->numElements--;
            nbarHeader->size -= elementSize;
        }
        inBuff += option_size;
        size_left -= option_size;
    }

    // update data block header
    fs->dataBlock->size += nbarHeader->size;
    fs->dataBlock->NumRecords++;

    if (size_left > 7) {
        LogInfo("Process nbar data record - %u extra bytes", size_left);
    }
    processed_records++;

    dbg_printf("nbar processed: %u records - header: size: %u, type: %u, numelements: %u, elementSize: %u\n", numRecords, nbarHeader->size,
               nbarHeader->type, nbarHeader->numElements, nbarHeader->elementSize);
}  // End of Process_ipfix_nbar_option_data

static void Process_ifvrf_option_data(exporter_entry_t *exporter_entry, FlowSource_t *fs, int type, templateList_t *template, void *data_flowset) {
    uint32_t size_left = GET_FLOWSET_LENGTH(data_flowset) - 4;  // -4 for data flowset header -> id and length
    dbg_printf("[%u] Process ifvrf option data flowset size: %u\n", exporter_entry->info.id, size_left);

    uint32_t recordType = 0;
    optionTemplate_t *optionTemplate = (optionTemplate_t *)template->data;
    struct nameOptionList_s *nameOption = NULL;
    switch (type) {
        case IFNAME_TEMPLATE:
            nameOption = &(optionTemplate->ifnameOption);
            recordType = IfNameRecordType;
            dbg_printf("[%u] Process if name option data flowset size: %u\n", exporter_entry->info.id, size_left);
            break;
        case VRFNAME_TEMPLATE:
            nameOption = &(optionTemplate->vrfnameOption);
            recordType = VrfNameRecordType;
            dbg_printf("[%u] Process vrf name option data flowset size: %u\n", exporter_entry->info.id, size_left);
            break;
        default:
            LogError("Unknown array record type: %d", type);
            return;

            // unreached
            break;
    }

    // map input buffer as a byte array
    uint8_t *inBuff = (uint8_t *)(data_flowset + 4);  // skip flowset header
    // data size
    size_t data_size = nameOption->name.length + sizeof(uint32_t);
    // size of record
    size_t option_size = optionTemplate->optionSize;
    if (option_size == 0 || option_size > size_left) {
        LogError("Process_ifvrf_option: nbar option size error: option size: %zu, size left: %u", option_size, size_left);
        return;
    }
    // number of records in data
    unsigned numRecords = size_left / option_size;
    dbg_printf("[%u] name option data - records: %u, size: %zu\n", exporter_entry->info.id, numRecords, option_size);

    if (numRecords == 0) {
        LogError("Process_ifvrf_option: nbar option size error: option size: %zu, size left: %u", option_size, size_left);
        return;
    }

    size_t elementSize = data_size;
    size_t align = elementSize & 0x3;
    if (align) {
        elementSize += 4 - align;
    }

    // at least one element must fit into the uint16_t sized array record
    if (elementSize > (UINT16_MAX - sizeof(arrayRecordHeader_t) - sizeof(uint32_t))) {
        LogError("Process_ifvrf_option: [%u] invalid name element size: %zu", exporter_entry->info.id, elementSize);
        return;
    }

    size_t maxRecords = (UINT16_MAX - sizeof(arrayRecordHeader_t) - sizeof(uint32_t)) / elementSize;
    if (numRecords > maxRecords) {
        LogError("Process_ifvrf_option: [%u] name record count %u would overflow array header - truncating to %zu", exporter_entry->info.id,
                 numRecords, maxRecords);
        numRecords = maxRecords;
        size_left = (uint32_t)(numRecords * option_size);
    }

    size_t total_size = sizeof(arrayRecordHeader_t) + sizeof(uint32_t) + numRecords * elementSize;
    dbg_printf("name elementSize: %zu, totalSize: %zu\n", elementSize, total_size);

    // output buffer size check for all expected records
    if (!IsAvailable(fs->dataBlock, total_size)) {
        // flush block - get an empty one
        fs->dataBlock = WriteBlock(fs->nffile, fs->dataBlock);
    }

    void *outBuff = GetCurrentCursor(fs->dataBlock);
    // push nbar header
    AddArrayHeader(outBuff, nameHeader, recordType, elementSize);

    // put array info descriptor next
    uint32_t *nameSize = (uint32_t *)(outBuff + sizeof(arrayRecordHeader_t));
    nameHeader->size += sizeof(uint32_t);

    // info record for each element in array
    *nameSize = nameOption->name.length;

    dbg(unsigned cnt = 0);
    while (size_left >= option_size) {
        // push nbar app info record
        uint8_t *p;
        PushArrayNextElement(nameHeader, p, uint8_t);

        // copy data
        // ingress ID
        uint32_t val = 0;
        for (int i = 0; i < nameOption->ingress.length; i++) val = (val << 8) + *((uint8_t *)(inBuff + nameOption->ingress.offset + i));

        uint32_t *ingress = (uint32_t *)p;
        *ingress = val;
        p += sizeof(uint32_t);

        // name string
        memcpy(p, inBuff + nameOption->name.offset, nameOption->name.length);
        uint32_t state = UTF8_ACCEPT;
        int err = 0;
        if (validate_utf8(&state, (char *)p, nameOption->name.length) == UTF8_REJECT) {
            LogError("Process_name_option: validate_utf8() %s line %d: %s", __FILE__, __LINE__, "invalid utf8 if/vrf name");
            err = 1;
        }
        p[nameOption->name.length - 1] = '\0';
#ifdef DEVEL
        if (err == 0) {
            printf("name record: %u: ingress: %d, %s\n", cnt, val, p);
        } else {
            printf("Invalid name information - skip record\n");
        }
        cnt++;
#endif
        p += nameOption->name.length;

        // in case of an err we do no store this record
        if (err != 0) {
            nameHeader->numElements--;
            nameHeader->size -= elementSize;
        }
        inBuff += option_size;
        size_left -= option_size;
    }

    // update data block header
    fs->dataBlock->size += nameHeader->size;
    fs->dataBlock->NumRecords++;

    if (size_left > 7) {
        LogInfo("Process ifvrf data record - %u extra bytes", size_left);
    }
    processed_records++;

    dbg_printf("if/vrf name processed: %u records - header: size: %u, type: %u, numelements: %u, elementSize: %u\n", numRecords, nameHeader->size,
               nameHeader->type, nameHeader->numElements, nameHeader->elementSize);

}  // End of Process_ifvrf_option_data

static void Process_ipfix_SysUpTime_option_data(exporter_entry_t *exporter_entry, templateList_t *template, void *data_flowset) {
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);
    uint32_t size_left = GET_FLOWSET_LENGTH(data_flowset) - 4;  // -4 for data flowset header -> id and length
    dbg_printf("[%u] Process sysup option data flowset size: %u\n", exporter_entry->info.id, size_left);

    optionTemplate_t *optionTemplate = (optionTemplate_t *)template->data;

    // map input buffer as a byte array
    uint8_t *in = (uint8_t *)(data_flowset + 4);  // skip flowset header
    if (CHECK_OPTION_DATA(size_left, optionTemplate->SysUpOption)) {
        exporter_ipfix->SysUpTime = Get_val(in, optionTemplate->SysUpOption.offset, optionTemplate->SysUpOption.length);
        dbg_printf("Extracted SysUpTime : %" PRIu64 "\n", exporter_ipfix->SysUpTime);
    } else {
        LogError("Process_ipfix_option: %s line %d: Not enough data for option data", __FILE__, __LINE__);
        return;
    }

}  // End of Process_ipfix_SysUpTime_option_data

static void ProcessOptionFlowset(exporter_entry_t *exporter_entry, FlowSource_t *fs, templateList_t *template, void *data_flowset) {
    if (TestFlag(template->type, SAMPLER_TEMPLATE)) {
        dbg_printf("Found sampler option table\n");
        Process_ipfix_sampler_option_data(exporter_entry, fs, template, data_flowset);
    }
    if (TestFlag(template->type, NBAR_TEMPLATE)) {
        dbg_printf("Found nbar option table\n");
        Process_ipfix_nbar_option_data(exporter_entry, fs, template, data_flowset);
    }
    if (TestFlag(template->type, IFNAME_TEMPLATE)) {
        dbg_printf("Found ifname option data\n");
        Process_ifvrf_option_data(exporter_entry, fs, IFNAME_TEMPLATE, template, data_flowset);
    }

    if (TestFlag(template->type, VRFNAME_TEMPLATE)) {
        dbg_printf("Found vrfname option data\n");
        Process_ifvrf_option_data(exporter_entry, fs, VRFNAME_TEMPLATE, template, data_flowset);
    }
    if (TestFlag(template->type, SYSUPTIME_TEMPLATE)) {
        dbg_printf("Found SysUpTime option data\n");
        Process_ipfix_SysUpTime_option_data(exporter_entry, template, data_flowset);
    }

    processed_records++;

}  // End of ProcessOptionFlowset

void Process_IPFIX(void *in_buff, ssize_t in_buff_cnt, FlowSource_t *fs) {
#ifdef DEVEL
    static uint32_t pkg_num = 1;
    printf("Process_ipfix: Next packet: %i\n", pkg_num);
#endif

    ssize_t size_left = in_buff_cnt;
    if (size_left < IPFIX_HEADER_LENGTH) {
        LogError("Process_ipfix: Too little data for ipfix packet: '%lli'", (long long)size_left);
        return;
    }

    ipfix_header_t *ipfix_header = (ipfix_header_t *)in_buff;
    uint16_t messageLength = ntohs(ipfix_header->Length);
    if (messageLength < IPFIX_HEADER_LENGTH || messageLength > (size_t)in_buff_cnt) {
        LogError("Process_ipfix: invalid message length %u for datagram size %zd", messageLength, in_buff_cnt);
        return;
    }
    size_left = messageLength;
    uint32_t ExportTime = ntohl(ipfix_header->ExportTime);
    uint32_t Sequence = ntohl(ipfix_header->LastSequence);

    uint32_t ObservationDomain = ntohl(ipfix_header->ObservationDomain);
    exporter_entry_t *exporter_entry = getExporter(fs, ObservationDomain);
    if (!exporter_entry) {
        // getExporter() logs the reason (table full: once)
        dbg_printf("Process_ipfix: Exporter NULL: Abort ipfix record processing\n");
        return;
    }
    exporter_entry->packets++;
    exporter_ipfix_t *exporter_ipfix = &(exporter_entry->version.ipfix);

    // exporter->PacketSequence = Sequence;
    void *flowset_header = (void *)ipfix_header + IPFIX_HEADER_LENGTH;
    size_left -= IPFIX_HEADER_LENGTH;

    dbg_printf("\n[%u] process packet: %u, export time: %s, TemplateRecords: %" PRIu64 ", DataRecords: %" PRIu64 ", buffer: %zd \n",
               ObservationDomain, pkg_num++, UNIX2ISO(ExportTime), exporter_ipfix->TemplateRecords, exporter_ipfix->DataRecords, size_left);
    dbg_printf("[%u] Sequence: %u\n", ObservationDomain, Sequence);

    // sequence check - difficult for ipfix, as *all* data records count
    // 2^32 wrap is handled automatically as both counters overflow
    if (Sequence != exporter_ipfix->PacketSequence) {
        if (exporter_ipfix->DataRecords != 0) {
            // sync sequence on first data record without error report
            fs->nffile->stat_record->sequence_failure++;
            exporter_entry->sequence_failure++;
            dbg_printf("[%u] Sequence check failed: last seq: %u, seq %u\n", exporter_entry->info.id, Sequence, exporter_ipfix->PacketSequence);
        } else {
            dbg_printf("[%u] Sync Sequence: %u\n", exporter_entry->info.id, Sequence);
        }
        exporter_ipfix->PacketSequence = Sequence;
    } else {
        dbg_printf("[%u] Sequence check ok\n", exporter_entry->info.id);
    }

    // iterate over all set
    uint32_t flowset_length = 0;
    while (size_left) {
        uint16_t flowset_id;
        if (size_left < 4) {
            return;
        }

        // grab flowset header
        flowset_header = flowset_header + flowset_length;
        flowset_id = GET_FLOWSET_ID(flowset_header);
        flowset_length = GET_FLOWSET_LENGTH(flowset_header);

        dbg_printf("Process_ipfix: Next flowset id %u, length %u, buffersize: %zi\n", flowset_id, flowset_length, size_left);

        if (flowset_length == 0) {
            /* 	this should never happen, as 4 is an empty flowset
                    and smaller is an illegal flowset anyway ...
                    if it happens, we can't determine the next flowset, so skip the entire export
               packet
             */
            LogError("Process_ipfix: flowset zero length error.");
            dbg_printf("Process_ipfix: flowset zero length error.\n");
            return;
        }

        // possible padding
        if (flowset_length <= 4) {
            return;
        }

        if (flowset_length > size_left) {
            LogError("Process_ipfix: flowset length error. Expected bytes: %u > buffersize: %lli", flowset_length, (long long)size_left);
            return;
        }

        switch (flowset_id) {
            case IPFIX_TEMPLATE_FLOWSET_ID:
                exporter_ipfix->TemplateRecords++;
                dbg_printf("Process template flowset, length: %u\n", flowset_length);
                Process_ipfix_templates(exporter_entry, flowset_header, flowset_length);
                break;
            case IPFIX_OPTIONS_FLOWSET_ID:
                // option_flowset = (option_template_flowset_t *)flowset_header;
                exporter_ipfix->TemplateRecords++;
                dbg_printf("Process option template flowset, length: %u\n", flowset_length);
                Process_ipfix_option_templates(exporter_entry, flowset_header);
                break;
            default: {
                if (flowset_id < IPFIX_MIN_RECORD_FLOWSET_ID) {
                    dbg_printf("Invalid flowset id: %u. Skip flowset\n", flowset_id);
                    LogError("Process_ipfix: Invalid flowset id: %u. Skip flowset", flowset_id);
                } else {
                    dbg_printf("Process data flowset, length: %u\n", flowset_length);
                    templateList_t *template = getTemplate(exporter_entry, flowset_id);
                    if (template) {
                        if (TestFlag(template->type, DATA_TEMPLATE)) {
                            dbg_printf("Process ipfix data\n");
                            Process_ipfix_data(exporter_entry, ExportTime, flowset_header, fs, (dataTemplate_t *)template->data);
                            exporter_ipfix->DataRecords++;
                        } else {
                            dbg_printf("Process ipfix option\n");
                            ProcessOptionFlowset(exporter_entry, fs, template, flowset_header);
                        }
                    } else {
                        dbg_printf("No template with id: %u, Skip length: %u\n", flowset_id, flowset_length);
                    }
                }
            }
        }  // End of switch

        // next record
        size_left -= flowset_length;

    }  // End of while

}  // End of Process_IPFIX
