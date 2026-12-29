#!/usr/bin/env python3
#  This file is part of the nfdump project.
#
#  Copyright (c) 2026, Peter Haag
#  All rights reserved.
#
#  Redistribution and use in source and binary forms, with or without
#  modification, are permitted provided that the following conditions are met:
#
#   * Redistributions of source code must retain the above copyright notice,
#     this list of conditions and the following disclaimer.
#   * Redistributions in binary form must reproduce the above copyright notice,
#     this list of conditions and the following disclaimer in the documentation
#     and/or other materials provided with the distribution.
#   * Neither the name of Peter Haag nor the names of its contributors may be
#     used to endorse or promote products derived from this software without
#     specific prior written permission.
#
#  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
#  AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
#  IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
#  ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
#  LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
#  CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
#  SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
#  INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
#  CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
#  ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
#  POSSIBILITY OF SUCH DAMAGE.
#
# Send crafted IPFIX and NetFlow v9 packets to a collector on 127.0.0.1 for regression tests.
# usage: ipfixgen.py <port> <case>
#
# cases:
#   bigrec  template with two var length payload fields (YAF PEN 6871: payload and
#           reverse payload), followed by three data records, one per datagram:
#             1. one payload, which grows the V4 record beyond its uint16_t size
#             2. two payloads, which exceed the uint16_t size only together
#             3. a regular record with a short payload
#           expected: records 1 and 2 are rejected, record 3 is stored
#   v9map   NetFlow v9 template and record with src/dst VLAN (58/59), dot1q and post
#           dot1q VLAN (243/254) and IPv6 xlate src/dst address (281/282), each with
#           a distinct value: 101, 202, 303, 404, 2001:db8::aaaa, 2001:db8::bbbb
#           expected: every value is stored in its own field
#   zerolen IPFIX and NetFlow v9 template with protocol, tos and src port and zero length
#           IPv4 src/dst address and in/out interface fields, three records each
#           expected: 6 flows, without the extensions of the zero length fields
#   budget  template field budget of 65536 per exporter, two NetFlow v9 exporters:
#             source ID 81: 1024 data templates of 50 fields - fit by their fields,
#                           but not with the fixed cost per template
#             source ID 82: 900 data templates of 56 fields and 100 option templates -
#                           fit, unless option templates are charged
#           expected: one 'discarding template' and one 'discarding option template' log
#   exporters  NetFlow v9 template and one record from source IDs 91, 92 and 93
#           expected with max_exporters = 2: 2 flows, exporter limit logged
#   withdraw  IPFIX template and record, withdrawal of all templates, which frees the
#           template table, then the template and a record again
#           expected: 2 flows

import socket
import struct
import sys
import time

MAXUDP = 65507  # max UDP payload over IPv4
IPFIX_HEADER = 16
SET_HEADER = 4
YAF_PEN = 6871
YAF_PAYLOAD = 18
YAF_REVERSE_PAYLOAD = 0x4000 | YAF_PAYLOAD


class Exporter:
    def __init__(self, port, domain=77):
        self.addr = ("127.0.0.1", port)
        self.domain = domain
        self.seq = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # NetBSD refuses 1MB (kern.sbmax); 128KB still holds a max size datagram
        for size in (1 << 20, 1 << 17):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, size)
                break
            except OSError:
                pass

    def send(self, body, records=0):
        pkt = struct.pack("!HHIII", 10, IPFIX_HEADER + len(body), int(time.time()), self.seq, self.domain) + body
        assert len(pkt) <= MAXUDP, len(pkt)
        self.sock.sendto(pkt, self.addr)
        self.seq += records
        time.sleep(0.05)


def template_set(tid, fields):
    # fields: (element id, length, enterprise number or 0)
    t = struct.pack("!HH", tid, len(fields))
    for eid, length, pen in fields:
        if pen:
            t += struct.pack("!HHI", 0x8000 | eid, length, pen)
        else:
            t += struct.pack("!HH", eid, length)
    return struct.pack("!HH", 2, SET_HEADER + len(t)) + t


def data_set(tid, record):
    record += b"\x00" * ((-len(record)) % 4)
    return struct.pack("!HH", tid, SET_HEADER + len(record)) + record


def varlen(data):
    # RFC 7011 variable length encoding
    if len(data) < 255:
        return bytes([len(data)]) + data
    return b"\xff" + struct.pack("!H", len(data)) + data


def bigrec(exp):
    tid = 600
    exp.send(template_set(tid, [(4, 1, 0), (8, 4, 0), (12, 4, 0), (YAF_PAYLOAD, 0xFFFF, YAF_PEN),
                                (YAF_REVERSE_PAYLOAD, 0xFFFF, YAF_PEN)]))
    fixed = bytes([17, 10, 0, 0, 1, 10, 0, 0, 2])
    # data bytes left in a datagram, minus up to 3 bytes set padding
    room = MAXUDP - IPFIX_HEADER - SET_HEADER - len(fixed) - 3
    # 1. one payload filling the datagram, empty reverse payload
    plen = room - 3 - 1
    exp.send(data_set(tid, fixed + varlen(bytes(plen)) + varlen(b"")), 1)
    # 2. two payloads, each one fits into a record, both together do not
    plen = (room - 6) // 2
    exp.send(data_set(tid, fixed + varlen(bytes(plen)) + varlen(bytes(plen))), 1)
    # 3. regular record
    exp.send(data_set(tid, fixed + varlen(b"GET / HTTP/1.1\r\n") + varlen(b"")), 1)


class V9Exporter:
    def __init__(self, port, source_id=78):
        self.addr = ("127.0.0.1", port)
        self.source_id = source_id
        self.seq = 0
        self.uptime = 100000
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send(self, body, count):
        pkt = struct.pack("!HHIIII", 9, count, self.uptime, int(time.time()), self.seq, self.source_id) + body
        self.sock.sendto(pkt, self.addr)
        self.seq += 1
        time.sleep(0.05)


def v9_template_set(tid, fields):
    # fields: (element id, length)
    t = struct.pack("!HH", tid, len(fields)) + b"".join(struct.pack("!HH", eid, length) for eid, length in fields)
    return struct.pack("!HH", 0, SET_HEADER + len(t)) + t


def v9map(port):
    exp = V9Exporter(port)
    tid = 300
    fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (22, 4), (21, 4),
              (58, 2), (59, 2), (243, 2), (254, 2), (281, 16), (282, 16)]
    exp.send(v9_template_set(tid, fields), 1)
    record = socket.inet_aton("10.0.0.1") + socket.inet_aton("10.0.0.2")
    record += struct.pack("!HHBIIII", 1234, 80, 6, 10, 1000, exp.uptime - 5000, exp.uptime - 1000)
    record += struct.pack("!HHHH", 101, 202, 303, 404)
    record += socket.inet_pton(socket.AF_INET6, "2001:db8::aaaa") + socket.inet_pton(socket.AF_INET6, "2001:db8::bbbb")
    exp.send(data_set(tid, record), 1)


def zerolen(port):
    tid = 700
    # 4 byte records - a data set rest of less than 4 bytes is padding
    fields = [(4, 1), (5, 1), (7, 2), (8, 0), (12, 0), (10, 0), (14, 0)]
    records = struct.pack("!BBH", 17, 0, 1234) * 3
    ipfix = Exporter(port)
    ipfix.send(template_set(tid, [(eid, length, 0) for eid, length in fields]))
    ipfix.send(data_set(tid, records), 3)
    v9 = V9Exporter(port)
    v9.send(v9_template_set(tid, fields), 1)
    v9.send(data_set(tid, records), 3)


def v9_option_template_set(tid, scope, options):
    # scope, options: (element id, length)
    t = struct.pack("!HHH", tid, 4 * len(scope), 4 * len(options))
    t += b"".join(struct.pack("!HH", eid, length) for eid, length in scope + options)
    t += b"\x00" * ((-len(t)) % 4)
    return struct.pack("!HH", 1, SET_HEADER + len(t)) + t


def v9_templates(exp, tids, numfields):
    # data templates: proto, src/dst IPv4 and unknown elements up to numfields
    fields = [(4, 1), (8, 4), (12, 4)] + [(30000 + i, 4) for i in range(numfields - 3)]
    tids = list(tids)
    # stay below 8 KB - the max UDP datagram size of macOS and the BSDs
    per_packet = 8000 // (8 + 4 * numfields)
    for i in range(0, len(tids), per_packet):
        body = b"".join(v9_template_set(tid, fields) for tid in tids[i:i + per_packet])
        exp.send(body, per_packet)


def budget(port):
    v9 = V9Exporter(port, 81)
    v9_templates(v9, range(256, 256 + 1024), 50)
    v9 = V9Exporter(port, 82)
    v9_templates(v9, range(256, 256 + 900), 56)
    # sampling interval option templates
    body = b"".join(v9_option_template_set(tid, [(1, 4)], [(34, 4)]) for tid in range(1200, 1300))
    v9.send(body, 100)


def exporters(port):
    tid = 300
    fields = [(8, 4), (12, 4), (4, 1), (2, 4), (1, 4), (22, 4), (21, 4)]
    for source_id in (91, 92, 93):
        exp = V9Exporter(port, source_id)
        exp.send(v9_template_set(tid, fields), 1)
        record = socket.inet_aton("10.0.0.1") + socket.inet_aton("10.0.0.2")
        record += struct.pack("!BIIII", 17, 10, 1000, exp.uptime - 5000, exp.uptime - 1000)
        exp.send(data_set(tid, record), 1)


def withdraw(port):
    tid = 400
    exp = Exporter(port, 95)
    template = template_set(tid, [(4, 1, 0), (8, 4, 0), (12, 4, 0)])
    record = bytes([6]) + socket.inet_aton("10.0.0.1") + socket.inet_aton("10.0.0.2")
    exp.send(template)
    exp.send(data_set(tid, record), 1)
    # withdraw all templates: template set with template ID 2 and field count 0
    exp.send(struct.pack("!HHHH", 2, SET_HEADER + 4, 2, 0))
    exp.send(template)
    exp.send(data_set(tid, record), 1)


CASES = {"bigrec": lambda port: bigrec(Exporter(port)), "v9map": v9map, "zerolen": zerolen, "budget": budget, "exporters": exporters,
         "withdraw": withdraw}

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in CASES:
        sys.exit("usage: ipfixgen.py <port> <%s>" % "|".join(CASES))
    CASES[sys.argv[2]](int(sys.argv[1]))
