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
# Send crafted IPFIX packets to a collector on 127.0.0.1 for regression tests.
# usage: ipfixgen.py <port> <case>
#
# cases:
#   bigrec  template with two var length payload fields (YAF PEN 6871: payload and
#           reverse payload), followed by three data records, one per datagram:
#             1. one payload, which grows the V4 record beyond its uint16_t size
#             2. two payloads, which exceed the uint16_t size only together
#             3. a regular record with a short payload
#           expected: records 1 and 2 are rejected, record 3 is stored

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
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)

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


CASES = {"bigrec": bigrec}

if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in CASES:
        sys.exit("usage: ipfixgen.py <port> <%s>" % "|".join(CASES))
    CASES[sys.argv[2]](Exporter(int(sys.argv[1])))
