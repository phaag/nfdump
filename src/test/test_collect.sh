#!/bin/sh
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
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
. "$SCRIPT_DIR/testsetup.sh"

echo ""
echo "── live collection (nfcapd + nfreplay) ──────────────────────────────────"

# IPFIX records with var length fields, which grow the V4 record beyond its uint16_t
# record size, are rejected by the pipeline - the regular record is stored. nfcapd
# runs in the foreground, as a daemon logs to syslog. -B auto: the default UDP receive
# buffer of some systems (OpenBSD: 41600 bytes) drops the near 64k datagrams.
BIG_PORT=$(( 49300 + ($$ + 1) % 16000 ))
BIG_DIR="$WORKDIR/collect-bigrec"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_record_over_64k: python3 not available"
else
    mkdir -p "$BIG_DIR"
    "$NFCAPD_BIN" -B auto -p "$BIG_PORT" -4 -w "$BIG_DIR" -P "$BIG_DIR/pidfile" >"$BIG_DIR/nfcapd.log" 2>&1 &
    BIG_PID=$!
    if ! wait_start "$BIG_DIR/pidfile"; then
        kill -TERM "$BIG_PID" 2>/dev/null
        wait "$BIG_PID" 2>/dev/null
        skip "collect_record_over_64k: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$BIG_PORT" bigrec >/dev/null 2>&1
        sleep 1
        kill -TERM "$BIG_PID" 2>/dev/null
        wait "$BIG_PID"
        BIG_RC=$?
        BIG_FILE=$(ls "$BIG_DIR"/nfcapd.* 2>/dev/null | head -1)
        if [ "$BIG_RC" -eq 0 ] && [ -n "$BIG_FILE" ] \
           && [ "$(grep -c 'pipeline runtime error' "$BIG_DIR/nfcapd.log")" -eq 2 ] \
           && nfdump -v check -r "$BIG_FILE" >/dev/null 2>&1 \
           && [ "$(nfdump -q -r "$BIG_FILE" -o 'fmt:%pr %sa %da' | wc -l)" -eq 1 ]; then
            pass "collect_record_over_64k"
        else
            fail "collect_record_over_64k"
        fi
    fi
fi

# NetFlow v9 field mapping: src/dst VLAN, dot1q/post dot1q VLAN and IPv6 xlate
# src/dst address must each be stored in their own field. The collector directory
# holds only flow files, so nfdump -R reads all of them, even after a rotation.
V9_PORT=$(( 49300 + ($$ + 2) % 16000 ))
V9_DIR="$WORKDIR/collect-v9map"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_v9_field_mapping: python3 not available"
else
    mkdir -p "$V9_DIR"
    "$NFCAPD_BIN" -p "$V9_PORT" -4 -w "$V9_DIR" -P "$WORKDIR/v9map.pid" >"$WORKDIR/v9map.log" 2>&1 &
    V9_PID=$!
    if ! wait_start "$WORKDIR/v9map.pid"; then
        kill -TERM "$V9_PID" 2>/dev/null
        wait "$V9_PID" 2>/dev/null
        skip "collect_v9_field_mapping: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$V9_PORT" v9map >/dev/null 2>&1
        sleep 1
        kill -TERM "$V9_PID" 2>/dev/null
        wait "$V9_PID"
        V9_JSON=$(nfdump -R "$V9_DIR" -o json 2>/dev/null)
        V9_OK=1
        for v9_field in '"src_vlan" : 101,' '"dst_vlan" : 202,' '"vlanID" : 303,' '"post_vlanID" : 404,' \
                        '"src_xlate_ip" : "2001:db8::aaaa",' '"dst_xlate_ip" : "2001:db8::bbbb",'; do
            printf '%s\n' "$V9_JSON" | grep -qF "$v9_field" || V9_OK=0
        done
        if [ "$V9_OK" -eq 1 ]; then
            pass "collect_v9_field_mapping"
        else
            fail "collect_v9_field_mapping"
        fi
    fi
fi

# IPFIX and NetFlow v9 template fields of length 0 carry no data. They must not add
# their extension to the records: 6 flows, none with an IPv4 address extension.
ZL_PORT=$(( 49300 + ($$ + 3) % 16000 ))
ZL_DIR="$WORKDIR/collect-zerolen"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_zero_length_fields: python3 not available"
else
    mkdir -p "$ZL_DIR"
    "$NFCAPD_BIN" -p "$ZL_PORT" -4 -w "$ZL_DIR" -P "$WORKDIR/zerolen.pid" >"$WORKDIR/zerolen.log" 2>&1 &
    ZL_PID=$!
    if ! wait_start "$WORKDIR/zerolen.pid"; then
        kill -TERM "$ZL_PID" 2>/dev/null
        wait "$ZL_PID" 2>/dev/null
        skip "collect_zero_length_fields: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$ZL_PORT" zerolen >/dev/null 2>&1
        sleep 1
        kill -TERM "$ZL_PID" 2>/dev/null
        wait "$ZL_PID"
        ZL_JSON=$(nfdump -R "$ZL_DIR" -o json 2>/dev/null)
        if [ "$(printf '%s\n' "$ZL_JSON" | grep -c '"proto" : 17,')" -eq 6 ] \
           && ! printf '%s\n' "$ZL_JSON" | grep -q '"src4_addr"'; then
            pass "collect_zero_length_fields"
        else
            fail "collect_zero_length_fields"
        fi
    fi
fi

# Template field budget: each data and option template is charged a fixed cost in
# addition to its fields. Both exporters exceed the budget of 65536 per exporter only
# with the fixed cost and with option templates charged.
TB_PORT=$(( 49300 + ($$ + 4) % 16000 ))
TB_DIR="$WORKDIR/collect-budget"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_template_budget: python3 not available"
else
    mkdir -p "$TB_DIR"
    "$NFCAPD_BIN" -p "$TB_PORT" -4 -w "$TB_DIR" -P "$WORKDIR/budget.pid" >"$WORKDIR/budget.log" 2>&1 &
    TB_PID=$!
    if ! wait_start "$WORKDIR/budget.pid"; then
        kill -TERM "$TB_PID" 2>/dev/null
        wait "$TB_PID" 2>/dev/null
        skip "collect_template_budget: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$TB_PORT" budget >/dev/null 2>&1
        sleep 1
        kill -TERM "$TB_PID" 2>/dev/null
        wait "$TB_PID"
        if grep -q '\[81\] template field limit .* discarding template' "$WORKDIR/budget.log" \
           && grep -q '\[82\] template field limit .* discarding option template' "$WORKDIR/budget.log"; then
            pass "collect_template_budget"
        else
            fail "collect_template_budget"
        fi
    fi
fi

# Exporter limit: with max_exporters = 2 the data of a third exporter is dropped.
EL_PORT=$(( 49300 + ($$ + 5) % 16000 ))
EL_DIR="$WORKDIR/collect-exporters"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_exporter_limit: python3 not available"
else
    mkdir -p "$EL_DIR"
    "$NFCAPD_BIN" -p "$EL_PORT" -4 -w "$EL_DIR" -P "$WORKDIR/exporters.pid" -x max_exporters=2 >"$WORKDIR/exporters.log" 2>&1 &
    EL_PID=$!
    if ! wait_start "$WORKDIR/exporters.pid"; then
        kill -TERM "$EL_PID" 2>/dev/null
        wait "$EL_PID" 2>/dev/null
        skip "collect_exporter_limit: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$EL_PORT" exporters >/dev/null 2>&1
        sleep 1
        kill -TERM "$EL_PID" 2>/dev/null
        wait "$EL_PID"
        EL_FLOWS=$(nfdump -R "$EL_DIR" -o json 2>/dev/null | grep -c '"proto" : 17,')
        if [ "$EL_FLOWS" -eq 2 ] && grep -q 'Exporter limit of 2 reached' "$WORKDIR/exporters.log"; then
            pass "collect_exporter_limit"
        else
            fail "collect_exporter_limit"
        fi
    fi
fi

# IPFIX withdrawal of all templates frees the template table; a new template must work.
WD_PORT=$(( 49300 + ($$ + 6) % 16000 ))
WD_DIR="$WORKDIR/collect-withdraw"
if ! command -v python3 >/dev/null 2>&1; then
    skip "collect_ipfix_withdraw: python3 not available"
else
    mkdir -p "$WD_DIR"
    "$NFCAPD_BIN" -p "$WD_PORT" -4 -w "$WD_DIR" -P "$WORKDIR/withdraw.pid" >"$WORKDIR/withdraw.log" 2>&1 &
    WD_PID=$!
    if ! wait_start "$WORKDIR/withdraw.pid"; then
        kill -TERM "$WD_PID" 2>/dev/null
        wait "$WD_PID" 2>/dev/null
        skip "collect_ipfix_withdraw: local UDP listener unavailable"
    else
        python3 "$SCRIPT_DIR/ipfixgen.py" "$WD_PORT" withdraw >/dev/null 2>&1
        sleep 1
        kill -TERM "$WD_PID" 2>/dev/null
        wait "$WD_PID"
        WD_FLOWS=$(nfdump -R "$WD_DIR" -o json 2>/dev/null | grep -c '"proto" : 6,')
        if [ "$WD_FLOWS" -eq 2 ] && grep -q 'Withdraw all templates' "$WORKDIR/withdraw.log"; then
            pass "collect_ipfix_withdraw"
        else
            fail "collect_ipfix_withdraw"
        fi
    fi
fi

if [ ! -x "$NFREPLAY_BIN" ]; then
    skip "live_collect: nfreplay not available"
    skip "live_collect_ident: nfreplay not available"
    summary
    exit $?
fi

BASE_PORT=$(( 49300 + $$ % 16000 ))
COLLECT_DIR="$WORKDIR/collect"
mkdir -p "$COLLECT_DIR"

nfcapd -p "$BASE_PORT" -4 -w "$COLLECT_DIR" -D \
       -P "$COLLECT_DIR/pidfile" -I TestIdent -z=lz4 >/dev/null 2>&1
wait_start "$COLLECT_DIR/pidfile"
if [ ! -s "$COLLECT_DIR/pidfile" ]; then
    skip "live_collect: local UDP listener unavailable"
    skip "live_collect_ident: local UDP listener unavailable"
    summary
    exit $?
fi
nfreplay -r dummy_flows.nf -v9 -H 127.0.0.1 -p "$BASE_PORT" >/dev/null 2>&1
sleep 1
kill -TERM "$(cat "$COLLECT_DIR/pidfile" 2>/dev/null)" 2>/dev/null || true
sleep 1

if [ -f "$COLLECT_DIR/pidfile" ]; then
    fail "live_collect: nfcapd did not terminate"
    skip "live_collect_ident: preceding test failed"
else
    COLLECT_FILE=$(ls "$COLLECT_DIR"/nfcapd.* 2>/dev/null | head -1)
    if [ -z "$COLLECT_FILE" ]; then
        fail "live_collect: no output file created"
        skip "live_collect_ident: no output file"
    else
        # Collected output must reproduce the same flow identity and
        # counters as the source file. Duration/pps/bps are deliberately
        # excluded from this comparison: NetFlow v9's NSEL/ASA event fields
        # (used by some dummy_flows.nf records) make netflow_v9.c legitimately
        # collapse msecLast to msecFirst and flag the record as a
        # point-in-time EVENT rather than a duration-spanning flow - correct
        # NSEL semantics, not a replay/collection defect - so a record with
        # those fields has a real, expected duration mismatch against the
        # source file that never went through that decode path.
        FMT='fmt:%ts %pr %sap -> %dap %flg %pkt %byt %fl'
        nfdump -r dummy_flows.nf -q -o "$FMT" -6 'packets > 0' \
               >"$WORKDIR/collect_ref.txt" 2>/dev/null
        nfdump -v check -r "$COLLECT_FILE" >/dev/null 2>&1
        nfdump -r "$COLLECT_FILE" -q -o "$FMT" -6 \
               >"$WORKDIR/collect.txt" 2>/dev/null
        nfexpire -l "$COLLECT_DIR" >/dev/null 2>&1
        if diff "$WORKDIR/collect_ref.txt" "$WORKDIR/collect.txt" >/dev/null 2>&1; then
            pass "live_collect"
        else
            fail "live_collect: output differs from reference"
        fi

        # ChangeIdent on the collected file
        if nfdump -r "$COLLECT_FILE" -i NewIdent >/dev/null 2>&1; then
            pass "live_collect_ident"
        else
            fail "live_collect_ident"
        fi
    fi
fi

summary
