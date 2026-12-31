#!/usr/bin/env python3
# DyberVPN end-to-end test: packet capture checker.
# Copyright 2026 Dyber, Inc.
#
# Reads a pcap or pcapng file, reassembles IPv4 fragments, finds the DyberVPN
# UDP messages between the test server and client, and checks that the
# handshake on the wire is the one the operating mode promises.
#
# Python 3 standard library only, so anyone can rerun it on a downloaded
# capture:
#
#   python3 pcap_check.py capture.pcap --mode pqonly --expect connect
#
# Exit status: 0 = PASS, 1 = FAIL, 2 = the capture could not be read.

"""Check the DyberVPN handshake messages in a packet capture."""

import argparse
import base64
import binascii
import hashlib
import ipaddress
import json
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mldsa65  # noqa: E402  (independent FIPS 204 verifier, same directory)

# ---------------------------------------------------------------------------
# Wire format
#
# Every DyberVPN message starts with its type as a little-endian u32 (byte 0
# is the type, bytes 1..3 are zero). Types 1-4 are standard WireGuard
# (boringtun/src/noise/mod.rs: HANDSHAKE_INIT .. DATA); types 5-8 are the
# DyberVPN post-quantum handshakes (boringtun/src/noise/hybrid_handshake.rs:
# HANDSHAKE_INIT_PQ .. HANDSHAKE_RESP_PQ_AUTH). A tunnel accepts exactly one
# handshake family: classic 1/2, hybrid 5/6, pq-only 7/8
# (Tunn::handshake_allowed in mod.rs).
#
# Sizes, as the code defines them:
#
# Classic WireGuard (mod.rs: HANDSHAKE_INIT_SZ, HANDSHAKE_RESP_SZ, ...)
#   type 1 initiation  148 = 4 type + 4 sender index + 32 X25519 ephemeral
#                            + 48 encrypted static (32 + 16 tag)
#                            + 28 encrypted TAI64N timestamp (12 + 16 tag)
#                            + 16 mac1 + 16 mac2
#   type 2 response     92 = 4 type + 4 sender + 4 receiver + 32 ephemeral
#                            + 16 encrypted empty payload (0 + 16 tag)
#                            + 16 mac1 + 16 mac2
#   type 3 cookie       64 = 4 type + 4 receiver + 24 nonce + 32 cookie (16 + 16 tag)
#   type 4 data       32+n = 4 type + 4 receiver + 8 counter + n ciphertext
#                            + 16 tag. boringtun does not pad (session.rs,
#                            format_packet_data), so n is the inner IP packet
#                            length and a keepalive is exactly 32 bytes.
#
# Post-quantum building blocks (hybrid_handshake.rs: MLKEM_*, MLDSA_*):
#   ML-KEM-768 encapsulation key  1184 = 384*k + 32, k = 3      (FIPS 203)
#   ML-KEM-768 ciphertext         1088 = 32*(du*k + dv)
#                                      = 32*(10*3 + 4)          (FIPS 203)
#   ML-DSA-65 signature           3309 = lambda/4 + l*32*(1 + bitlen(gamma1-1))
#                                        + omega + k
#                                      = 48 + 5*640 + 55 + 6    (FIPS 204)
#
# Hybrid (HANDSHAKE_INIT_PQ_SZ, HANDSHAKE_RESP_PQ_SZ): the classic message
# with its type rewritten, then the ML-KEM material appended.
#   type 5 initiation 1332 = 148 classic init + 1184 ML-KEM-768 ephemeral ek
#   type 6 response   1180 =  92 classic resp + 1088 ML-KEM-768 ciphertext
#
# PQ-only (HANDSHAKE_INIT_PQ_AUTH_SZ, HANDSHAKE_RESP_PQ_AUTH_SZ): hybrid plus
# an ML-DSA-65 signature over the handshake transcript.
#   type 7 initiation 4641 = 148 + 1184 ek + 3309 ML-DSA-65 signature
#   type 8 response   4489 =  92 + 1088 ct + 3309 ML-DSA-65 signature
#
# A 4641-byte UDP payload does not fit a 1500-byte Ethernet MTU, so pq-only
# handshakes travel as IPv4 fragments; this script reassembles them and
# checks the UDP length field against the reassembled datagram.
#
# What the pq-only ML-DSA-65 signatures cover (mod.rs,
# format_handshake_initiation and handle_handshake_init_pq_auth). The MACs
# are zeroed and the classic message types (1, 2) are used, because the
# signature is computed before the type is rewritten to 7 / 8:
#
#   init transcript = 01 00 00 00 || init[4:116] || 32 zero bytes || init[148:1332]
#   resp transcript = init transcript
#                     || 02 00 00 00 || resp[4:60] || 32 zero bytes || resp[92:1180]
#
# The initiator signs the init transcript with its ML-DSA-65 key, the
# responder the resp transcript with its key: pure ML-DSA with the FIPS 204
# contexts "dybervpn/v2/handshake-init" and "dybervpn/v2/handshake-resp"
# (dybervpn-protocol mldsa_context.rs; v0.3 and earlier used the empty
# context). With --client-mldsa-pk / --server-mldsa-pk this script verifies
# every captured signature with mldsa65.py, an independent FIPS 204
# implementation.
# ---------------------------------------------------------------------------

# FIPS 204 contexts of the two handshake signatures (mldsa_context.rs).
MLDSA_CTX = {7: b"dybervpn/v2/handshake-init", 8: b"dybervpn/v2/handshake-resp"}

CLASSIC_INIT_SZ = 148
CLASSIC_RESP_SZ = 92
COOKIE_REPLY_SZ = 64
DATA_MIN_SZ = 32

MLKEM768_EK_SZ = 1184
MLKEM768_CT_SZ = 1088
MLDSA65_SIG_SZ = 3309

HYBRID_INIT_SZ = CLASSIC_INIT_SZ + MLKEM768_EK_SZ                    # 1332
HYBRID_RESP_SZ = CLASSIC_RESP_SZ + MLKEM768_CT_SZ                    # 1180
PQONLY_INIT_SZ = CLASSIC_INIT_SZ + MLKEM768_EK_SZ + MLDSA65_SIG_SZ   # 4641
PQONLY_RESP_SZ = CLASSIC_RESP_SZ + MLKEM768_CT_SZ + MLDSA65_SIG_SZ   # 4489

# type -> (name, family, role, exact size or None)
MESSAGES = {
    1: ("handshake initiation (classic)", "classic", "init", CLASSIC_INIT_SZ),
    2: ("handshake response (classic)", "classic", "resp", CLASSIC_RESP_SZ),
    3: ("cookie reply", None, "cookie", COOKIE_REPLY_SZ),
    4: ("transport data", None, "data", None),
    5: ("handshake initiation (hybrid)", "hybrid", "init", HYBRID_INIT_SZ),
    6: ("handshake response (hybrid)", "hybrid", "resp", HYBRID_RESP_SZ),
    7: ("handshake initiation (pq-only)", "pqonly", "init", PQONLY_INIT_SZ),
    8: ("handshake response (pq-only)", "pqonly", "resp", PQONLY_RESP_SZ),
}
MODE_TYPES = {"classic": (1, 2), "hybrid": (5, 6), "pqonly": (7, 8)}
MODE_LABEL = {
    "classic": "classic (X25519, WireGuard types 1/2)",
    "hybrid": "hybrid (ML-KEM-768 + X25519, types 5/6)",
    "pqonly": "pq-only (ML-KEM-768 + X25519, ML-DSA-65 auth, types 7/8)",
}
HANDSHAKE_TYPES = (1, 2, 5, 6, 7, 8)

# FIPS 203 / FIPS 204 parameters used by the structural checks.
MLKEM_Q = 3329
MLDSA65_K, MLDSA65_L = 6, 5
MLDSA65_OMEGA = 55
MLDSA65_GAMMA1 = 1 << 19
MLDSA65_BETA = 196          # tau * eta = 49 * 4
MLDSA65_CTILDE = 48         # lambda / 4


class CaptureError(Exception):
    """The capture file cannot be read."""


# ---------------------------------------------------------------------------
# Capture file readers (pcap and pcapng)
# ---------------------------------------------------------------------------

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}


def read_frames(path):
    """Return (format, [(timestamp, linktype, frame_bytes, truncated)])."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise CaptureError("%s: too short to be a capture file (%d bytes)" % (path, len(data)))
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng", list(_read_pcapng(data))
    if data[:4] in PCAP_MAGIC:
        return "pcap", list(_read_pcap(data))
    raise CaptureError("%s: not a pcap or pcapng file" % path)


def _read_pcap(data):
    endian, scale = PCAP_MAGIC[data[:4]]
    linktype = struct.unpack_from(endian + "I", data, 20)[0] & 0x0FFFFFFF
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        frame = data[off:off + incl]
        off += incl
        yield sec + frac * scale, linktype, frame, incl < orig or len(frame) < incl


def _read_pcapng(data):
    endian = "<"
    interfaces = []
    off = 0
    while off + 12 <= len(data):
        if data[off:off + 4] == b"\x0a\x0d\x0d\x0a":
            endian = "<" if data[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        btype, blen = struct.unpack_from(endian + "II", data, off)
        if blen < 12 or off + blen > len(data):
            raise CaptureError("pcapng block at offset %d is truncated" % off)
        body = data[off + 8:off + blen - 4]
        off += blen
        if btype == 1:  # Interface Description Block
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            interfaces.append((linktype, _pcapng_tsresol(body[8:], endian)))
        elif btype == 6:  # Enhanced Packet Block
            ifid, ts_hi, ts_lo, cap, orig = struct.unpack_from(endian + "IIIII", body, 0)
            linktype, scale = interfaces[ifid]
            yield ((ts_hi << 32) | ts_lo) * scale, linktype, body[20:20 + cap], cap < orig
        elif btype == 3:  # Simple Packet Block
            orig = struct.unpack_from(endian + "I", body, 0)[0]
            frame = body[4:4 + orig]
            linktype, _ = interfaces[0]
            yield 0.0, linktype, frame, len(frame) < orig


def _pcapng_tsresol(options, endian):
    off = 0
    while off + 4 <= len(options):
        code, length = struct.unpack_from(endian + "HH", options, off)
        if code == 0:
            break
        if code == 9 and length >= 1:  # if_tsresol
            v = options[off + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        off += 4 + ((length + 3) & ~3)
    return 1e-6


def ipv4_from_frame(linktype, frame):
    """Return the IPv4 packet inside a link-layer frame, or None."""
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype, off = struct.unpack_from("!H", frame, 12)[0], 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= off + 4:  # VLAN tags
            ethertype, off = struct.unpack_from("!H", frame, off + 2)[0], off + 4
        return frame[off:] if ethertype == 0x0800 else None
    if linktype == 113:  # Linux cooked capture (SLL)
        if len(frame) < 16:
            return None
        return frame[16:] if struct.unpack_from("!H", frame, 14)[0] == 0x0800 else None
    if linktype == 276:  # Linux cooked capture v2 (SLL2)
        if len(frame) < 20:
            return None
        return frame[20:] if struct.unpack_from("!H", frame, 0)[0] == 0x0800 else None
    if linktype in (12, 14, 101, 228):  # raw IP / raw IPv4
        return frame if frame and frame[0] >> 4 == 4 else None
    if linktype == 0:  # BSD loopback / null
        if len(frame) < 4:
            return None
        family = struct.unpack_from("<I", frame, 0)[0]
        if family not in (2, 0x02000000):
            return None
        return frame[4:]
    raise CaptureError("unsupported link-layer type %d" % linktype)


# ---------------------------------------------------------------------------
# IPv4 / UDP decoding with fragment reassembly
# ---------------------------------------------------------------------------

class Datagram:
    """A complete (reassembled) UDP datagram."""

    def __init__(self, ts, src, dst, sport, dport, payload, fragments, frame_numbers):
        self.ts = ts
        self.src = src
        self.dst = dst
        self.sport = sport
        self.dport = dport
        self.payload = payload
        self.fragments = fragments
        self.frame_numbers = frame_numbers


class Decoder:
    """Turns IPv4 packets into UDP datagrams, reassembling fragments."""

    def __init__(self):
        self.pending = {}
        self.malformed = []
        self.non_udp = 0

    def add(self, frame_no, ts, ip):
        if len(ip) < 20 or ip[0] >> 4 != 4:
            self.malformed.append("frame %d: not an IPv4 header" % frame_no)
            return None
        ihl = (ip[0] & 0x0F) * 4
        total_len, ident, flags_frag = struct.unpack_from("!HHH", ip, 2)
        proto = ip[9]
        if ihl < 20 or total_len < ihl or total_len > len(ip):
            self.malformed.append("frame %d: bad IPv4 length (ihl=%d total=%d captured=%d)"
                                  % (frame_no, ihl, total_len, len(ip)))
            return None
        src = str(ipaddress.IPv4Address(ip[12:16]))
        dst = str(ipaddress.IPv4Address(ip[16:20]))
        body = ip[ihl:total_len]  # drop Ethernet padding
        more_fragments = bool(flags_frag & 0x2000)
        offset = (flags_frag & 0x1FFF) * 8

        if not more_fragments and offset == 0:
            return self._udp(proto, ts, src, dst, body, 1, [frame_no])

        key = (src, dst, ident, proto)
        entry = self.pending.setdefault(key, {"parts": {}, "end": None, "frames": []})
        entry["parts"][offset] = body
        entry["frames"].append(frame_no)
        if not more_fragments:
            entry["end"] = offset + len(body)
        if entry["end"] is None:
            return None
        assembled = bytearray()
        for part_off in sorted(entry["parts"]):
            if part_off > len(assembled):
                return None  # a hole: wait for more fragments
            part = entry["parts"][part_off]
            assembled[part_off:part_off + len(part)] = part
        if len(assembled) < entry["end"]:
            return None
        del self.pending[key]
        return self._udp(proto, ts, src, dst, bytes(assembled[:entry["end"]]),
                         len(entry["parts"]), entry["frames"])

    def _udp(self, proto, ts, src, dst, body, fragments, frames):
        if proto != 17:
            self.non_udp += 1
            return None
        if len(body) < 8:
            self.malformed.append("frame %d: UDP header truncated" % frames[-1])
            return None
        sport, dport, length = struct.unpack_from("!HHH", body, 0)
        if length != len(body):
            self.malformed.append(
                "frame %d: UDP length field %d does not match the %s datagram (%d bytes)"
                % (frames[-1], length, "reassembled" if fragments > 1 else "captured", len(body)))
            return None
        return Datagram(ts, src, dst, sport, dport, body[8:], fragments, frames)

    def incomplete(self):
        return len(self.pending)


# ---------------------------------------------------------------------------
# Structural checks on the post-quantum fields
# ---------------------------------------------------------------------------

def mlkem768_ek_modulus_ok(ek):
    """FIPS 203 section 7.2 encapsulation key check.

    The first 384*k bytes are k*256 coefficients packed as 12-bit integers
    (ByteEncode_12); every coefficient must be below q = 3329. Random bytes
    pass this with probability (3329/4096)^768, about 1e-69.
    """
    if len(ek) != MLKEM768_EK_SZ:
        return False
    packed = ek[:384 * 3]
    for i in range(0, len(packed), 3):
        b0, b1, b2 = packed[i], packed[i + 1], packed[i + 2]
        if (b0 | ((b1 & 0x0F) << 8)) >= MLKEM_Q or ((b1 >> 4) | (b2 << 4)) >= MLKEM_Q:
            return False
    return True


def mldsa65_signature_wellformed(sig):
    """Decode an ML-DSA-65 signature (FIPS 204 Algorithm 27, sigDecode).

    Checks the hint encoding exactly as HintBitUnpack (Algorithm 21) does
    and that every z coefficient satisfies ||z||_inf < gamma1 - beta, as
    verification requires. Returns None if well formed, else the reason.
    This proves the bytes have the shape of an ML-DSA-65 signature; it does
    not verify it (that needs the signer's public key and the transcript).
    """
    if len(sig) != MLDSA65_SIG_SZ:
        return "length %d, expected %d" % (len(sig), MLDSA65_SIG_SZ)
    z_bytes = sig[MLDSA65_CTILDE:MLDSA65_CTILDE + MLDSA65_L * 640]
    hint = sig[MLDSA65_CTILDE + MLDSA65_L * 640:]
    # z: l polynomials, 256 coefficients of 20 bits each (BitPack(z, gamma1-1, gamma1)).
    for i in range(0, len(z_bytes), 5):
        chunk = int.from_bytes(z_bytes[i:i + 5], "little")
        for v in (chunk & 0xFFFFF, chunk >> 20):
            if abs(MLDSA65_GAMMA1 - v) >= MLDSA65_GAMMA1 - MLDSA65_BETA:
                return "z coefficient out of range"
    # h: omega positions, then k cumulative counts.
    index = 0
    for i in range(MLDSA65_K):
        end = hint[MLDSA65_OMEGA + i]
        if end < index or end > MLDSA65_OMEGA:
            return "hint counts not monotone or above omega"
        first = index
        while index < end:
            if index > first and hint[index - 1] >= hint[index]:
                return "hint positions not strictly increasing"
            index += 1
    if any(hint[index:MLDSA65_OMEGA]):
        return "unused hint positions are not zero"
    return None


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------

def analyse(path, server_ip, client_ip, port):
    fmt, frames = read_frames(path)
    decoder = Decoder()
    linktypes = set()
    truncated = 0
    messages = []
    ignored = 0
    t0 = None
    for frame_no, (ts, linktype, frame, is_truncated) in enumerate(frames, 1):
        linktypes.add(linktype)
        if t0 is None:
            t0 = ts
        if is_truncated:
            truncated += 1
        ip = ipv4_from_frame(linktype, frame)
        if ip is None:
            continue
        dg = decoder.add(frame_no, ts, ip)
        if dg is None:
            continue
        if port not in (dg.sport, dg.dport):
            ignored += 1
            continue
        if {dg.src, dg.dst} != {server_ip, client_ip}:
            ignored += 1
            continue
        messages.append(classify(dg, t0, client_ip))
    return {
        "format": fmt,
        "frames": len(frames),
        "linktypes": sorted(linktypes),
        "truncated_frames": truncated,
        "malformed": decoder.malformed,
        "incomplete_fragmented": decoder.incomplete(),
        "non_udp": decoder.non_udp,
        "ignored_udp": ignored,
        "messages": messages,
    }


def classify(dg, t0, client_ip):
    p = dg.payload
    msg = {
        "t": round(dg.ts - t0, 6),
        "dir": "client->server" if dg.src == client_ip else "server->client",
        "src": "%s:%d" % (dg.src, dg.sport),
        "dst": "%s:%d" % (dg.dst, dg.dport),
        "size": len(p),
        "fragments": dg.fragments,
        "frames": dg.frame_numbers,
        "type": None,
        "name": "malformed",
        "family": None,
        "role": None,
        "expected_size": None,
        "size_ok": False,
        "problems": [],
        "_payload": p,  # dropped from the JSON output
    }
    if len(p) < 4:
        msg["problems"].append("shorter than the 4-byte type field")
        return msg
    mtype = struct.unpack_from("<I", p, 0)[0]
    msg["type"] = mtype
    if mtype not in MESSAGES:
        msg["name"] = "unknown type %d" % mtype
        msg["problems"].append("unknown message type %d (first 4 bytes %s)" % (mtype, p[:4].hex()))
        return msg
    name, family, role, exact = MESSAGES[mtype]
    msg.update(name=name, family=family, role=role, expected_size=exact)
    if exact is None:
        msg["expected_size"] = ">=%d" % DATA_MIN_SZ
        msg["size_ok"] = len(p) >= DATA_MIN_SZ
    else:
        msg["size_ok"] = len(p) == exact
    if not msg["size_ok"]:
        msg["problems"].append("size %d, the code defines %s" % (len(p), msg["expected_size"]))
        return msg

    if role == "init":
        msg["sender_idx"] = struct.unpack_from("<I", p, 4)[0]
    elif role == "resp":
        msg["sender_idx"], msg["receiver_idx"] = struct.unpack_from("<II", p, 4)
    elif role in ("data", "cookie"):
        msg["receiver_idx"] = struct.unpack_from("<I", p, 4)[0]

    if mtype in (5, 7):
        ek = p[CLASSIC_INIT_SZ:CLASSIC_INIT_SZ + MLKEM768_EK_SZ]
        msg["mlkem_ek_sha256"] = hashlib.sha256(ek).hexdigest()
        msg["mlkem_ek_modulus_ok"] = mlkem768_ek_modulus_ok(ek)
        if not msg["mlkem_ek_modulus_ok"]:
            msg["problems"].append("bytes 148..1332 fail the ML-KEM-768 encapsulation key check")
    if mtype in (6, 8):
        ct = p[CLASSIC_RESP_SZ:CLASSIC_RESP_SZ + MLKEM768_CT_SZ]
        msg["mlkem_ct_sha256"] = hashlib.sha256(ct).hexdigest()
    if mtype in (7, 8):
        start = HYBRID_INIT_SZ if mtype == 7 else HYBRID_RESP_SZ
        problem = mldsa65_signature_wellformed(p[start:start + MLDSA65_SIG_SZ])
        msg["mldsa_sig_wellformed"] = problem is None
        if problem:
            msg["problems"].append("bytes %d..%d are not a well-formed ML-DSA-65 signature: %s"
                                   % (start, start + MLDSA65_SIG_SZ, problem))
    return msg


def init_transcript(init):
    """What a type-7 initiation's ML-DSA-65 signature covers (see top of file)."""
    return (struct.pack("<I", 1) + init[4:CLASSIC_INIT_SZ - 32] + bytes(32)
            + init[CLASSIC_INIT_SZ:HYBRID_INIT_SZ])


def resp_transcript(init, resp):
    """What a type-8 response's ML-DSA-65 signature covers (see top of file)."""
    return (init_transcript(init) + struct.pack("<I", 2) + resp[4:CLASSIC_RESP_SZ - 32]
            + bytes(32) + resp[CLASSIC_RESP_SZ:HYBRID_RESP_SZ])


def verify_signatures(msgs, keys):
    """Verify the ML-DSA-65 signature of every well-formed type 7 / 8 message.

    keys maps "client", "server" and "rogue" to public keys (or None). Sets
    msg["mldsa_valid_under"] to the names of the keys that verify it, and
    msg["mldsa_transcript"] to the signed transcript. Responses are matched
    to the initiation whose sender index they answer.
    """
    inits = {}
    for m in msgs:
        if m["type"] not in (7, 8) or m["problems"]:
            continue
        p = m["_payload"]
        if m["type"] == 7:
            inits[m["sender_idx"]] = p
            transcript, sig = init_transcript(p), p[HYBRID_INIT_SZ:]
        elif m.get("receiver_idx") in inits:
            transcript = resp_transcript(inits[m["receiver_idx"]], p)
            sig = p[HYBRID_RESP_SZ:]
        else:
            continue
        ctx = MLDSA_CTX[m["type"]]
        m["mldsa_transcript"] = transcript
        m["mldsa_valid_under"] = [name for name, pk in sorted(keys.items())
                                  if pk is not None and mldsa65.verify(pk, transcript, sig, ctx)]


def evaluate(result, mode, expect, keys=None):
    """Return a list of (passed, description) checks."""
    msgs = result["messages"]
    init_t, resp_t = MODE_TYPES[mode]
    c2s = [m for m in msgs if m["dir"] == "client->server"]
    s2c = [m for m in msgs if m["dir"] == "server->client"]
    inits = [m for m in c2s if m["type"] == init_t]
    resps = [m for m in s2c if m["type"] == resp_t]
    data = [m for m in msgs if m["type"] == 4]
    checks = []

    def check(ok, text):
        checks.append((bool(ok), text))

    check(result["frames"] > 0, "capture is not empty (%d frames)" % result["frames"])
    check(result["truncated_frames"] == 0,
          "no truncated frames (%d truncated)" % result["truncated_frames"])
    check(not result["malformed"] and result["incomplete_fragmented"] == 0,
          "every IPv4/UDP datagram decodes (%d malformed, %d incomplete fragment sets)"
          % (len(result["malformed"]), result["incomplete_fragmented"]))
    bad = [m for m in msgs if m["problems"]]
    check(not bad, "every DyberVPN message has a known type and the size the code defines"
          " (%d of %d bad)" % (len(bad), len(msgs)))
    check(inits, "client sent type-%d %s (%d seen)" % (init_t, MESSAGES[init_t][0], len(inits)))

    other_hs = [m for m in c2s if m["type"] in HANDSHAKE_TYPES and m["type"] != init_t]
    check(not other_hs, "client sent no handshake message of another mode (%s)"
          % _type_counts(other_hs, "none"))

    if expect in ("connect", "reject-client"):
        check(resps, "server answered with type-%d %s (%d seen)"
              % (resp_t, MESSAGES[resp_t][0], len(resps)))
        other = [m for m in s2c if m["type"] in HANDSHAKE_TYPES and m["type"] != resp_t]
        check(not other, "server sent no handshake message of another mode (%s)"
              % _type_counts(other, "none"))
        init_idx = {m["sender_idx"] for m in inits if "sender_idx" in m}
        answered = [m for m in resps if m.get("receiver_idx") in init_idx]
        check(resps and len(answered) == len(resps),
              "every response's receiver index matches an initiation's sender index"
              " (%d of %d)" % (len(answered), len(resps)))
    if expect == "reject-server":
        any_resp = [m for m in s2c if m["role"] in ("resp", "cookie")]
        check(not any_resp, "server sent no handshake response or cookie (%s)"
              % _type_counts(any_resp, "none"))

    if expect == "connect":
        first_resp = min((m["t"] for m in resps), default=None)
        after = [m for m in data if first_resp is not None and m["t"] >= first_resp]
        d_c2s = [m for m in after if m["dir"] == "client->server"]
        d_s2c = [m for m in after if m["dir"] == "server->client"]
        check(d_c2s and d_s2c,
              "type-4 transport data follows the handshake in both directions"
              " (%d client->server, %d server->client)" % (len(d_c2s), len(d_s2c)))
        hs_idx = set()
        for m in inits + resps:
            hs_idx.add(m.get("sender_idx"))
        keyed = [m for m in data if m.get("receiver_idx") in hs_idx]
        check(data and len(keyed) == len(data),
              "every data packet is addressed to an index from the captured handshakes"
              " (%d of %d)" % (len(keyed), len(data)))
    else:
        check(not data, "no type-4 transport data: no session was established (%d data packets)"
              % len(data))

    if mode in ("hybrid", "pqonly"):
        eks = [m for m in inits if "mlkem_ek_sha256" in m]
        check(eks and all(m["mlkem_ek_modulus_ok"] for m in eks),
              "ML-KEM-768 encapsulation keys pass the FIPS 203 modulus check (%d checked)"
              % len(eks))
        uniq = {m["mlkem_ek_sha256"] for m in eks}
        check(eks and len(uniq) == len(eks),
              "every initiation carries a fresh ML-KEM-768 ephemeral key (%d unique of %d)"
              % (len(uniq), len(eks)))
        if resps:
            cts = {m["mlkem_ct_sha256"] for m in resps if "mlkem_ct_sha256" in m}
            check(len(cts) == len(resps),
                  "every response carries a distinct ML-KEM-768 ciphertext (%d unique of %d)"
                  % (len(cts), len(resps)))
    if mode == "pqonly":
        sigs = [m for m in inits + resps if "mldsa_sig_wellformed" in m]
        check(sigs and all(m["mldsa_sig_wellformed"] for m in sigs),
              "ML-DSA-65 signatures are well formed (FIPS 204 sigDecode; %d checked)"
              % len(sigs))
        keys = keys or {}
        verify_signatures(msgs, keys)
        for role, signer, items in (("initiation", "client", inits), ("response", "server", resps)):
            if keys.get(signer) is None or not items:
                continue
            ok = [m for m in items if signer in m.get("mldsa_valid_under", [])]
            check(len(ok) == len(items),
                  "every type-%d %s's ML-DSA-65 signature verifies under the %s's public key"
                  " over the transcript the code signs (independent FIPS 204 verifier;"
                  " %d of %d)" % (items[0]["type"], role, signer, len(ok), len(items)))
        if keys.get("rogue") is not None:
            signed = [m for m in msgs if "mldsa_valid_under" in m]
            rogue = [m for m in signed if "rogue" in m["mldsa_valid_under"]]
            check(signed and not rogue,
                  "no captured signature verifies under the wrong ML-DSA key configured in"
                  " this case (%d of %d)" % (len(rogue), len(signed)))
        sample = next((m for m in msgs if m.get("mldsa_valid_under")), None)
        if sample is not None:
            signer = sample["mldsa_valid_under"][0]
            tampered = bytearray(sample["mldsa_transcript"])
            tampered[8] ^= 0x01
            start = HYBRID_INIT_SZ if sample["type"] == 7 else HYBRID_RESP_SZ
            sig = sample["_payload"][start:]
            ctx = MLDSA_CTX[sample["type"]]
            check(not mldsa65.verify(keys[signer], bytes(tampered), sig, ctx),
                  "verifier self-check: the same signature fails once one transcript bit is"
                  " flipped")
            other = MLDSA_CTX[{7: 8, 8: 7}[sample["type"]]]
            transcript = sample["mldsa_transcript"]
            check(not mldsa65.verify(keys[signer], transcript, sig, other)
                  and not mldsa65.verify(keys[signer], transcript, sig, b""),
                  "the signature is bound to its context: it fails under the other handshake"
                  " context and under the empty context v0.3 used")
    return checks


# DER SubjectPublicKeyInfo header for an ML-DSA-65 key (algorithm OID
# 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, no parameters), so the raw
# 1952-byte key can be given to OpenSSL.
MLDSA65_SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")


def export_signatures(directory, msgs, keys, capture_name):
    """Write each signed transcript, its signature and the public keys, plus a
    script that verifies them with OpenSSL 3.5 or later. Returns the count."""
    signed = [m for m in msgs if "mldsa_transcript" in m]
    if not signed:
        return 0
    os.makedirs(directory, exist_ok=True)
    for name, pk in sorted(keys.items()):
        if pk is None:
            continue
        b64 = base64.b64encode(MLDSA65_SPKI_PREFIX + pk).decode()
        with open(os.path.join(directory, "%s-mldsa65.pub.pem" % name), "w") as f:
            f.write("-----BEGIN PUBLIC KEY-----\n")
            f.writelines(b64[i:i + 64] + "\n" for i in range(0, len(b64), 64))
            f.write("-----END PUBLIC KEY-----\n")
    lines = [
        "#!/bin/sh",
        "# Verify the ML-DSA-65 signatures captured in %s with OpenSSL >= 3.5." % capture_name,
        "# Each .msg is the transcript the code signs (see pcap_check.py), each .sig",
        "# the signature bytes from the wire. Initiations (type 7) are signed by the",
        "# client, responses (type 8) by the server, under the FIPS 204 contexts",
        "# dybervpn/v2/handshake-init and dybervpn/v2/handshake-resp (hex below).",
        "set -e",
        'cd "$(dirname "$0")"',
    ]
    for n, m in enumerate(signed, 1):
        base = "%02d-type%d-%s" % (n, m["type"], "init" if m["type"] == 7 else "resp")
        start = HYBRID_INIT_SZ if m["type"] == 7 else HYBRID_RESP_SZ
        with open(os.path.join(directory, base + ".msg"), "wb") as f:
            f.write(m["mldsa_transcript"])
        with open(os.path.join(directory, base + ".sig"), "wb") as f:
            f.write(m["_payload"][start:])
        signer = "client" if m["type"] == 7 else "server"
        lines.append('echo "%s (t=%.3f s, %s):"' % (base, m["t"], m["dir"]))
        lines.append("openssl pkeyutl -verify -pubin -inkey %s-mldsa65.pub.pem -rawin"
                     " -pkeyopt hexcontext-string:%s -in %s.msg -sigfile %s.sig"
                     % (signer, MLDSA_CTX[m["type"]].hex(), base, base))
    with open(os.path.join(directory, "openssl-verify.sh"), "w") as f:
        f.write("\n".join(lines) + "\n")
    return len(signed)


def _type_counts(msgs, empty=""):
    counts = {}
    for m in msgs:
        counts[m["type"]] = counts.get(m["type"], 0) + 1
    if not counts:
        return empty
    return ", ".join("type %s x%d" % (t, n) for t, n in sorted(counts.items(), key=lambda kv: str(kv[0])))


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def oneline(result, passed):
    hs = [m for m in result["messages"] if m["type"] != 4]
    data = [m for m in result["messages"] if m["type"] == 4]
    parts = []
    seen = []
    for m in hs:
        key = (m["dir"], m["type"], m["size"])
        if key not in seen:
            seen.append(key)
    for direction, mtype, size in seen:
        n = sum(1 for m in hs if (m["dir"], m["type"], m["size"]) == (direction, mtype, size))
        arrow = "C->S" if direction == "client->server" else "S->C"
        parts.append("%s type %s %dB x%d" % (arrow, mtype, size, n))
    parts.append("data(type 4) x%d" % len(data))
    return "%s: %s" % ("PASS" if passed else "FAIL", "; ".join(parts))


def render_text(title, path, mode, expect, result, checks):
    lines = []
    lines.append("DyberVPN capture report: %s" % title)
    lines.append("=" * len(lines[0]))
    lines.append("Capture:   %s (%s, %d frames, link type %s)"
                 % (os.path.basename(path), result["format"], result["frames"],
                    ",".join(str(t) for t in result["linktypes"]) or "-"))
    lines.append("Expected:  %s, %s" % (MODE_LABEL[mode], {
        "connect": "tunnel comes up",
        "reject-server": "server refuses the handshake",
        "reject-client": "client refuses the server's response",
    }[expect]))
    lines.append("")
    lines.append("Handshake and cookie messages:")
    header = "  %-4s %-9s %-15s %-4s %-32s %9s %9s %6s  %s" % (
        "#", "t (s)", "direction", "type", "message", "UDP bytes", "expected", "frags", "result")
    lines.append(header)
    n = 0
    for m in result["messages"]:
        if m["type"] == 4:
            continue
        n += 1
        status = "ok" if not m["problems"] else "BAD: " + "; ".join(m["problems"])
        if "mldsa_valid_under" in m:
            status += "; ML-DSA-65 signature %s" % (
                "verifies with the %s key" % " and ".join(m["mldsa_valid_under"])
                if m["mldsa_valid_under"] else "verifies with none of the given keys")
        lines.append("  %-4d %-9.3f %-15s %-4s %-32s %9d %9s %6d  %s" % (
            n, m["t"], m["dir"], m["type"] if m["type"] is not None else "-", m["name"],
            m["size"], m["expected_size"] if m["expected_size"] is not None else "-",
            m["fragments"], status))
    if n == 0:
        lines.append("  (none)")
    lines.append("")
    lines.append("Transport data (type 4):")
    data = [m for m in result["messages"] if m["type"] == 4]
    if not data:
        lines.append("  (none)")
    for direction in ("client->server", "server->client"):
        d = [m for m in data if m["dir"] == direction]
        if not d:
            continue
        sizes = sorted(m["size"] for m in d)
        keepalives = sum(1 for m in d if m["size"] == DATA_MIN_SZ)
        bad = sum(1 for m in d if m["problems"])
        lines.append("  %-15s %3d packets, %d-%d bytes (%d 32-byte keepalive%s), t=%.3f..%.3f s%s"
                     % (direction, len(d), sizes[0], sizes[-1], keepalives,
                        "" if keepalives == 1 else "s",
                        d[0]["t"], d[-1]["t"], ", %d BAD" % bad if bad else ""))
    if result["malformed"]:
        lines.append("")
        lines.append("Undecodable datagrams:")
        lines.extend("  " + s for s in result["malformed"])
    lines.append("")
    lines.append("Capture checks:")
    for ok, text in checks:
        lines.append("  [%s] %s" % ("PASS" if ok else "FAIL", text))
    passed = all(ok for ok, _ in checks)
    lines.append("")
    lines.append("Capture result: %s" % ("PASS" if passed else "FAIL"))
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("capture", help="pcap or pcapng file")
    ap.add_argument("--mode", required=True, choices=sorted(MODE_TYPES),
                    help="handshake family the client uses")
    ap.add_argument("--expect", required=True,
                    choices=["connect", "reject-server", "reject-client"],
                    help="connect: tunnel comes up; reject-server: the server must not answer;"
                         " reject-client: the server answers but no session is established")
    ap.add_argument("--server-ip", default="192.0.2.1")
    ap.add_argument("--client-ip", default="192.0.2.2")
    ap.add_argument("--port", type=int, default=51820, help="server UDP port")
    ap.add_argument("--client-mldsa-pk", metavar="BASE64",
                    help="client's ML-DSA-65 public key: type-7 signatures must verify under it")
    ap.add_argument("--server-mldsa-pk", metavar="BASE64",
                    help="server's ML-DSA-65 public key: type-8 signatures must verify under it")
    ap.add_argument("--rogue-mldsa-pk", metavar="BASE64",
                    help="a wrong key the case configured: no signature may verify under it")
    ap.add_argument("--export-signatures", metavar="DIR",
                    help="write the signed transcripts, signatures, PEM keys and an"
                         " OpenSSL verify script here")
    ap.add_argument("--title", default=None)
    ap.add_argument("--report", help="write the text report here (default: stdout)")
    ap.add_argument("--json", help="write a machine-readable result here")
    args = ap.parse_args(argv)

    keys = {}
    for name in ("client", "server", "rogue"):
        value = getattr(args, name + "_mldsa_pk")
        if value is None:
            continue
        try:
            keys[name] = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError):
            ap.error("--%s-mldsa-pk is not valid base64" % name)
        if len(keys[name]) != mldsa65.PK_LEN:
            ap.error("--%s-mldsa-pk is %d bytes, an ML-DSA-65 public key is %d"
                     % (name, len(keys[name]), mldsa65.PK_LEN))

    try:
        result = analyse(args.capture, args.server_ip, args.client_ip, args.port)
    except (OSError, CaptureError, struct.error, IndexError) as e:
        print("pcap_check: cannot read %s: %s" % (args.capture, e), file=sys.stderr)
        return 2

    checks = evaluate(result, args.mode, args.expect, keys)
    passed = all(ok for ok, _ in checks)
    if args.export_signatures:
        export_signatures(args.export_signatures, result["messages"], keys,
                          os.path.basename(args.capture))
    text = render_text(args.title or "%s / %s" % (args.mode, args.expect),
                       args.capture, args.mode, args.expect, result, checks)
    if args.report:
        with open(args.report, "w") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    if args.json:
        for m in result["messages"]:
            for private in ("_payload", "mldsa_transcript"):
                m.pop(private, None)
        with open(args.json, "w") as f:
            json.dump({
                "capture": os.path.basename(args.capture),
                "mode": args.mode,
                "expect": args.expect,
                "passed": passed,
                "oneline": oneline(result, passed),
                "checks": [{"passed": ok, "check": text} for ok, text in checks],
                "result": result,
            }, f, indent=2)
            f.write("\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
