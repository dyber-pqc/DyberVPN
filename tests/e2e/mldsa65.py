#!/usr/bin/env python3
# DyberVPN end-to-end test: ML-DSA-65 signature verification (FIPS 204).
# Copyright 2026 Dyber, Inc.
#
# A small, independent, standard-library-only implementation of
# ML-DSA.Verify for the ML-DSA-65 parameter set, written from FIPS 204
# (August 2024). It shares no code with DyberVPN (which uses the RustCrypto
# `ml-dsa` crate), so a signature that verifies here was checked twice by
# unrelated implementations. It is for checking captures, not for production
# use: it is slow (tens of milliseconds) and makes no constant-time effort,
# which is fine because everything it handles is public.
#
# Algorithm numbers refer to FIPS 204.
#
# Command line, for the files pcap_check.py --export-signatures writes:
#   mldsa65.py PUBKEY MSG_FILE SIG_FILE [--context TEXT]
# PUBKEY is a base64 key (as in public-keys.txt), or a file holding the raw
# 1952-byte key or its PEM SubjectPublicKeyInfo. Exit 0 = valid, 1 = invalid.

"""Verify ML-DSA-65 signatures (FIPS 204), Python standard library only."""

import base64
import binascii
import hashlib
import os
import sys

Q = 8380417
D = 13
K, L = 6, 5
ETA = 4
TAU = 49
LAMBDA = 192
GAMMA1 = 1 << 19
GAMMA2 = (Q - 1) // 32
BETA = TAU * ETA
OMEGA = 55

CTILDE_LEN = LAMBDA // 4                  # 48
PK_LEN = 32 + K * 320                     # 1952
SIG_LEN = CTILDE_LEN + L * 640 + OMEGA + K  # 3309

_N_INV = 8347681  # 256^-1 mod q


def _bitrev8(m):
    return int("{:08b}".format(m)[::-1], 2)


_ZETAS = [pow(1753, _bitrev8(m), Q) for m in range(256)]


def _ntt(w):
    """Algorithm 41."""
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = _ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * length
        length //= 2
    return w


def _ntt_inv(w):
    """Algorithm 42."""
    w = list(w)
    m, length = 256, 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
            start += 2 * length
        length *= 2
    return [x * _N_INV % Q for x in w]


class _Xof:
    """Sequential reads from a SHAKE stream (hashlib has no incremental squeeze)."""

    def __init__(self, ctor, seed):
        self.ctor, self.seed, self.buf, self.pos = ctor, seed, b"", 0

    def read(self, n):
        while self.pos + n > len(self.buf):
            self.buf = self.ctor(self.seed).digest(max(2 * len(self.buf), 1024))
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def _rej_ntt_poly(seed):
    """Algorithm 30 (with Algorithm 14, CoeffFromThreeBytes)."""
    xof = _Xof(hashlib.shake_128, seed)
    a = []
    while len(a) < 256:
        b0, b1, b2 = xof.read(3)
        z = ((b2 & 0x7F) << 16) | (b1 << 8) | b0
        if z < Q:
            a.append(z)
    return a


def _expand_a(rho):
    """Algorithm 32."""
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def _sample_in_ball(ctilde):
    """Algorithm 29."""
    xof = _Xof(hashlib.shake_256, ctilde)
    signs = int.from_bytes(xof.read(8), "little")
    c = [0] * 256
    for i in range(256 - TAU, 256):
        j = xof.read(1)[0]
        while j > i:
            j = xof.read(1)[0]
        c[i] = c[j]
        c[j] = -1 if (signs >> (i + TAU - 256)) & 1 else 1
    return c


def _unpack(data, bits):
    """SimpleBitUnpack: 256 little-endian `bits`-bit integers."""
    v = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(256)]


def _pk_decode(pk):
    """Algorithm 23."""
    rho = pk[:32]
    t1 = [_unpack(pk[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(K)]
    return rho, t1


def _hint_bit_unpack(y):
    """Algorithm 21. Returns None for a malformed hint."""
    h = [[0] * 256 for _ in range(K)]
    index = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < index or end > OMEGA:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    if any(y[index:OMEGA]):
        return None
    return h


def _sig_decode(sig):
    """Algorithm 27."""
    ctilde = sig[:CTILDE_LEN]
    z = []
    for i in range(L):
        packed = _unpack(sig[CTILDE_LEN + 640 * i:CTILDE_LEN + 640 * (i + 1)], 20)
        z.append([GAMMA1 - v for v in packed])  # BitUnpack(., gamma1 - 1, gamma1)
    h = _hint_bit_unpack(sig[CTILDE_LEN + 640 * L:])
    return ctilde, z, h


def _use_hint(hint, r):
    """Algorithm 40 (with Algorithm 36, Decompose)."""
    r_plus = r % Q
    r0 = r_plus % (2 * GAMMA2)
    if r0 > GAMMA2:
        r0 -= 2 * GAMMA2
    if r_plus - r0 == Q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (r_plus - r0) // (2 * GAMMA2)
    if hint:
        m = (Q - 1) // (2 * GAMMA2)
        return (r1 + 1) % m if r0 > 0 else (r1 - 1) % m
    return r1


def _w1_encode(w1):
    """Algorithm 28: 4 bits per coefficient."""
    out = bytearray()
    for poly in w1:
        for i in range(0, 256, 2):
            out.append(poly[i] | (poly[i + 1] << 4))
    return bytes(out)


_A_CACHE = {}


def verify(pk, message, sig, ctx=b""):
    """ML-DSA.Verify (Algorithm 3) for ML-DSA-65. Returns True or False."""
    if len(pk) != PK_LEN or len(sig) != SIG_LEN or len(ctx) > 255:
        return False
    m_prime = bytes([0, len(ctx)]) + ctx + message
    # Algorithm 8, ML-DSA.Verify_internal
    rho, t1 = _pk_decode(pk)
    ctilde, z, h = _sig_decode(sig)
    if h is None:
        return False
    if max(abs(c) for poly in z for c in poly) >= GAMMA1 - BETA:
        return False
    if rho not in _A_CACHE:
        _A_CACHE[rho] = _expand_a(rho)
    a_hat = _A_CACHE[rho]
    tr = hashlib.shake_256(pk).digest(64)
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    c_hat = _ntt([x % Q for x in _sample_in_ball(ctilde)])
    z_hat = [_ntt([x % Q for x in poly]) for poly in z]
    w1 = []
    for r in range(K):
        t1_hat = _ntt([(x << D) % Q for x in t1[r]])
        acc = [0] * 256
        for s in range(L):
            a_rs, z_s = a_hat[r][s], z_hat[s]
            for j in range(256):
                acc[j] += a_rs[j] * z_s[j]
        w_approx = _ntt_inv([(acc[j] - c_hat[j] * t1_hat[j]) % Q for j in range(256)])
        w1.append([_use_hint(h[r][j], w_approx[j]) for j in range(256)])
    return hashlib.shake_256(mu + _w1_encode(w1)).digest(CTILDE_LEN) == ctilde


def _load_public_key(arg):
    """Raw key from base64 text, a raw key file, or a PEM SubjectPublicKeyInfo file."""
    if os.path.isfile(arg):
        with open(arg, "rb") as f:
            data = f.read()
        if b"-----BEGIN PUBLIC KEY-----" in data:
            body = b"".join(line for line in data.splitlines() if not line.startswith(b"-----"))
            data = base64.b64decode(body)[-PK_LEN:]  # strip the 22-byte SPKI header
        return data
    try:
        return base64.b64decode(arg, validate=True)
    except (binascii.Error, ValueError):
        sys.exit("mldsa65.py: %s is neither a file nor base64" % arg)


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="Verify an ML-DSA-65 signature (FIPS 204, pure).")
    ap.add_argument("public_key", help="base64 key, raw key file or PEM file")
    ap.add_argument("message", help="file with the signed message")
    ap.add_argument("signature", help="file with the 3309-byte signature")
    ap.add_argument("--context", default="",
                    help="context string: dybervpn/v2/handshake-init for type-7 initiations,"
                         " dybervpn/v2/handshake-resp for type-8 responses, empty for"
                         " `dybervpn sign` files")
    args = ap.parse_args(argv)
    pk = _load_public_key(args.public_key)
    with open(args.message, "rb") as f:
        message = f.read()
    with open(args.signature, "rb") as f:
        sig = f.read()
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        print("invalid: key is %d bytes (want %d), signature %d bytes (want %d)"
              % (len(pk), PK_LEN, len(sig), SIG_LEN))
        return 1
    if verify(pk, message, sig, args.context.encode()):
        print("valid ML-DSA-65 signature")
        return 0
    print("INVALID signature")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
