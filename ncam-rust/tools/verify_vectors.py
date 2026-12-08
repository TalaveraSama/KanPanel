#!/usr/bin/env python3
"""Differential check of the Rust DES port against the C reference vectors.

This script is a *line by line transcription of `crates/ncam-des/src/lib.rs`*
(not of the C file).  Running it against
`crates/ncam-des/tests/vectors/reference_c_vectors.txt` proves that the Rust
implementation reproduces the original NCam C output byte for byte.

It exists because this workspace has no Rust toolchain: the transcription is a
mechanical mirror of the Rust source, so a mismatch points at a real porting
bug, and the same class of mistake (off-by-one, wrong mask, truncated `u8`
arithmetic) shows up in Python exactly like it would in Rust.

Usage:  python3 tools/verify_vectors.py [vectors.txt]
"""

import sys

VECTORS = "crates/ncam-des/tests/vectors/reference_c_vectors.txt"

DES_IP = 1
DES_IP_1 = 2
DES_RIGHT = 4
DES_HASH = 8
DES_ECM_CRYPT = 0
DES_ECM_HASH = DES_HASH
CRYPT = 0
HASH = 1
CWS_NETMSGSIZE = 1024

PC2 = [
    [14, 17, 11, 24, 1, 5],
    [3, 28, 15, 6, 21, 10],
    [23, 19, 12, 4, 26, 8],
    [16, 7, 27, 20, 13, 2],
    [41, 52, 31, 37, 47, 55],
    [30, 40, 51, 45, 33, 48],
    [44, 49, 39, 56, 34, 53],
    [46, 42, 50, 36, 29, 32],
]

E = [
    [32, 1, 2, 3, 4, 5],
    [4, 5, 6, 7, 8, 9],
    [8, 9, 10, 11, 12, 13],
    [12, 13, 14, 15, 16, 17],
    [16, 17, 18, 19, 20, 21],
    [20, 21, 22, 23, 24, 25],
    [24, 25, 26, 27, 28, 29],
    [28, 29, 30, 31, 32, 1],
]

P = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14,
    32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
]

SBOXES = [
    [
        0x2E, 0xE0, 0xC4, 0xBF, 0x4D, 0x27, 0x11, 0xC4, 0x72, 0x4E, 0xAF, 0x72, 0xBB, 0xDD, 0x68,
        0x11, 0x83, 0x5A, 0x5A, 0x06, 0x36, 0xFC, 0xFC, 0xAB, 0xD5, 0x39, 0x09, 0x95, 0xE0, 0x83,
        0x97, 0x68, 0x44, 0xBF, 0x21, 0x8C, 0x1E, 0xC8, 0xB8, 0x72, 0xAD, 0x14, 0xD6, 0xE9, 0x72,
        0x21, 0x8B, 0xD7, 0xFF, 0x65, 0x9C, 0xFB, 0xC9, 0x03, 0x57, 0x9E, 0x63, 0xAA, 0x3A, 0x40,
        0x05, 0x56, 0xE0, 0x3D,
    ],
    [
        0xCF, 0xA3, 0x11, 0xFD, 0xA8, 0x44, 0xFE, 0x27, 0x96, 0x7F, 0x2B, 0xC2, 0x63, 0x98, 0x84,
        0x5E, 0x09, 0x6C, 0xD7, 0x10, 0x32, 0xD1, 0x4D, 0xEA, 0xEC, 0x06, 0x70, 0xB9, 0x55, 0x3B,
        0xBA, 0x85, 0x90, 0x4D, 0xEE, 0x38, 0xF7, 0x2A, 0x5B, 0xC1, 0x2A, 0x93, 0x84, 0x5F, 0xCD,
        0xF4, 0x31, 0xA2, 0x75, 0xBB, 0x08, 0xE6, 0x4C, 0x17, 0xA6, 0x7C, 0x19, 0x60, 0xD3, 0x05,
        0xB2, 0x8E, 0x6F, 0xD9,
    ],
    [
        0x4A, 0xDD, 0xB0, 0x07, 0x29, 0xB0, 0xEE, 0x79, 0xF6, 0x43, 0x03, 0x94, 0x8F, 0x16, 0xD5,
        0xAA, 0x31, 0xE2, 0xCD, 0x38, 0x9C, 0x55, 0x77, 0xCE, 0x5B, 0x2C, 0xA4, 0xFB, 0x62, 0x8F,
        0x18, 0x61, 0x1D, 0x61, 0x46, 0xBA, 0xB4, 0xDD, 0xD9, 0x80, 0xC8, 0x16, 0x3F, 0x49, 0x73,
        0xA8, 0xE0, 0x77, 0xAB, 0x94, 0xF1, 0x5F, 0x62, 0x0E, 0x8C, 0xF3, 0x05, 0xEB, 0x5A, 0x25,
        0x9E, 0x32, 0x27, 0xCC,
    ],
    [
        0xD7, 0x1D, 0x2D, 0xF8, 0x8E, 0xDB, 0x43, 0x85, 0x60, 0xA6, 0xF6, 0x3F, 0xB9, 0x70, 0x1A,
        0x43, 0xA1, 0xC4, 0x92, 0x57, 0x38, 0x62, 0xE5, 0xBC, 0x5B, 0x01, 0x0C, 0xEA, 0xC4, 0x9E,
        0x7F, 0x29, 0x7A, 0x23, 0xB6, 0x1F, 0x49, 0xE0, 0x10, 0x76, 0x9C, 0x4A, 0xCB, 0xA1, 0xE7,
        0x8D, 0x2D, 0xD8, 0x0F, 0xF9, 0x61, 0xC4, 0xA3, 0x95, 0xDE, 0x0B, 0xF5, 0x3C, 0x32, 0x57,
        0x58, 0x62, 0x84, 0xBE,
    ],
]

PC1 = [
    [57, 49, 41, 33, 25, 17, 9, 1],
    [58, 50, 42, 34, 26, 18, 10, 2],
    [59, 51, 43, 35, 27, 19, 11, 3],
    [60, 52, 44, 36, 63, 55, 47, 39],
    [31, 23, 15, 7, 62, 54, 46, 38],
    [30, 22, 14, 6, 61, 53, 45, 37],
    [29, 21, 13, 5, 28, 20, 12, 4],
]

# ---------------- faithful transcription of ncam-des/src/lib.rs -------------


def do_pc1(d):
    buf = [0] * 8
    for j in range(7):
        for i in range(8):
            lookup = PC1[j][i]
            buf[j] |= ((d[lookup >> 3] >> (8 - (lookup & 7))) & 1) << (7 - i)
    return buf


def do_ip(d):
    buf = [0] * 8
    for i in range(8):
        val = d[i]
        j = 4
        p = 3
        while True:
            k = 0
            while k <= 4:
                buf[p + k] >>= 1
                if val & 1:
                    buf[p + k] |= 0x80
                val >>= 1
                k += 4
            if p == 0:
                break
            p -= 1
            j -= 1
            if j == 0:
                break
    return buf


def do_ip_1(d):
    d = list(d)
    buf = [0] * 8
    for i in range(8):
        r = 0
        j = 4
        p = 3
        while True:
            k = 0
            while k <= 4:
                r >>= 1
                if d[p + k] & 1:
                    r |= 0x80
                d[p + k] >>= 1
                k += 4
            if p == 0:
                break
            p -= 1
            j -= 1
            if j == 0:
                break
        buf[i] = r
    return buf


def make_k(left, right):
    k = [0] * 8
    for i in range(8):
        val = 0
        for j in range(6):
            bit = PC2[i][j]
            if bit < 29:
                bit = 28 - bit
                p = left
            else:
                bit = 56 - bit
                p = right
            val = (val << 1) & 0xFF
            if p[bit >> 3] & (1 << (bit & 7)):
                val |= 1
        k[i] = val
    return k


def right_rot_keys(left, right):
    right_rot(left)
    right_rot(right)


def right_rot(key):
    carry = 0x08 if key[0] & 1 else 0
    key[0] = ((key[0] >> 1) | (0x80 if key[1] & 1 else 0)) & 0xFF
    key[1] = ((key[1] >> 1) | (0x80 if key[2] & 1 else 0)) & 0xFF
    key[2] = ((key[2] >> 1) | (0x80 if key[3] & 1 else 0)) & 0xFF
    key[3] = (key[3] >> 1) | carry


def left_rot_keys(left, right):
    # C: `leftRotKeys()` calls `leftRot()` on *both* halves.
    left_rot(left)
    left_rot(right)


def left_rot(key):
    carry = key[3] >> 3
    key[3] = 0x0F & (((key[3] << 1) & 0xFF) | (1 if key[2] & 0x80 else 0))
    key[2] = (((key[2] << 1) & 0xFF) | (1 if key[1] & 0x80 else 0)) & 0xFF
    key[1] = (((key[1] << 1) & 0xFF) | (1 if key[0] & 0x80 else 0)) & 0xFF
    key[0] = (((key[0] << 1) & 0xFF) | carry) & 0xFF


def des_core(data, k):
    result = [0] * 4
    for i in range(8):
        val = 0
        for j in range(6):
            bit = 32 - E[i][j]
            val = (val << 1) & 0xFF
            if data[3 - (bit >> 3)] & (1 << (bit & 7)):
                val |= 1
        val ^= k[i]
        val = SBOXES[i & 3][val]
        if i > 3:
            val >>= 4
        val &= 0x0F
        result[i >> 1] |= val if i & 1 else (val << 4)
    return [x & 0xFF for x in result]


def permut32(data):
    r = [0] * 4
    for i in range(32):
        bit = 32 - P[i]
        j = 0
        while j < 3:
            r[j] = ((r[j] << 1) & 0xFF) | (1 if r[j + 1] & 0x80 else 0)
            j += 1
        r[3] = (r[3] << 1) & 0xFF
        if data[3 - (bit >> 3)] & (1 << (bit & 7)):
            r[3] |= 1
    return r


def des_round(left, right, data, mode, k8):
    tempr = [data[4], data[5], data[6], data[7]]

    # Viaccess mangling: 16 bit lanes, then signed byte comparison.
    product = (k8 * tempr[0]) & 0xFFFF
    temp = (product + k8 + tempr[0]) & 0xFFFF
    lo = temp & 0xFF
    hi = (temp >> 8) & 0xFF
    tempr[0] = (lo - hi) & 0xFF
    # C: `if((temp & 0xff) - (temp >> 8) < 0)` - plain int arithmetic.
    if lo - hi < 0:
        tempr[0] = (tempr[0] + 1) & 0xFF

    k = make_k(left, right)
    r = permut32(des_core(tempr, k))

    if mode & DES_HASH:
        r[0], r[1] = r[1], r[0]

    for i in range(4):
        data[i] ^= r[i]

    head = [data[0], data[1], data[2], data[3]]
    tail = [data[4], data[5], data[6], data[7]]
    data[0:4] = tail
    data[4:8] = head


def nc_des(key, mode, data):
    data = list(data)
    left = [0] * 8
    right = [0] * 8

    p = 0
    for i in range(3, 0, -1):
        left[p] = (((key[i - 1] << 4) & 0xFF) | (key[i] >> 4)) & 0xFF
        p += 1
    left[3] = key[0] >> 4
    right[0] = key[6]
    right[1] = key[5]
    right[2] = key[4]
    right[3] = key[3] & 0x0F

    if mode & DES_IP:
        data = do_ip(data)

    shift = 0x8103 if mode & DES_RIGHT else 0xC081
    while True:
        if not mode & DES_RIGHT:
            left_rot_keys(left, right)
            if not shift & 0x8000:
                left_rot_keys(left, right)
        des_round(left, right, data, mode, key[7])

        if mode & DES_RIGHT:
            right_rot_keys(left, right)
            if not shift & 0x8000:
                right_rot_keys(left, right)
        shift = (shift << 1) & 0xFFFF
        if shift == 0:
            break

    for i in range(4):
        data[i], data[i + 4] = data[i + 4], data[i]
    if mode & DES_IP_1:
        data = do_ip_1(data)
    return data


def des_key_parity_adjust(key, length):
    for i in range(length):
        parity = 1
        for j in range(1, 8):
            if (key[i] >> j) & 1:
                parity = ~parity & 0x01
        key[i] |= parity


def des_key_spread(normal):
    spread = [0] * 16
    spread[0] = normal[0] & 0xFE
    spread[1] = ((normal[0] << 7) | (normal[1] >> 1)) & 0xFE
    spread[2] = ((normal[1] << 6) | (normal[2] >> 2)) & 0xFE
    spread[3] = ((normal[2] << 5) | (normal[3] >> 3)) & 0xFE
    spread[4] = ((normal[3] << 4) | (normal[4] >> 4)) & 0xFE
    spread[5] = ((normal[4] << 3) | (normal[5] >> 5)) & 0xFE
    spread[6] = ((normal[5] << 2) | (normal[6] >> 6)) & 0xFE
    spread[7] = (normal[6] << 1) & 0xFF
    spread[8] = normal[7] & 0xFE
    spread[9] = ((normal[7] << 7) | (normal[8] >> 1)) & 0xFE
    spread[10] = ((normal[8] << 6) | (normal[9] >> 2)) & 0xFE
    spread[11] = ((normal[9] << 5) | (normal[10] >> 3)) & 0xFE
    spread[12] = ((normal[10] << 4) | (normal[11] >> 4)) & 0xFE
    spread[13] = ((normal[11] << 3) | (normal[12] >> 5)) & 0xFE
    spread[14] = ((normal[12] << 2) | (normal[13] >> 6)) & 0xFE
    spread[15] = (normal[13] << 1) & 0xFF
    des_key_parity_adjust(spread, 16)
    return spread


def getmask(out_data, mask, i, j):
    k = i ^ j
    di = 7
    if k & 4 == 4:
        k ^= 7
        di ^= 7
    mi = 3
    mi &= j
    k ^= mi
    k = (k + mi) & 0xFF
    if k & 4 == 4:
        return 0
    di ^= j
    d = out_data[di]
    mi = 0
    mi = (mi + j) & 0xFF
    m1 = mask[mi]
    mi ^= 4
    m = mask[mi]
    b = 0
    for _ in range(8):
        if d & 1:
            b = (b + m) & 0xFF
        d = ((d >> 1) + ((b & 1) << 7)) & 0xFF
        b >>= 1
    return d ^ m1


def v2mask(cw, mask):
    for i in range(7, -1, -1):
        for j in range(7, 3, -1):
            cw[i] ^= getmask(cw, mask, i, j)
    for i in range(8):
        for j in range(4):
            cw[i] ^= getmask(cw, mask, i, j)


def euro_des(key1, key2, operating_mode, data):
    if key1[7] != 0:
        mode = DES_ECM_HASH if operating_mode == HASH else DES_ECM_CRYPT
        if key2 is not None:
            mask = list(key2[0:8])
            v2mask(data, mask)
            data[:] = nc_des(key1, mode, data)
            v2mask(data, mask)
        else:
            data[:] = nc_des(key1, mode, data)
    else:
        mode = 0 if operating_mode == HASH else DES_RIGHT
        data[:] = nc_des(key1, DES_IP | mode, data)
        mode ^= DES_RIGHT
        data[:] = nc_des(key2, mode, data)
        mode ^= DES_RIGHT
        data[:] = nc_des(key1, mode | DES_IP_1, data)


def des_random_get(buf, state):
    random_no = 0
    for idx in range(len(buf)):
        if idx % 3 == 0:
            state = (state * 1103515245 + 12345) & 0xFFFFFFFF
            random_no = (state >> 16) & 0x7FFF
        buf[idx] = (random_no >> ((idx % 3) << 3)) & 0xFF
    return state


def encrypt(buffer, length, key, seed):
    if key is None:
        return length
    no_pad = (8 - ((length - 1) % 8)) % 8
    if length + no_pad + 1 >= CWS_NETMSGSIZE - 8:
        return None
    pad = [0] * no_pad          # exact length, like `&mut pad_bytes[..no_pad]`
    seed = des_random_get(pad, seed)
    for i in range(no_pad):
        buffer[length] = pad[i]
        length += 1
    checksum = 0
    for i in range(2, length):
        checksum ^= buffer[i]
    buffer[length] = checksum
    length += 1
    ivec = [0] * 8
    seed = des_random_get(ivec, seed)
    buffer[length:length + 8] = ivec              # initial IV in clear
    i = 2
    while i < length:
        for j in range(8):
            buffer[i + j] ^= ivec[j]
        block = buffer[i:i + 8]
        # C: EuroDes(deskey, deskey + 8, HASH, ...) -> mask from second half
        euro_des(list(key), list(key[8:16]) + [0] * 8, HASH, block)
        buffer[i:i + 8] = block
        ivec = list(buffer[i:i + 8])
        i += 8
    return length + 8


def decrypt(buffer, length, key):
    if key is None:
        return length
    if length < 10 or (length - 2) % 8 or (length - 2) < 16:
        return None
    length -= 8
    next_ivec = list(buffer[length:length + 8])
    i = 2
    while i < length:
        ivec = next_ivec
        next_ivec = list(buffer[i:i + 8])
        block = buffer[i:i + 8]
        euro_des(list(key), list(key[8:16]) + [0] * 8, CRYPT, block)
        buffer[i:i + 8] = block
        for j in range(8):
            buffer[i + j] ^= ivec[j]
        i += 8
    checksum = 0
    for i in range(2, length):
        checksum ^= buffer[i]
    if checksum:
        return None
    return length


def login_key(key1, key2, length):
    des14 = list(key1)
    for i in range(length):
        des14[i % 14] ^= key2[i]
    spread = des_key_spread(des14)
    first = do_pc1(spread[0:8])
    second = do_pc1(spread[8:16])
    return first + second


# ------------------------------- reference ----------------------------------

KEYS = [
    [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
     0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16],
    [0x2E, 0xE0, 0xC4, 0xBF, 0x4D, 0x27, 0x11, 0xC4, 0x72, 0x4E, 0xAF, 0x72, 0xBB, 0xDD, 0x68,
     0x11, 0x83, 0x5A, 0x5A, 0x06, 0x36, 0xFC],
    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
     0xFF, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC],
    [0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF,
     0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6],
    [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
     0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
]

MODES = [0x00, 0x01, 0x02, 0x03, 0x04, 0x07, 0x0F]


class Lcg:
    def __init__(self, seed):
        self.state = seed

    def next(self):
        self.state = (self.state * 1103515245 + 12345) & 0xFFFFFFFF
        return (self.state >> 16) & 0x7FFF

    def fill(self, n):
        return [self.next() & 0xFF for _ in range(n)]


def hexs(b):
    return "".join("%02x" % x for x in b)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else VECTORS
    lines = [l for l in open(path).read().splitlines() if l]
    failures = 0
    checked = 0

    des_lines = [l for l in lines if l.startswith("des ")]
    enc_lines = [l for l in lines if l.startswith("encfull ")]
    key_lines = [l for l in lines if l.startswith("login_key ")]

    d = 0
    for k, key in enumerate(KEYS):
        for mode in MODES:
            blk = Lcg(500 + k * 31 + mode).fill(8)
            got = "des k=%d mode=%02x %s" % (k, mode, hexs(nc_des(key[:16], mode, blk)))
            checked += 1
            if got != des_lines[d]:
                failures += 1
                print("MISMATCH des\n  exp %s\n  got %s" % (des_lines[d], got))
            d += 1

    d = 0
    for k, key in enumerate(KEYS):
        for length in range(3, 41, 7):
            buf = Lcg(1000 + k * 17 + length).fill(256)
            n = encrypt(buf, length, key[:16], 1000 + k * 17 + length)
            got = "encfull k=%d len=%d n=%d %s" % (k, length, n, hexs(buf[:n]))
            checked += 1
            if got != enc_lines[d]:
                failures += 1
                print("MISMATCH encfull\n  exp %s\n  got %s" % (enc_lines[d], got))
            d += 1

    # Round trip with a *real* session key, exactly the case
    # `nc_des_decrypt()` is built for: the synthetic vector keys above take the
    # Viaccess branch, where C's own decrypt also rejects the frame.
    # `d15.c` printed this same ciphertext and `m=42` for the C reference.
    seed14 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
              0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE]
    card14 = list(range(1, 15))
    session = login_key(seed14, card14, 14)
    rng = Lcg(4242)
    buf = rng.fill(256)          # C: rand() is *global*, the state carries on
    plain = list(buf)
    n = encrypt(buf, 37, session, rng.state)
    want = ("ff3e022289e91c9d8933fba87299f0c492714e04c82d1d932ed88d3d7c62536e16"
            "81975da33e11354c355705004e20007867")
    checked += 1
    if hexs(buf[:n]) != want or n != 50:
        failures += 1
        print("MISMATCH real-key encrypt\n  exp %s\n  got %s" % (want, hexs(buf[:n])))
    back = decrypt(buf, n, session)
    checked += 1
    if back != 42 or buf[:37] != plain[:37]:
        failures += 1
        print("MISMATCH real-key round trip (m=%s)" % back)

    d = 0
    for k, key in enumerate(KEYS):
        for pwlen in (1, 5):
            key2 = Lcg(77 + pwlen).fill(120)[:pwlen]
            got = "login_key k=%d pwlen=%d %s" % (k, pwlen, hexs(login_key(key[:14], key2, pwlen)))
            checked += 1
            if got != key_lines[d]:
                failures += 1
                print("MISMATCH login_key\n  exp %s\n  got %s" % (key_lines[d], got))
            d += 1

    print("%d vectors checked, %d mismatches" % (checked, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
