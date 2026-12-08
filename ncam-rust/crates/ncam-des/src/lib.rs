//! Bit-compatible port of NCam's Newcamd DES engine.
//!
//! This is a direct Rust translation of `module-newcamd-des.c` from NCam
//! (itself derived from the csp/mgcamd DES code, GPL-3.0-or-later).  It keeps
//! the exact same tables, key schedule and bit ordering so that both
//! implementations produce identical bytes on the wire.  The port is verified
//! against the original C implementation with a deterministic test-vector
//! suite (see `tests/reference_vectors.rs`).
//!
//! The module exposes:
//!
//! * [`login_key`] - `nc_des_login_key_get()`: derives the 16 byte session key
//!   from the 14 byte server seed and the card key.
//! * [`encrypt`]   - `nc_des_encrypt()`: pads, checksums and DES-CBCs a
//!   Newcamd message (with the "Viaccess" key mangling when the key is in the
//!   16 byte extended form).
//! * [`decrypt`]   - `nc_des_decrypt()`: reverse operation with checksum
//!   validation.
//!
//! Per-message cost is dominated by the 1000 iteration MD5 loop only once per
//! session (login), during steady state traffic it is just the DES rounds.

#![forbid(unsafe_code)]

pub mod md5;

pub const CWS_NETMSGSIZE: usize = 1024;

pub const DES_IP: u8 = 1;
pub const DES_IP_1: u8 = 2;
pub const DES_RIGHT: u8 = 4;
pub const DES_HASH: u8 = 8;

pub const DES_ECM_CRYPT: u8 = 0;
pub const DES_ECM_HASH: u8 = DES_HASH;


const CRYPT: u8 = 0;
const HASH: u8 = 1;

const PC2: [[u8; 6]; 8] = [
    [14, 17, 11, 24, 1, 5],
    [3, 28, 15, 6, 21, 10],
    [23, 19, 12, 4, 26, 8],
    [16, 7, 27, 20, 13, 2],
    [41, 52, 31, 37, 47, 55],
    [30, 40, 51, 45, 33, 48],
    [44, 49, 39, 56, 34, 53],
    [46, 42, 50, 36, 29, 32],
];

const E: [[u8; 6]; 8] = [
    [32, 1, 2, 3, 4, 5],
    [4, 5, 6, 7, 8, 9],
    [8, 9, 10, 11, 12, 13],
    [12, 13, 14, 15, 16, 17],
    [16, 17, 18, 19, 20, 21],
    [20, 21, 22, 23, 24, 25],
    [24, 25, 26, 27, 28, 29],
    [28, 29, 30, 31, 32, 1],
];

const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const SBOXES: [[u8; 64]; 4] = [
    [
        0x2e, 0xe0, 0xc4, 0xbf, 0x4d, 0x27, 0x11, 0xc4, 0x72, 0x4e, 0xaf, 0x72, 0xbb, 0xdd, 0x68,
        0x11, 0x83, 0x5a, 0x5a, 0x06, 0x36, 0xfc, 0xfc, 0xab, 0xd5, 0x39, 0x09, 0x95, 0xe0, 0x83,
        0x97, 0x68, 0x44, 0xbf, 0x21, 0x8c, 0x1e, 0xc8, 0xb8, 0x72, 0xad, 0x14, 0xd6, 0xe9, 0x72,
        0x21, 0x8b, 0xd7, 0xff, 0x65, 0x9c, 0xfb, 0xc9, 0x03, 0x57, 0x9e, 0x63, 0xaa, 0x3a, 0x40,
        0x05, 0x56, 0xe0, 0x3d,
    ],
    [
        0xcf, 0xa3, 0x11, 0xfd, 0xa8, 0x44, 0xfe, 0x27, 0x96, 0x7f, 0x2b, 0xc2, 0x63, 0x98, 0x84,
        0x5e, 0x09, 0x6c, 0xd7, 0x10, 0x32, 0xd1, 0x4d, 0xea, 0xec, 0x06, 0x70, 0xb9, 0x55, 0x3b,
        0xba, 0x85, 0x90, 0x4d, 0xee, 0x38, 0xf7, 0x2a, 0x5b, 0xc1, 0x2a, 0x93, 0x84, 0x5f, 0xcd,
        0xf4, 0x31, 0xa2, 0x75, 0xbb, 0x08, 0xe6, 0x4c, 0x17, 0xa6, 0x7c, 0x19, 0x60, 0xd3, 0x05,
        0xb2, 0x8e, 0x6f, 0xd9,
    ],
    [
        0x4a, 0xdd, 0xb0, 0x07, 0x29, 0xb0, 0xee, 0x79, 0xf6, 0x43, 0x03, 0x94, 0x8f, 0x16, 0xd5,
        0xaa, 0x31, 0xe2, 0xcd, 0x38, 0x9c, 0x55, 0x77, 0xce, 0x5b, 0x2c, 0xa4, 0xfb, 0x62, 0x8f,
        0x18, 0x61, 0x1d, 0x61, 0x46, 0xba, 0xb4, 0xdd, 0xd9, 0x80, 0xc8, 0x16, 0x3f, 0x49, 0x73,
        0xa8, 0xe0, 0x77, 0xab, 0x94, 0xf1, 0x5f, 0x62, 0x0e, 0x8c, 0xf3, 0x05, 0xeb, 0x5a, 0x25,
        0x9e, 0x32, 0x27, 0xcc,
    ],
    [
        0xd7, 0x1d, 0x2d, 0xf8, 0x8e, 0xdb, 0x43, 0x85, 0x60, 0xa6, 0xf6, 0x3f, 0xb9, 0x70, 0x1a,
        0x43, 0xa1, 0xc4, 0x92, 0x57, 0x38, 0x62, 0xe5, 0xbc, 0x5b, 0x01, 0x0c, 0xea, 0xc4, 0x9e,
        0x7f, 0x29, 0x7a, 0x23, 0xb6, 0x1f, 0x49, 0xe0, 0x10, 0x76, 0x9c, 0x4a, 0xcb, 0xa1, 0xe7,
        0x8d, 0x2d, 0xd8, 0x0f, 0xf9, 0x61, 0xc4, 0xa3, 0x95, 0xde, 0x0b, 0xf5, 0x3c, 0x32, 0x57,
        0x58, 0x62, 0x84, 0xbe,
    ],
];

const PC1: [[u8; 8]; 7] = [
    [57, 49, 41, 33, 25, 17, 9, 1],
    [58, 50, 42, 34, 26, 18, 10, 2],
    [59, 51, 43, 35, 27, 19, 11, 3],
    [60, 52, 44, 36, 63, 55, 47, 39],
    [31, 23, 15, 7, 62, 54, 46, 38],
    [30, 22, 14, 6, 61, 53, 45, 37],
    [29, 21, 13, 5, 28, 20, 12, 4],
];

/// `doPC1()` - permuted choice 1 for the two 8-byte key halves.
fn do_pc1(data: &mut [u8; 8]) {
    let mut buf = [0u8; 8];
    for j in 0..7 {
        for i in 0..8 {
            let lookup = PC1[j][i];
            buf[j] |= ((data[(lookup >> 3) as usize] >> (8 - (lookup & 7))) & 1) << (7 - i);
        }
    }
    *data = buf;
}

/// `doIp()` - the initial permutation.
fn do_ip(data: &mut [u8; 8]) {
    let mut buf = [0u8; 8];
    for i in 0..8 {
        let mut val = data[i];
        let mut j = 4;
        let mut p = 3usize;
        loop {
            let mut k = 0;
            while k <= 4 {
                buf[p + k] >>= 1;
                if val & 1 != 0 {
                    buf[p + k] |= 0x80;
                }
                val >>= 1;
                k += 4;
            }
            if p == 0 {
                break;
            }
            p -= 1;
            j -= 1;
            if j == 0 {
                break;
            }
        }
    }
    *data = buf;
}

/// `doIp_1()` - the inverse initial permutation.
fn do_ip_1(data: &mut [u8; 8]) {
    let mut buf = [0u8; 8];
    for i in 0..8 {
        let mut r = 0u8;
        let mut j = 4;
        let mut p = 3usize;
        loop {
            let mut k = 0;
            while k <= 4 {
                r >>= 1;
                if data[p + k] & 1 != 0 {
                    r |= 0x80;
                }
                data[p + k] >>= 1;
                k += 4;
            }
            if p == 0 {
                break;
            }
            p -= 1;
            j -= 1;
            if j == 0 {
                break;
            }
        }
        buf[i] = r;
    }
    *data = buf;
}

/// `makeK()` - packs the 8 round subkeys (6 bits each) for one round.
fn make_k(left: &[u8; 8], right: &[u8; 8], k: &mut [u8; 8]) {
    for i in 0..8 {
        let mut val = 0u8;
        for j in 0..6 {
            let mut bit = PC2[i][j];
            let p: &[u8; 8];
            if bit < 29 {
                bit = 28 - bit;
                p = left;
            } else {
                bit = 56 - bit;
                p = right;
            }
            val <<= 1;
            if p[(bit >> 3) as usize] & (1 << (bit & 7)) != 0 {
                val |= 1;
            }
        }
        k[i] = val;
    }
}

fn right_rot(key: &mut [u8; 8]) {
    let carry = if key[0] & 1 != 0 { 0x08 } else { 0 };
    key[0] = (key[0] >> 1) | if key[1] & 1 != 0 { 0x80 } else { 0 };
    key[1] = (key[1] >> 1) | if key[2] & 1 != 0 { 0x80 } else { 0 };
    key[2] = (key[2] >> 1) | if key[3] & 1 != 0 { 0x80 } else { 0 };
    key[3] = (key[3] >> 1) | carry;
}

fn left_rot(key: &mut [u8; 8]) {
    let carry = key[3] >> 3;
    key[3] = 0x0F & ((key[3] << 1) | if key[2] & 0x80 != 0 { 1 } else { 0 });
    key[2] = (key[2] << 1) | if key[1] & 0x80 != 0 { 1 } else { 0 };
    key[1] = (key[1] << 1) | if key[0] & 0x80 != 0 { 1 } else { 0 };
    key[0] = (key[0] << 1) | carry;
}

/// `desCore()` - the f-function (expansion, xor, s-boxes).
fn des_core(data: &[u8], k: &[u8; 8]) -> [u8; 4] {
    let mut result = [0u8; 4];
    for i in 0..8 {
        let mut val = 0u8;
        for j in 0..6 {
            let bit = 32 - E[i][j];
            val <<= 1;
            if data[3 - (bit >> 3) as usize] & (1 << (bit & 7)) != 0 {
                val |= 1;
            }
        }
        val ^= k[i];
        val = SBOXES[i & 3][val as usize];
        if i > 3 {
            val >>= 4;
        }
        val &= 0x0f;
        result[i >> 1] |= if i & 1 != 0 { val } else { val << 4 };
    }
    result
}

/// `permut32()` - the P permutation.
fn permut32(data: &[u8; 4]) -> [u8; 4] {
    let mut r = [0u8; 4];
    for i in 0..32 {
        let bit = 32 - P[i];
        let mut j = 0usize;
        while j < 3 {
            r[j] = (r[j] << 1) | if r[j + 1] & 0x80 != 0 { 1 } else { 0 };
            j += 1;
        }
        r[3] <<= 1;
        if data[3 - (bit >> 3) as usize] & (1 << (bit & 7)) != 0 {
            r[3] |= 1;
        }
    }
    r
}

/// `desRound()` - one Feistel round including the Viaccess byte mangling.
fn des_round(left: &mut [u8; 8], right: &mut [u8; 8], data: &mut [u8; 8], mode: u8, k8: u8) {
    let mut tempr = [data[4], data[5], data[6], data[7]];

    // Viaccess
    // The C code computes in 16 bit unsigned lanes and then treats the low
    // and high byte as signed values.
    let product = (k8 as u16).wrapping_mul(tempr[0] as u16);
    let temp = product.wrapping_add(k8 as u16).wrapping_add(tempr[0] as u16);
    let lo = (temp & 0xff) as i32;
    let hi = ((temp >> 8) & 0xff) as i32;
    tempr[0] = (lo - hi) as u8;
    // C: `if((temp & 0xff) - (temp >> 8) < 0)` - plain int arithmetic, which
    // is *not* the same as comparing two signed bytes.
    if lo - hi < 0 {
        tempr[0] = tempr[0].wrapping_add(1);
    }

    let mut k = [0u8; 8];
    make_k(left, right, &mut k);
    let mut r = des_core(&tempr, &k);
    r = permut32(&r);

    if mode & DES_HASH != 0 {
        r.swap(0, 1);
    }

    for i in 0..4 {
        data[i] ^= r[i];
    }

    // swap(left, right) after the round
    let head = [data[0], data[1], data[2], data[3]];
    let tail = [data[4], data[5], data[6], data[7]];
    data[0..4].copy_from_slice(&tail);
    data[4..8].copy_from_slice(&head);
}

/// `nc_des()` - the raw DES primitive used by Newcamd (with mgcamd quirks).
pub fn nc_des(key: &[u8; 16], mode: u8, data: &mut [u8; 8]) {
    let mut left = [0u8; 8];
    let mut right = [0u8; 8];

    let mut p = 0usize;
    for i in (1..=3).rev() {
        left[p] = (key[i - 1] << 4) | (key[i] >> 4);
        p += 1;
    }
    left[3] = key[0] >> 4;
    right[0] = key[6];
    right[1] = key[5];
    right[2] = key[4];
    right[3] = key[3] & 0x0f;

    if mode & DES_IP != 0 {
        do_ip(data);
    }

    let mut shift: u16 = if mode & DES_RIGHT != 0 { 0x8103 } else { 0xc081 };
    loop {
        if mode & DES_RIGHT == 0 {
            // C: `leftRotKeys(left, right)` rotates *both* halves left.
            left_rot(&mut left);
            left_rot(&mut right);
            if shift & 0x8000 == 0 {
                left_rot(&mut left);
                left_rot(&mut right);
            }
        }
        des_round(&mut left, &mut right, data, mode, key[7]);

        if mode & DES_RIGHT != 0 {
            // C: `rightRotKeys(left, right)`.
            right_rot(&mut left);
            right_rot(&mut right);
            if shift & 0x8000 == 0 {
                right_rot(&mut left);
                right_rot(&mut right);
            }
        }
        shift <<= 1;
        if shift == 0 {
            break;
        }
    }

    for i in 0..4 {
        data.swap(i, i + 4);
    }
    if mode & DES_IP_1 != 0 {
        do_ip_1(data);
    }
}

fn des_key_parity_adjust(key: &mut [u8], len: usize) {
    for i in 0..len {
        let mut parity = 1u8;
        for j in 1..8 {
            if (key[i] >> j) & 0x1 != 0 {
                parity = !parity & 0x01;
            }
        }
        key[i] |= parity;
    }
}

fn des_key_spread(normal: &[u8; 14], spread: &mut [u8; 16]) {
    spread[0] = normal[0] & 0xfe;
    spread[1] = ((normal[0] << 7) | (normal[1] >> 1)) & 0xfe;
    spread[2] = ((normal[1] << 6) | (normal[2] >> 2)) & 0xfe;
    spread[3] = ((normal[2] << 5) | (normal[3] >> 3)) & 0xfe;
    spread[4] = ((normal[3] << 4) | (normal[4] >> 4)) & 0xfe;
    spread[5] = ((normal[4] << 3) | (normal[5] >> 5)) & 0xfe;
    spread[6] = ((normal[5] << 2) | (normal[6] >> 6)) & 0xfe;
    spread[7] = normal[6] << 1;
    spread[8] = normal[7] & 0xfe;
    spread[9] = ((normal[7] << 7) | (normal[8] >> 1)) & 0xfe;
    spread[10] = ((normal[8] << 6) | (normal[9] >> 2)) & 0xfe;
    spread[11] = ((normal[9] << 5) | (normal[10] >> 3)) & 0xfe;
    spread[12] = ((normal[10] << 4) | (normal[11] >> 4)) & 0xfe;
    spread[13] = ((normal[11] << 3) | (normal[12] >> 5)) & 0xfe;
    spread[14] = ((normal[12] << 2) | (normal[13] >> 6)) & 0xfe;
    spread[15] = normal[13] << 1;

    des_key_parity_adjust(spread, 16);
}

fn getmask(out_data: &[u8; 8], mask: &[u8; 8], i: u8, j: u8) -> u8 {
    let mut k = i ^ j;
    let mut di = 7u8;
    if (k & 4) == 4 {
        k ^= 7;
        di ^= 7;
    }
    let mut mi = 3u8;
    mi &= j;
    k ^= mi;
    k = k.wrapping_add(mi);
    if (k & 4) == 4 {
        return 0;
    }
    di ^= j;
    let mut d = out_data[di as usize];
    mi = 0;
    mi = mi.wrapping_add(j);
    let m1 = mask[mi as usize];
    mi ^= 4;
    let m = mask[mi as usize];
    let mut b = 0u8;
    for _k in 0..=7 {
        if (d & 1) == 1 {
            b = b.wrapping_add(m);
        }
        d = (d >> 1).wrapping_add((b & 1) << 7);
        b >>= 1;
    }
    d ^ m1
}

fn v2mask(cw: &mut [u8; 8], mask: &[u8; 8]) {
    // `getmask()` needs the array read-only while `cw[i]` is written.  Taking
    // a snapshot per iteration keeps `cw` borrowed only once at a time; the
    // result is identical because `getmask()` reads `cw` before the write
    // happens in C too (same statement, sequenced left to right).
    for i in (0..8).rev() {
        for j in (4..8).rev() {
            let snapshot = *cw;
            let m = getmask(&snapshot, mask, i as u8, j as u8);
            cw[i] ^= m;
        }
    }
    for i in 0..8 {
        for j in 0..4 {
            let snapshot = *cw;
            let m = getmask(&snapshot, mask, i as u8, j as u8);
            cw[i] ^= m;
        }
    }
}

fn euro_des(key1: &[u8; 16], key2: Option<&[u8; 16]>, operating_mode: u8, data: &mut [u8; 8]) {
    if key1[7] != 0 {
        // Viaccess
        let mode = if operating_mode == HASH { DES_ECM_HASH } else { DES_ECM_CRYPT };
        if let Some(k2) = key2 {
            let mask: [u8; 8] = k2[0..8].try_into().unwrap();
            v2mask(data, &mask);
            nc_des(key1, mode, data);
            v2mask(data, &mask);
        } else {
            nc_des(key1, mode, data);
        }
    } else {
        // Eurocrypt 3-DES
        let mut mode = if operating_mode == HASH { 0 } else { DES_RIGHT };
        nc_des(key1, DES_IP | mode, data);

        mode ^= DES_RIGHT;
        nc_des(key2.expect("3DES key"), mode, data);

        mode ^= DES_RIGHT;
        nc_des(key1, mode | DES_IP_1, data);
    }
}

/// Padding generator, a faithful port of the C `des_random_get()` (which
/// uses `rand()`): one 15 bit value feeds three bytes.
///
/// The padding is stripped again by [`decrypt`] and carries no protocol
/// meaning; the built-in LCG only exists so the port stays dependency free and
/// reproduces the reference vectors byte for byte.
fn des_random_get(buffer: &mut [u8], seed: &mut u32) {
    let mut random_no = 0u32;
    for (idx, slot) in buffer.iter_mut().enumerate() {
        if idx % 3 == 0 {
            *seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
            random_no = (*seed >> 16) & 0x7fff;
        }
        *slot = ((random_no >> ((idx % 3) << 3)) & 0xff) as u8;
    }
}

/// Derive a padding seed from the system clock (no external crates needed).
///
/// The seed only randomises the Newcamd padding and the IV, so a clock derived
/// value is sufficient - the C code literally calls `rand()` and `srand()`.
pub fn random_seed() -> u32 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ d.as_secs() as u32)
        .unwrap_or(0x2545_F491);
    nanos | 1
}

/// `nc_des_encrypt()` - pads, checksums and encrypts a Newcamd message.
///
/// `buffer` must have room for the message plus up to 16 bytes of padding,
/// checksum and IV tail (a [`CWS_NETMSGSIZE`] byte frame is always enough).
/// Returns the new length, or `None` when the input cannot be framed.
pub fn encrypt(
    buffer: &mut [u8],
    len: usize,
    deskey: Option<&[u8; 16]>,
    seed: u32,
) -> Option<usize> {
    let deskey = match deskey {
        Some(k) => k,
        None => return Some(len),
    };

    let no_pad_bytes = (8 - ((len - 1) % 8)) % 8;
    if len + no_pad_bytes + 1 >= CWS_NETMSGSIZE - 8 {
        return None;
    }

    let mut state = seed;
    let mut pad_bytes = [0u8; 8];
    des_random_get(&mut pad_bytes[..no_pad_bytes], &mut state);
    let mut len = len;
    for &pad in pad_bytes.iter().take(no_pad_bytes) {
        buffer[len] = pad;
        len += 1;
    }

    let mut checksum = 0u8;
    for i in 2..len {
        checksum ^= buffer[i];
    }
    buffer[len] = checksum;
    len += 1;

    let mut ivec = [0u8; 8];
    des_random_get(&mut ivec, &mut state);
    // The C code appends the *initial* IV in clear after the ciphertext.
    buffer[len..len + 8].copy_from_slice(&ivec);

    // C: `EuroDes(deskey, deskey + 8, HASH, ...)` - the Viaccess mask comes
    // from the *second* key half.
    let mut key2 = [0u8; 16];
    key2[..8].copy_from_slice(&deskey[8..16]);

    let mut i = 2;
    while i < len {
        for j in 0..8 {
            buffer[i + j] ^= ivec[j];
        }
        let mut block: [u8; 8] = buffer[i..i + 8].try_into().unwrap();
        euro_des(deskey, Some(&key2), HASH, &mut block);
        buffer[i..i + 8].copy_from_slice(&block);
        // chain on the ciphertext, exactly like the C loop
        ivec.copy_from_slice(&buffer[i..i + 8]);
        i += 8;
    }

    Some(len + 8)
}

/// `nc_des_decrypt()` - validates the checksum and decrypts a Newcamd message.
///
/// Trailing padding and the checksum byte are *not* stripped; the returned
/// length still includes them, exactly like the C function.
pub fn decrypt(buffer: &mut [u8], len: usize, deskey: Option<&[u8; 16]>) -> Option<usize> {
    let deskey = match deskey {
        Some(k) => k,
        None => return Some(len),
    };

    if len < 10 || (len - 2) % 8 != 0 || (len - 2) < 16 {
        return None;
    }

    let mut len = len - 8;
    let mut next_ivec: [u8; 8] = buffer[len..len + 8].try_into().unwrap();

    // Same key layout as `encrypt()`: `EuroDes(deskey, deskey + 8, ...)`.
    let mut key2 = [0u8; 16];
    key2[..8].copy_from_slice(&deskey[8..16]);

    let mut i = 2;
    while i < len {
        let ivec = next_ivec;
        next_ivec.copy_from_slice(&buffer[i..i + 8]);

        let mut block: [u8; 8] = buffer[i..i + 8].try_into().unwrap();
        euro_des(deskey, Some(&key2), CRYPT, &mut block);
        buffer[i..i + 8].copy_from_slice(&block);

        for j in 0..8 {
            buffer[i + j] ^= ivec[j];
        }
        i += 8;
    }

    let mut checksum = 0u8;
    for &byte in buffer.iter().take(len).skip(2) {
        checksum ^= byte;
    }
    if checksum != 0 {
        return None;
    }
    Some(len)
}

/// `nc_des_login_key_get()` - derives the session key from the 14 byte seed
/// and the configured card key.
pub fn login_key(key1: &[u8; 14], key2: &[u8], len: usize, des16: &mut [u8; 16]) {
    let mut des14 = *key1;
    for i in 0..len {
        des14[i % 14] ^= key2[i];
    }
    des_key_spread(&des14, des16);
    let mut first: [u8; 8] = des16[0..8].try_into().unwrap();
    let mut second: [u8; 8] = des16[8..16].try_into().unwrap();
    do_pc1(&mut first);
    do_pc1(&mut second);
    des16[0..8].copy_from_slice(&first);
    des16[8..16].copy_from_slice(&second);
}

/// Convenience wrapper for [`decrypt`] when the caller only has a slice.
pub fn decrypt_slice(buffer: &mut [u8], deskey: &[u8; 16]) -> Option<usize> {
    decrypt(buffer, buffer.len(), Some(deskey))
}
