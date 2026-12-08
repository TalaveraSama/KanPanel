//! MD5 implementation (RFC 1321) plus the FreeBSD `md5_crypt()` routine used
//! by Newcamd to hash account passwords (`$1$abcdefgh$` salt).
//!
//! Rust port of `cscrypt/md5.c` from NCam.  The digest code follows the
//! public-domain Colin Plumb implementation the C file is based on.

#![forbid(unsafe_code)]

const MD5_DIGEST_LENGTH: usize = 16;

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
    0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
    0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
    0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
    0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
    0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
    0xeb86d391,
];

#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    len: u64,
    buffer: [u8; 64],
    buffer_len: usize,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5 {
    pub fn new() -> Self {
        Md5 {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476],
            len: 0,
            buffer: [0u8; 64],
            buffer_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.len += data.len() as u64;
        let mut data = data;
        if self.buffer_len > 0 {
            let need = 64 - self.buffer_len;
            let take = need.min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                self.transform(&block);
                self.buffer_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: [u8; 64] = data[..64].try_into().unwrap();
            self.transform(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    pub fn finish(mut self) -> [u8; MD5_DIGEST_LENGTH] {
        let bit_len = self.len.wrapping_mul(8);
        let mut pad = [0u8; 72];
        pad[0] = 0x80;
        let pad_len = if self.buffer_len < 56 {
            56 - self.buffer_len
        } else {
            120 - self.buffer_len
        };
        self.update(&pad[..pad_len]);
        let mut len_bytes = [0u8; 8];
        len_bytes.copy_from_slice(&bit_len.to_le_bytes());
        self.update(&len_bytes);
        debug_assert_eq!(self.buffer_len, 0);
        debug_assert_eq!((self.len % 64), 0);

        let mut out = [0u8; MD5_DIGEST_LENGTH];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    fn transform(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes(chunk.try_into().unwrap());
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
    }
}

pub fn md5(data: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
    let mut ctx = Md5::new();
    ctx.update(data);
    ctx.finish()
}

const ITOA64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(out: &mut Vec<u8>, mut v: u32, n: usize) {
    for _ in 0..n {
        out.push(ITOA64[(v & 0x3f) as usize]);
        v >>= 6;
    }
}

/// `__md5_crypt()` - the FreeBSD MD5 password hash (`$1$salt$hash`).
///
/// Newcamd hashes every configured account password with the fixed salt
/// `$1$abcdefgh$` and compares the resulting ASCII with the one sent by the
/// client.
pub fn md5_crypt(password: &str, salt: &str) -> String {
    const MAGIC: &[u8] = b"$1$";

    // Refine the salt: skip the magic, then stop at the first '$' (max 8).
    let mut sp = salt.as_bytes();
    if sp.starts_with(MAGIC) {
        sp = &sp[MAGIC.len()..];
    }
    let mut sl = 0;
    while sl < sp.len() && sl < 8 && sp[sl] != b'$' {
        sl += 1;
    }
    let sp = &sp[..sl];

    let pw = password.as_bytes();

    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(MAGIC);
    ctx.update(sp);

    let mut ctx1 = Md5::new();
    ctx1.update(pw);
    ctx1.update(sp);
    ctx1.update(pw);
    let mut final_digest = ctx1.finish();

    let mut pl = pw.len();
    while pl > 0 {
        ctx.update(&final_digest[..pl.min(16)]);
        pl -= pl.min(16);
    }

    // `final` is all zeroes here (the C code memsets it), so every set bit of
    // the password length feeds 16 zero bytes, every clear bit feeds the first
    // password byte.
    final_digest = [0u8; 16];
    let mut i = pw.len();
    while i > 0 {
        if i & 1 != 0 {
            ctx.update(&final_digest);
        } else {
            ctx.update(pw.first().map(std::slice::from_ref).unwrap_or(&[]));
        }
        i >>= 1;
    }

    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(sp);
    out.push(b'$');

    let mut final_digest = ctx.finish();

    // 1000 rounds of MD5 to slow down brute forcing, exactly as in the C code.
    for i in 0..1000u32 {
        let mut ctx1 = Md5::new();
        if i & 1 != 0 {
            ctx1.update(pw);
        } else {
            ctx1.update(&final_digest);
        }
        if i % 3 != 0 {
            ctx1.update(sp);
        }
        if i % 7 != 0 {
            ctx1.update(pw);
        }
        if i & 1 != 0 {
            ctx1.update(&final_digest);
        } else {
            ctx1.update(pw);
        }
        final_digest = ctx1.finish();
    }

    let mut f = [0u8; 17];
    f[..16].copy_from_slice(&final_digest);
    f[16] = f[5];
    for i in 0..5 {
        let l = ((f[i] as u32) << 16) | ((f[i + 6] as u32) << 8) | (f[i + 12] as u32);
        to64(&mut out, l, 4);
    }
    to64(&mut out, f[11] as u32, 2);
    String::from_utf8(out).expect("base64 alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn rfc1321_vectors() {
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
        assert_eq!(
            hex(&md5(b"abcdefghijklmnopqrstuvwxyz")),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            hex(&md5(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn md5_crypt_known_vectors() {
        // Same salt the Newcamd module uses for account passwords.  The
        // vectors were produced with the original C `__md5_crypt()`.
        assert_eq!(
            md5_crypt("password", "$1$abcdefgh$"),
            "$1$abcdefgh$G//4keteveJp0qb8z2DxG/"
        );
        assert_eq!(md5_crypt("1234", "$1$12345678"), "$1$12345678$g4kuC1.5wVcZ0Y5XnhARm1");
    }
}
