#!/usr/bin/env bash
# Regenerates crates/ncam-des/tests/vectors/reference_c_vectors.txt from the
# original NCam C sources.  Run it on any machine with a C compiler; the result
# is checked in so `cargo test` works everywhere.
#
# Usage: ./tools/gen-vectors.sh [path-to-NCam-master]
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NCAM="${1:-$ROOT/../NCam-master}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "using NCam sources from: $NCAM"
cp "$NCAM/module-newcamd-des.c" "$NCAM/module-newcamd-des.h" "$WORK/"
cp "$NCAM/cscrypt/md5.c" "$NCAM/cscrypt/md5.h" "$WORK/"

# Both sources pull in NCam's globals.h / ../globals.h; the harness only needs
# the libc headers, so provide a stub and repoint the includes.
cat > "$WORK/globals_lite.h" <<'STUB'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <errno.h>
STUB
: > "$WORK/ncam-string.h"
sed -i 's#"globals.h"#"globals_lite.h"#' "$WORK/module-newcamd-des.c"
sed -i 's#"../globals.h"#"globals_lite.h"#' "$WORK/md5.c"

cat > "$WORK/harness.c" <<'HARNESS'
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "module-newcamd-des.h"

#define DES_IP    1
#define DES_IP_1  2
#define DES_RIGHT 4
#define DES_HASH  8

const int32_t CWS_NETMSGSIZE = 1024;

static void hex(const char *tag, const uint8_t *b, int n) {
    printf("%s", tag);
    for (int i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

/* C rand() clone so C and Rust generate identical buffers. */
static unsigned lcg_state;
static void lcg_srand(unsigned s) { lcg_state = s; }
static unsigned lcg_rand(void) {
    lcg_state = lcg_state * 1103515245u + 12345u;
    return (lcg_state >> 16) & 0x7fff;
}
static void randbytes(uint8_t *b, int n, unsigned seed) {
    lcg_srand(seed);
    for (int i = 0; i < n; i++) b[i] = (uint8_t)(lcg_rand() & 0xff);
}

/* `des_random_get()` calls libc `rand()`.  Overriding it here keeps the
 * reference output reproducible *and* in sync with the Rust port, which takes
 * the PRNG state as a parameter instead of using a process-global one. */
int rand(void) { return (int)lcg_rand(); }
void srand(unsigned int seed) { lcg_srand(seed); }

int main(void) {
    const char *keys[] = {
        "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\x11\x12\x13\x14\x15\x16",
        "\x2E\xE0\xC4\xBF\x4D\x27\x11\xC4\x72\x4E\xAF\x72\xBB\xDD\x68\x11\x83\x5A\x5A\x06\x36\xFC",
        "\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF\x12\x34\x56\x78\x9A\xBC",
        "\xC1\xC2\xC3\xC4\xC5\xC6\xC7\xC8\xC9\xCA\xCB\xCC\xCD\xCE\xCF\xD0\xD1\xD2\xD3\xD4\xD5\xD6",
        "\xAA\xBB\xCC\xDD\xEE\xFF\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xAA\xBB\xCC\xDD\xEE\xFF"
    };
    int nk = 5;
    uint8_t modes[] = {0, DES_IP, DES_IP_1, DES_IP | DES_IP_1, DES_RIGHT,
                       DES_IP | DES_RIGHT | DES_IP_1,
                       DES_IP | DES_IP_1 | DES_HASH | DES_RIGHT};

    for (int k = 0; k < nk; k++) {
        for (unsigned m = 0; m < sizeof(modes); m++) {
            uint8_t blk[8];
            randbytes(blk, 8, 500 + k * 31 + modes[m]);
            nc_des((uint8_t *)keys[k], modes[m], blk);
            printf("des k=%d mode=%02x ", k, modes[m]);
            hex("", blk, 8);
        }
    }

    for (int k = 0; k < nk; k++) {
        for (int len = 3; len <= 40; len += 7) {
            uint8_t buf[256];
            randbytes(buf, 256, 1000 + k * 17 + len);
            lcg_srand(1000 + k * 17 + len);
            int ilen = nc_des_encrypt(buf, len, (uint8_t *)keys[k]);
            printf("encfull k=%d len=%d n=%d ", k, len, ilen);
            hex("", buf, ilen);
        }
    }

    for (int k = 0; k < nk; k++) {
        for (int pwlen = 1; pwlen <= 5; pwlen += 4) {
            uint8_t key2[120];
            randbytes(key2, pwlen, 77 + pwlen);
            uint8_t key[16];
            nc_des_login_key_get((uint8_t *)keys[k], key2, pwlen, key);
            printf("login_key k=%d pwlen=%d ", k, pwlen);
            hex("", key, 16);
        }
    }
    return 0;
}
HARNESS

cat > "$WORK/md5_main.c" <<'MD5MAIN'
#include <stdio.h>
#include <string.h>
char *__md5_crypt(const char *text_pass, const char *salt, char *crypted_passwd);
int main(void) {
    const char *pws[] = {"password", "1234", "secretpass", "", "user1234"};
    const char *salts[] = {"$1$abcdefgh$", "$1$12345678", "$1$xyz", "abc"};
    for (int i = 0; i < 5; i++)
        for (int j = 0; j < 4; j++) {
            char out[128];
            __md5_crypt(pws[i], salts[j], out);
            printf("md5 %s %s %s\n", pws[i], salts[j], out);
        }
    return 0;
}
MD5MAIN

cc -O2 -w -I"$WORK" -o "$WORK/harness" \
    "$WORK/harness.c" "$WORK/module-newcamd-des.c" "$WORK/md5.c"
cc -O2 -w -I"$WORK" -o "$WORK/md5_main" "$WORK/md5_main.c" "$WORK/md5.c"

OUT="$ROOT/crates/ncam-des/tests/vectors/reference_c_vectors.txt"
{
    "$WORK/harness"
    "$WORK/md5_main"
} > "$OUT"

echo "vectors written to ${OUT#"$ROOT"/}"
