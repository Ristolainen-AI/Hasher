/*
 * Generates the XXH3-64 and XXH3-128 custom-secret reference sets
 * (reference-lengths-secret-<N>.tsv in tests/vectors/xxh3-64/ and
 * tests/vectors/xxh3-128/) with the official xxHash library, xxhash.h 0.8.5
 * (BSD-2-Clause). This program is original to this project: it contains no
 * xxHash source text and only includes the unmodified header.
 *
 * Fetch the header into a new, empty directory outside the repository:
 *
 *   mkdir "$TMPDIR/xxhash-ref" && curl -fsSL -o "$TMPDIR/xxhash-ref/xxhash.h" \
 *     https://raw.githubusercontent.com/Cyan4973/xxHash/2ec67caeb18ec15ae60c0853174331089acddfc0/xxhash.h
 *   (SHA-256 119b5600024bb8dca7dfe039163e3418ecd2a8f62ca4318026a29002d3e4da73)
 *
 * Compile, with the scalar code path as for the earlier XXH3 reference sets:
 *
 *   cc -O2 -std=c99 -DXXH_VECTOR=XXH_SCALAR -DXXH_INLINE_ALL \
 *     -I "$TMPDIR/xxhash-ref" -o "$TMPDIR/gen-secret" \
 *     tests/vectors/xxh3-64/generate-secret-reference.c
 *
 * Run, from the repository root:
 *
 *   for n in 136 192 257; do
 *     "$TMPDIR/gen-secret" 64 $n 2026-12-02 > tests/vectors/xxh3-64/reference-lengths-secret-$n.tsv
 *     "$TMPDIR/gen-secret" 128 $n 2026-12-02 > tests/vectors/xxh3-128/reference-lengths-secret-$n.tsv
 *   done
 *   for w in 64 128; do
 *     "$TMPDIR/gen-secret" $w 4096 2026-12-02 0 1 3 4 8 9 16 17 128 129 240 241 \
 *       1024 4096 32255 32256 32257 65536 100000 > tests/vectors/xxh3-$w/reference-lengths-secret-4096.tsv
 *   done
 *
 * Usage: gen-secret WIDTH SECRET_LEN DATE [LENGTH...]
 *   WIDTH is 64 or 128. Without LENGTHs, every length from 0 to
 *   3 * block + 129 bytes is written, where block = 64 * ((SECRET_LEN - 64) / 8)
 *   is the number of input bytes between two scrambles for that secret.
 *
 * Inputs (project-owned): input byte i = i % 251, secret byte i = (37 * i + 11) % 256.
 *
 * Before writing anything, the program checks that the default secret passed
 * as a custom secret gives the seed-0 digest (XXH3_64bits and XXH3_128bits)
 * for every length 0 to 4160, and exits with status 1 if it does not.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xxhash.h"

#define INPUT_CAPACITY 200000
#define SECRET_CAPACITY 4096

static unsigned char input[INPUT_CAPACITY];
static unsigned char secret[SECRET_CAPACITY];

static int default_secret_matches_seed_zero(void) {
    size_t len;
    for (len = 0; len <= 4160; len++) {
        XXH128_hash_t a, b;
        if (XXH3_64bits_withSecret(input, len, XXH3_kSecret, sizeof(XXH3_kSecret)) !=
            XXH3_64bits(input, len)) {
            fprintf(stderr, "64-bit mismatch at length %lu\n", (unsigned long)len);
            return 0;
        }
        a = XXH3_128bits_withSecret(input, len, XXH3_kSecret, sizeof(XXH3_kSecret));
        b = XXH3_128bits(input, len);
        if (!XXH128_isEqual(a, b)) {
            fprintf(stderr, "128-bit mismatch at length %lu\n", (unsigned long)len);
            return 0;
        }
    }
    return 1;
}

static void print_row(int width, size_t secret_len, size_t len) {
    size_t i;
    printf("%lu\t", (unsigned long)len);
    if (width == 64) {
        XXH64_canonical_t c;
        XXH64_canonicalFromHash(&c, XXH3_64bits_withSecret(input, len, secret, secret_len));
        for (i = 0; i < sizeof(c.digest); i++) printf("%02x", c.digest[i]);
    } else {
        XXH128_canonical_t c;
        XXH128_canonicalFromHash(&c, XXH3_128bits_withSecret(input, len, secret, secret_len));
        for (i = 0; i < sizeof(c.digest); i++) printf("%02x", c.digest[i]);
    }
    printf("\n");
}

int main(int argc, char** argv) {
    int width;
    size_t secret_len, block, i;
    if (argc < 4) {
        fprintf(stderr, "usage: %s WIDTH SECRET_LEN DATE [LENGTH...]\n", argv[0]);
        return 2;
    }
    width = atoi(argv[1]);
    secret_len = (size_t)strtoul(argv[2], NULL, 10);
    if ((width != 64 && width != 128) || secret_len < XXH3_SECRET_SIZE_MIN ||
        secret_len > SECRET_CAPACITY) {
        fprintf(stderr, "bad WIDTH or SECRET_LEN\n");
        return 2;
    }
    for (i = 0; i < INPUT_CAPACITY; i++) input[i] = (unsigned char)(i % 251);
    for (i = 0; i < SECRET_CAPACITY; i++) secret[i] = (unsigned char)((37 * i + 11) % 256);
    if (!default_secret_matches_seed_zero()) return 1;

    block = 64 * ((secret_len - 64) / 8);
    printf("# XXH3-%d reference digests with a custom secret of %lu bytes (XXH3_%dbits_withSecret, seed 0) of a project-owned input.\n",
           width, (unsigned long)secret_len, width);
    printf("# Input: byte i = (i %% 251) as u8; secret: byte i = (37 * i + 11) %% 256 for i < %lu; a block is %lu input bytes.\n",
           (unsigned long)secret_len, (unsigned long)block);
    if (width == 64)
        printf("# A line gives the length in bytes and the digest as 16 lowercase hex digits, canonical big-endian.\n");
    else
        printf("# A line gives the length in bytes and the digest as 32 lowercase hex digits, canonical (high 64 bits, then low 64 bits, each big-endian).\n");
    printf("# Generator: tests/vectors/xxh3-64/generate-secret-reference.c, including the official xxHash library xxhash.h %d.%d.%d (BSD-2-Clause),\n",
           XXH_VERSION_MAJOR, XXH_VERSION_MINOR, XXH_VERSION_RELEASE);
    printf("# https://github.com/Cyan4973/xxHash commit 2ec67caeb18ec15ae60c0853174331089acddfc0, compiled with\n");
    printf("# cc -O2 -std=c99 -DXXH_VECTOR=XXH_SCALAR -DXXH_INLINE_ALL; printed with XXH%d_canonicalFromHash.\n",
           width == 64 ? 64 : 128);
    printf("# Generated %s. The inputs and this file are original to this project; no upstream test data is included.\n",
           argv[3]);
    printf("# length\tdigest\n");
    if (argc > 4) {
        int a;
        for (a = 4; a < argc; a++) {
            size_t len = (size_t)strtoul(argv[a], NULL, 10);
            if (len > INPUT_CAPACITY) return 2;
            print_row(width, secret_len, len);
        }
    } else {
        size_t max = 3 * block + 129, len;
        for (len = 0; len <= max; len++) print_row(width, secret_len, len);
    }
    return 0;
}
