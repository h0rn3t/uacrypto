/*
 * Prints DSTU 7624 GCM, CCM and KW results of uapkic, the primitives library
 * of UAPKI (https://github.com/specinfo-ua/UAPKI), for the cases where the
 * examples of the standard stop: partial blocks of the additional data and of
 * the ciphertext, CCM without additional data, the counter carry out of the
 * low half of the block, a KW-p key whose length field fills its block, CCM
 * tags of 8 and 48 bytes, and CCM lengths above 255 bytes.
 * The output is kalyna/testdata/uapki_modes.txt.
 *
 *	kalyna_modes > uapki_modes.txt
 *
 * The key of every case is 00 01 02 ... and the data 'seq(start, n)' is
 * start, start+1, ... mod 256. Lines:
 *
 *	gcm <block> <key> <q> <nonce> <aad> <plaintext> <ciphertext||tag>
 *	ccm <block> <key> <Nb> <q> <nonce> <aad> <plaintext> <ciphertext>
 *	kw <block> <key> <wrapped key> <wrapped>
 *	kwp <block> <key> <wrapped key> <wrapped>
 *	kwp-uapki <block> <key> <wrapped key> <wrapped>
 *
 * lengths in bytes, data in hex, "-" for empty. kw is KW (15.2) of a key of
 * whole blocks. uapkic pads a KW-p key only when key || length is not a whole
 * block, against Б.2 (which always appends the one bit) and its own
 * decrypt_kw; for kwp the key is therefore padded here as 15.4 and Б.2 say
 * and wrapped by uapkic as a KW key of whole blocks, and kwp-uapki is what
 * uapkic itself writes for the same key, which differs from kwp when key ||
 * length ends on a block boundary. Every kwp line is also unwrapped by uapkic,
 * which must return the key: UAPKI reads what WrapPadded writes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "byte-array.h"
#include "dstu7624.h"
#include "uapkic-errors.h"

static void must(int ret, const char *what)
{
    if (ret != RET_OK) {
        fprintf(stderr, "uapki: %s: %d\n", what, ret);
        exit(1);
    }
}

static ByteArray *seq(int start, size_t n)
{
    uint8_t buf[512];
    size_t i;
    for (i = 0; i < n; i++) {
        buf[i] = (uint8_t) (start + i);
    }
    return ba_alloc_from_uint8(buf, n);
}

static void put(const ByteArray *a, const ByteArray *b)
{
    size_t i, n = ba_get_len(a) + (b != NULL ? ba_get_len(b) : 0);
    const uint8_t *p = ba_get_buf_const(a);
    printf(" ");
    if (n == 0) {
        printf("-");
    }
    for (i = 0; i < ba_get_len(a); i++) {
        printf("%02x", p[i]);
    }
    if (b != NULL) {
        p = ba_get_buf_const(b);
        for (i = 0; i < ba_get_len(b); i++) {
            printf("%02x", p[i]);
        }
    }
}

/* lowCarry is the nonce S whose s0 = T(S) has the low half all ones, so the
 * second counter block carries out of it. */
static ByteArray *low_carry(size_t block, size_t key_len)
{
    uint8_t s0[64];
    ByteArray *key = seq(0, key_len), *in, *out = NULL;
    Dstu7624Ctx *ctx = dstu7624_alloc(DSTU7624_SBOX_1);
    memset(s0, 0xff, block / 2);
    memset(s0 + block / 2, 0x5a, block / 2);
    in = ba_alloc_from_uint8(s0, block);
    must(dstu7624_init_ecb(ctx, key, block), "init ecb");
    must(dstu7624_decrypt(ctx, in, &out), "decrypt ecb");
    dstu7624_free(ctx);
    ba_free(key);
    ba_free(in);
    return out;
}

static void gcm(size_t block, size_t key_len, size_t q, ByteArray *nonce, size_t aad_len, size_t pt_len)
{
    ByteArray *key = seq(0, key_len), *aad = seq(9, aad_len), *pt = seq(20, pt_len), *tag = NULL, *ct = NULL;
    Dstu7624Ctx *ctx = dstu7624_alloc(DSTU7624_SBOX_1);
    must(dstu7624_init_gcm(ctx, key, nonce, q), "init gcm");
    must(dstu7624_encrypt_mac(ctx, aad, pt, &tag, &ct), "gcm");
    printf("gcm %zu %zu %zu", block, key_len, q);
    put(nonce, NULL);
    put(aad, NULL);
    put(pt, NULL);
    put(ct, tag);
    printf("\n");
    dstu7624_free(ctx);
    ba_free(key);
    ba_free(aad);
    ba_free(pt);
    ba_free(tag);
    ba_free(ct);
    ba_free(nonce);
}

static void ccm(size_t block, size_t key_len, size_t nb, size_t q, size_t aad_len, size_t pt_len)
{
    ByteArray *key = seq(0, key_len), *nonce = seq(1, block), *aad = seq(9, aad_len), *pt = seq(20, pt_len);
    ByteArray *tag = NULL, *ct = NULL;
    Dstu7624Ctx *ctx = dstu7624_alloc(DSTU7624_SBOX_1);
    must(dstu7624_init_ccm(ctx, key, nonce, q, 8 * nb), "init ccm");
    must(dstu7624_encrypt_mac(ctx, aad, pt, &tag, &ct), "ccm");
    printf("ccm %zu %zu %zu %zu", block, key_len, nb, q);
    put(nonce, NULL);
    put(aad, NULL);
    put(pt, NULL);
    put(ct, NULL);
    printf("\n");
    dstu7624_free(ctx);
    ba_free(key);
    ba_free(nonce);
    ba_free(aad);
    ba_free(pt);
    ba_free(tag);
    ba_free(ct);
}

static void kw(size_t block, size_t key_len, size_t wrapped_len)
{
    uint8_t padded[512];
    size_t n = wrapped_len, bits = 8 * wrapped_len, i;
    ByteArray *key = seq(0, key_len), *secret = seq(30, wrapped_len), *in, *out = NULL, *back = NULL;
    Dstu7624Ctx *ctx = dstu7624_alloc(DSTU7624_SBOX_1);
    memset(padded, 0, sizeof padded);
    memcpy(padded, ba_get_buf_const(secret), wrapped_len);
    /* 15.4: the bit length over half a block, little-endian, then Б.2. */
    for (i = 0; i < block / 2; i++, bits >>= 8) {
        padded[n + i] = (uint8_t) bits;
    }
    n += block / 2;
    padded[n] = 0x80;
    n = (n / block + 1) * block;
    in = ba_alloc_from_uint8(padded, n);
    must(dstu7624_init_kw(ctx, key, block), "init kw");
    must(dstu7624_encrypt(ctx, in, &out), "kw");
    printf("kwp %zu %zu", block, key_len);
    put(secret, NULL);
    put(out, NULL);
    printf("\n");
    /* uapkic must read the Б.2 form back as the key, the padding block
     * included, or WrapPadded would write what UAPKI cannot unwrap. */
    must(dstu7624_decrypt(ctx, out, &back), "unwrap kwp");
    if (ba_cmp(back, secret) != 0) {
        fprintf(stderr, "uapki: kwp %zu %zu: unwrap does not return the key\n", block, key_len);
        exit(1);
    }
    ba_free(back);
    ba_free(out);
    out = NULL;
    must(dstu7624_encrypt(ctx, secret, &out), "kw native");
    printf("kwp-uapki %zu %zu", block, key_len);
    put(secret, NULL);
    put(out, NULL);
    printf("\n");
    ba_free(out);
    out = NULL;
    must(dstu7624_encrypt(ctx, in, &out), "kw whole");
    printf("kw %zu %zu", block, key_len);
    put(in, NULL);
    put(out, NULL);
    printf("\n");
    dstu7624_free(ctx);
    ba_free(key);
    ba_free(secret);
    ba_free(in);
    ba_free(out);
}

int main(void)
{
    static const size_t sizes[][2] = {{16, 16}, {16, 32}, {32, 32}, {32, 64}, {64, 64}};
    static const size_t aad128[] = {0, 1, 12, 13, 16, 17, 32};
    size_t i, j, n, k;

    for (i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        n = sizes[i][0];
        k = sizes[i][1];
        gcm(n, k, n, seq(1, n), 1, 0);
        gcm(n, k, n, seq(1, n), 0, 1);
        gcm(n, k, 16, seq(1, n), n + 5, n + 3);
        gcm(n, k, n, seq(1, n), n, 2 * n);
        gcm(n, k, n, low_carry(n, k), 0, 3 * n);
        ccm(n, k, 4, 16, 0, n + 3);
        ccm(n, k, 4, 16, n + 5, n + 3);
        kw(n, k, n + 1);
        kw(n, k, n / 2);
        kw(n, k, n + n / 2);
    }
    for (j = 0; j < sizeof aad128 / sizeof aad128[0]; j++) {
        ccm(16, 16, 4, 16, aad128[j], 1);
        ccm(16, 16, 4, 16, aad128[j], 17);
    }
    ccm(64, 64, 8, 16, 1, 1);
    /* The tag codes 2 and 5 of table 13.3, and lengths above one byte. */
    ccm(16, 16, 4, 8, 5, 19);
    ccm(64, 64, 4, 48, 5, 67);
    ccm(16, 16, 4, 16, 300, 301);
    /* No KW of 21 blocks or more: uapkic keeps one byte of the step counter
     * ("swap[block_size_kw_byte] ^= i"), against formula (30). */
    return 0;
}
