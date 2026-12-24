/*
 * Known answers of cryptonite for its named parameter sets, one line per case,
 * byte strings in hex:
 *
 *   params sbox     id packed key plaintext ecb
 *   params gost3410 id d qx||qy hash r s
 *   params onb      m d q hash e r s
 *
 * sbox: the S-box GOST28147_SBOX_ID_<id> in the packed form of a DKE and one
 * block sequence in ECB. gost3410: the set GOST3410_PARAMS_ID_<id>. onb: the
 * DSTU 4145 set M<m>_ONB with the compressed public key q and the
 * per-signature secret e. Integers and field elements are little-endian, as
 * cryptonite returns them.
 *
 * The generator below stands in for prng.c, so that the secrets are known and
 * the tables come out the same every time.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "byte_array.h"
#include "dstu4145.h"
#include "gost28147.h"
#include "gost3410.h"
#include "prng.h"

struct PrngCtx_st {
    int unused;
};

static PrngCtx prng;
static uint32_t lcg = 2463534242u;
static uint8_t last[64]; /* the bytes prng_next_bytes gave last */

static void fill(uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        lcg = lcg * 1664525u + 1013904223u;
        b[i] = (uint8_t)(lcg >> 24);
    }
}

PrngCtx *prng_alloc(PrngMode mode, const ByteArray *seed)
{
    (void)mode;
    (void)seed;
    return &prng;
}

int prng_get_mode(PrngCtx *p, PrngMode *mode)
{
    (void)p;
    *mode = PRNG_MODE_DSTU;
    return 0;
}

int prng_seed(PrngCtx *p, const ByteArray *seed)
{
    (void)p;
    (void)seed;
    return 0;
}

int prng_next_bytes(PrngCtx *p, ByteArray *buf)
{
    uint8_t b[64];
    size_t n = ba_get_len(buf);
    (void)p;
    if (n > sizeof(b)) {
        return -1;
    }
    fill(b, n);
    memcpy(last, b, n);
    return ba_from_uint8(b, n, buf);
}

void prng_free(PrngCtx *p)
{
    (void)p;
}

static void hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
}

static void ba(const ByteArray *b)
{
    hex(ba_get_buf(b), ba_get_len(b));
}

#define CHECK(call) \
    do { \
        int code = (call); \
        if (code != 0) { \
            fprintf(stderr, "line %d: error %d\n", __LINE__, code); \
            return 1; \
        } \
    } while (0)

static int sbox(void)
{
    for (int id = 1; id <= 18; id++) {
        uint8_t raw[32 + 24];
        ByteArray *packed, *encrypted;
        fill(raw, sizeof(raw));
        ByteArray *key = ba_alloc_from_uint8(raw, 32), *data = ba_alloc_from_uint8(raw + 32, 24);
        Gost28147Ctx *ctx = gost28147_alloc((Gost28147SboxId)id);
        CHECK(gost28147_get_compress_sbox(ctx, &packed));
        CHECK(gost28147_init_ecb(ctx, key));
        CHECK(gost28147_encrypt(ctx, data, &encrypted));
        printf("%d ", id);
        ba(packed);
        printf(" ");
        ba(key);
        printf(" ");
        ba(data);
        printf(" ");
        ba(encrypted);
        printf("\n");
    }
    return 0;
}

static int gost3410(void)
{
    for (int id = 1; id <= 5; id++) {
        uint8_t raw[32];
        ByteArray *d, *qx, *qy, *r, *s;
        fill(raw, sizeof(raw));
        ByteArray *hash = ba_alloc_from_uint8(raw, sizeof(raw));
        Gost3410Ctx *ctx = gost3410_alloc((Gost3410ParamsId)id);
        fill(raw, sizeof(raw));
        raw[31] &= 0x3f; /* below q of every set */
        d = ba_alloc_from_uint8(raw, sizeof(raw));
        CHECK(gost3410_get_pubkey(ctx, d, &qx, &qy));
        CHECK(gost3410_init_sign(ctx, d, &prng));
        CHECK(gost3410_sign(ctx, hash, &r, &s));
        printf("%d ", id);
        ba(d);
        printf(" ");
        ba(qx);
        ba(qy);
        printf(" ");
        ba(hash);
        printf(" ");
        ba(r);
        printf(" ");
        ba(s);
        printf("\n");
    }
    return 0;
}

static int onb(void)
{
    static const struct {
        int m;
        Dstu4145ParamsId id;
    } sets[] = {
        {173, DSTU4145_PARAMS_ID_M173_ONB},
        {179, DSTU4145_PARAMS_ID_M179_ONB},
        {191, DSTU4145_PARAMS_ID_M191_ONB},
        {233, DSTU4145_PARAMS_ID_M233_ONB},
        {431, DSTU4145_PARAMS_ID_M431_ONB},
    };
    for (size_t i = 0; i < 4 * sizeof(sets) / sizeof(sets[0]); i++) {
        int m = sets[i / 4].m;
        uint8_t raw[32];
        ByteArray *d, *qx, *qy, *q, *r, *s;
        Dstu4145Ctx *ctx = dstu4145_alloc(sets[i / 4].id);
        fill(raw, sizeof(raw));
        ByteArray *hash = ba_alloc_from_uint8(raw, sizeof(raw));
        CHECK(dstu4145_generate_privkey(ctx, &prng, &d));
        CHECK(dstu4145_get_pubkey(ctx, d, &qx, &qy));
        CHECK(dstu4145_compress_pubkey(ctx, qx, qy, &q));
        CHECK(dstu4145_init_sign(ctx, d, &prng));
        CHECK(dstu4145_sign(ctx, hash, &r, &s));
        printf("%d ", m);
        ba(d);
        printf(" ");
        ba(q);
        printf(" ");
        ba(hash);
        printf(" ");
        hex(last, ((size_t)m + 63) / 64 * 8);
        printf(" ");
        ba(r);
        printf(" ");
        ba(s);
        printf("\n");
        dstu4145_free(ctx);
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "sbox") == 0) {
        return sbox();
    }
    if (argc == 2 && strcmp(argv[1], "gost3410") == 0) {
        return gost3410();
    }
    if (argc == 2 && strcmp(argv[1], "onb") == 0) {
        return onb();
    }
    fprintf(stderr, "usage: params sbox|gost3410|onb\n");
    return 2;
}
