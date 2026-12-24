/*
 * CMS SignedData of DSTU 4145 with GOST 34.311 in both directions with the
 * pkix module of cryptonite, the library that writes the OIDs of an optimal
 * normal basis (1.2.804.2.1.1.1.1.3.1.2).
 *
 *	cms go.txt out.txt
 *
 * A line of go.txt is of parity cryptonite-gen, byte strings in hex:
 *
 *	<curve> <certificate> <d little-endian> <SignedData with its content>
 *
 * It checks the self-signed certificate, its reference in the signature and
 * the signature of every line, then signs the same content with the same key
 * and writes "<curve> <certificate> <SignedData>" for parity cryptonite-check.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "byte_array.h"
#include "cert.h"
#include "content_info.h"
#include "cryptonite_manager.h"
#include "oids.h"
#include "prng.h"
#include "rs.h"
#include "signed_data.h"
#include "signed_data_engine.h"
#include "signer_info_engine.h"

static ByteArray *unhex(const char *s)
{
    size_t n = strlen(s) / 2;
    uint8_t *b = malloc(n);
    for (size_t i = 0; b != NULL && i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            fprintf(stderr, "cryptonite: bad hex\n");
            exit(1);
        }
        b[i] = (uint8_t)v;
    }
    ByteArray *ba = ba_alloc_from_uint8(b, n);
    free(b);
    return ba;
}

static void print_hex(FILE *f, const ByteArray *b)
{
    for (size_t i = 0; i < ba_get_len(b); i++) {
        fprintf(f, "%02x", ba_get_buf(b)[i]);
    }
}

#define CHECK(call) \
    do { \
        int code = (call); \
        if (code != 0) { \
            fprintf(stderr, "MISMATCH cryptonite %s: %s: error %d\n", name, #call, code); \
            return 1; \
        } \
    } while (0)

/* check verifies cms and writes the SignedData of cryptonite over its content. */
static int check(const char *name, const char *cert_hex, const char *d_hex, const char *cms_hex, FILE *out)
{
    Certificate_t *cert = cert_alloc();
    ContentInfo_t *info = cinfo_alloc();
    SignedData_t *sdata = NULL, *own = NULL;
    VerifyAdapter *va = NULL;
    DigestAdapter *da = NULL;
    SignAdapter *sa = NULL;
    SignerInfoEngine *signer = NULL;
    SignedDataEngine *engine = NULL;
    ByteArray *data = NULL, *encoded = NULL;

    CHECK(cert_decode(cert, unhex(cert_hex)));
    CHECK(verify_adapter_init_by_cert(cert, &va));
    CHECK(digest_adapter_init_by_cert(cert, &da));
    CHECK(cert_verify(cert, va));
    CHECK(cinfo_decode(info, unhex(cms_hex)));
    CHECK(cinfo_get_signed_data(info, &sdata));
    CHECK(sdata_verify_signing_cert_by_adapter(sdata, da, cert, 0));
    CHECK(sdata_verify_internal_data_by_adapter(sdata, da, va, 0));

    CHECK(sdata_get_data(sdata, &data));
    CHECK(sign_adapter_init_by_cert(unhex(d_hex), cert, &sa));
    CHECK(esigner_info_alloc(sa, da, NULL, &signer));
    CHECK(esigner_info_set_bes_attrs(signer, true));
    CHECK(esigned_data_alloc(signer, &engine));
    CHECK(esigned_data_set_data(engine, oids_get_oid_numbers_by_id(OID_DATA_ID), data, true));
    CHECK(esigned_data_add_cert(engine, cert));
    CHECK(esigned_data_generate(engine, &own));
    ContentInfo_t *own_info = cinfo_alloc();
    CHECK(cinfo_init_by_signed_data(own_info, own));
    CHECK(cinfo_encode(own_info, &encoded));
    fprintf(out, "%s %s ", name, cert_hex);
    print_hex(out, encoded);
    fprintf(out, "\n");
    return 0; /* the program ends soon: nothing is freed */
}

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "usage: cms go.txt out.txt\n");
        return 2;
    }
    FILE *in = fopen(argv[1], "r"), *out = fopen(argv[2], "w");
    if (in == NULL || out == NULL) {
        perror("cryptonite");
        return 1;
    }
    char *line = NULL;
    size_t cap = 0;
    int ok = 0, bad = 0;
    while (getline(&line, &cap, in) > 0) {
        char *name = strtok(line, " \n"), *cert = strtok(NULL, " \n"), *d = strtok(NULL, " \n"), *cms = strtok(NULL, " \n");
        if (cms == NULL) {
            fprintf(stderr, "cryptonite: bad line\n");
            return 1;
        }
        if (check(name, cert, d, cms, out) == 0) {
            ok++;
        } else {
            bad++;
        }
    }
    if (fclose(out) != 0) {
        perror("cryptonite");
        return 1;
    }
    printf("cryptonite CMS of uacrypto %3d ok %d mismatch\n", ok, bad);
    return bad != 0 || ok == 0;
}
