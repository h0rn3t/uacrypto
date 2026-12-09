/*
 * Cross-checks the CMS EnvelopedData of uacrypto against UAPKI
 * (https://github.com/specinfo-ua/UAPKI), through the JSON API of libuapki.
 *
 *	cms <cm-pkcs12 dir>/ uapki_env_go.txt uapki_env.txt
 *
 * uapki_env_go.txt is what parity uapki-env-gen writes, every value base64:
 *
 *	S <PKCS#12> <password> <key id>
 *	R <recipient certificate> <its IssuerAndSerialNumber>
 *	E <content> <envelope of uacrypto>
 *
 * It opens the key store, decrypts every envelope of uacrypto and compares the
 * content, then encrypts every content for the recipient with UAPKI, once with
 * the cofactor (1.2.804.2.1.1.1.1.3.7) and once with the standard
 * (1.2.804.2.1.1.1.1.3.8) Diffie-Hellman KDF on Kupyna-256, and writes
 * (UAPKI does not encrypt empty content)
 *
 *	U <KDF OID> <content> <envelope of UAPKI>
 *
 * for parity uapki-env-check. libuapki writes base64 with padding and, as
 * built, does not escape '/' in JSON strings, so the strings are compared as
 * they are. "-" is the empty value.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uapki-export.h"

#define MAX_FIELDS 5

static char *xstrdup(const char *s, size_t n)
{
    char *d = malloc(n + 1);
    if (d == NULL) {
        fprintf(stderr, "uapki: out of memory\n");
        exit(1);
    }
    memcpy(d, s, n);
    d[n] = '\0';
    return d;
}

/* call sends request and returns the response, exiting on an error code. */
static char *call(const char *method, const char *request, int fatal)
{
    char *resp = process(request);
    if (resp == NULL) {
        fprintf(stderr, "uapki: %s: no response\n", method);
        exit(1);
    }
    const char *code = strstr(resp, "\"errorCode\":");
    if (code == NULL || atoi(code + strlen("\"errorCode\":")) != 0) {
        if (fatal) {
            fprintf(stderr, "uapki: %s: %.300s\n", method, resp);
            exit(1);
        }
        json_free(resp);
        return NULL;
    }
    char *copy = xstrdup(resp, strlen(resp));
    json_free(resp);
    return copy;
}

/* string returns the JSON string value of the first "key" after from. */
static char *string(const char *json, const char *from, const char *key)
{
    const char *p = strstr(json, from);
    char pattern[64];
    snprintf(pattern, sizeof pattern, "\"%s\":\"", key);
    if (p != NULL) {
        p = strstr(p, pattern);
    }
    if (p == NULL) {
        fprintf(stderr, "uapki: no %s in %.300s\n", key, json);
        exit(1);
    }
    p += strlen(pattern);
    const char *end = strchr(p, '"');
    if (end == NULL) {
        fprintf(stderr, "uapki: unterminated %s\n", key);
        exit(1);
    }
    return xstrdup(p, (size_t)(end - p));
}

static int split(char *line, char *fields[])
{
    int n = 0;
    for (char *tok = strtok(line, " \n"); tok != NULL && n < MAX_FIELDS; tok = strtok(NULL, " \n")) {
        fields[n++] = tok;
    }
    return n;
}

/* request formats a request into a buffer of its own. */
static char *request(const char *format, ...)
{
    va_list ap;
    va_start(ap, format);
    int n = vsnprintf(NULL, 0, format, ap);
    va_end(ap);
    char *buf = malloc((size_t)n + 1);
    if (buf == NULL) {
        fprintf(stderr, "uapki: out of memory\n");
        exit(1);
    }
    va_start(ap, format);
    vsnprintf(buf, (size_t)n + 1, format, ap);
    va_end(ap);
    return buf;
}

/* field returns the value of a field: "-" is the empty value. */
static char *field(const char *f)
{
    return strcmp(f, "-") == 0 ? xstrdup("", 0) : xstrdup(f, strlen(f));
}

int main(int argc, char *argv[])
{
    if (argc != 4) {
        fprintf(stderr, "usage: cms <cm-pkcs12 dir>/ uapki_env_go.txt uapki_env.txt\n");
        return 2;
    }
    FILE *in = fopen(argv[2], "r");
    FILE *out = fopen(argv[3], "w");
    if (in == NULL || out == NULL) {
        perror("uapki");
        return 1;
    }

    char *line = NULL, *fields[MAX_FIELDS];
    size_t cap = 0;
    char *pfx = NULL, *password = NULL, *keyID = NULL, *cert = NULL, *certID = NULL;
    char **contents = NULL, **envelopes = NULL;
    size_t n = 0;
    while (getline(&line, &cap, in) > 0) {
        int nf = split(line, fields);
        if (nf == 4 && strcmp(fields[0], "S") == 0) {
            pfx = xstrdup(fields[1], strlen(fields[1]));
            password = xstrdup(fields[2], strlen(fields[2]));
            keyID = xstrdup(fields[3], strlen(fields[3]));
        } else if (nf == 3 && strcmp(fields[0], "R") == 0) {
            cert = xstrdup(fields[1], strlen(fields[1]));
            certID = xstrdup(fields[2], strlen(fields[2]));
        } else if (nf == 3 && strcmp(fields[0], "E") == 0) {
            contents = realloc(contents, (n + 1) * sizeof *contents);
            envelopes = realloc(envelopes, (n + 1) * sizeof *envelopes);
            if (contents == NULL || envelopes == NULL) {
                fprintf(stderr, "uapki: out of memory\n");
                return 1;
            }
            contents[n] = field(fields[1]);
            envelopes[n] = xstrdup(fields[2], strlen(fields[2]));
            n++;
        } else {
            fprintf(stderr, "uapki: bad line in %s\n", argv[2]);
            return 1;
        }
    }
    if (pfx == NULL || cert == NULL || n == 0) {
        fprintf(stderr, "uapki: %s lacks the key store, the recipient or the envelopes\n", argv[2]);
        return 1;
    }

    char *req = request("{\"method\":\"INIT\",\"parameters\":{\"offline\":true,"
                        "\"cmProviders\":{\"dir\":\"%s\",\"allowedProviders\":[{\"lib\":\"cm-pkcs12\"}]},"
                        "\"certCache\":{\"trustedCerts\":[\"%s\"]}}}",
                        argv[1], cert);
    free(call("INIT", req, 1));
    free(req);
    req = request("{\"method\":\"OPEN\",\"parameters\":{\"provider\":\"PKCS12\",\"storage\":\"file://memory\","
                  "\"password\":\"%s\",\"mode\":\"RO\",\"openParams\":{\"bytes\":\"%s\"}}}",
                  password, pfx);
    free(call("OPEN", req, 1));
    free(req);
    req = request("{\"method\":\"SELECT_KEY\",\"parameters\":{\"id\":\"%s\"}}", keyID);
    free(call("SELECT_KEY", req, 1));
    free(req);

    int ok = 0;
    for (size_t i = 0; i < n; i++) {
        req = request("{\"method\":\"DECRYPT\",\"parameters\":{\"bytes\":\"%s\"}}", envelopes[i]);
        char *resp = call("DECRYPT", req, 0);
        free(req);
        if (resp == NULL) {
            fprintf(stderr, "MISMATCH uapki decrypt of uacrypto envelope %zu: error\n", i);
            continue;
        }
        char *got = string(resp, "\"content\"", "bytes");
        if (strcmp(got, contents[i]) == 0) {
            ok++;
        } else {
            fprintf(stderr, "MISMATCH uapki decrypt of uacrypto envelope %zu: content\n", i);
        }
        free(got);
        free(resp);
    }
    printf("uapki    %-32s %4d ok %zu mismatch\n", "decrypt uacrypto envelope", ok, n - (size_t)ok);

    static const char *kdfs[] = {"1.2.804.2.1.1.1.1.3.7", "1.2.804.2.1.1.1.1.3.8"};
    for (size_t k = 0; k < sizeof kdfs / sizeof kdfs[0]; k++) {
        for (size_t i = 0; i < n; i++) {
            if (*contents[i] == '\0') {
                continue; /* ENCRYPT answers INVALID_PARAMETER for empty content */
            }
            req = request("{\"method\":\"ENCRYPT\",\"parameters\":{\"content\":{\"bytes\":\"%s\"},"
                          "\"recipientInfos\":[{\"certId\":\"%s\",\"kdfAlgo\":\"%s\"}]}}",
                          contents[i], certID, kdfs[k]);
            char *resp = call("ENCRYPT", req, 1);
            free(req);
            char *env = string(resp, "\"result\"", "bytes");
            fprintf(out, "U %s %s %s\n", kdfs[k], contents[i], env);
            free(env);
            free(resp);
        }
    }

    free(call("CLOSE", "{\"method\":\"CLOSE\"}", 1));
    free(call("DEINIT", "{\"method\":\"DEINIT\"}", 1));
    if (fclose(out) != 0) {
        perror("uapki");
        return 1;
    }
    return (size_t)ok == n ? 0 : 1;
}
