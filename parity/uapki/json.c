/*
 * A line driver of the JSON API of libuapki for parity uapki-cms-check: every
 * line of the standard input is a request, every line of the output the
 * response to it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "uapki-export.h"

int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, stdin)) > 0) {
        if (line[n - 1] == '\n') {
            line[n - 1] = '\0';
        }
        char *resp = process(line);
        if (resp == NULL) {
            fprintf(stderr, "uapki: no response\n");
            return 1;
        }
        for (char *p = resp; *p != '\0'; p++) {
            if (*p == '\n' || *p == '\r') {
                *p = ' '; /* JSON strings hold no raw line breaks */
            }
        }
        puts(resp);
        fflush(stdout);
        json_free(resp);
    }
    free(line);
    return 0;
}
