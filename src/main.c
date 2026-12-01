#define _POSIX_C_SOURCE 200809L
#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE * stream)
{
    fputs("Usage: myapp [-s] <capture>\n\n  -s         print only the flow summary\n  <capture>  a pcap file of Ethernet frames\n", stream);
}

int
main(int argc, char **argv)
{
    int             summary = 0, option;
    if (argc == 1) {
        usage(stdout);
        return 0;
    }
    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option == 's')
            summary = 1;
        else {
            usage(stderr);
            return 1;
        }
    }
    if (optind + 1 != argc) {
        usage(stderr);
        return 1;
    }
    FILE           *file = fopen(argv[optind], "rb");
    if (!file) {
        fprintf(stderr, "cannot open capture: %s\n", argv[optind]);
        return 2;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fprintf(stderr, "cannot read capture: %s\n", argv[optind]);
        fclose(file);
        return 2;
    }
    long            end = ftell(file);
    if (end < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "cannot read capture: %s\n", argv[optind]);
        fclose(file);
        return 2;
    }
    size_t          length = (size_t) end;
    uint8_t        *bytes = length ? malloc(length) : NULL;
    if (length && !bytes) {
        fprintf(stderr, "cannot allocate capture buffer\n");
        fclose(file);
        return 2;
    }
    size_t          got = length ? fread(bytes, 1, length, file) : 0;
    int             read_error = ferror(file);
    fclose(file);
    if (read_error || got != length) {
        fprintf(stderr, "cannot read capture: %s\n", argv[optind]);
        free(bytes);
        return 2;
    }
    int             result = report_capture(bytes, length, summary, stdout, stderr);
    free(bytes);
    return result;
}
