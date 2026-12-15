/*
 * libvmaf feature/option-string fuzzer. The input is what `vmaf --feature` takes, one per line:
 *   name=key=val:key=val
 * Each line is split like tools/cli_parse.c parse_feature_config(), the options go through
 * vmaf_feature_dictionary_set and vmaf_use_feature (dict.c, opt.c typed parsing/range checks,
 * feature_name.c, each extractor's init with non-default options); then one fixed 192x192
 * frame pair is scored and the result written with vmaf_write_output in the format chosen by
 * the first byte (scratch file under $TMPDIR).
 */
#include <stdio.h>
#include "fuzz_common.h"

#define MAX_FEATURES 8

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return -1;
    enum VmafOutputFormat fmt = (enum VmafOutputFormat)(data[0] % 5);
    char *buf = malloc(size);
    if (!buf) return 0;
    memcpy(buf, data + 1, size - 1);
    buf[size - 1] = '\0';

    VmafConfiguration cfg = {.log_level = VMAF_LOG_LEVEL_NONE, .n_subsample = 1};
    VmafContext *vmaf = NULL;
    if (vmaf_init(&vmaf, cfg)) { free(buf); return 0; }

    int n = 0, ok = 0;
    char *cursor = buf, *line;
    while ((line = strsep(&cursor, "\n")) != NULL && n < MAX_FEATURES) {
        if (!*line) continue;
        n++;
        char *name = strsep(&line, "=");
        VmafFeatureDictionary *d = NULL;
        char *kv;
        while (line && (kv = strsep(&line, ":")) != NULL) {
            char *key = strsep(&kv, "=");
            char *val = strsep(&kv, "=");
            if (key && *key && val) vmaf_feature_dictionary_set(&d, key, val);
        }
        if (!vmaf_use_feature(vmaf, name, d)) ok++;
    }
    if (ok && !feed_synthetic(vmaf, 192, 192, 1) && fmt != VMAF_OUTPUT_FORMAT_NONE) {
        char *path = write_tmp((const uint8_t *)"", 0, ".out");
        if (path) {
            vmaf_write_output(vmaf, path, fmt);
            unlink(path);
            free(path);
        }
    }
    vmaf_close(vmaf);
    free(buf);
    return 0;
}
