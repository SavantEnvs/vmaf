/*
 * libvmaf JSON model fuzzer. The input is a model file (as passed to `vmaf --model path=...`):
 * vmaf_model_load_from_path (pdjson -> read_json_model.c -> embedded libsvm model) and, when
 * it loads, vmaf_use_features_from_model + two fixed synthetic frames + vmaf_score_at_index /
 * vmaf_score_pooled (predict.c, svm_predict).
 */
#include <stdio.h>
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *path = write_tmp(data, size, ".json");
    if (!path) return 0;

    VmafModel *model = NULL;
    VmafModelConfig mcfg = {.name = "fuzz", .flags = VMAF_MODEL_FLAGS_DEFAULT};
    int err = vmaf_model_load_from_path(&model, &mcfg, path);
    unlink(path);
    free(path);
    if (err || !model) return 0;

    VmafConfiguration cfg = {.log_level = VMAF_LOG_LEVEL_NONE, .n_subsample = 1};
    VmafContext *vmaf = NULL;
    if (vmaf_init(&vmaf, cfg)) goto out_model;
    if (vmaf_use_features_from_model(vmaf, model)) goto out;
    if (feed_synthetic(vmaf, 176, 144, 2)) goto out;
    double score;
    vmaf_score_at_index(vmaf, model, &score, 0);
    vmaf_score_pooled(vmaf, model, VMAF_POOL_METHOD_MEAN, &score, 0, 1);
out:
    vmaf_close(vmaf);
out_model:
    vmaf_model_destroy(model);
    return 0;
}
