/*
 * libvmaf JSON model-collection fuzzer (bootstrap models, `vmaf --model path=...:enable_transform`
 * style collections): vmaf_model_collection_load_from_path and, when it loads,
 * vmaf_use_features_from_model_collection + two fixed synthetic frames +
 * vmaf_score_at_index_model_collection / vmaf_score_pooled_model_collection.
 */
#include <stdio.h>
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *path = write_tmp(data, size, ".json");
    if (!path) return 0;

    VmafModel *model = NULL;
    VmafModelCollection *mc = NULL;
    VmafModelConfig mcfg = {.name = "fuzz", .flags = VMAF_MODEL_FLAGS_DEFAULT};
    int err = vmaf_model_collection_load_from_path(&model, &mc, &mcfg, path);
    unlink(path);
    free(path);
    if (err) return 0;

    VmafConfiguration cfg = {.log_level = VMAF_LOG_LEVEL_NONE, .n_subsample = 1};
    VmafContext *vmaf = NULL;
    if (vmaf_init(&vmaf, cfg)) goto out_model;
    if (vmaf_use_features_from_model_collection(vmaf, mc)) goto out;
    if (feed_synthetic(vmaf, 176, 144, 2)) goto out;
    VmafModelCollectionScore s;
    vmaf_score_at_index_model_collection(vmaf, mc, &s, 0);
    vmaf_score_pooled_model_collection(vmaf, mc, VMAF_POOL_METHOD_MEAN, &s, 0, 1);
out:
    vmaf_close(vmaf);
out_model:
    if (model) vmaf_model_destroy(model);
    if (mc) vmaf_model_collection_destroy(mc);
    return 0;
}
