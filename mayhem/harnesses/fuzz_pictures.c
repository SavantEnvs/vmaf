/*
 * libvmaf picture-scoring fuzzer: vmaf_init -> vmaf_use_feature(...) -> vmaf_read_pictures
 * (fuzzed geometry, bit depth, pixel format, frame count, cpumask, options and pixels) ->
 * flush -> vmaf_feature_score_pooled / vmaf_write_output-free scoring.
 *
 * One source, several targets: FEATURE_SET selects the extractor family registered.
 *   1 integer  adm, vif, motion           (integer_adm.c, integer_vif.c, integer_motion.c + AVX2/AVX-512)
 *   2 speed    speed_chroma, speed_temporal
 *   3 cambi    cambi (+ fuzzed options)
 *   4 float    float_adm, float_vif, float_motion, float_ansnr, float_moment, float_psnr,
 *              float_ssim, float_ms_ssim
 *   5 psnr     psnr (+ options), psnr_hvs, ciede, ssim
 *
 * Input layout: [w:2][h:2][fmt:1][frames:1][cpumask:1][opts:1][pixels...]
 */
#include <stdio.h>
#include "fuzz_common.h"

#ifndef FEATURE_SET
#define FEATURE_SET 1
#endif

#define MAX_DIM 288

static const unsigned bpcs[4] = {8, 10, 12, 16};

static int use(VmafContext *vmaf, const char *name, VmafFeatureDictionary *opts)
{
    /* vmaf_use_feature takes ownership of the dictionary. */
    return vmaf_use_feature(vmaf, name, opts);
}

static VmafFeatureDictionary *dict2(const char *k1, const char *v1, const char *k2, const char *v2)
{
    VmafFeatureDictionary *d = NULL;
    if (k1) vmaf_feature_dictionary_set(&d, k1, v1);
    if (k2) vmaf_feature_dictionary_set(&d, k2, v2);
    return d;
}

static int register_features(VmafContext *vmaf, uint8_t opt)
{
    int err = 0;
#if FEATURE_SET == 1
    if (!(opt & 1)) err |= use(vmaf, "adm", NULL);
    if (!(opt & 2)) err |= use(vmaf, "vif", NULL);
    if (!(opt & 4)) err |= use(vmaf, "motion", opt & 8 ? dict2("motion_five_frame_window", "true", NULL, NULL) : NULL);
    if (opt & 0x10) err |= use(vmaf, "adm", dict2("adm_enhn_gain_limit", "1.0", NULL, NULL));
    if (opt & 0x20) err |= use(vmaf, "vif", dict2("vif_enhn_gain_limit", "1.0", NULL, NULL));
#elif FEATURE_SET == 2
    if (!(opt & 1)) err |= use(vmaf, "speed_chroma", NULL);
    if (!(opt & 2)) err |= use(vmaf, "speed_temporal", NULL);
#elif FEATURE_SET == 3
    static const char *ws[4] = {"63", "65", "33", "127"};
    static const char *eotf[2] = {"bt1886", "pq"};
    VmafFeatureDictionary *d = NULL;
    vmaf_feature_dictionary_set(&d, "window_size", ws[opt & 3]);
    vmaf_feature_dictionary_set(&d, "eotf", eotf[(opt >> 2) & 1]);
    if (opt & 8) vmaf_feature_dictionary_set(&d, "full_ref", "true");
    if (opt & 0x10) vmaf_feature_dictionary_set(&d, "cambi_high_res_speedup", "540");
    if (opt & 0x20) vmaf_feature_dictionary_set(&d, "enc_bitdepth", "10");
    err |= use(vmaf, "cambi", d);
#elif FEATURE_SET == 4
    static const char *names[8] = {"float_adm", "float_vif", "float_motion", "float_ansnr",
                                   "float_moment", "float_psnr", "float_ssim", "float_ms_ssim"};
    unsigned any = 0;
    for (int i = 0; i < 8; i++)
        if (opt & (1u << i)) { err |= use(vmaf, names[i], NULL); any = 1; }
    if (!any) err |= use(vmaf, "float_adm", NULL);
#elif FEATURE_SET == 5
    VmafFeatureDictionary *d = NULL;
    if (opt & 1) vmaf_feature_dictionary_set(&d, "enable_chroma", "false");
    if (opt & 2) vmaf_feature_dictionary_set(&d, "enable_apsnr", "true");
    if (opt & 4) vmaf_feature_dictionary_set(&d, "enable_mse", "true");
    err |= use(vmaf, "psnr", d);
    if (!(opt & 0x10)) err |= use(vmaf, "psnr_hvs", NULL);
    if (!(opt & 0x20)) err |= use(vmaf, "ciede", NULL);
    if (!(opt & 0x40)) err |= use(vmaf, "ssim", NULL);
#endif
    return err;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8) return -1;
    FuzzReader r = {data, size, 0};
    unsigned w = 1 + fr_u16(&r) % MAX_DIM;
    unsigned h = 1 + fr_u16(&r) % MAX_DIM;
    uint8_t fmt = fr_u8(&r);
    unsigned bpc = bpcs[fmt & 3];
    enum VmafPixelFormat pix_fmt = (enum VmafPixelFormat)(1 + ((fmt >> 2) & 3));
    unsigned nframes = 1 + fr_u8(&r) % 4;
    uint64_t cpumask = fr_u8(&r) & 0x3f;
    uint8_t opt = fr_u8(&r);

    VmafConfiguration cfg = {
        .log_level = VMAF_LOG_LEVEL_NONE,
        .n_threads = 0,
        .n_subsample = 1,
        .cpumask = cpumask,
    };
    VmafContext *vmaf = NULL;
    if (vmaf_init(&vmaf, cfg)) return 0;
    if (register_features(vmaf, opt)) goto out;

    int err = 0;
    for (unsigned i = 0; i < nframes && !err; i++) {
        VmafPicture ref, dist;
        if (vmaf_picture_alloc(&ref, pix_fmt, bpc, w, h)) goto out;
        if (vmaf_picture_alloc(&dist, pix_fmt, bpc, w, h)) {
            vmaf_picture_unref(&ref);
            goto out;
        }
        fill_picture(&ref, &r);
        fill_picture(&dist, &r);
        err = vmaf_read_pictures(vmaf, &ref, &dist, i);
    }
    if (!err) vmaf_read_pictures(vmaf, NULL, NULL, 0);

out:
    vmaf_close(vmaf);
    return 0;
}
