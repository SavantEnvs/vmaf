/*
 * `vmaf` CLI Y4M input fuzzer. The input is a .y4m file, read the way tools/vmaf.c reads its
 * --reference/--distorted videos: video_input_open (y4m header parsing, chroma-type setup),
 * get_info, then per frame vmaf_picture_alloc + video_input_fetch_into_vmaf_picture (frame
 * parsing + chroma conversion) and vmaf_read_pictures with psnr, reference and distorted both
 * read from the input.
 */
#include <stdio.h>
#include "fuzz_common.h"
#include "vidinput.h"

/* Same mapping as tools/vmaf.c pix_fmt_map(). */
static enum VmafPixelFormat pix_fmt_map(int pf)
{
    switch (pf) {
    case PF_420: return VMAF_PIX_FMT_YUV420P;
    case PF_422: return VMAF_PIX_FMT_YUV422P;
    case PF_444: return VMAF_PIX_FMT_YUV444P;
    default: return VMAF_PIX_FMT_UNKNOWN;
    }
}

/* Harness bound, not a CLI limit: y4m_input allocates frame buffers and libvmaf allocates pictures
 * from the header's W*H, so a few header bytes could ask for gigabytes and turn every such input
 * into an ASan/libFuzzer OOM report (and slow execs). 512x512 still covers every chroma type,
 * bit depth and odd size the reader handles; the picture targets fuzz the extractors themselves. */
#define MAX_PIXELS (512 * 512)
#define MAX_FRAMES 4

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) return -1;
    FILE *f_ref = fmemopen((void *)data, size, "rb");
    FILE *f_dist = fmemopen((void *)data, size, "rb");
    if (!f_ref || !f_dist) {
        if (f_ref) fclose(f_ref);
        if (f_dist) fclose(f_dist);
        return 0;
    }
    video_input ref_in, dist_in;
    int have_ref = 0, have_dist = 0;
    if (video_input_open(&ref_in, f_ref)) { fclose(f_ref); fclose(f_dist); return 0; }
    have_ref = 1;
    if (video_input_open(&dist_in, f_dist)) { fclose(f_dist); goto done; }
    have_dist = 1;

    video_input_info info;
    video_input_get_info(&ref_in, &info);
    enum VmafPixelFormat pf = pix_fmt_map(info.pixel_fmt);
    /* The CLI rejects these in validate_videos() before reading frames. */
    if (!pf || info.depth < 8 || info.depth > 16) goto done;
    if (info.pic_w <= 0 || info.pic_h <= 0 ||
        (uint64_t)info.pic_w * (uint64_t)info.pic_h > MAX_PIXELS)
        goto done;

    VmafConfiguration cfg = {.log_level = VMAF_LOG_LEVEL_NONE, .n_subsample = 1};
    VmafContext *vmaf = NULL;
    if (vmaf_init(&vmaf, cfg)) goto done;
    if (vmaf_use_feature(vmaf, "psnr", NULL)) goto close;

    unsigned i;
    for (i = 0; i < MAX_FRAMES; i++) {
        VmafPicture ref, dist;
        if (vmaf_picture_alloc(&ref, pf, info.depth, info.pic_w, info.pic_h)) break;
        if (video_input_fetch_into_vmaf_picture(&ref_in, &ref) < 1) {
            vmaf_picture_unref(&ref);
            break;
        }
        if (vmaf_picture_alloc(&dist, pf, info.depth, info.pic_w, info.pic_h)) {
            vmaf_picture_unref(&ref);
            break;
        }
        /* Skip one frame in the distorted stream so ref/dist differ. */
        if (i == 0) {
            VmafPicture skip;
            if (!vmaf_picture_alloc(&skip, pf, info.depth, info.pic_w, info.pic_h)) {
                video_input_fetch_into_vmaf_picture(&dist_in, &skip);
                vmaf_picture_unref(&skip);
            }
        }
        if (video_input_fetch_into_vmaf_picture(&dist_in, &dist) < 1) {
            vmaf_picture_unref(&ref);
            vmaf_picture_unref(&dist);
            break;
        }
        if (vmaf_read_pictures(vmaf, &ref, &dist, i)) break;
    }
    if (i > 0) vmaf_read_pictures(vmaf, NULL, NULL, 0);
close:
    vmaf_close(vmaf);
done:
    if (have_dist) video_input_close(&dist_in);
    if (have_ref) video_input_close(&ref_in);
    return 0;
}
