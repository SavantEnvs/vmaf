/* Shared helpers for the libvmaf fuzz harnesses (mayhem/harnesses). */
#ifndef VMAF_FUZZ_COMMON_H
#define VMAF_FUZZ_COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libvmaf/libvmaf.h"
#include "libvmaf/model.h"
#include "libvmaf/picture.h"
#include "libvmaf/feature.h"

/* Byte reader over the fuzz input; returns 0 once exhausted. */
typedef struct {
    const uint8_t *p;
    size_t n, i;
} FuzzReader;

static inline uint8_t fr_u8(FuzzReader *r)
{
    return r->i < r->n ? r->p[r->i++] : 0;
}

static inline uint16_t fr_u16(FuzzReader *r)
{
    uint16_t lo = fr_u8(r);
    return (uint16_t)(lo | ((uint16_t)fr_u8(r) << 8));
}

/* Fill every plane of `pic` from the remaining input bytes (cycling over them when they
 * run out, zeros when there are none). Values are masked to `bpc` bits: the picture API's
 * contract is that a sample holds a `bpc`-bit value. */
static inline void fill_picture(VmafPicture *pic, FuzzReader *r)
{
    const size_t rem = r->n > r->i ? r->n - r->i : 0;
    const uint8_t *src = r->p + r->i;
    size_t k = 0;
    const unsigned mask = (1u << pic->bpc) - 1;
    for (int c = 0; c < 3; c++) {
        if (!pic->data[c]) continue;
        for (unsigned y = 0; y < pic->h[c]; y++) {
            uint8_t *row = (uint8_t *)pic->data[c] + y * pic->stride[c];
            for (unsigned x = 0; x < pic->w[c]; x++) {
                unsigned v = rem ? src[k++ % rem] : 0;
                if (pic->bpc > 8) {
                    v |= (rem ? src[k++ % rem] : 0) << 8;
                    ((uint16_t *)row)[x] = (uint16_t)(v & mask);
                } else {
                    row[x] = (uint8_t)v;
                }
            }
        }
    }
    /* Consume what we used so ref and dist differ. */
    if (rem) r->i += k < rem ? k : rem;
}

/* Deterministic synthetic picture (gradient + seeded noise) for targets whose fuzzed input is
 * not the pixels themselves (models, option strings). */
static inline void fill_synthetic(VmafPicture *pic, unsigned seed)
{
    uint32_t s = 2463534242u ^ seed;
    for (int c = 0; c < 3; c++) {
        if (!pic->data[c]) continue;
        for (unsigned y = 0; y < pic->h[c]; y++) {
            uint8_t *row = (uint8_t *)pic->data[c] + y * pic->stride[c];
            for (unsigned x = 0; x < pic->w[c]; x++) {
                s ^= s << 13; s ^= s >> 17; s ^= s << 5;
                unsigned v = ((x * 3 + y * 5) & 0xff) ^ (s & 0x0f);
                if (pic->bpc > 8) ((uint16_t *)row)[x] = (uint16_t)(v << (pic->bpc - 8));
                else row[x] = (uint8_t)v;
            }
        }
    }
}

/* Feed `nframes` synthetic frame pairs then flush. Returns 0 on success. */
static inline int feed_synthetic(VmafContext *vmaf, unsigned w, unsigned h, unsigned nframes)
{
    for (unsigned i = 0; i < nframes; i++) {
        VmafPicture ref, dist;
        if (vmaf_picture_alloc(&ref, VMAF_PIX_FMT_YUV420P, 8, w, h)) return -1;
        if (vmaf_picture_alloc(&dist, VMAF_PIX_FMT_YUV420P, 8, w, h)) {
            vmaf_picture_unref(&ref);
            return -1;
        }
        fill_synthetic(&ref, i);
        fill_synthetic(&dist, i + 1000);
        if (vmaf_read_pictures(vmaf, &ref, &dist, i)) return -1;
    }
    return vmaf_read_pictures(vmaf, NULL, NULL, 0);
}

/* Write the input to a private temp file under $TMPDIR (the model loaders only take a path).
 * Returns a malloc'd path the caller unlinks and frees, or NULL. */
static inline char *write_tmp(const uint8_t *data, size_t size, const char *suffix)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = "/tmp";
    size_t len = strlen(dir) + 32 + strlen(suffix);
    char *path = malloc(len);
    if (!path) return NULL;
    snprintf(path, len, "%s/vmaf-fuzz-XXXXXX%s", dir, suffix);
    int fd = mkstemps(path, (int)strlen(suffix));
    if (fd < 0) { free(path); return NULL; }
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) { close(fd); unlink(path); free(path); return NULL; }
        off += (size_t)w;
    }
    close(fd);
    return path;
}

#endif
