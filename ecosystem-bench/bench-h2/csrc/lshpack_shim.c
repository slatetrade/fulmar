#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "lshpack.h"

typedef void (*lshpack_field_cb)(void *ctx, const unsigned char *name,
                                 size_t name_len, const unsigned char *val,
                                 size_t val_len);

struct lshpack_dec_wrap {
    struct lshpack_dec dec;
    struct lshpack_allocator alloc;
    int has_alloc;
};

struct lshpack_enc_wrap {
    struct lshpack_enc enc;
    struct lshpack_allocator alloc;
    int has_alloc;
};

struct lshpack_dec_wrap *lshpack_shim_dec_new(
    void *alloc_ctx,
    void *(*alloc_fn)(void *, size_t),
    void (*free_fn)(void *, void *))
{
    struct lshpack_dec_wrap *w =
        (struct lshpack_dec_wrap *)calloc(1, sizeof(*w));
    if (!w) {
        return NULL;
    }
    if (alloc_fn && free_fn) {
        w->alloc.ctx = alloc_ctx;
        w->alloc.malloc = alloc_fn;
        w->alloc.free = free_fn;
        w->has_alloc = 1;
        lshpack_dec_init_ex(&w->dec, &w->alloc);
    } else {
        lshpack_dec_init(&w->dec);
    }
    return w;
}

void lshpack_shim_dec_free(struct lshpack_dec_wrap *w)
{
    if (!w) {
        return;
    }
    lshpack_dec_cleanup(&w->dec);
    free(w);
}

int lshpack_shim_dec_decode_block(
    struct lshpack_dec_wrap *w,
    const unsigned char *src,
    size_t src_len,
    char *scratch,
    size_t scratch_len,
    lshpack_field_cb cb,
    void *cb_ctx)
{
    const unsigned char *cur = src;
    const unsigned char *end = src + src_len;
    struct lsxpack_header hdr;

    while (cur < end) {
        lsxpack_header_prepare_decode(&hdr, scratch, 0, scratch_len);
        int rc = lshpack_dec_decode(&w->dec, &cur, end, &hdr);
        if (rc != LSHPACK_OK) {
            return rc;
        }
        const unsigned char *name =
            (const unsigned char *)(hdr.buf + hdr.name_offset);
        const unsigned char *val =
            (const unsigned char *)(hdr.buf + hdr.val_offset);
        cb(cb_ctx, name, (size_t)hdr.name_len, val, (size_t)hdr.val_len);
    }
    return 0;
}

struct lshpack_enc_wrap *lshpack_shim_enc_new(
    void *alloc_ctx,
    void *(*alloc_fn)(void *, size_t),
    void (*free_fn)(void *, void *))
{
    struct lshpack_enc_wrap *w =
        (struct lshpack_enc_wrap *)calloc(1, sizeof(*w));
    if (!w) {
        return NULL;
    }
    int rc;
    if (alloc_fn && free_fn) {
        w->alloc.ctx = alloc_ctx;
        w->alloc.malloc = alloc_fn;
        w->alloc.free = free_fn;
        w->has_alloc = 1;
        rc = lshpack_enc_init_ex(&w->enc, &w->alloc);
    } else {
        rc = lshpack_enc_init(&w->enc);
    }
    if (rc != 0) {
        free(w);
        return NULL;
    }
    return w;
}

void lshpack_shim_enc_free(struct lshpack_enc_wrap *w)
{
    if (!w) {
        return;
    }
    lshpack_enc_cleanup(&w->enc);
    free(w);
}

void lshpack_shim_enc_reset(struct lshpack_enc_wrap *w, unsigned max_cap)
{
    lshpack_enc_set_max_capacity(&w->enc, 0);
    lshpack_enc_set_max_capacity(&w->enc, max_cap);
}

ptrdiff_t lshpack_shim_enc_encode_block(
    struct lshpack_enc_wrap *w,
    const char *buf,
    const size_t *name_offsets,
    const size_t *name_lens,
    const size_t *val_offsets,
    const size_t *val_lens,
    size_t count,
    unsigned char *dst,
    size_t dst_cap)
{
    unsigned char *cur = dst;
    unsigned char *end = dst + dst_cap;
    struct lsxpack_header hdr;

    for (size_t i = 0; i < count; i++) {
        lsxpack_header_set_offset2(
            &hdr, buf, name_offsets[i], name_lens[i], val_offsets[i], val_lens[i]);
        unsigned char *next = lshpack_enc_encode(&w->enc, cur, end, &hdr);
        if (next == cur) {
            return -1;
        }
        cur = next;
    }
    return (ptrdiff_t)(cur - dst);
}
