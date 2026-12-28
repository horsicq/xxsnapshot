/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Compare engine: merge walk of two snapshot trees into a diff database. */
#include "xxsnap_internal.h"

#include <xxfclib/algo/sha/xx_sha.h>

#include <stdlib.h>
#include <string.h>

#define MAX_FIELDS 32

typedef struct cmp_side {
    xxsql_db *db;
    xxsql_stmt *children[XXSNAP_PROVIDER_COUNT];
    xxsnap_meta_table meta;
    uint32_t providers;
    uint64_t nodes[XXSNAP_PROVIDER_COUNT];
    char *status[XXSNAP_PROVIDER_COUNT];
} cmp_side;

typedef struct cmp_frame {
    int64_t cid; /* change id once materialized */
    bool materialized;
    int kind;
    char *name, *path;
    int64_t a_node, b_node;
    int64_t children;
    int64_t below[6];
} cmp_frame;

typedef struct cmp_ctx {
    const xxsnap_compare_options *opt;
    cmp_side a, b;
    xxsql_db *diff;
    xxsql_stmt *ins_change, *ins_field, *upd_frame, *upd_subtree;
    xxsnap_patterns noise;
    bool ci[XXSNAP_PROVIDER_COUNT];
    char sep[XXSNAP_PROVIDER_COUNT]; /* display separators, files by the snapshot's OS */
    uint64_t pairs, skipped;
    bool use_digests; /* default field set: equal digests mean no change below */
    bool ignore[XXSNAP_PROVIDER_COUNT][MAX_FIELDS], force[XXSNAP_PROVIDER_COUNT][MAX_FIELDS];
    cmp_frame *frames;
    size_t depth, frame_capacity;
    uint64_t top[XXSNAP_PROVIDER_COUNT][6], total[XXSNAP_PROVIDER_COUNT][6];
    uint64_t pending, processed;
    xx_pd_struct *pd;
    int pd_level;
    bool failed, cancelled;
    char error[512];
    xxsnap_sb warnings;
} cmp_ctx;

typedef struct row_list {
    xxsnap_row *rows;
    size_t count, capacity;
    xxsnap_arena arena;
} row_list;

typedef struct field_diff {
    size_t field; /* SIZE_MAX = pseudo field ("name"/"kind") */
    const char *pseudo;
    char *before, *after;
    const void *before_blob, *after_blob;
    size_t before_size, after_size;
} field_diff;

void xxsnap_compare_options_init(xxsnap_compare_options *options)
{
    if (options) memset(options, 0, sizeof(*options));
}

static bool fail(cmp_ctx *c, const char *what, xxsql_db *db)
{
    if (!c->failed) snprintf(c->error, sizeof(c->error), "%s: %s", what, db ? xxsql_error(db) : "failed");
    c->failed = true;
    return false;
}

static bool stopped(cmp_ctx *c)
{
    if (c->failed || c->cancelled) return true;
    if (c->pd && xx_pd_is_stopped(c->pd)) {
        c->cancelled = true;
        return true;
    }
    return false;
}

static bool commit_if_needed(cmp_ctx *c)
{
    if (++c->pending < XXSNAP_BATCH_ROWS) return true;
    c->pending = 0;
    if (xxsql_commit(c->diff) != XXSQL_OK || xxsql_begin(c->diff) != XXSQL_OK) return fail(c, "commit", c->diff);
    return true;
}

/* ------------------------------------------------------------ loading */

static void row_list_free(row_list *l)
{
    free(l->rows);
    xxsnap_arena_free(&l->arena);
    memset(l, 0, sizeof(*l));
}

static bool load_children(cmp_ctx *c, cmp_side *s, const xxsnap_provider_desc *d, int64_t parent, row_list *out)
{
    int index = xxsnap_provider_index(d->id);
    xxsql_stmt *st = s->children[index];
    xxsql_result r;
    memset(out, 0, sizeof(*out));
    if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, d->id) != XXSQL_OK || xxsql_bind_int64(st, 2, parent) != XXSQL_OK) return fail(c, "query", s->db);
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        if (out->count == out->capacity) {
            size_t ncap = out->capacity ? out->capacity * 2 : 64;
            xxsnap_row *p = (xxsnap_row *)realloc(out->rows, ncap * sizeof(xxsnap_row));
            if (!p) {
                xxsql_reset(st);
                row_list_free(out);
                return fail(c, "out of memory", NULL);
            }
            out->rows = p;
            out->capacity = ncap;
        }
        if (!xxsnap_row_read(st, d, &out->arena, &out->rows[out->count])) {
            xxsql_reset(st);
            row_list_free(out);
            return fail(c, "row too large or out of memory", NULL);
        }
        out->count++;
        if ((out->count & 4095) == 0 && stopped(c)) {
            xxsql_reset(st);
            row_list_free(out);
            return false;
        }
    }
    xxsql_reset(st);
    if (r != XXSQL_DONE) {
        row_list_free(out);
        return fail(c, "query", s->db);
    }
    c->processed += out->count;
    if (c->pd && c->pd_level >= 0) xx_pd_set_current(c->pd, c->pd_level, c->processed);
    return true;
}

/* Process matching by image: key = upper(path or image) NUL cmdline,
 * siblings with the same key ordered by start time. */
static int cmp_rekeyed(const void *x, const void *y)
{
    const xxsnap_row *a = (const xxsnap_row *)x, *b = (const xxsnap_row *)y;
    size_t n = a->key_size < b->key_size ? a->key_size : b->key_size;
    int r = memcmp(a->key, b->key, n);
    int64_t ta, tb;
    if (r) return r;
    if (a->key_size != b->key_size) return a->key_size < b->key_size ? -1 : 1;
    ta = a->values[XXSNAP_PROC_START_TIME].i;
    tb = b->values[XXSNAP_PROC_START_TIME].i;
    if (ta != tb) return ta < tb ? -1 : 1;
    return a->id < b->id ? -1 : a->id > b->id;
}

static bool rekey_processes(cmp_ctx *c, row_list *l)
{
    size_t i;
    xxsnap_sb k;
    xxsnap_sb_init(&k);
    for (i = 0; i < l->count; ++i) {
        xxsnap_row *r = &l->rows[i];
        const xxsnap_value *path = &r->values[XXSNAP_PROC_PATH], *image = &r->values[XXSNAP_PROC_IMAGE];
        const xxsnap_value *cmd = &r->values[XXSNAP_PROC_CMDLINE];
        const xxsnap_value *src = path->type == XXSQL_TEXT && path->size ? path : image;
        if (r->kind != XXSNAP_KIND_PROCESS) continue;
        xxsnap_sb_clear(&k);
        if (src->type == XXSQL_TEXT) xxsnap_key_ascii_upper(&k, src->p, src->size);
        else xxsnap_key_ascii_upper(&k, r->name, r->name_size);
        xxsnap_sb_putc(&k, 0);
        if (cmd->type == XXSQL_TEXT) xxsnap_sb_append(&k, cmd->p, cmd->size);
        if (k.failed) {
            xxsnap_sb_free(&k);
            return fail(c, "out of memory", NULL);
        }
        r->key = (const uint8_t *)xxsnap_arena_dup(&l->arena, k.data, k.size);
        r->key_size = k.size;
        if (!r->key) {
            xxsnap_sb_free(&k);
            return fail(c, "out of memory", NULL);
        }
    }
    xxsnap_sb_free(&k);
    if (l->count > 1) qsort(l->rows, l->count, sizeof(xxsnap_row), cmp_rekeyed);
    return true;
}

/* ------------------------------------------------------------ fields */

static bool is_registry_data(const xxsnap_provider_desc *d, size_t f)
{
    return d->id == XXSNAP_PROVIDER_REGISTRY && (f == XXSNAP_REG_DATA || f == XXSNAP_REG_SHA256);
}

/* The registry stores value data inline up to a cap and a SHA-256 above it;
 * compare whichever representation both sides have. */
static bool registry_data_differs(const xxsnap_row *a, const xxsnap_row *b, bool *known)
{
    const xxsnap_value *ad = &a->values[XXSNAP_REG_DATA], *bd = &b->values[XXSNAP_REG_DATA];
    const xxsnap_value *ah = &a->values[XXSNAP_REG_SHA256], *bh = &b->values[XXSNAP_REG_SHA256];
    uint8_t ha[32], hb[32];
    *known = true;
    if (ad->type == XXSQL_BLOB && bd->type == XXSQL_BLOB) return !xxsnap_value_equal(ad, bd);
    if (ah->type == XXSQL_BLOB && ah->size == 32) memcpy(ha, ah->p, 32);
    else if (ad->type == XXSQL_BLOB) xx_sha256_memory(ad->p, ad->size, ha);
    else {
        *known = false;
        return false;
    }
    if (bh->type == XXSQL_BLOB && bh->size == 32) memcpy(hb, bh->p, 32);
    else if (bd->type == XXSQL_BLOB) xx_sha256_memory(bd->p, bd->size, hb);
    else {
        *known = false;
        return false;
    }
    return memcmp(ha, hb, 32) != 0;
}

static char *format_or_null(const xxsnap_provider_desc *d, const xxsnap_row *r, size_t f)
{
    xxsnap_sb sb;
    xxsnap_sb_init(&sb);
    if (!xxsnap_format_field(d, r, f, &sb)) {
        xxsnap_sb_free(&sb);
        return NULL;
    }
    return xxsnap_sb_take(&sb);
}

static char *format_registry_data(const xxsnap_provider_desc *d, const xxsnap_row *r)
{
    if (r->values[XXSNAP_REG_DATA].type == XXSQL_BLOB) return format_or_null(d, r, XXSNAP_REG_DATA);
    if (r->values[XXSNAP_REG_SHA256].type == XXSQL_BLOB) {
        xxsnap_sb sb;
        xxsnap_sb_init(&sb);
        xxsnap_sb_puts(&sb, "sha256 ");
        xxsnap_hex(&sb, r->values[XXSNAP_REG_SHA256].p, r->values[XXSNAP_REG_SHA256].size);
        return xxsnap_sb_take(&sb);
    }
    return NULL;
}

static void field_diffs_free(field_diff *f, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        free(f[i].before);
        free(f[i].after);
    }
}

static size_t compare_fields(cmp_ctx *c, const xxsnap_provider_desc *d, const xxsnap_row *a, const xxsnap_row *b, field_diff *out, size_t max)
{
    int pi = xxsnap_provider_index(d->id);
    size_t f, n = 0;
    if (!a->values || !b->values) return 0;
    for (f = 0; f < d->field_count && n < max; ++f) {
        int cls = xxsnap_effective_class(d, b->kind, f);
        const xxsnap_value *va = &a->values[f], *vb = &b->values[f];
        if (c->ignore[pi][f]) continue;
        if (cls == XXSNAP_FC_VOLATILE && !c->opt->compare_volatile && !c->force[pi][f]) continue;
        if (cls == XXSNAP_FC_HIDDEN && !c->force[pi][f]) continue;
        if (is_registry_data(d, f)) {
            bool known;
            if (f != XXSNAP_REG_DATA) continue;
            if (!registry_data_differs(a, b, &known) || !known) continue;
            out[n].field = f;
            out[n].pseudo = NULL;
            out[n].before = format_registry_data(d, a);
            out[n].after = format_registry_data(d, b);
            out[n].before_blob = va->type == XXSQL_BLOB ? va->p : NULL;
            out[n].before_size = va->type == XXSQL_BLOB ? va->size : 0;
            out[n].after_blob = vb->type == XXSQL_BLOB ? vb->p : NULL;
            out[n].after_size = vb->type == XXSQL_BLOB ? vb->size : 0;
            n++;
            continue;
        }
        if (va->type == XXSQL_NULL || vb->type == XXSQL_NULL) continue;
        if (xxsnap_value_equal(va, vb)) continue;
        out[n].field = f;
        out[n].pseudo = NULL;
        out[n].before = format_or_null(d, a, f);
        out[n].after = format_or_null(d, b, f);
        out[n].before_blob = va->type == XXSQL_BLOB ? va->p : NULL;
        out[n].before_size = va->type == XXSQL_BLOB ? va->size : 0;
        out[n].after_blob = vb->type == XXSQL_BLOB ? vb->p : NULL;
        out[n].after_size = vb->type == XXSQL_BLOB ? vb->size : 0;
        n++;
    }
    return n;
}

/* ----------------------------------------------------------- emission */

static bool insert_change(cmp_ctx *c, uint32_t provider, int64_t parent, int change, bool inherited, int kind, int old_kind, const char *name, const char *path,
                          int64_t a_node, int64_t b_node, const char *summary, int64_t subtree, int64_t *out_id)
{
    xxsql_stmt *st = c->ins_change;
    if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, provider) != XXSQL_OK || xxsql_bind_int64(st, 2, parent) != XXSQL_OK ||
        xxsql_bind_int64(st, 3, change) != XXSQL_OK || xxsql_bind_int64(st, 4, inherited ? 1 : 0) != XXSQL_OK || xxsql_bind_int64(st, 5, kind) != XXSQL_OK ||
        xxsql_bind_int64(st, 6, old_kind) != XXSQL_OK || xxsql_bind_text(st, 7, name, strlen(name)) != XXSQL_OK ||
        xxsql_bind_text(st, 8, path, strlen(path)) != XXSQL_OK || (a_node ? xxsql_bind_int64(st, 9, a_node) : xxsql_bind_null(st, 9)) != XXSQL_OK ||
        (b_node ? xxsql_bind_int64(st, 10, b_node) : xxsql_bind_null(st, 10)) != XXSQL_OK ||
        (summary && *summary ? xxsql_bind_text(st, 11, summary, strlen(summary)) : xxsql_bind_null(st, 11)) != XXSQL_OK ||
        xxsql_bind_int64(st, 12, subtree) != XXSQL_OK || xxsql_step(st) != XXSQL_DONE)
        return fail(c, "insert change", c->diff);
    *out_id = xxsql_last_insert_id(c->diff);
    return commit_if_needed(c);
}

static bool insert_field(cmp_ctx *c, int64_t change, const char *field, const char *before, const char *after, const void *bb, size_t bbs, const void *ab, size_t abs_)
{
    xxsql_stmt *st = c->ins_field;
    if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, change) != XXSQL_OK || xxsql_bind_text(st, 2, field, strlen(field)) != XXSQL_OK ||
        (before ? xxsql_bind_text(st, 3, before, strlen(before)) : xxsql_bind_null(st, 3)) != XXSQL_OK ||
        (after ? xxsql_bind_text(st, 4, after, strlen(after)) : xxsql_bind_null(st, 4)) != XXSQL_OK ||
        (bb ? xxsql_bind_blob(st, 5, bb, bbs) : xxsql_bind_null(st, 5)) != XXSQL_OK || (ab ? xxsql_bind_blob(st, 6, ab, abs_) : xxsql_bind_null(st, 6)) != XXSQL_OK ||
        xxsql_step(st) != XXSQL_DONE)
        return fail(c, "insert field", c->diff);
    return commit_if_needed(c);
}

/* Inserts context rows for every frame that has none yet. */
static bool materialize(cmp_ctx *c, uint32_t provider)
{
    size_t i;
    for (i = 0; i < c->depth; ++i) {
        cmp_frame *f = &c->frames[i];
        int64_t parent = i ? c->frames[i - 1].cid : 0;
        if (f->materialized) continue;
        if (!insert_change(c, provider, parent, XXSNAP_CHANGE_CONTEXT, false, f->kind, f->kind, f->name, f->path, f->a_node, f->b_node, NULL, 0, &f->cid)) return false;
        f->materialized = true;
        if (i) c->frames[i - 1].children++;
    }
    return true;
}

static void count_change(cmp_ctx *c, uint32_t provider, int change, bool inherited)
{
    int pi = xxsnap_provider_index(provider);
    c->total[pi][change]++;
    if (!inherited) c->top[pi][change]++;
}

/* A change row placed under the current frame. */
static bool emit_framed(cmp_ctx *c, uint32_t provider, int change, int kind, int old_kind, const char *name, const char *path, int64_t a_node, int64_t b_node,
                        const char *summary, int64_t subtree, int64_t *out_id)
{
    int64_t parent;
    if (!materialize(c, provider)) return false;
    parent = c->depth ? c->frames[c->depth - 1].cid : 0;
    if (!insert_change(c, provider, parent, change, false, kind, old_kind, name, path, a_node, b_node, summary, subtree, out_id)) return false;
    if (c->depth) {
        c->frames[c->depth - 1].children++;
        c->frames[c->depth - 1].below[change]++;
    }
    count_change(c, provider, change, false);
    return true;
}

static bool push_frame(cmp_ctx *c, int kind, const char *name, const char *path, int64_t a_node, int64_t b_node, int64_t cid)
{
    cmp_frame *f;
    if (c->depth == c->frame_capacity) {
        size_t ncap = c->frame_capacity ? c->frame_capacity * 2 : 32;
        cmp_frame *p = (cmp_frame *)realloc(c->frames, ncap * sizeof(cmp_frame));
        if (!p) return fail(c, "out of memory", NULL);
        c->frames = p;
        c->frame_capacity = ncap;
    }
    f = &c->frames[c->depth];
    memset(f, 0, sizeof(*f));
    f->kind = kind;
    f->name = xxsnap_strdup(name);
    f->path = xxsnap_strdup(path);
    f->a_node = a_node;
    f->b_node = b_node;
    f->cid = cid;
    f->materialized = cid != 0;
    if (!f->name || !f->path) {
        free(f->name);
        free(f->path);
        return fail(c, "out of memory", NULL);
    }
    c->depth++;
    return true;
}

static bool pop_frame(cmp_ctx *c)
{
    cmp_frame *f = &c->frames[c->depth - 1];
    bool ok = true;
    int i;
    if (f->materialized) {
        xxsql_stmt *st = c->upd_frame;
        ok = xxsql_reset(st) == XXSQL_OK && xxsql_bind_int64(st, 1, f->cid) == XXSQL_OK && xxsql_bind_int64(st, 2, f->children) == XXSQL_OK &&
             xxsql_bind_int64(st, 3, f->below[1]) == XXSQL_OK && xxsql_bind_int64(st, 4, f->below[2]) == XXSQL_OK && xxsql_bind_int64(st, 5, f->below[3]) == XXSQL_OK &&
             xxsql_bind_int64(st, 6, f->below[4]) == XXSQL_OK && xxsql_bind_int64(st, 7, f->below[5]) == XXSQL_OK && xxsql_step(st) == XXSQL_DONE;
        if (!ok) fail(c, "update change", c->diff);
        if (ok) ok = commit_if_needed(c);
    }
    if (c->depth > 1)
        for (i = 0; i < 6; ++i) c->frames[c->depth - 2].below[i] += f->below[i];
    free(f->name);
    free(f->path);
    c->depth--;
    return ok;
}

static bool row_path(const cmp_ctx *c, const xxsnap_provider_desc *d, const xxsnap_row *r, const char *parent_path, xxsnap_sb *label, xxsnap_sb *path)
{
    xxsnap_sb_clear(label);
    if (!xxsnap_row_label(d, r, c->sep[0], label)) return false;
    return xxsnap_join_path(path, parent_path, c->sep[xxsnap_provider_index(d->id)], xxsnap_sb_cstr(label));
}

static bool noise_hit(cmp_ctx *c, const xxsnap_provider_desc *d, const char *path)
{
    return c->noise.count && xxsnap_patterns_match(&c->noise, d->id, path, c->ci[xxsnap_provider_index(d->id)], c->sep[0]);
}

/* Every normal field of an added/removed row, as before (removed) or after. */
static bool insert_all_fields(cmp_ctx *c, const xxsnap_provider_desc *d, const xxsnap_row *r, int64_t cid, bool after)
{
    size_t f;
    if (!r->values) return true;
    for (f = 0; f < d->field_count; ++f) {
        const xxsnap_value *v = &r->values[f];
        char *text;
        bool ok;
        /* Hidden fields (file id, "partial") are listed too: they describe the row. */
        if (v->type == XXSQL_NULL) continue;
        if (d->id == XXSNAP_PROVIDER_REGISTRY && f == XXSNAP_REG_SHA256 && r->values[XXSNAP_REG_DATA].type != XXSQL_NULL) continue;
        text = format_or_null(d, r, f);
        ok =
            insert_field(c, cid, d->fields[f].name, after ? NULL : text, after ? text : NULL, (!after && v->type == XXSQL_BLOB) ? v->p : NULL,
                         (!after && v->type == XXSQL_BLOB) ? v->size : 0, (after && v->type == XXSQL_BLOB) ? v->p : NULL, (after && v->type == XXSQL_BLOB) ? v->size : 0);
        free(text);
        if (!ok) return false;
    }
    return true;
}

/* Kinds whose children are always looked up: the stored child count is a
 * hint from the file, not something the comparison may rely on. */
static bool is_container(int kind)
{
    return kind == XXSNAP_KIND_DIR || kind == XXSNAP_KIND_REG_KEY || kind == XXSNAP_KIND_OBJ_DIRECTORY || kind == XXSNAP_KIND_PROCESS;
}

/* Added (side b) or removed (side a) node and, inherited, its subtree.
 * *emitted (optional) receives the number of rows written, this one included;
 * nodes skipped as noise are not counted. */
static bool emit_subtree(cmp_ctx *c, const xxsnap_provider_desc *d, cmp_side *s, const xxsnap_row *r, const char *parent_path, int64_t parent_cid, bool added,
                         bool inherited, size_t depth, int64_t *emitted)
{
    xxsnap_sb label, path, summary;
    int change = added ? XXSNAP_CHANGE_ADDED : XXSNAP_CHANGE_REMOVED;
    int64_t cid = 0, children = 0, below = 0;
    bool ok = true;
    if (emitted) *emitted = 0;
    if (stopped(c)) return false;
    xxsnap_sb_init(&label);
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&summary);
    if (!row_path(c, d, r, parent_path, &label, &path) || !xxsnap_row_summary(d, r, &summary)) {
        ok = fail(c, "out of memory", NULL);
        goto done;
    }
    if (noise_hit(c, d, path.data)) goto done;
    if (!inherited) {
        ok = emit_framed(c, d->id, change, r->kind, r->kind, label.data, path.data, added ? 0 : r->id, added ? r->id : 0, summary.data, 0, &cid);
    } else {
        ok = insert_change(c, d->id, parent_cid, change, true, r->kind, r->kind, label.data, path.data, added ? 0 : r->id, added ? r->id : 0, summary.data, 0, &cid);
        if (ok) count_change(c, d->id, change, true);
    }
    if (ok && emitted) *emitted = 1;
    if (ok) ok = insert_all_fields(c, d, r, cid, added);
    if (ok && (r->children > 0 || is_container(r->kind)) && r->state == XXSNAP_STATE_OK) {
        row_list kids;
        size_t i;
        if (depth >= XXSNAP_MAX_COMPARE_DEPTH) {
            xxsnap_sb_printf(&c->warnings, "%s: tree deeper than %d levels below %s was not compared\n", d->name, XXSNAP_MAX_COMPARE_DEPTH, path.data);
            goto done;
        }
        if (!load_children(c, s, d, r->id, &kids)) {
            ok = false;
            goto done;
        }
        for (i = 0; ok && i < kids.count; ++i) {
            int64_t n = 0;
            ok = emit_subtree(c, d, s, &kids.rows[i], path.data, cid, added, true, depth + 1, &n);
            if (n) {
                children++;
                below += n;
            }
        }
        row_list_free(&kids);
        if (ok && children) {
            xxsql_stmt *st = c->upd_subtree;
            ok = xxsql_reset(st) == XXSQL_OK && xxsql_bind_int64(st, 1, cid) == XXSQL_OK && xxsql_bind_int64(st, 2, children) == XXSQL_OK &&
                 xxsql_bind_int64(st, 3, change) == XXSQL_OK && xxsql_bind_int64(st, 4, below) == XXSQL_OK && xxsql_step(st) == XXSQL_DONE;
            if (!ok) fail(c, "update change", c->diff);
            else ok = commit_if_needed(c);
        }
        if (emitted) *emitted += below;
    }
done:
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&path);
    xxsnap_sb_free(&summary);
    return ok && !c->failed;
}

static bool merge_level(cmp_ctx *c, const xxsnap_provider_desc *d, int64_t a_parent, int64_t b_parent, const char *parent_path, size_t depth);

static bool same_name(const xxsnap_row *a, const xxsnap_row *b)
{
    return a->name_size == b->name_size && (!a->name_size || !memcmp(a->name, b->name, a->name_size));
}

static void build_change_summary(xxsnap_sb *out, const field_diff *f, size_t n, const xxsnap_provider_desc *d)
{
    size_t i;
    xxsnap_sb before, after;
    xxsnap_sb_init(&before);
    xxsnap_sb_init(&after);
    for (i = 0; i < n; ++i) {
        const char *name = f[i].pseudo ? f[i].pseudo : d->fields[f[i].field].name;
        if (i) xxsnap_sb_puts(out, "; ");
        if (out->size > 600) {
            xxsnap_sb_puts(out, "...");
            break;
        }
        /* Values are shortened at character boundaries only. */
        xxsnap_sb_clear(&before);
        xxsnap_sb_clear(&after);
        xxsnap_sb_puts(&before, f[i].before ? f[i].before : "?");
        xxsnap_sb_puts(&after, f[i].after ? f[i].after : "?");
        if (before.size > 160) {
            xxsnap_utf8_truncate(&before, 160);
            xxsnap_sb_puts(&before, "...");
        }
        if (after.size > 160) {
            xxsnap_utf8_truncate(&after, 160);
            xxsnap_sb_puts(&after, "...");
        }
        xxsnap_sb_printf(out, "%s %s -> %s", name, xxsnap_sb_cstr(&before), xxsnap_sb_cstr(&after));
    }
    xxsnap_sb_free(&before);
    xxsnap_sb_free(&after);
}

/* Two nodes with the same identity. */
static bool process_pair(cmp_ctx *c, const xxsnap_provider_desc *d, const xxsnap_row *a, const xxsnap_row *b, const char *parent_path, size_t depth)
{
    /* On the heap: this function recurses once per tree level. */
    field_diff *diffs = (field_diff *)calloc(MAX_FIELDS + 4, sizeof(field_diff));
    size_t n = 0, i;
    xxsnap_sb label, path, summary, aname;
    int change = XXSNAP_CHANGE_CONTEXT;
    int64_t cid = 0;
    bool ok = true, recurse;
    xxsnap_sb_init(&label);
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&summary);
    xxsnap_sb_init(&aname);
    if (!diffs) return fail(c, "out of memory", NULL);
    if ((++c->pairs & 255) == 0 && stopped(c)) {
        ok = false;
        goto done;
    }
    if (!row_path(c, d, b, parent_path, &label, &path)) {
        ok = fail(c, "out of memory", NULL);
        goto done;
    }
    if (noise_hit(c, d, path.data)) goto done;
    if (a->kind != b->kind) {
        diffs[n].field = SIZE_MAX;
        diffs[n].pseudo = "kind";
        diffs[n].before = xxsnap_strdup(xxsnap_kind_name(a->kind));
        diffs[n].after = xxsnap_strdup(xxsnap_kind_name(b->kind));
        diffs[n].before_blob = diffs[n].after_blob = NULL;
        diffs[n].before_size = diffs[n].after_size = 0;
        n++;
        change = XXSNAP_CHANGE_KIND_CHANGED;
    }
    /* Per-user service instances get a new name suffix at every logon (key =
     * template NUL "INSTANCE"): their name is volatile like the suffix field. */
    if (!same_name(a, b) && !(d->id == XXSNAP_PROVIDER_SERVICES && !c->opt->compare_volatile && a->key_size >= 9 && !memcmp(a->key + a->key_size - 9, "\0INSTANCE", 9))) {
        xxsnap_row_label(d, a, c->sep[0], &aname);
        diffs[n].field = SIZE_MAX;
        diffs[n].pseudo = "name";
        diffs[n].before = xxsnap_strdup(xxsnap_sb_cstr(&aname));
        diffs[n].after = xxsnap_strdup(label.data);
        diffs[n].before_blob = diffs[n].after_blob = NULL;
        diffs[n].before_size = diffs[n].after_size = 0;
        n++;
    }
    n += compare_fields(c, d, a, b, diffs + n, MAX_FIELDS);
    /* A registry value whose type changed is a kind change (PLAN section 7). */
    if (change == XXSNAP_CHANGE_CONTEXT && d->id == XXSNAP_PROVIDER_REGISTRY && b->kind == XXSNAP_KIND_REG_VALUE && a->values && b->values &&
        a->values[XXSNAP_REG_TYPE].type == XXSQL_INTEGER && b->values[XXSNAP_REG_TYPE].type == XXSQL_INTEGER &&
        a->values[XXSNAP_REG_TYPE].i != b->values[XXSNAP_REG_TYPE].i)
        change = XXSNAP_CHANGE_KIND_CHANGED;
    if (change == XXSNAP_CHANGE_CONTEXT && a->state != b->state && (a->state != XXSNAP_STATE_OK || b->state != XXSNAP_STATE_OK)) {
        if (a->state != XXSNAP_STATE_OK && b->state != XXSNAP_STATE_OK) {
            /* both unreadable: unknown, not a change */
        } else {
            change = XXSNAP_CHANGE_ACCESS_CHANGED;
            diffs[n].field = SIZE_MAX;
            diffs[n].pseudo = "access";
            diffs[n].before = xxsnap_strdup(a->state == XXSNAP_STATE_OK ? "readable" : (a->error ? a->error : "denied"));
            diffs[n].after = xxsnap_strdup(b->state == XXSNAP_STATE_OK ? "readable" : (b->error ? b->error : "denied"));
            diffs[n].before_blob = diffs[n].after_blob = NULL;
            diffs[n].before_size = diffs[n].after_size = 0;
            n++;
        }
    }
    if (change == XXSNAP_CHANGE_CONTEXT && n) change = XXSNAP_CHANGE_MODIFIED;
    if (change != XXSNAP_CHANGE_CONTEXT) {
        build_change_summary(&summary, diffs, n, d);
        ok = emit_framed(c, d->id, change, b->kind, a->kind, label.data, path.data, a->id, b->id, summary.data, 0, &cid);
        for (i = 0; ok && i < n; ++i)
            ok = insert_field(c, cid, diffs[i].pseudo ? diffs[i].pseudo : d->fields[diffs[i].field].name, diffs[i].before, diffs[i].after, diffs[i].before_blob,
                              diffs[i].before_size, diffs[i].after_blob, diffs[i].after_size);
    }
    recurse = ok && a->state == XXSNAP_STATE_OK && b->state == XXSNAP_STATE_OK && (a->children > 0 || b->children > 0 || is_container(a->kind) || is_container(b->kind));
    /* Identical subtrees (same digest, default field set): nothing below can differ. */
    if (recurse && c->use_digests && a->has_digest && b->has_digest && a->digest == b->digest && a->kind == b->kind) {
        recurse = false;
        c->skipped += (uint64_t)(a->descendants > 0 ? a->descendants : 0);
    }
    if (recurse) {
        if (depth >= XXSNAP_MAX_COMPARE_DEPTH) {
            xxsnap_sb_printf(&c->warnings, "%s: tree deeper than %d levels below %s was not compared\n", d->name, XXSNAP_MAX_COMPARE_DEPTH, path.data);
        } else {
            ok = push_frame(c, b->kind, label.data, path.data, a->id, b->id, cid);
            if (ok) {
                ok = merge_level(c, d, a->id, b->id, path.data, depth + 1);
                if (!pop_frame(c)) ok = false;
            }
        }
    }
done:
    field_diffs_free(diffs, n);
    free(diffs);
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&path);
    xxsnap_sb_free(&summary);
    xxsnap_sb_free(&aname);
    return ok && !c->failed;
}

static int key_cmp(const xxsnap_row *a, const xxsnap_row *b)
{
    size_t n = a->key_size < b->key_size ? a->key_size : b->key_size;
    int r = n ? memcmp(a->key, b->key, n) : 0;
    if (r) return r;
    return a->key_size < b->key_size ? -1 : a->key_size > b->key_size;
}

static int name_cmp(const xxsnap_row *a, const xxsnap_row *b)
{
    size_t n = a->name_size < b->name_size ? a->name_size : b->name_size;
    int r = n ? memcmp(a->name, b->name, n) : 0;
    if (r) return r;
    return a->name_size < b->name_size ? -1 : a->name_size > b->name_size;
}

/* One group of siblings with equal keys on both sides. Exact names pair
 * first; the rest pair in order (case-only renames, repeated processes). */
static bool merge_group(cmp_ctx *c, const xxsnap_provider_desc *d, row_list *al, size_t a0, size_t a1, row_list *bl, size_t b0, size_t b1, const char *parent_path,
                        size_t depth)
{
    size_t na = a1 - a0, nb = b1 - b0, i, j, la = 0, lb = 0;
    size_t *left_a, *left_b;
    bool ok = true;
    /* Processes matched by image are ordered by start time inside a group,
     * not by name: pair them in that order only. */
    bool positional = d->id == XXSNAP_PROVIDER_PROCESSES && c->opt->process_match == XXSNAP_PROCESS_MATCH_IMAGE && depth == 0;
    if (na == 1 && nb == 1) return process_pair(c, d, &al->rows[a0], &bl->rows[b0], parent_path, depth);
    left_a = (size_t *)malloc((na + 1) * sizeof(size_t));
    left_b = (size_t *)malloc((nb + 1) * sizeof(size_t));
    if (!left_a || !left_b) {
        free(left_a);
        free(left_b);
        return fail(c, "out of memory", NULL);
    }
    i = a0;
    j = b0;
    if (positional) {
        for (; i < a1; ++i) left_a[la++] = i;
        for (; j < b1; ++j) left_b[lb++] = j;
    }
    while (ok && (i < a1 || j < b1)) {
        int r = i >= a1 ? 1 : j >= b1 ? -1 : name_cmp(&al->rows[i], &bl->rows[j]);
        if (r == 0) {
            ok = process_pair(c, d, &al->rows[i], &bl->rows[j], parent_path, depth);
            ++i;
            ++j;
        } else if (r < 0) left_a[la++] = i++;
        else left_b[lb++] = j++;
    }
    for (i = 0; ok && i < la && i < lb; ++i) ok = process_pair(c, d, &al->rows[left_a[i]], &bl->rows[left_b[i]], parent_path, depth);
    for (j = i; ok && j < la; ++j) ok = emit_subtree(c, d, &c->a, &al->rows[left_a[j]], parent_path, 0, false, false, depth, NULL);
    for (j = i; ok && j < lb; ++j) ok = emit_subtree(c, d, &c->b, &bl->rows[left_b[j]], parent_path, 0, true, false, depth, NULL);
    free(left_a);
    free(left_b);
    return ok;
}

static bool merge_level(cmp_ctx *c, const xxsnap_provider_desc *d, int64_t a_parent, int64_t b_parent, const char *parent_path, size_t depth)
{
    row_list al, bl;
    size_t i = 0, j = 0;
    bool ok = true;
    if (stopped(c)) return false;
    memset(&al, 0, sizeof(al));
    memset(&bl, 0, sizeof(bl));
    if (!load_children(c, &c->a, d, a_parent, &al) || !load_children(c, &c->b, d, b_parent, &bl)) {
        row_list_free(&al);
        row_list_free(&bl);
        return false;
    }
    if (d->id == XXSNAP_PROVIDER_PROCESSES && c->opt->process_match == XXSNAP_PROCESS_MATCH_IMAGE && depth == 0) {
        ok = rekey_processes(c, &al) && rekey_processes(c, &bl);
    }
    while (ok && (i < al.count || j < bl.count)) {
        int r;
        if (i >= al.count) r = 1;
        else if (j >= bl.count) r = -1;
        else r = key_cmp(&al.rows[i], &bl.rows[j]);
        if (r < 0) ok = emit_subtree(c, d, &c->a, &al.rows[i++], parent_path, 0, false, false, depth, NULL);
        else if (r > 0) ok = emit_subtree(c, d, &c->b, &bl.rows[j++], parent_path, 0, true, false, depth, NULL);
        else {
            size_t i1 = i + 1, j1 = j + 1;
            while (i1 < al.count && !key_cmp(&al.rows[i1], &al.rows[i])) ++i1;
            while (j1 < bl.count && !key_cmp(&bl.rows[j1], &bl.rows[j])) ++j1;
            ok = merge_group(c, d, &al, i, i1, &bl, j, j1, parent_path, depth);
            i = i1;
            j = j1;
        }
    }
    row_list_free(&al);
    row_list_free(&bl);
    return ok && !c->failed;
}

/* --------------------------------------------------- move detection */

/* A removed and an added file are the same file moved or renamed when both
 * snapshots know its file id (deep mode: inode + device), or when both have
 * the same size and SHA-256 (hash mode). Each match annotates both rows with
 * moved_to / moved_from fields; nothing is merged, so the counts stay exact. */
typedef struct move_entry {
    int64_t cid;
    uint8_t key[48];
    size_t key_size;
    bool used;
    char *path;
} move_entry;

static int move_cmp(const void *x, const void *y)
{
    const move_entry *a = (const move_entry *)x, *b = (const move_entry *)y;
    if (a->key_size != b->key_size) return a->key_size < b->key_size ? -1 : 1;
    return memcmp(a->key, b->key, a->key_size);
}

static bool move_key(xxsql_stmt *q, int64_t node, uint8_t *key, size_t *size)
{
    bool ok = false;
    *size = 0;
    if (xxsql_reset(q) != XXSQL_OK || xxsql_bind_int64(q, 1, node) != XXSQL_OK) return false;
    if (xxsql_step(q) == XXSQL_ROW) {
        if (xxsql_column_type(q, 2) == XXSQL_INTEGER && xxsql_column_type(q, 3) == XXSQL_INTEGER && xxsql_column_int64(q, 2) != 0) {
            key[0] = 'I';
            xxsnap_put_be64(key + 1, (uint64_t)xxsql_column_int64(q, 2));
            xxsnap_put_be64(key + 9, (uint64_t)xxsql_column_int64(q, 3));
            *size = 17;
            ok = true;
        } else if (xxsql_column_type(q, 1) == XXSQL_BLOB && xxsql_column_type(q, 0) == XXSQL_INTEGER && xxsql_column_int64(q, 0) > 0) {
            size_t n = 0;
            const void *h = xxsql_column_blob(q, 1, &n);
            if (h && n == 32) {
                key[0] = 'H';
                xxsnap_put_be64(key + 1, (uint64_t)xxsql_column_int64(q, 0));
                memcpy(key + 9, h, 32);
                *size = 41;
                ok = true;
            }
        }
    }
    xxsql_reset(q);
    return ok;
}

static bool load_move_side(cmp_ctx *c, xxsql_stmt *rows, int change, xxsql_stmt *detail, move_entry **out, size_t *count)
{
    size_t cap = 0;
    xxsql_result r;
    *out = NULL;
    *count = 0;
    if (xxsql_reset(rows) != XXSQL_OK || xxsql_bind_int64(rows, 1, change) != XXSQL_OK) return fail(c, "moves", c->diff);
    while ((r = xxsql_step(rows)) == XXSQL_ROW) {
        move_entry e;
        size_t n = 0;
        const char *p;
        memset(&e, 0, sizeof(e));
        e.cid = xxsql_column_int64(rows, 0);
        if (!move_key(detail, xxsql_column_int64(rows, 1), e.key, &e.key_size)) continue;
        p = xxsql_column_text(rows, 2, &n);
        e.path = p ? xxsnap_strndup(p, n) : NULL;
        if (!e.path) continue;
        if (*count == cap) {
            size_t ncap = cap ? cap * 2 : 256;
            move_entry *q = (move_entry *)realloc(*out, ncap * sizeof(move_entry));
            if (!q) {
                free(e.path);
                xxsql_reset(rows);
                return fail(c, "out of memory", NULL);
            }
            *out = q;
            cap = ncap;
        }
        (*out)[(*count)++] = e;
    }
    xxsql_reset(rows);
    return r == XXSQL_DONE || fail(c, "moves", c->diff);
}

static void free_moves(move_entry *e, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) free(e[i].path);
    free(e);
}

static bool detect_moves(cmp_ctx *c)
{
    static const char *detail_sql = "SELECT size, sha256, inode, device FROM file_attr WHERE id=?1";
    xxsql_stmt *rows = NULL, *qa = NULL, *qb = NULL, *upd = NULL;
    move_entry *removed = NULL, *added = NULL;
    size_t nr = 0, na = 0, i, moves = 0;
    bool ok;
    if (!((c->a.providers & c->b.providers) & XXSNAP_PROVIDER_FILES)) return true;
    if (c->opt->providers && !(c->opt->providers & XXSNAP_PROVIDER_FILES)) return true;
    ok = xxsql_prepare(c->diff,
                       "SELECT id, CASE WHEN ?1 = 2 THEN a_node ELSE b_node END, path FROM change "
                       "WHERE provider = 1 AND change = ?1 AND kind = 1",
                       &rows, NULL) == XXSQL_OK &&
         xxsql_prepare(c->a.db, detail_sql, &qa, NULL) == XXSQL_OK && xxsql_prepare(c->b.db, detail_sql, &qb, NULL) == XXSQL_OK &&
         xxsql_prepare(c->diff, "UPDATE change SET summary = ?2 || COALESCE('    ' || summary, '') WHERE id = ?1", &upd, NULL) == XXSQL_OK;
    if (!ok) fail(c, "moves", c->diff);
    if (ok) ok = load_move_side(c, rows, XXSNAP_CHANGE_REMOVED, qa, &removed, &nr);
    if (ok) ok = load_move_side(c, rows, XXSNAP_CHANGE_ADDED, qb, &added, &na);
    if (ok && nr && na) {
        size_t j = 0;
        /* Both sides sorted by key: one linear walk pairs equal keys in order. */
        qsort(removed, nr, sizeof(move_entry), move_cmp);
        qsort(added, na, sizeof(move_entry), move_cmp);
        for (i = 0; ok && i < na && j < nr;) {
            int r = move_cmp(&added[i], &removed[j]);
            move_entry *hit;
            xxsnap_sb t;
            if (r < 0) {
                ++i;
                continue;
            }
            if (r > 0) {
                ++j;
                continue;
            }
            if ((moves & 1023) == 1023 && stopped(c)) {
                ok = false;
                break;
            }
            hit = &removed[j++];
            hit->used = true;
            ok = insert_field(c, added[i].cid, "moved_from", hit->path, NULL, NULL, 0, NULL, 0) &&
                 insert_field(c, hit->cid, "moved_to", NULL, added[i].path, NULL, 0, NULL, 0);
            xxsnap_sb_init(&t);
            xxsnap_sb_printf(&t, "(moved from %s)", hit->path);
            if (ok)
                ok = xxsql_reset(upd) == XXSQL_OK && xxsql_bind_int64(upd, 1, added[i].cid) == XXSQL_OK && xxsql_bind_text(upd, 2, t.data, t.size) == XXSQL_OK &&
                     xxsql_step(upd) == XXSQL_DONE;
            xxsnap_sb_clear(&t);
            xxsnap_sb_printf(&t, "(moved to %s)", added[i].path);
            if (ok)
                ok = xxsql_reset(upd) == XXSQL_OK && xxsql_bind_int64(upd, 1, hit->cid) == XXSQL_OK && xxsql_bind_text(upd, 2, t.data, t.size) == XXSQL_OK &&
                     xxsql_step(upd) == XXSQL_DONE;
            xxsnap_sb_free(&t);
            if (!ok) fail(c, "moves", c->diff);
            else ++moves;
            ++i;
        }
    }
    if (ok && moves) {
        char text[32];
        snprintf(text, sizeof(text), "%zu", moves);
        ok = xxsnap_db_set_meta(c->diff, "moves", text);
    }
    free_moves(removed, nr);
    free_moves(added, na);
    if (rows) xxsql_finalize(rows);
    if (qa) xxsql_finalize(qa);
    if (qb) xxsql_finalize(qb);
    if (upd) xxsql_finalize(upd);
    return ok;
}

/* ------------------------------------------------------------- set-up */

static void side_close(cmp_side *s)
{
    size_t i;
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        if (s->children[i]) xxsql_finalize(s->children[i]);
        free(s->status[i]);
    }
    if (s->db) xxsql_close(s->db);
    xxsnap_meta_free(&s->meta);
    memset(s, 0, sizeof(*s));
}

static xxsnap_status side_open(cmp_ctx *c, cmp_side *s, const char *path, char *error, size_t capacity)
{
    xxsnap_status st = xxsnap_db_open_verified(path, false, &s->db, error, capacity);
    xxsql_stmt *q = NULL;
    size_t i;
    if (st != XXSNAP_OK) return st;
    if (!xxsnap_meta_load(s->db, &s->meta)) return XXSNAP_DATABASE_ERROR;
    if (xxsql_prepare(s->db, "SELECT id, nodes, status FROM provider", &q, NULL) != XXSQL_OK) return XXSNAP_DATABASE_ERROR;
    for (;;) {
        xxsql_result r = xxsql_step(q);
        if (r == XXSQL_DONE) break;
        if (r != XXSQL_ROW) {
            xxsql_finalize(q);
            return XXSNAP_DATABASE_ERROR;
        }
        uint32_t id = (uint32_t)xxsql_column_int64(q, 0);
        int pi = xxsnap_provider_index(id);
        size_t n = 0;
        const char *t = xxsql_column_text(q, 2, &n);
        if (pi < 0) continue;
        s->providers |= id;
        {
            int64_t nodes = xxsql_column_int64(q, 1);
            s->nodes[pi] = nodes > 0 ? (uint64_t)nodes : 0;
        }
        free(s->status[pi]);
        s->status[pi] = t ? xxsnap_strndup(t, n > 200 ? 200 : n) : NULL;
    }
    xxsql_finalize(q);
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        xxsnap_sb sql;
        bool ok;
        xxsnap_sb_init(&sql);
        ok = xxsnap_row_select_sql(&sql, xxsnap_provider_desc_at(i), "WHERE n.provider=?1 AND n.parent=?2 ORDER BY n.sort_key, n.name") &&
             xxsql_prepare(s->db, sql.data, &s->children[i], NULL) == XXSQL_OK;
        xxsnap_sb_free(&sql);
        if (!ok) return XXSNAP_DATABASE_ERROR;
    }
    (void)c;
    return XXSNAP_OK;
}

static bool set_field_flags(cmp_ctx *c, const char *const *names, size_t count, bool force)
{
    size_t i, p;
    for (i = 0; names && i < count; ++i) {
        const char *n = names[i], *dot = strchr(n, '.');
        for (p = 0; p < XXSNAP_PROVIDER_COUNT; ++p) {
            const xxsnap_provider_desc *d = xxsnap_provider_desc_at(p);
            const char *field = n;
            int f;
            if (dot) {
                size_t pl = (size_t)(dot - n);
                if (strlen(d->name) != pl || strncmp(d->name, n, pl)) continue;
                field = dot + 1;
            }
            f = xxsnap_field_index(d, field);
            if (f < 0 || f >= MAX_FIELDS) continue;
            if (force) c->force[p][f] = true;
            else c->ignore[p][f] = true;
        }
    }
    return true;
}

static void warn(cmp_ctx *c, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    xxsnap_sb_vprintf(&c->warnings, format, args);
    va_end(args);
    xxsnap_sb_putc(&c->warnings, '\n');
}

static const char *meta_or(const cmp_side *s, const char *key)
{
    const char *v = xxsnap_meta_find(&s->meta, key);
    return v ? v : "";
}

static void header_warnings(cmp_ctx *c)
{
    static const char *const opts[] = {
        "opt.hash", "opt.deep", "opt.file_roots", "opt.registry_roots", "opt.object_roots", "opt.process_modules", "opt.excludes", "opt.all_fixed_volumes"};
    size_t i;
    long long ba, bb;
    if (strcmp(meta_or(&c->a, "host"), meta_or(&c->b, "host")))
        warn(c, "the snapshots are from different hosts (%s, %s)", meta_or(&c->a, "host"), meta_or(&c->b, "host"));
    if (strcmp(meta_or(&c->a, "os_build"), meta_or(&c->b, "os_build")) || strcmp(meta_or(&c->a, "os_version"), meta_or(&c->b, "os_version")))
        warn(c, "the operating system version differs (%s %s, %s %s)", meta_or(&c->a, "os_version"), meta_or(&c->a, "os_build"), meta_or(&c->b, "os_version"),
             meta_or(&c->b, "os_build"));
    if (strcmp(meta_or(&c->a, "elevated"), meta_or(&c->b, "elevated")))
        warn(c, "one snapshot was taken with administrator rights and the other without; access differences are expected");
    for (i = 0; i < XXSNAP_COUNTOF(opts); ++i)
        if (strcmp(meta_or(&c->a, opts[i]), meta_or(&c->b, opts[i]))) warn(c, "capture option %s differs between the snapshots", opts[i] + 4);
    ba = atoll(meta_or(&c->a, "boot_time"));
    bb = atoll(meta_or(&c->b, "boot_time"));
    if (ba && bb && (ba - bb > 600000000LL || bb - ba > 600000000LL) && c->opt->process_match == XXSNAP_PROCESS_MATCH_PID &&
        ((c->a.providers & c->b.providers) & XXSNAP_PROVIDER_PROCESSES))
        warn(c, "the system restarted between the snapshots; process IDs are not comparable (use --process-match image)");
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        uint32_t bit = xxsnap_provider_at(i);
        if ((c->a.providers ^ c->b.providers) & bit)
            warn(c, "provider %s is only in snapshot %s and was not compared", xxsnap_provider_name(bit), (c->a.providers & bit) ? "A" : "B");
        if ((c->a.providers & c->b.providers & bit)) {
            if (c->a.status[i] && strcmp(c->a.status[i], "ok")) warn(c, "provider %s in snapshot A: %s", xxsnap_provider_name(bit), c->a.status[i]);
            if (c->b.status[i] && strcmp(c->b.status[i], "ok")) warn(c, "provider %s in snapshot B: %s", xxsnap_provider_name(bit), c->b.status[i]);
        }
    }
}

static bool copy_meta(cmp_ctx *c, const cmp_side *s, const char *prefix)
{
    size_t i;
    xxsnap_sb key;
    bool ok = true;
    xxsnap_sb_init(&key);
    for (i = 0; ok && i < s->meta.count; ++i) {
        xxsnap_sb_clear(&key);
        xxsnap_sb_printf(&key, "%s.%s", prefix, s->meta.keys[i]);
        ok = xxsnap_db_set_meta(c->diff, key.data, s->meta.values[i]);
    }
    xxsnap_sb_free(&key);
    return ok;
}

static bool load_noise(cmp_ctx *c, char *error, size_t capacity)
{
    const char *osa = meta_or(&c->a, "os"), *osb = meta_or(&c->b, "os");
    size_t i;
    if (!c->opt->no_default_noise) {
        xxsnap_patterns_add_lines(&c->noise, xxsnap_default_noise(osa));
        if (strcmp(osa, osb)) xxsnap_patterns_add_lines(&c->noise, xxsnap_default_noise(osb));
    }
    if (c->opt->noise_file) {
        FILE *f = xxsnap_platform_fopen(c->opt->noise_file, "rb");
        xxsnap_sb text;
        char buf[4096];
        size_t n;
        if (!f) {
            xxsnap_set_error(error, capacity, "cannot read noise file %s", c->opt->noise_file);
            return false;
        }
        xxsnap_sb_init(&text);
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0 && text.size < 4u * 1024u * 1024u) xxsnap_sb_append(&text, buf, n);
        fclose(f);
        if (!xxsnap_patterns_add_lines(&c->noise, xxsnap_sb_cstr(&text))) {
            xxsnap_sb_free(&text);
            xxsnap_set_error(error, capacity, "bad pattern in %s", c->opt->noise_file);
            return false;
        }
        xxsnap_sb_free(&text);
    }
    for (i = 0; c->opt->excludes && i < c->opt->exclude_count; ++i)
        if (!xxsnap_patterns_add(&c->noise, c->opt->excludes[i])) {
            xxsnap_set_error(error, capacity, "bad exclude pattern: %s", c->opt->excludes[i]);
            return false;
        }
    return true;
}

static bool write_options_meta(cmp_ctx *c)
{
    char *noise = xxsnap_patterns_join(&c->noise);
    char t[32];
    bool ok;
    snprintf(t, sizeof(t), "%d", (int)c->opt->process_match);
    ok = xxsnap_db_set_meta(c->diff, "cmp.process_match", t) && xxsnap_db_set_meta(c->diff, "cmp.compare_volatile", c->opt->compare_volatile ? "1" : "0") &&
         xxsnap_db_set_meta(c->diff, "cmp.key_times", c->opt->key_times ? "1" : "0") &&
         xxsnap_db_set_meta(c->diff, "cmp.default_noise", c->opt->no_default_noise ? "0" : "1") && xxsnap_db_set_meta(c->diff, "noise", noise ? noise : "");
    free(noise);
    return ok;
}

static bool write_summary(cmp_ctx *c)
{
    xxsql_stmt *st = NULL;
    size_t p;
    int k;
    bool ok = true;
    if (xxsql_prepare(c->diff, "INSERT INTO summary(provider, change, top, total) VALUES(?1, ?2, ?3, ?4)", &st, NULL) != XXSQL_OK) return fail(c, "prepare", c->diff);
    for (p = 0; ok && p < XXSNAP_PROVIDER_COUNT; ++p) {
        uint32_t bit = xxsnap_provider_at(p);
        if (!(c->a.providers & c->b.providers & bit)) continue;
        for (k = 1; ok && k < 6; ++k)
            ok = xxsql_reset(st) == XXSQL_OK && xxsql_bind_int64(st, 1, bit) == XXSQL_OK && xxsql_bind_int64(st, 2, k) == XXSQL_OK &&
                 xxsql_bind_int64(st, 3, (int64_t)c->top[p][k]) == XXSQL_OK && xxsql_bind_int64(st, 4, (int64_t)c->total[p][k]) == XXSQL_OK &&
                 xxsql_step(st) == XXSQL_DONE;
    }
    xxsql_finalize(st);
    if (!ok) return fail(c, "summary", c->diff);
    return true;
}

static void close_diff_statements(cmp_ctx *c)
{
    if (c->ins_change) xxsql_finalize(c->ins_change);
    if (c->ins_field) xxsql_finalize(c->ins_field);
    if (c->upd_frame) xxsql_finalize(c->upd_frame);
    if (c->upd_subtree) xxsql_finalize(c->upd_subtree);
    c->ins_change = c->ins_field = c->upd_frame = c->upd_subtree = NULL;
}

xxsnap_status xxsnap_diff_attach_temporary(xxsnap_diff *diff, char *path);

xxsnap_status xxsnap_compare(const char *a_path, const char *b_path, const xxsnap_compare_options *options, const char *diff_path, struct xx_pd_struct *pd,
                             xxsnap_diff **out, char *error, size_t capacity)
{
    xxsnap_compare_options defaults;
    cmp_ctx c;
    xxsnap_status status = XXSNAP_OK;
    xxsnap_sb partial, sql, t;
    char *temp = NULL;
    const char *target;
    size_t p;
    int top_level = -1;
    uint64_t total_nodes = 0;
    static const char *const key_time_field[] = {"registry.last_write"};
    static const char *const image_fields[] = {"processes.pid", "processes.start_time", "processes.ppid"};

    if (out) *out = NULL;
    if (error && capacity) error[0] = 0;
    if (!a_path || !b_path) return XXSNAP_INVALID_ARGUMENT;
    if (!options) {
        xxsnap_compare_options_init(&defaults);
        options = &defaults;
    }
    memset(&c, 0, sizeof(c));
    c.opt = options;
    c.pd = pd;
    c.pd_level = -1;
    xxsnap_sb_init(&c.warnings);
    xxsnap_sb_init(&partial);
    xxsnap_sb_init(&sql);
    xxsnap_sb_init(&t);

    if ((status = side_open(&c, &c.a, a_path, error, capacity)) != XXSNAP_OK) goto done;
    if ((status = side_open(&c, &c.b, b_path, error, capacity)) != XXSNAP_OK) goto done;
    if (!load_noise(&c, error, capacity)) {
        status = XXSNAP_INVALID_ARGUMENT;
        goto done;
    }
    set_field_flags(&c, options->ignore_fields, options->ignore_field_count, false);
    set_field_flags(&c, options->compare_fields, options->compare_field_count, true);
    if (options->key_times) set_field_flags(&c, key_time_field, 1, true);
    if (options->process_match == XXSNAP_PROCESS_MATCH_IMAGE) set_field_flags(&c, image_fields, 3, false);
    for (p = 0; p < XXSNAP_PROVIDER_COUNT; ++p) c.ci[p] = xxsnap_provider_desc_at(p)->case_insensitive;
    c.use_digests = !options->compare_volatile && !options->key_times && !options->compare_field_count && options->process_match == XXSNAP_PROCESS_MATCH_PID;
    for (p = 0; p < XXSNAP_PROVIDER_COUNT; ++p) c.sep[p] = xxsnap_provider_desc_at(p)->sep;
    c.ci[0] = !strcmp(meta_or(&c.a, "os"), "Windows");
    c.sep[0] = xxsnap_files_separator(meta_or(&c.a, "os"));

    if (diff_path) target = diff_path;
    else {
        temp = xxsnap_platform_temp_path(".xxsnapdiff");
        if (!temp) {
            status = XXSNAP_IO_ERROR;
            goto done;
        }
        target = temp;
    }
    xxsnap_sb_printf(&partial, "%s.partial", target);
    if (partial.failed || !xxsnap_diff_schema_sql(&sql, false)) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    xxsnap_platform_remove(partial.data);
    if (xxsql_open(partial.data, XXSQL_OPEN_READWRITE | XXSQL_OPEN_CREATE, &c.diff) != XXSQL_OK) {
        xxsnap_set_error(error, capacity, "cannot create %s", partial.data);
        status = XXSNAP_IO_ERROR;
        goto done;
    }
    if (xxsql_exec(c.diff, "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;") != XXSQL_OK || xxsql_exec(c.diff, sql.data) != XXSQL_OK ||
        xxsql_prepare(c.diff,
                      "INSERT INTO change(provider, parent, change, inherited, kind, old_kind, name, path, a_node, b_node, summary, subtree) "
                      "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                      &c.ins_change, NULL) != XXSQL_OK ||
        xxsql_prepare(c.diff, "INSERT INTO change_field(change, field, before, after, before_blob, after_blob) VALUES(?1,?2,?3,?4,?5,?6)", &c.ins_field, NULL) !=
            XXSQL_OK ||
        xxsql_prepare(c.diff,
                      "UPDATE change SET children=?2, below_added=?3, below_removed=?4, below_modified=?5, below_kind=?6, "
                      "below_access=?7 WHERE id=?1",
                      &c.upd_frame, NULL) != XXSQL_OK ||
        xxsql_prepare(c.diff,
                      "UPDATE change SET children=?2, subtree=?4, below_added=CASE WHEN ?3=1 THEN ?4 ELSE 0 END, "
                      "below_removed=CASE WHEN ?3=2 THEN ?4 ELSE 0 END WHERE id=?1",
                      &c.upd_subtree, NULL) != XXSQL_OK ||
        xxsql_begin(c.diff) != XXSQL_OK) {
        fail(&c, "diff database", c.diff);
        status = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    xxsnap_format_filetime(&t, xxsnap_platform_now());
    if (!xxsnap_db_set_meta(c.diff, "schema", "xxsnapdiff") || !xxsnap_db_set_meta(c.diff, "schema_version", "1") ||
        !xxsnap_db_set_meta(c.diff, "created_text", xxsnap_sb_cstr(&t)) || !xxsnap_db_set_meta(c.diff, "a.path", a_path) ||
        !xxsnap_db_set_meta(c.diff, "b.path", b_path) || !copy_meta(&c, &c.a, "a") || !copy_meta(&c, &c.b, "b") || !write_options_meta(&c)) {
        fail(&c, "diff meta", c.diff);
        status = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    header_warnings(&c);

    for (p = 0; p < XXSNAP_PROVIDER_COUNT; ++p) {
        uint32_t bit = xxsnap_provider_at(p);
        if ((c.a.providers & c.b.providers & bit) && (!options->providers || (options->providers & bit))) total_nodes += c.a.nodes[p] + c.b.nodes[p];
    }
    if (pd) top_level = xx_pd_enter_level(pd, total_nodes, "compare");
    c.pd_level = top_level;
    for (p = 0; p < XXSNAP_PROVIDER_COUNT && !c.failed && !c.cancelled; ++p) {
        uint32_t bit = xxsnap_provider_at(p);
        const xxsnap_provider_desc *d = xxsnap_provider_desc_at(p);
        if (!(c.a.providers & c.b.providers & bit)) continue;
        if (options->providers && !(options->providers & bit)) continue;
        if (pd && top_level >= 0) snprintf(pd->records[top_level].status, sizeof(pd->records[0].status), "%s", d->name);
        merge_level(&c, d, 0, 0, "", 0);
    }
    if (pd && top_level >= 0) xx_pd_leave_level(pd, top_level);
    if (stopped(&c) && !c.failed) {
        status = XXSNAP_CANCELLED;
        goto done;
    }
    if (c.failed || !detect_moves(&c)) {
        status = c.cancelled ? XXSNAP_CANCELLED : XXSNAP_DATABASE_ERROR;
        goto done;
    }
    {
        char providers_text[16];
        snprintf(providers_text, sizeof(providers_text), "%u",
                 (unsigned)(c.a.providers & c.b.providers & (options->providers ? options->providers : XXSNAP_PROVIDER_ALL)));
        char skipped_text[32];
        snprintf(skipped_text, sizeof(skipped_text), "%llu", (unsigned long long)c.skipped);
        if (!xxsnap_db_set_meta(c.diff, "providers", providers_text) || !xxsnap_db_set_meta(c.diff, "skipped_identical", skipped_text) ||
            !xxsnap_db_set_meta(c.diff, "warnings", xxsnap_sb_cstr(&c.warnings)) || !write_summary(&c)) {
            fail(&c, "diff meta", c.diff);
            status = XXSNAP_DATABASE_ERROR;
            goto done;
        }
    }
    close_diff_statements(&c);
    if (xxsql_commit(c.diff) != XXSQL_OK || xxsql_exec(c.diff,
                                                       "CREATE INDEX change_children ON change(parent, provider);"
                                                       "CREATE INDEX change_path ON change(provider, path);"
                                                       "CREATE INDEX change_field_change ON change_field(change);"
                                                       "PRAGMA journal_mode=DELETE;") != XXSQL_OK) {
        fail(&c, "diff index", c.diff);
        status = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    /* Last chance to honor a stop before the file is published. */
    if (pd && xx_pd_is_stopped(pd)) status = XXSNAP_CANCELLED;

done:
    while (c.depth) {
        free(c.frames[c.depth - 1].name);
        free(c.frames[c.depth - 1].path);
        c.depth--;
    }
    free(c.frames);
    close_diff_statements(&c);
    if (c.diff) {
        if (status != XXSNAP_OK) xxsql_rollback(c.diff);
        if (xxsql_close(c.diff) != XXSQL_OK && status == XXSNAP_OK) status = XXSNAP_DATABASE_ERROR;
    }
    side_close(&c.a);
    side_close(&c.b);
    if (status == XXSNAP_OK && !xxsnap_platform_rename_replace(partial.data, temp ? temp : diff_path)) {
        xxsnap_set_error(error, capacity, "cannot rename %s", partial.data);
        status = XXSNAP_IO_ERROR;
    }
    if (status != XXSNAP_OK) {
        if (partial.data) xxsnap_platform_remove(partial.data);
        if (c.error[0] && error && capacity && !error[0]) xxsnap_set_error(error, capacity, "%s", c.error);
        if (status == XXSNAP_CANCELLED && error && capacity && !error[0]) xxsnap_set_error(error, capacity, "cancelled");
    }
    if (status == XXSNAP_OK && out) {
        status = xxsnap_diff_open(temp ? temp : diff_path, out, error, capacity);
        if (status == XXSNAP_OK && temp) {
            xxsnap_diff_attach_temporary(*out, temp);
            temp = NULL;
        }
    }
    if (temp) {
        xxsnap_platform_remove(temp);
        free(temp);
    }
    xxsnap_patterns_free(&c.noise);
    xxsnap_sb_free(&c.warnings);
    xxsnap_sb_free(&partial);
    xxsnap_sb_free(&sql);
    xxsnap_sb_free(&t);
    return status;
}
