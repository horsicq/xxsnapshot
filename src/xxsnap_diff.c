/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Reading diff databases. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

struct xxsnap_diff {
    xxsql_db *db;
    char *path;
    bool temporary;
    xxsnap_meta_table meta;
    uint32_t providers;
};

xxsnap_status xxsnap_diff_attach_temporary(xxsnap_diff *diff, char *path);
xxsnap_status xxsnap_diff_attach_temporary(xxsnap_diff *diff, char *path)
{
    free(diff->path);
    diff->path = path;
    diff->temporary = true;
    return XXSNAP_OK;
}

xxsnap_status xxsnap_diff_open(const char *path, xxsnap_diff **out, char *error, size_t capacity)
{
    xxsnap_diff *d;
    xxsnap_status st;
    const char *p;
    if (!out) return XXSNAP_INVALID_ARGUMENT;
    *out = NULL;
    if (error && capacity) error[0] = 0;
    d = (xxsnap_diff *)calloc(1, sizeof(*d));
    if (!d) return XXSNAP_OUT_OF_MEMORY;
    st = xxsnap_db_open_verified(path, true, &d->db, error, capacity);
    if (st != XXSNAP_OK) {
        free(d);
        return st;
    }
    d->path = xxsnap_strdup(path);
    if (!d->path || !xxsnap_meta_load(d->db, &d->meta)) {
        xxsnap_diff_close(d);
        return XXSNAP_OUT_OF_MEMORY;
    }
    p = xxsnap_meta_find(&d->meta, "providers");
    d->providers = p ? (uint32_t)strtoul(p, NULL, 10) & XXSNAP_PROVIDER_ALL : 0;
    *out = d;
    return XXSNAP_OK;
}

void xxsnap_diff_close(xxsnap_diff *diff)
{
    if (!diff) return;
    if (diff->db) xxsql_close(diff->db);
    xxsnap_meta_free(&diff->meta);
    if (diff->temporary && diff->path) xxsnap_platform_remove(diff->path);
    free(diff->path);
    free(diff);
}

const char *xxsnap_diff_path(const xxsnap_diff *diff)
{
    return diff ? diff->path : NULL;
}

const char *xxsnap_diff_meta(const xxsnap_diff *diff, const char *key)
{
    return diff && key ? xxsnap_meta_find(&diff->meta, key) : NULL;
}

uint32_t xxsnap_diff_providers(const xxsnap_diff *diff)
{
    return diff ? diff->providers : 0;
}

xxsnap_status xxsnap_diff_summary(const xxsnap_diff *diff, xxsnap_summary *out)
{
    xxsql_stmt *st = NULL;
    xxsql_result r;
    if (!diff || !out) return XXSNAP_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    if (xxsql_prepare(diff->db, "SELECT provider, change, top, total FROM summary", &st, NULL) != XXSQL_OK) return XXSNAP_DATABASE_ERROR;
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        int pi = xxsnap_provider_index((uint32_t)xxsql_column_int64(st, 0));
        int64_t k = xxsql_column_int64(st, 1);
        if (pi < 0 || k < 0 || k > 5) continue;
        out->top[pi][k] = (uint64_t)xxsql_column_int64(st, 2);
        out->total[pi][k] = (uint64_t)xxsql_column_int64(st, 3);
    }
    xxsql_finalize(st);
    return r == XXSQL_DONE ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

/* SQL handles structural filters; UTF-8 substring matching happens before
 * pagination in C. Parameters: ?1 parent, ?2 provider mask. */
static bool build_where(xxsnap_sb *sql, const xxsnap_diff_filter *f)
{
    static const char *const below[6] = {NULL, "below_added", "below_removed", "below_modified", "below_kind", "below_access"};
    uint32_t changes = f && f->changes ? f->changes : XXSNAP_CHANGE_MASK_ALL;
    bool flat = f && (f->flat || (f->path_contains && *f->path_contains));
    bool first = true;
    int k;
    xxsnap_sb_puts(sql, " WHERE (provider & ?2) != 0");
    if (!flat) xxsnap_sb_puts(sql, " AND parent = ?1");
    else {
        xxsnap_sb_puts(sql, " AND change != 0");
        if (!f->include_inherited) xxsnap_sb_puts(sql, " AND inherited = 0");
    }
    xxsnap_sb_puts(sql, " AND (");
    for (k = 1; k < 6; ++k) {
        if (!(changes & (1u << k))) continue;
        xxsnap_sb_printf(sql, "%schange = %d", first ? "" : " OR ", k);
        first = false;
        if (!flat) xxsnap_sb_printf(sql, " OR %s > 0", below[k]);
    }
    if (first) xxsnap_sb_puts(sql, "0");
    xxsnap_sb_puts(sql, ")");
    return !sql->failed;
}

static bool bind_filter(xxsql_stmt *st, int64_t parent, const xxsnap_diff_filter *f)
{
    uint32_t providers = f && f->providers ? f->providers : XXSNAP_PROVIDER_ALL;
    if (xxsql_bind_int64(st, 1, parent) != XXSQL_OK || xxsql_bind_int64(st, 2, providers) != XXSQL_OK) return false;
    return true;
}

xxsnap_status xxsnap_diff_count(const xxsnap_diff *diff, int64_t parent, const xxsnap_diff_filter *filter, uint64_t *count)
{
    xxsnap_sb sql;
    xxsql_stmt *st = NULL;
    bool search;
    xxsnap_utf8_pattern pattern = {0};
    xxsnap_status status = XXSNAP_DATABASE_ERROR;
    if (!diff || !count) return XXSNAP_INVALID_ARGUMENT;
    *count = 0;
    search = filter && filter->path_contains && *filter->path_contains;
    if (search && !xxsnap_utf8_pattern_init(&pattern, filter->path_contains, strlen(filter->path_contains))) return XXSNAP_OUT_OF_MEMORY;
    xxsnap_sb_init(&sql);
    xxsnap_sb_puts(&sql, search ? "SELECT path FROM change" : "SELECT COUNT(*) FROM change");
    if (!build_where(&sql, filter)) {
        xxsnap_utf8_pattern_free(&pattern);
        xxsnap_sb_free(&sql);
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsql_prepare(diff->db, sql.data, &st, NULL) == XXSQL_OK && bind_filter(st, parent, filter)) {
        if (!search) {
            if (xxsql_step(st) == XXSQL_ROW) {
                *count = (uint64_t)xxsql_column_int64(st, 0);
                status = XXSNAP_OK;
            }
        } else {
            xxsql_result r;
            while ((r = xxsql_step(st)) == XXSQL_ROW) {
                size_t size = 0;
                const char *path = xxsql_column_text(st, 0, &size);
                if (!path) { r = XXSQL_NOMEM; break; }
                if (xxsnap_utf8_contains(path, size, &pattern)) ++*count;
            }
            status = r == XXSQL_DONE ? XXSNAP_OK : r == XXSQL_NOMEM ? XXSNAP_OUT_OF_MEMORY : XXSNAP_DATABASE_ERROR;
            if (status != XXSNAP_OK) *count = 0;
        }
    }
    if (st) xxsql_finalize(st);
    xxsnap_sb_free(&sql);
    xxsnap_utf8_pattern_free(&pattern);
    return status;
}

/* Text columns are display strings, but a diff file can come from anywhere:
 * control characters (terminal escapes, newlines) and invalid UTF-8 are
 * escaped here. Strings xxsnapshot wrote are already clean, so this does not
 * change them. */
static char *col_text(xxsql_stmt *st, int col)
{
    size_t n = 0;
    const char *t;
    xxsnap_sb sb;
    if (xxsql_column_type(st, col) == XXSQL_NULL) return NULL;
    t = xxsql_column_text(st, col, &n);
    if (!t) return NULL;
    if (n > XXSNAP_MAX_TEXT_BYTES) n = XXSNAP_MAX_TEXT_BYTES;
    xxsnap_sb_init(&sb);
    if (!xxsnap_escape_name(&sb, t, n)) {
        xxsnap_sb_free(&sb);
        return NULL;
    }
    return xxsnap_sb_take(&sb);
}

void xxsnap_change_list_free(xxsnap_change_list *list)
{
    size_t i;
    if (!list) return;
    for (i = 0; i < list->count; ++i) {
        free(list->items[i].name);
        free(list->items[i].path);
        free(list->items[i].summary);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

xxsnap_status xxsnap_diff_children(const xxsnap_diff *diff, int64_t parent, const xxsnap_diff_filter *filter, size_t offset, size_t limit, xxsnap_change_list *out)
{
    xxsnap_sb sql;
    xxsql_stmt *st = NULL;
    xxsql_result r = XXSQL_ERROR;
    bool search, flat;
    xxsnap_utf8_pattern pattern = {0};
    size_t cap = 0;
    if (!diff || !out) return XXSNAP_INVALID_ARGUMENT;
    out->items = NULL;
    out->count = 0;
    flat = filter && (filter->flat || (filter->path_contains && *filter->path_contains));
    search = filter && filter->path_contains && *filter->path_contains;
    if (search && !xxsnap_utf8_pattern_init(&pattern, filter->path_contains, strlen(filter->path_contains))) return XXSNAP_OUT_OF_MEMORY;
    xxsnap_sb_init(&sql);
    xxsnap_sb_puts(&sql,
                   "SELECT id, parent, provider, change, kind, old_kind, inherited, name, path, summary, children, "
                   "subtree, below_added, below_removed, below_modified, below_kind, below_access FROM change");
    if (!build_where(&sql, filter)) {
        xxsnap_utf8_pattern_free(&pattern);
        xxsnap_sb_free(&sql);
        return XXSNAP_OUT_OF_MEMORY;
    }
    xxsnap_sb_puts(&sql, flat ? " ORDER BY provider, id" : " ORDER BY id");
    if (!search) xxsnap_sb_printf(&sql, " LIMIT %llu OFFSET %llu", (unsigned long long)(limit ? limit : (size_t)-1 >> 1), (unsigned long long)offset);
    if (sql.failed || xxsql_prepare(diff->db, sql.data, &st, NULL) != XXSQL_OK || !bind_filter(st, parent, filter)) {
        xxsnap_utf8_pattern_free(&pattern);
        if (st) xxsql_finalize(st);
        xxsnap_sb_free(&sql);
        return XXSNAP_DATABASE_ERROR;
    }
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        xxsnap_change *c;
        int k;
        if (search) {
            size_t size = 0;
            const char *path = xxsql_column_text(st, 8, &size);
            if (!path) { r = XXSQL_NOMEM; break; }
            if (!xxsnap_utf8_contains(path, size, &pattern)) continue;
            if (offset) { --offset; continue; }
        }
        if (out->count == cap) {
            size_t ncap = cap ? cap * 2 : 64;
            xxsnap_change *p = (xxsnap_change *)realloc(out->items, ncap * sizeof(xxsnap_change));
            if (!p) {
                r = XXSQL_NOMEM;
                break;
            }
            out->items = p;
            cap = ncap;
        }
        c = &out->items[out->count];
        memset(c, 0, sizeof(*c));
        c->id = xxsql_column_int64(st, 0);
        c->parent = xxsql_column_int64(st, 1);
        c->provider = (uint32_t)xxsql_column_int64(st, 2);
        c->change = (int)xxsql_column_int64(st, 3);
        c->kind = (int)xxsql_column_int64(st, 4);
        c->old_kind = (int)xxsql_column_int64(st, 5);
        c->inherited = xxsql_column_int64(st, 6) != 0;
        c->name = col_text(st, 7);
        c->path = col_text(st, 8);
        c->summary = col_text(st, 9);
        c->children = xxsql_column_int64(st, 10);
        c->subtree = xxsql_column_int64(st, 11);
        for (k = 1; k < 6; ++k) c->below[k] = xxsql_column_int64(st, 11 + k);
        if (!c->name) c->name = xxsnap_strdup("");
        if (!c->path) c->path = xxsnap_strdup("");
        out->count++;
        if (!c->name || !c->path) {
            r = XXSQL_NOMEM;
            break;
        }
        if (search && limit && out->count == limit) { r = XXSQL_DONE; break; }
    }
    xxsql_finalize(st);
    xxsnap_sb_free(&sql);
    xxsnap_utf8_pattern_free(&pattern);
    if (r != XXSQL_DONE) {
        xxsnap_change_list_free(out);
        return r == XXSQL_NOMEM ? XXSNAP_OUT_OF_MEMORY : XXSNAP_DATABASE_ERROR;
    }
    return XXSNAP_OK;
}

void xxsnap_field_change_list_free(xxsnap_field_change_list *list)
{
    size_t i;
    if (!list) return;
    for (i = 0; i < list->count; ++i) {
        free(list->items[i].field);
        free(list->items[i].before);
        free(list->items[i].after);
        free((void *)list->items[i].before_blob);
        free((void *)list->items[i].after_blob);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

static void *col_blob(xxsql_stmt *st, int col, size_t *size)
{
    const void *p;
    void *copy;
    *size = 0;
    if (xxsql_column_type(st, col) != XXSQL_BLOB) return NULL;
    p = xxsql_column_blob(st, col, size);
    if (!p || *size > XXSNAP_MAX_TEXT_BYTES) {
        *size = 0;
        return NULL;
    }
    copy = malloc(*size ? *size : 1);
    if (copy && *size) memcpy(copy, p, *size);
    return copy;
}

xxsnap_status xxsnap_diff_fields(const xxsnap_diff *diff, int64_t change, xxsnap_field_change_list *out)
{
    xxsql_stmt *st = NULL;
    xxsql_result r;
    size_t cap = 0;
    if (!diff || !out) return XXSNAP_INVALID_ARGUMENT;
    out->items = NULL;
    out->count = 0;
    if (xxsql_prepare(diff->db,
                      "SELECT field, before, after, before_blob, after_blob FROM change_field WHERE change=?1 "
                      "ORDER BY rowid LIMIT 1000",
                      &st, NULL) != XXSQL_OK ||
        xxsql_bind_int64(st, 1, change) != XXSQL_OK) {
        if (st) xxsql_finalize(st);
        return XXSNAP_DATABASE_ERROR;
    }
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        xxsnap_field_change *f;
        if (out->count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            xxsnap_field_change *p = (xxsnap_field_change *)realloc(out->items, ncap * sizeof(xxsnap_field_change));
            if (!p) {
                r = XXSQL_NOMEM;
                break;
            }
            out->items = p;
            cap = ncap;
        }
        f = &out->items[out->count++];
        memset(f, 0, sizeof(*f));
        f->field = col_text(st, 0);
        f->before = col_text(st, 1);
        f->after = col_text(st, 2);
        f->before_blob = col_blob(st, 3, &f->before_blob_size);
        f->after_blob = col_blob(st, 4, &f->after_blob_size);
        if (!f->field) {
            r = XXSQL_NOMEM;
            break;
        }
    }
    xxsql_finalize(st);
    if (r != XXSQL_DONE) {
        xxsnap_field_change_list_free(out);
        return XXSNAP_DATABASE_ERROR;
    }
    return XXSNAP_OK;
}
