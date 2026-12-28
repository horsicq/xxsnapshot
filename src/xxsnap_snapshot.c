/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Reading snapshot files: header, provider table and paged tree access. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

struct xxsnap_snapshot {
    xxsql_db *db;
    xxsnap_meta_table meta;
    uint32_t providers;
    uint64_t nodes[XXSNAP_PROVIDER_COUNT];
    char *status[XXSNAP_PROVIDER_COUNT], *warning[XXSNAP_PROVIDER_COUNT];
};

xxsnap_status xxsnap_open(const char *path, xxsnap_snapshot **out, char *error, size_t capacity)
{
    xxsnap_snapshot *s;
    xxsql_stmt *st = NULL;
    xxsnap_status status;
    if (!out) return XXSNAP_INVALID_ARGUMENT;
    *out = NULL;
    if (error && capacity) error[0] = 0;
    s = (xxsnap_snapshot *)calloc(1, sizeof(*s));
    if (!s) return XXSNAP_OUT_OF_MEMORY;
    status = xxsnap_db_open_verified(path, false, &s->db, error, capacity);
    if (status != XXSNAP_OK) {
        free(s);
        return status;
    }
    if (!xxsnap_meta_load(s->db, &s->meta) || xxsql_prepare(s->db, "SELECT id, nodes, status, warning FROM provider", &st, NULL) != XXSQL_OK) {
        xxsnap_close(s);
        return XXSNAP_DATABASE_ERROR;
    }
    for (;;) {
        xxsql_result r = xxsql_step(st);
        int pi;
        if (r == XXSQL_DONE) break;
        if (r != XXSQL_ROW) {
            xxsql_finalize(st);
            xxsnap_close(s);
            xxsnap_set_error(error, capacity, "%s: cannot read the provider table", path);
            return XXSNAP_DATABASE_ERROR;
        }
        pi = xxsnap_provider_index((uint32_t)xxsql_column_int64(st, 0));
        size_t n = 0;
        const char *t;
        if (pi < 0) continue;
        s->providers |= xxsnap_provider_at((size_t)pi);
        {
            int64_t nodes = xxsql_column_int64(st, 1);
            s->nodes[pi] = nodes > 0 ? (uint64_t)nodes : 0;
        }
        t = xxsql_column_text(st, 2, &n);
        free(s->status[pi]);
        s->status[pi] = t ? xxsnap_strndup(t, n > 256 ? 256 : n) : NULL;
        t = xxsql_column_text(st, 3, &n);
        free(s->warning[pi]);
        s->warning[pi] = t ? xxsnap_strndup(t, n > 65536 ? 65536 : n) : NULL;
    }
    xxsql_finalize(st);
    *out = s;
    return XXSNAP_OK;
}

void xxsnap_close(xxsnap_snapshot *s)
{
    size_t i;
    if (!s) return;
    if (s->db) xxsql_close(s->db);
    xxsnap_meta_free(&s->meta);
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        free(s->status[i]);
        free(s->warning[i]);
    }
    free(s);
}

const char *xxsnap_meta(const xxsnap_snapshot *s, const char *key)
{
    return s && key ? xxsnap_meta_find(&s->meta, key) : NULL;
}

uint32_t xxsnap_providers(const xxsnap_snapshot *s)
{
    return s ? s->providers : 0;
}

uint64_t xxsnap_node_count(const xxsnap_snapshot *s, uint32_t provider)
{
    int pi = xxsnap_provider_index(provider);
    return s && pi >= 0 ? s->nodes[pi] : 0;
}

const char *xxsnap_provider_status(const xxsnap_snapshot *s, uint32_t provider)
{
    int pi = xxsnap_provider_index(provider);
    return s && pi >= 0 ? s->status[pi] : NULL;
}

const char *xxsnap_provider_warning(const xxsnap_snapshot *s, uint32_t provider)
{
    int pi = xxsnap_provider_index(provider);
    return s && pi >= 0 ? s->warning[pi] : NULL;
}

void xxsnap_node_list_free(xxsnap_node_list *list)
{
    size_t i;
    if (!list) return;
    for (i = 0; i < list->count; ++i) {
        free(list->items[i].name);
        free(list->items[i].error);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

xxsnap_status xxsnap_children(const xxsnap_snapshot *s, uint32_t provider, int64_t parent, size_t offset, size_t limit, xxsnap_node_list *out)
{
    const xxsnap_provider_desc *d = xxsnap_provider_desc_get(provider);
    xxsnap_sb sql, label;
    xxsql_stmt *st = NULL;
    xxsnap_arena arena;
    xxsql_result r = XXSQL_ERROR;
    size_t cap = 0;
    char files_separator;
    if (!s || !d || !out) return XXSNAP_INVALID_ARGUMENT;
    files_separator = xxsnap_files_separator(xxsnap_meta(s, "os"));
    out->items = NULL;
    out->count = 0;
    memset(&arena, 0, sizeof(arena));
    xxsnap_sb_init(&sql);
    xxsnap_sb_init(&label);
    xxsnap_row_select_sql(&sql, d, "WHERE n.provider=?1 AND n.parent=?2 ORDER BY n.sort_key, n.name LIMIT ?3 OFFSET ?4");
    if (sql.failed || xxsql_prepare(s->db, sql.data, &st, NULL) != XXSQL_OK || xxsql_bind_int64(st, 1, provider) != XXSQL_OK ||
        xxsql_bind_int64(st, 2, parent) != XXSQL_OK || xxsql_bind_int64(st, 3, (limit && limit < (size_t)INT64_MAX) ? (int64_t)limit : INT64_MAX) != XXSQL_OK ||
        xxsql_bind_int64(st, 4, (int64_t)offset) != XXSQL_OK) {
        if (st) xxsql_finalize(st);
        xxsnap_sb_free(&sql);
        return XXSNAP_DATABASE_ERROR;
    }
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        xxsnap_row row;
        xxsnap_node_info *n;
        if (out->count == cap) {
            size_t ncap = cap ? cap * 2 : 64;
            xxsnap_node_info *p = (xxsnap_node_info *)realloc(out->items, ncap * sizeof(*p));
            if (!p) {
                r = XXSQL_NOMEM;
                break;
            }
            out->items = p;
            cap = ncap;
        }
        if (!xxsnap_row_read(st, d, &arena, &row)) {
            r = XXSQL_NOMEM;
            break;
        }
        n = &out->items[out->count];
        memset(n, 0, sizeof(*n));
        n->id = row.id;
        n->parent = row.parent;
        n->provider = provider;
        n->kind = row.kind;
        n->state = row.state;
        n->children = row.children;
        n->descendants = row.descendants;
        xxsnap_sb_clear(&label);
        xxsnap_row_label(d, &row, files_separator, &label);
        n->name = xxsnap_strdup(xxsnap_sb_cstr(&label));
        n->error = row.error ? xxsnap_strdup(row.error) : NULL;
        out->count++;
        /* Everything needed was copied: drop the row data now, so a page
         * never holds more than one row of file data at a time. */
        xxsnap_arena_free(&arena);
        if (!n->name) {
            r = XXSQL_NOMEM;
            break;
        }
    }
    xxsql_finalize(st);
    xxsnap_arena_free(&arena);
    xxsnap_sb_free(&sql);
    xxsnap_sb_free(&label);
    if (r != XXSQL_DONE) {
        xxsnap_node_list_free(out);
        return r == XXSQL_NOMEM ? XXSNAP_OUT_OF_MEMORY : XXSNAP_DATABASE_ERROR;
    }
    return XXSNAP_OK;
}

static bool node_row(const xxsnap_snapshot *s, int64_t node, xxsnap_arena *arena, xxsnap_row *row, const xxsnap_provider_desc **desc)
{
    xxsql_stmt *st = NULL;
    xxsnap_sb sql;
    uint32_t provider = 0;
    bool ok = false;
    if (xxsql_prepare(s->db, "SELECT provider FROM node WHERE id=?1", &st, NULL) != XXSQL_OK) return false;
    if (xxsql_bind_int64(st, 1, node) == XXSQL_OK && xxsql_step(st) == XXSQL_ROW) provider = (uint32_t)xxsql_column_int64(st, 0);
    xxsql_finalize(st);
    *desc = xxsnap_provider_desc_get(provider);
    if (!*desc) return false;
    xxsnap_sb_init(&sql);
    xxsnap_row_select_sql(&sql, *desc, "WHERE n.id=?1");
    if (!sql.failed && xxsql_prepare(s->db, sql.data, &st, NULL) == XXSQL_OK) {
        if (xxsql_bind_int64(st, 1, node) == XXSQL_OK && xxsql_step(st) == XXSQL_ROW) ok = xxsnap_row_read(st, *desc, arena, row);
        xxsql_finalize(st);
    }
    xxsnap_sb_free(&sql);
    return ok;
}

void xxsnap_field_list_free(xxsnap_field_list *list)
{
    size_t i;
    if (!list) return;
    for (i = 0; i < list->count; ++i) {
        free(list->items[i].name);
        free(list->items[i].value);
        free((void *)list->items[i].blob);
    }
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

xxsnap_status xxsnap_node_fields(const xxsnap_snapshot *s, int64_t node, xxsnap_field_list *out)
{
    const xxsnap_provider_desc *d = NULL;
    xxsnap_arena arena;
    xxsnap_row row;
    xxsnap_sb v;
    size_t i;
    if (!s || !out) return XXSNAP_INVALID_ARGUMENT;
    out->items = NULL;
    out->count = 0;
    memset(&arena, 0, sizeof(arena));
    if (!node_row(s, node, &arena, &row, &d)) {
        xxsnap_arena_free(&arena);
        return XXSNAP_NOT_FOUND;
    }
    out->items = (xxsnap_field *)calloc(d->field_count + 3, sizeof(xxsnap_field));
    if (!out->items) {
        xxsnap_arena_free(&arena);
        return XXSNAP_OUT_OF_MEMORY;
    }
    xxsnap_sb_init(&v);
    out->items[out->count].name = xxsnap_strdup("kind");
    out->items[out->count++].value = xxsnap_strdup(xxsnap_kind_name(row.kind));
    out->items[out->count].name = xxsnap_strdup("state");
    out->items[out->count++].value = xxsnap_strdup(row.state == XXSNAP_STATE_OK ? "ok" : row.error ? row.error : (row.state == XXSNAP_STATE_DENIED ? "denied" : "error"));
    for (i = 0; i < d->field_count; ++i) {
        xxsnap_field *f;
        if (row.values[i].type == XXSQL_NULL) continue;
        f = &out->items[out->count++];
        f->name = xxsnap_strdup(d->fields[i].name);
        xxsnap_sb_clear(&v);
        f->value = xxsnap_format_field(d, &row, i, &v) ? xxsnap_strdup(xxsnap_sb_cstr(&v)) : NULL;
        if (row.values[i].type == XXSQL_BLOB) {
            void *b = malloc(row.values[i].size ? row.values[i].size : 1);
            if (b && row.values[i].size) memcpy(b, row.values[i].p, row.values[i].size);
            f->blob = b;
            f->blob_size = b ? row.values[i].size : 0;
        }
    }
    xxsnap_sb_free(&v);
    xxsnap_arena_free(&arena);
    return XXSNAP_OK;
}

char *xxsnap_node_path(const xxsnap_snapshot *s, int64_t node)
{
    size_t total = 0;
    const xxsnap_provider_desc *d = NULL;
    char *labels[XXSNAP_MAX_DEPTH];
    size_t depth = 0, i;
    xxsnap_sb path, label;
    int64_t id = node;
    char files_separator;
    if (!s) return NULL;
    files_separator = xxsnap_files_separator(xxsnap_meta(s, "os"));
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&label);
    while (id > 0 && depth < XXSNAP_MAX_DEPTH && total < (1u << 20)) { /* paths are capped at 1 MiB */
        xxsnap_arena arena;
        xxsnap_row row;
        memset(&arena, 0, sizeof(arena));
        if (!node_row(s, id, &arena, &row, &d)) {
            xxsnap_arena_free(&arena);
            break;
        }
        xxsnap_sb_clear(&label);
        xxsnap_row_label(d, &row, files_separator, &label);
        labels[depth++] = xxsnap_strdup(xxsnap_sb_cstr(&label));
        total += label.size + 1;
        id = row.parent;
        xxsnap_arena_free(&arena);
    }
    char sep = !d ? '\\' : d->id == XXSNAP_PROVIDER_FILES ? files_separator : d->sep;
    for (i = depth; i > 0; --i) {
        xxsnap_sb next;
        xxsnap_sb_init(&next);
        xxsnap_join_path(&next, xxsnap_sb_cstr(&path), sep, labels[i - 1] ? labels[i - 1] : "");
        xxsnap_sb_free(&path);
        path = next;
        free(labels[i - 1]);
    }
    xxsnap_sb_free(&label);
    return xxsnap_sb_take(&path);
}

char xxsnap_path_separator(const xxsnap_snapshot *s, uint32_t provider)
{
    const xxsnap_provider_desc *d = xxsnap_provider_desc_get(provider);
    if (!s || !d) return '\\';
    return d->id == XXSNAP_PROVIDER_FILES ? xxsnap_files_separator(xxsnap_meta(s, "os")) : d->sep;
}

char *xxsnap_child_path(const char *parent_path, char separator, const char *name)
{
    xxsnap_sb out;
    xxsnap_sb_init(&out);
    if (!xxsnap_join_path(&out, parent_path, separator, name ? name : "")) {
        xxsnap_sb_free(&out);
        return NULL;
    }
    return xxsnap_sb_take(&out);
}
