/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Schema, verified opening, row reading and value formatting. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------- schema */

static bool append_detail_table(xxsnap_sb *out, const xxsnap_provider_desc *d)
{
    size_t i;
    if (!xxsnap_sb_printf(out, "CREATE TABLE \"%s\"(id INTEGER PRIMARY KEY", d->table)) return false;
    for (i = 0; i < d->field_count; ++i) {
        const char *type = d->fields[i].type == XXSNAP_FT_INT ? "INTEGER" : d->fields[i].type == XXSNAP_FT_TEXT ? "TEXT" : "BLOB";
        if (!xxsnap_sb_printf(out, ", \"%s\" %s", d->fields[i].name, type)) return false;
    }
    return xxsnap_sb_puts(out, ");\n");
}

bool xxsnap_schema_sql(xxsnap_sb *out, bool with_indexes)
{
    size_t i;
    xxsnap_sb_puts(out,
                   "CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL, value TEXT) WITHOUT ROWID;\n"
                   "CREATE TABLE provider(id INTEGER PRIMARY KEY, name TEXT NOT NULL, roots TEXT, "
                   "nodes INTEGER NOT NULL DEFAULT 0, started INTEGER, finished INTEGER, status TEXT, warning TEXT);\n"
                   "CREATE TABLE node(id INTEGER PRIMARY KEY, provider INTEGER NOT NULL, parent INTEGER NOT NULL, "
                   "sort_key BLOB NOT NULL, name BLOB NOT NULL, kind INTEGER NOT NULL, state INTEGER NOT NULL, "
                   "error TEXT, children INTEGER NOT NULL DEFAULT 0, descendants INTEGER NOT NULL DEFAULT 0, digest INTEGER);\n");
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i)
        if (!append_detail_table(out, xxsnap_provider_desc_at(i))) return false;
    if (with_indexes) xxsnap_sb_puts(out, "CREATE INDEX node_children ON node(provider, parent, sort_key);\n");
    return !out->failed;
}

bool xxsnap_diff_schema_sql(xxsnap_sb *out, bool with_indexes)
{
    xxsnap_sb_puts(out,
                   "CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL, value TEXT) WITHOUT ROWID;\n"
                   "CREATE TABLE change(id INTEGER PRIMARY KEY, provider INTEGER NOT NULL, parent INTEGER NOT NULL, "
                   "change INTEGER NOT NULL, inherited INTEGER NOT NULL, kind INTEGER NOT NULL, old_kind INTEGER NOT NULL, "
                   "name TEXT NOT NULL, path TEXT NOT NULL, a_node INTEGER, b_node INTEGER, summary TEXT, "
                   "children INTEGER NOT NULL DEFAULT 0, subtree INTEGER NOT NULL DEFAULT 0, "
                   "below_added INTEGER NOT NULL DEFAULT 0, below_removed INTEGER NOT NULL DEFAULT 0, "
                   "below_modified INTEGER NOT NULL DEFAULT 0, below_kind INTEGER NOT NULL DEFAULT 0, "
                   "below_access INTEGER NOT NULL DEFAULT 0);\n"
                   "CREATE TABLE change_field(change INTEGER NOT NULL, field TEXT NOT NULL, before TEXT, after TEXT, "
                   "before_blob BLOB, after_blob BLOB);\n"
                   "CREATE TABLE summary(provider INTEGER NOT NULL, change INTEGER NOT NULL, top INTEGER NOT NULL, "
                   "total INTEGER NOT NULL, PRIMARY KEY(provider, change)) WITHOUT ROWID;\n");
    if (with_indexes)
        xxsnap_sb_puts(out,
                       "CREATE INDEX change_children ON change(parent, provider);\n"
                       "CREATE INDEX change_path ON change(provider, path);\n"
                       "CREATE INDEX change_field_change ON change_field(change);\n");
    return !out->failed;
}

bool xxsnap_db_exec(xxsql_db *db, const char *sql, char *error, size_t capacity)
{
    if (xxsql_exec(db, sql) == XXSQL_OK) return true;
    xxsnap_set_error(error, capacity, "database: %s", xxsql_error(db));
    return false;
}

bool xxsnap_db_set_meta(xxsql_db *db, const char *key, const char *value)
{
    xxsql_stmt *st = NULL;
    bool ok;
    if (xxsql_prepare(db, "INSERT OR REPLACE INTO meta(key, value) VALUES(?1, ?2)", &st, NULL) != XXSQL_OK) return false;
    ok = xxsql_bind_text(st, 1, key, strlen(key)) == XXSQL_OK && (value ? xxsql_bind_text(st, 2, value, strlen(value)) : xxsql_bind_null(st, 2)) == XXSQL_OK &&
         xxsql_step(st) == XXSQL_DONE;
    xxsql_finalize(st);
    return ok;
}

/* -------------------------------------------------------- meta tables */

void xxsnap_meta_free(xxsnap_meta_table *meta)
{
    size_t i;
    for (i = 0; i < meta->count; ++i) {
        free(meta->keys[i]);
        free(meta->values[i]);
    }
    free(meta->keys);
    free(meta->values);
    memset(meta, 0, sizeof(*meta));
}

bool xxsnap_meta_load(xxsql_db *db, xxsnap_meta_table *meta)
{
    xxsql_stmt *st = NULL;
    size_t cap = 0;
    xxsql_result r;
    memset(meta, 0, sizeof(*meta));
    if (xxsql_prepare(db, "SELECT key, value FROM meta ORDER BY key", &st, NULL) != XXSQL_OK) return false;
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        size_t klen = 0, vlen = 0;
        const char *k = xxsql_column_text(st, 0, &klen), *v = xxsql_column_text(st, 1, &vlen);
        if (!k || klen > 256 || vlen > XXSNAP_MAX_TEXT_BYTES || meta->count >= 4096) continue;
        if (meta->count == cap) {
            size_t ncap = cap ? cap * 2 : 32;
            char **nk = (char **)realloc(meta->keys, ncap * sizeof(char *));
            char **nv;
            if (!nk) {
                r = XXSQL_NOMEM;
                break;
            }
            meta->keys = nk;
            nv = (char **)realloc(meta->values, ncap * sizeof(char *));
            if (!nv) {
                r = XXSQL_NOMEM;
                break;
            }
            meta->values = nv;
            cap = ncap;
        }
        meta->keys[meta->count] = xxsnap_strndup(k, klen);
        meta->values[meta->count] = v ? xxsnap_strndup(v, vlen) : xxsnap_strdup("");
        if (!meta->keys[meta->count] || !meta->values[meta->count]) {
            free(meta->keys[meta->count]);
            free(meta->values[meta->count]);
            r = XXSQL_NOMEM;
            break;
        }
        meta->count++;
    }
    xxsql_finalize(st);
    if (r != XXSQL_DONE) {
        xxsnap_meta_free(meta);
        return false;
    }
    return true;
}

const char *xxsnap_meta_find(const xxsnap_meta_table *meta, const char *key)
{
    size_t i;
    for (i = 0; i < meta->count; ++i)
        if (!strcmp(meta->keys[i], key)) return meta->values[i];
    return NULL;
}

/* ------------------------------------------------------ verified open */

typedef struct schema_rows {
    char **rows; /* "type|name|tbl_name|sql" */
    size_t count, capacity;
} schema_rows;

static void schema_rows_free(schema_rows *s)
{
    size_t i;
    for (i = 0; i < s->count; ++i) free(s->rows[i]);
    free(s->rows);
    memset(s, 0, sizeof(*s));
}

/* Reads sqlite_schema. Files never carry planner statistics (they would
 * steer every query of an untrusted file): any sqlite_stat table is bad. */
static bool read_schema(xxsql_db *db, schema_rows *out, bool *bad)
{
    xxsql_stmt *st = NULL;
    xxsql_result r;
    *bad = false;
    memset(out, 0, sizeof(*out));
    if (xxsql_prepare(db, "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name", &st, NULL) != XXSQL_OK) return false;
    while ((r = xxsql_step(st)) == XXSQL_ROW) {
        xxsnap_sb sb;
        size_t i, n[4];
        const char *c[4];
        for (i = 0; i < 4; ++i) {
            n[i] = 0;
            c[i] = xxsql_column_text(st, (int)i, &n[i]);
            if (!c[i]) {
                c[i] = "";
                n[i] = 0;
            }
        }
        if (n[1] >= 11 && !strncmp(c[1], "sqlite_stat", 11)) {
            *bad = true;
            break;
        }
        if (out->count >= 256 || n[0] > 64 || n[1] > 256 || n[2] > 256 || n[3] > 65536) {
            *bad = true;
            break;
        }
        xxsnap_sb_init(&sb);
        for (i = 0; i < 4; ++i) {
            xxsnap_sb_append(&sb, c[i], n[i]);
            xxsnap_sb_putc(&sb, '|');
        }
        if (out->count == out->capacity) {
            size_t ncap = out->capacity ? out->capacity * 2 : 32;
            char **p = (char **)realloc(out->rows, ncap * sizeof(char *));
            if (!p) {
                xxsnap_sb_free(&sb);
                r = XXSQL_NOMEM;
                break;
            }
            out->rows = p;
            out->capacity = ncap;
        }
        out->rows[out->count] = xxsnap_sb_take(&sb);
        if (!out->rows[out->count]) {
            r = XXSQL_NOMEM;
            break;
        }
        out->count++;
    }
    xxsql_finalize(st);
    if (r == XXSQL_DONE || (r == XXSQL_ROW && *bad)) return true;
    schema_rows_free(out);
    return false;
}

static bool reference_schema(bool diff, schema_rows *out)
{
    xxsql_db *mem = NULL;
    xxsnap_sb sql;
    bool bad = false, ok;
    xxsnap_sb_init(&sql);
    if (!(diff ? xxsnap_diff_schema_sql(&sql, true) : xxsnap_schema_sql(&sql, true))) {
        xxsnap_sb_free(&sql);
        return false;
    }
    if (xxsql_open(":memory:", 0, &mem) != XXSQL_OK) {
        xxsnap_sb_free(&sql);
        return false;
    }
    ok = xxsql_exec(mem, sql.data) == XXSQL_OK && read_schema(mem, out, &bad) && !bad;
    if (!ok) schema_rows_free(out);
    xxsql_close(mem);
    xxsnap_sb_free(&sql);
    return ok;
}

/* One-row integer query; false when it fails or returns no row. */
static bool query_int(xxsql_db *db, const char *sql, int64_t *value)
{
    xxsql_stmt *st = NULL;
    bool ok = false;
    if (xxsql_prepare(db, sql, &st, NULL) != XXSQL_OK) return false;
    if (xxsql_step(st) == XXSQL_ROW) {
        *value = xxsql_column_int64(st, 0);
        ok = true;
    }
    xxsql_finalize(st);
    return ok;
}

static bool quick_check_ok(xxsql_db *db)
{
    xxsql_stmt *st = NULL;
    bool ok = false;
    if (xxsql_prepare(db, "PRAGMA quick_check(1)", &st, NULL) != XXSQL_OK) return false;
    if (xxsql_step(st) == XXSQL_ROW) {
        size_t n = 0;
        const char *t = xxsql_column_text(st, 0, &n);
        ok = t && n == 2 && !memcmp(t, "ok", 2);
    }
    xxsql_finalize(st);
    return ok;
}

xxsnap_status xxsnap_db_open_verified(const char *path, bool diff, xxsql_db **out, char *error, size_t capacity)
{
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    schema_rows file_rows, ref_rows;
    xxsnap_meta_table meta;
    bool bad = false, same;
    size_t i;
    const char *want = diff ? "xxsnapdiff" : "xxsnapshot", *schema, *version;
    char version_text[16];
    *out = NULL;
    if (!path || !*path) return XXSNAP_INVALID_ARGUMENT;
    if (!xxsnap_platform_exists(path)) {
        xxsnap_set_error(error, capacity, "%s: file not found", path);
        return XXSNAP_NOT_FOUND;
    }
    if (xxsql_open(path, XXSQL_OPEN_READONLY, &db) != XXSQL_OK) {
        xxsnap_set_error(error, capacity, "%s: cannot open as a database", path);
        return XXSNAP_BAD_FORMAT;
    }
    /* Never run code stored in the file, and check cells while reading. The
     * schema is compared first: nothing in the file (CHECK expressions,
     * index expressions) is evaluated before it is known to be ours. */
    if (xxsql_exec(db, "PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;") != XXSQL_OK) goto bad_db;
    if (!read_schema(db, &file_rows, &bad)) goto bad_db;
    if (!reference_schema(diff, &ref_rows)) {
        schema_rows_free(&file_rows);
        xxsql_close(db);
        xxsnap_set_error(error, capacity, "cannot build the reference schema");
        return XXSNAP_OUT_OF_MEMORY;
    }
    same = !bad && file_rows.count == ref_rows.count;
    for (i = 0; same && i < file_rows.count; ++i)
        if (strcmp(file_rows.rows[i], ref_rows.rows[i])) same = false;
    schema_rows_free(&file_rows);
    schema_rows_free(&ref_rows);
    if (!same) {
        xxsql_close(db);
        xxsnap_set_error(error, capacity, "%s: not an %s file of this version (unexpected schema)", path, want);
        return XXSNAP_BAD_FORMAT;
    }
    if (!quick_check_ok(db)) {
        xxsql_close(db);
        xxsnap_set_error(error, capacity, "%s: the database is damaged (integrity check failed)", path);
        return XXSNAP_BAD_FORMAT;
    }
    {
        /* Storage classes: the merge walk relies on BLOB keys sorted by
         * memcmp and on integer structure columns. */
        int64_t bad_rows = -1;
        char sql[1536];
        if (diff)
            /* The writer inserts a parent before its children (roots have parent 0), so parent < id
             * also rules out cycles for callers that walk the tree. */
            snprintf(sql, sizeof(sql),
                     "SELECT (SELECT count(*) FROM change WHERE typeof(parent)<>'integer' OR typeof(provider)<>'integer' "
                     "OR typeof(change)<>'integer' OR typeof(kind)<>'integer' OR typeof(old_kind)<>'integer' "
                     "OR typeof(inherited)<>'integer' OR typeof(path)<>'text' OR typeof(name)<>'text' "
                     "OR typeof(children)<>'integer' OR typeof(subtree)<>'integer' OR typeof(below_added)<>'integer' "
                     "OR typeof(below_removed)<>'integer' OR typeof(below_modified)<>'integer' "
                     "OR typeof(below_kind)<>'integer' OR typeof(below_access)<>'integer' "
                     "OR typeof(summary) NOT IN ('text','null') OR length(path) > %u OR length(name) > %u "
                     "OR parent < 0 OR parent >= id OR provider NOT IN (1,2,4,8,16,32) OR change NOT BETWEEN 0 AND 5 "
                     "OR children < 0 OR subtree < 0 OR below_added < 0 OR below_removed < 0 OR below_modified < 0 "
                     "OR below_kind < 0 OR below_access < 0) + "
                     "(SELECT count(*) FROM change_field WHERE typeof(change)<>'integer' OR typeof(field)<>'text' "
                     "OR typeof(before) NOT IN ('text','null') OR typeof(after) NOT IN ('text','null') "
                     "OR typeof(before_blob) NOT IN ('blob','null') OR typeof(after_blob) NOT IN ('blob','null') "
                     "OR length(field) > %u)",
                     (unsigned)XXSNAP_MAX_TEXT_BYTES, (unsigned)XXSNAP_MAX_TEXT_BYTES, (unsigned)XXSNAP_MAX_NAME_BYTES);
        else
            snprintf(sql, sizeof(sql),
                     "SELECT count(*) FROM node WHERE typeof(sort_key)<>'blob' OR typeof(name)<>'blob' "
                     "OR typeof(parent)<>'integer' OR typeof(provider)<>'integer' OR typeof(kind)<>'integer' "
                     "OR typeof(state)<>'integer' OR typeof(children)<>'integer' OR typeof(descendants)<>'integer' "
                     "OR length(sort_key) > %u OR length(name) > %u OR parent >= id "
                     "OR parent < 0 OR provider NOT IN (1,2,4,8,16,32) OR state NOT IN (0,1,2) "
                     "OR children < 0 OR descendants < 0",
                     (unsigned)XXSNAP_MAX_NAME_BYTES, (unsigned)XXSNAP_MAX_NAME_BYTES);
        if (!query_int(db, sql, &bad_rows) || bad_rows != 0) {
            xxsql_close(db);
            xxsnap_set_error(error, capacity, "%s: malformed rows (%lld)", path, (long long)bad_rows);
            return XXSNAP_BAD_FORMAT;
        }
    }
    if (!xxsnap_meta_load(db, &meta)) {
        xxsql_close(db);
        xxsnap_set_error(error, capacity, "%s: cannot read the header", path);
        return XXSNAP_BAD_FORMAT;
    }
    schema = xxsnap_meta_find(&meta, "schema");
    version = xxsnap_meta_find(&meta, "schema_version");
    snprintf(version_text, sizeof(version_text), "%d", diff ? XXSNAP_DIFF_SCHEMA_VERSION : XXSNAP_SCHEMA_VERSION);
    if (!schema || strcmp(schema, want) || !version || strcmp(version, version_text)) {
        xxsnap_meta_free(&meta);
        xxsql_close(db);
        xxsnap_set_error(error, capacity, "%s: not an %s file of version %s", path, want, version_text);
        return XXSNAP_BAD_FORMAT;
    }
    xxsnap_meta_free(&meta);
    *out = db;
    return XXSNAP_OK;
bad_db:
    if (st) xxsql_finalize(st);
    xxsnap_set_error(error, capacity, "%s: not a readable database (%s)", path, xxsql_error(db));
    xxsql_close(db);
    return XXSNAP_BAD_FORMAT;
}

/* ------------------------------------------------------------ row I/O */

bool xxsnap_row_select_sql(xxsnap_sb *out, const xxsnap_provider_desc *desc, const char *where_order)
{
    size_t i;
    xxsnap_sb_puts(out, "SELECT n.id, n.parent, n.sort_key, n.name, n.kind, n.state, n.error, n.children, n.descendants, n.digest");
    for (i = 0; i < desc->field_count; ++i) xxsnap_sb_printf(out, ", d.\"%s\"", desc->fields[i].name);
    xxsnap_sb_printf(out, " FROM node n LEFT JOIN \"%s\" d ON d.id = n.id ", desc->table);
    xxsnap_sb_puts(out, where_order ? where_order : "");
    return !out->failed;
}

static const void *column_bytes(xxsql_stmt *st, int col, size_t *size)
{
    const void *p;
    *size = 0;
    p = xxsql_column_blob(st, col, size);
    if (!p) *size = 0;
    return p;
}

bool xxsnap_row_read(xxsql_stmt *stmt, const xxsnap_provider_desc *desc, xxsnap_arena *arena, xxsnap_row *row)
{
    size_t i, n;
    const void *p;
    memset(row, 0, sizeof(*row));
    row->id = xxsql_column_int64(stmt, 0);
    row->parent = xxsql_column_int64(stmt, 1);
    /* Oversized values are refused, never shortened: two different values
     * must not become equal. */
    p = column_bytes(stmt, 2, &n);
    if (n > XXSNAP_MAX_NAME_BYTES) return false;
    row->key = (const uint8_t *)xxsnap_arena_dup(arena, p, n);
    row->key_size = n;
    p = column_bytes(stmt, 3, &n);
    if (n > XXSNAP_MAX_NAME_BYTES) return false;
    row->name = (const uint8_t *)xxsnap_arena_dup(arena, p, n);
    row->name_size = n;
    row->kind = (int)xxsql_column_int64(stmt, 4);
    row->state = (int)xxsql_column_int64(stmt, 5);
    if (xxsql_column_type(stmt, 6) != XXSQL_NULL) {
        const char *t = xxsql_column_text(stmt, 6, &n);
        if (n > 4096) n = 4096;
        row->error = t ? (const char *)xxsnap_arena_dup(arena, t, n) : NULL;
    }
    row->children = xxsql_column_int64(stmt, 7);
    row->descendants = xxsql_column_int64(stmt, 8);
    row->has_digest = xxsql_column_type(stmt, 9) == XXSQL_INTEGER;
    row->digest = row->has_digest ? (uint64_t)xxsql_column_int64(stmt, 9) : 0;
    if (!row->key || !row->name) return false;
    row->values = (xxsnap_value *)xxsnap_arena_alloc(arena, sizeof(xxsnap_value) * (desc->field_count ? desc->field_count : 1));
    if (!row->values) return false;
    for (i = 0; i < desc->field_count; ++i) {
        int col = (int)(10 + i);
        xxsnap_value *v = &row->values[i];
        int type = xxsql_column_type(stmt, col);
        xxsnap_v_null(v);
        if (type == XXSQL_INTEGER) xxsnap_v_int(v, xxsql_column_int64(stmt, col));
        else if (type == XXSQL_FLOAT) {
            /* Never written by xxsnapshot; accepted only when it converts exactly. */
            double d = xxsql_column_double(stmt, col);
            if (d >= -9.2e18 && d <= 9.2e18) xxsnap_v_int(v, (int64_t)d);
        } else if (type == XXSQL_TEXT || type == XXSQL_BLOB) {
            if (type == XXSQL_TEXT) p = xxsql_column_text(stmt, col, &n);
            else p = column_bytes(stmt, col, &n);
            if (n > XXSNAP_MAX_TEXT_BYTES) return false;
            v->type = type;
            v->p = xxsnap_arena_dup(arena, p, n);
            v->size = n;
            if (!v->p) return false;
        }
    }
    return true;
}

bool xxsnap_value_equal(const xxsnap_value *a, const xxsnap_value *b)
{
    if (a->type != b->type) return false;
    if (a->type == XXSQL_NULL) return true;
    if (a->type == XXSQL_INTEGER) return a->i == b->i;
    return a->size == b->size && (!a->size || !memcmp(a->p, b->p, a->size));
}

/* -------------------------------------------------------- formatting */

static const char *reg_type_name(int64_t t)
{
    switch (t) {
        case 0: return "REG_NONE";
        case 1: return "REG_SZ";
        case 2: return "REG_EXPAND_SZ";
        case 3: return "REG_BINARY";
        case 4: return "REG_DWORD";
        case 5: return "REG_DWORD_BIG_ENDIAN";
        case 6: return "REG_LINK";
        case 7: return "REG_MULTI_SZ";
        case 8: return "REG_RESOURCE_LIST";
        case 9: return "REG_FULL_RESOURCE_DESCRIPTOR";
        case 10: return "REG_RESOURCE_REQUIREMENTS_LIST";
        case 11: return "REG_QWORD";
        default: return NULL;
    }
}

static const char *reparse_name(uint32_t tag)
{
    if ((tag & 0xFFFF0FFFu) == 0x9000001Au) return "cloud";
    switch (tag) {
        case 0xA0000003u: return "mount point";
        case 0xA000000Cu: return "symlink";
        case 0x80000013u: return "dedup";
        case 0x80000017u: return "wof";
        case 0x80000018u: return "wci";
        case 0x8000001Bu: return "app exec link";
        case 0xA000001Du: return "lx symlink";
        case 0x80000021u: return "onedrive";
        case 0x80000023u: return "af_unix";
        case 0x80000024u: return "lx fifo";
        case 0x80000025u: return "lx chr";
        case 0x80000026u: return "lx blk";
        case 0x9000001Cu: return "projfs";
        default: return NULL;
    }
}

static bool format_winattr(xxsnap_sb *out, uint32_t a)
{
    static const struct {
        uint32_t bit;
        char c;
    } bits[] = {
        {0x1, 'R'},    {0x2, 'H'},    {0x4, 'S'},    {0x10, 'D'},   {0x20, 'A'},    {0x100, 'T'},   {0x200, 'P'},    {0x400, 'L'},    {0x800, 'C'},
        {0x1000, 'O'}, {0x2000, 'I'}, {0x4000, 'E'}, {0x8000, 'V'}, {0x20000, 'X'}, {0x80000, 'p'}, {0x100000, 'u'}, {0x400000, 'M'}, {0x40000, 'K'},
    };
    size_t i;
    bool any = false;
    if (!xxsnap_sb_printf(out, "0x%08X (", (unsigned)a)) return false;
    for (i = 0; i < XXSNAP_COUNTOF(bits); ++i)
        if (a & bits[i].bit) {
            xxsnap_sb_putc(out, bits[i].c);
            any = true;
        }
    if (!any) xxsnap_sb_putc(out, '-');
    return xxsnap_sb_putc(out, ')');
}

static bool format_mode(xxsnap_sb *out, uint32_t m)
{
    char s[11];
    uint32_t t = m & 0170000u;
    s[0] = t == 0040000u ? 'd' : t == 0120000u ? 'l' : t == 0020000u ? 'c' : t == 0060000u ? 'b' : t == 0010000u ? 'p' : t == 0140000u ? 's' : '-';
    s[1] = (m & 0400) ? 'r' : '-';
    s[2] = (m & 0200) ? 'w' : '-';
    s[3] = (m & 04000) ? ((m & 0100) ? 's' : 'S') : ((m & 0100) ? 'x' : '-');
    s[4] = (m & 040) ? 'r' : '-';
    s[5] = (m & 020) ? 'w' : '-';
    s[6] = (m & 02000) ? ((m & 010) ? 's' : 'S') : ((m & 010) ? 'x' : '-');
    s[7] = (m & 04) ? 'r' : '-';
    s[8] = (m & 02) ? 'w' : '-';
    s[9] = (m & 01000) ? ((m & 01) ? 't' : 'T') : ((m & 01) ? 'x' : '-');
    s[10] = 0;
    return xxsnap_sb_printf(out, "%s (%04o)", s, (unsigned)(m & 07777u));
}

/* UTF-16LE bytes to display text (escaped), stopping at a terminating NUL
 * when stop_at_nul is set. Returns the number of bytes consumed. */
static size_t utf16le_display(xxsnap_sb *out, const uint8_t *p, size_t size, bool stop_at_nul)
{
    size_t i = 0;
    while (i + 1 < size) {
        uint32_t c = (uint32_t)p[i] | ((uint32_t)p[i + 1] << 8);
        if (c == 0 && stop_at_nul) return i + 2;
        i += 2;
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < size) {
            uint32_t d = (uint32_t)p[i] | ((uint32_t)p[i + 1] << 8);
            if (d >= 0xDC00 && d <= 0xDFFF) {
                c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00);
                i += 2;
            }
        }
        if (c >= 0xD800 && c <= 0xDFFF) xxsnap_sb_printf(out, "\\u%04X", (unsigned)c);
        else if (c < 0x20 || c == 0x7F || c == '"') xxsnap_sb_printf(out, "\\x%02X", (unsigned)c);
        else if (c == '\\' && i + 1 < size && (p[i] == 'x' || p[i] == 'u') && p[i + 1] == 0) xxsnap_sb_puts(out, "\\x5C"); /* would read as the start of an escape */
        else if (c < 0x80) xxsnap_sb_putc(out, (char)c);
        else {
            char b[4];
            size_t n;
            if (c < 0x800) {
                b[0] = (char)(0xC0 | (c >> 6));
                b[1] = (char)(0x80 | (c & 0x3F));
                n = 2;
            } else if (c < 0x10000) {
                b[0] = (char)(0xE0 | (c >> 12));
                b[1] = (char)(0x80 | ((c >> 6) & 0x3F));
                b[2] = (char)(0x80 | (c & 0x3F));
                n = 3;
            } else {
                b[0] = (char)(0xF0 | (c >> 18));
                b[1] = (char)(0x80 | ((c >> 12) & 0x3F));
                b[2] = (char)(0x80 | ((c >> 6) & 0x3F));
                b[3] = (char)(0x80 | (c & 0x3F));
                n = 4;
            }
            xxsnap_sb_append(out, b, n);
        }
    }
    return i;
}

static bool format_blob_short(xxsnap_sb *out, const void *p, size_t size, size_t limit)
{
    if (size <= limit) return xxsnap_hex(out, p, size);
    xxsnap_hex(out, p, limit);
    return xxsnap_sb_printf(out, "... (%zu bytes)", size);
}

static bool format_regdata(xxsnap_sb *out, const xxsnap_row *row, const xxsnap_value *v)
{
    const uint8_t *p = (const uint8_t *)v->p;
    int64_t type = row->values[XXSNAP_REG_TYPE].type == XXSQL_INTEGER ? row->values[XXSNAP_REG_TYPE].i : -1;
    if (type == 1 || type == 2 || type == 6) {
        xxsnap_sb_putc(out, '"');
        utf16le_display(out, p, v->size, true);
        return xxsnap_sb_putc(out, '"');
    }
    if (type == 4 && v->size == 4) {
        uint32_t x = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        return xxsnap_sb_printf(out, "0x%08X (%u)", (unsigned)x, (unsigned)x);
    }
    if (type == 5 && v->size == 4) {
        uint32_t x = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        return xxsnap_sb_printf(out, "0x%08X (%u)", (unsigned)x, (unsigned)x);
    }
    if (type == 11 && v->size == 8) {
        uint64_t x = 0;
        int i;
        for (i = 7; i >= 0; --i) x = (x << 8) | p[i];
        return xxsnap_sb_printf(out, "0x%016llX (%llu)", (unsigned long long)x, (unsigned long long)x);
    }
    if (type == 7) {
        size_t off = 0;
        bool first = true;
        while (off + 1 < v->size) {
            size_t used;
            if (p[off] == 0 && p[off + 1] == 0) break;
            if (!first) xxsnap_sb_puts(out, ", ");
            xxsnap_sb_putc(out, '"');
            used = utf16le_display(out, p + off, v->size - off, true);
            xxsnap_sb_putc(out, '"');
            if (!used) break;
            off += used;
            first = false;
        }
        if (first) xxsnap_sb_puts(out, "(empty)");
        return !out->failed;
    }
    return format_blob_short(out, p, v->size, 64);
}

bool xxsnap_format_field(const xxsnap_provider_desc *desc, const xxsnap_row *row, size_t field, xxsnap_sb *out)
{
    const xxsnap_value *v;
    const xxsnap_field_desc *f;
    if (!row->values || field >= desc->field_count) return false;
    v = &row->values[field];
    f = &desc->fields[field];
    if (v->type == XXSQL_NULL) return false;
    if (v->type == XXSQL_INTEGER) {
        const char *name;
        switch (f->format) {
            case XXSNAP_FMT_HEX: return xxsnap_sb_printf(out, "0x%llX", (unsigned long long)v->i);
            case XXSNAP_FMT_TIME: return xxsnap_format_filetime(out, v->i);
            case XXSNAP_FMT_BOOL: return xxsnap_sb_puts(out, v->i ? "yes" : "no");
            case XXSNAP_FMT_WINATTR: return format_winattr(out, (uint32_t)v->i);
            case XXSNAP_FMT_MODE: return format_mode(out, (uint32_t)v->i);
            case XXSNAP_FMT_REGTYPE: name = reg_type_name(v->i); return name ? xxsnap_sb_puts(out, name) : xxsnap_sb_printf(out, "type %lld", (long long)v->i);
            case XXSNAP_FMT_REPARSE:
                name = reparse_name((uint32_t)v->i);
                return name ? xxsnap_sb_printf(out, "0x%08X (%s)", (unsigned)v->i, name) : xxsnap_sb_printf(out, "0x%08X", (unsigned)v->i);
            default: return xxsnap_sb_printf(out, "%lld", (long long)v->i);
        }
    }
    if (f->format == XXSNAP_FMT_HASH && v->type == XXSQL_BLOB) return xxsnap_hex(out, v->p, v->size);
    if (f->format == XXSNAP_FMT_REGDATA && v->type == XXSQL_BLOB) return format_regdata(out, row, v);
    if (v->type == XXSQL_BLOB) return format_blob_short(out, v->p, v->size, 64);
    return xxsnap_escape_name(out, v->p, v->size);
}

bool xxsnap_row_label(const xxsnap_provider_desc *desc, const xxsnap_row *row, char files_separator, xxsnap_sb *out)
{
    if (desc->id == XXSNAP_PROVIDER_FILES && files_separator == '/') return xxsnap_escape_posix_name(out, row->name, row->name_size);
    if (desc->label) return desc->label(row, out);
    return xxsnap_escape_name(out, row->name, row->name_size);
}

int xxsnap_effective_class(const xxsnap_provider_desc *desc, int kind, size_t field)
{
    int cls = desc->fields[field].cls;
    return desc->field_class ? desc->field_class(kind, field, cls) : cls;
}

/* ------------------------------------------------------------ digests */

static uint64_t fnv_bytes(uint64_t h, const void *data, size_t size)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    for (i = 0; i < size; ++i) {
        h ^= p[i];
        h *= UINT64_C(0x100000001B3);
    }
    return h;
}

uint64_t xxsnap_mix64(uint64_t h)
{
    h ^= h >> 33;
    h *= UINT64_C(0xFF51AFD7ED558CCD);
    h ^= h >> 33;
    h *= UINT64_C(0xC4CEB9FE1A85EC53);
    h ^= h >> 33;
    return h;
}

uint64_t xxsnap_row_hash(const xxsnap_provider_desc *desc, int kind, int state, const void *key, size_t key_size, const void *name, size_t name_size,
                         const xxsnap_value *values)
{
    uint64_t h = UINT64_C(0xCBF29CE484222325), n;
    uint8_t tag[2];
    size_t f;
    tag[0] = (uint8_t)kind;
    tag[1] = (uint8_t)state;
    h = fnv_bytes(h, tag, 2);
    n = key_size;
    h = fnv_bytes(fnv_bytes(h, &n, sizeof(n)), key, key_size);
    n = name_size;
    h = fnv_bytes(fnv_bytes(h, &n, sizeof(n)), name, name_size);
    for (f = 0; values && f < desc->field_count; ++f) {
        const xxsnap_value *v = &values[f];
        uint8_t t = (uint8_t)v->type;
        /* Only what a default comparison looks at. */
        if (xxsnap_effective_class(desc, kind, f) != XXSNAP_FC_NORMAL) continue;
        h = fnv_bytes(h, &t, 1);
        if (v->type == XXSQL_INTEGER) {
            int64_t i = v->i;
            h = fnv_bytes(h, &i, sizeof(i));
        } else if (v->type == XXSQL_TEXT || v->type == XXSQL_BLOB) {
            n = v->size;
            h = fnv_bytes(fnv_bytes(h, &n, sizeof(n)), v->p, v->size);
        }
    }
    return xxsnap_mix64(h);
}

bool xxsnap_row_summary(const xxsnap_provider_desc *desc, const xxsnap_row *row, xxsnap_sb *out)
{
    const char *const *f;
    xxsnap_sb value;
    bool first = true;
    if (!desc->summary_fields || !row->values) return true;
    xxsnap_sb_init(&value);
    for (f = desc->summary_fields; *f; ++f) {
        int idx = xxsnap_field_index(desc, *f);
        if (idx < 0 || xxsnap_effective_class(desc, row->kind, (size_t)idx) != XXSNAP_FC_NORMAL) continue;
        xxsnap_sb_clear(&value);
        if (!xxsnap_format_field(desc, row, (size_t)idx, &value)) continue;
        if (value.size > 240) {
            xxsnap_utf8_truncate(&value, 240);
            xxsnap_sb_puts(&value, "...");
        }
        if (!first) xxsnap_sb_puts(out, "  ");
        xxsnap_sb_printf(out, "%s %s", *f, value.data);
        first = false;
    }
    xxsnap_sb_free(&value);
    return !out->failed;
}
