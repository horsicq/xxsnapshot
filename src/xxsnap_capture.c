/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Capture: the snapshot writer that providers emit into, and the
 * orchestrator that runs the providers and publishes the file. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

struct xxsnap_cap {
    const xxsnap_capture_options *options;
    const xxsnap_provider_desc *desc;
    xxsql_db *db;
    xxsql_stmt *node_stmt, *state_stmt;
    xxsql_stmt *detail_stmt[XXSNAP_PROVIDER_COUNT];
    xx_pd_struct *pd;
    int pd_level;
    int64_t next_id;
    int64_t *parents; /* index = node id */
    uint32_t *children;
    uint64_t *hashes; /* own row hash, then subtree digest */
    size_t capacity;
    uint64_t provider_count;
    uint64_t pending; /* rows since the last commit */
    xxsnap_sb warning;
    size_t warning_lines;
    char *roots;
    const char *output_path; /* Active writer's native path; owned by partial. */
    xxsnap_patterns excludes;
    bool db_failed;
    char error[512];
};

void xxsnap_capture_options_init(xxsnap_capture_options *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->one_filesystem = true;
    options->reg_inline_max = 4096;
}

const xxsnap_capture_options *xxsnap_cap_options(const xxsnap_cap *cap)
{
    return cap->options;
}
const xxsnap_provider_desc *xxsnap_cap_provider(const xxsnap_cap *cap)
{
    return cap->desc;
}
const char *xxsnap_cap_output_path(const xxsnap_cap *cap)
{
    return cap->output_path;
}
xx_pd_struct *xxsnap_cap_pd(xxsnap_cap *cap)
{
    return cap->pd;
}
uint64_t xxsnap_cap_count(const xxsnap_cap *cap)
{
    return cap->provider_count;
}

bool xxsnap_cap_stopped(xxsnap_cap *cap)
{
    return cap->db_failed || (cap->pd && xx_pd_is_stopped(cap->pd));
}

void xxsnap_cap_status(xxsnap_cap *cap, const char *text)
{
    size_t n;
    if (!cap->pd || cap->pd_level < 0 || !text) return;
    n = strlen(text);
    /* Keep the tail: the end of a long path is the informative part. */
    if (n >= sizeof(cap->pd->records[0].status)) text += n - (sizeof(cap->pd->records[0].status) - 1);
    snprintf(cap->pd->records[cap->pd_level].status, sizeof(cap->pd->records[0].status), "%s", text);
}

void xxsnap_cap_warning(xxsnap_cap *cap, const char *format, ...)
{
    va_list args;
    if (cap->warning_lines >= 50) {
        if (cap->warning_lines == 50) xxsnap_sb_puts(&cap->warning, "(more warnings omitted)\n");
        cap->warning_lines++;
        return;
    }
    va_start(args, format);
    xxsnap_sb_vprintf(&cap->warning, format, args);
    va_end(args);
    xxsnap_sb_putc(&cap->warning, '\n');
    cap->warning_lines++;
}

void xxsnap_cap_set_roots(xxsnap_cap *cap, const char *roots)
{
    free(cap->roots);
    cap->roots = xxsnap_strdup(roots);
}

bool xxsnap_cap_excluded(xxsnap_cap *cap, const char *display_path)
{
    return cap->excludes.count && xxsnap_patterns_match(&cap->excludes, cap->desc->id, display_path, cap->desc->case_insensitive, cap->desc->sep);
}

static bool db_fail(xxsnap_cap *cap, const char *what)
{
    if (!cap->db_failed) snprintf(cap->error, sizeof(cap->error), "%s: %s", what, xxsql_error(cap->db));
    cap->db_failed = true;
    return false;
}

/* Some SQLite builds refuse OFF without reporting a SQL error. Verify the
 * result and use an in-memory journal rather than create a capture artifact. */
static bool configure_journal(xxsnap_cap *cap)
{
    static const char *const sql[] = {"PRAGMA journal_mode=OFF", "PRAGMA journal_mode=MEMORY"};
    static const char *const expected[] = {"off", "memory"};
    size_t i;
    for (i = 0; i < XXSNAP_COUNTOF(sql); ++i) {
        xxsql_stmt *statement = NULL;
        const char *mode;
        size_t length = 0;
        bool accepted;
        if (xxsql_prepare(cap->db, sql[i], &statement, NULL) != XXSQL_OK) return db_fail(cap, "journal mode");
        if (xxsql_step(statement) != XXSQL_ROW || !(mode = xxsql_column_text(statement, 0, &length))) {
            db_fail(cap, "journal mode");
            xxsql_finalize(statement);
            return false;
        }
        accepted = length == strlen(expected[i]) && !memcmp(mode, expected[i], length);
        if (xxsql_step(statement) != XXSQL_DONE) {
            db_fail(cap, "journal mode");
            xxsql_finalize(statement);
            return false;
        }
        if (xxsql_finalize(statement) != XXSQL_OK) return db_fail(cap, "journal mode");
        if (accepted) return true;
    }
    snprintf(cap->error, sizeof(cap->error), "snapshot writer requires off or memory journal mode");
    cap->db_failed = true;
    return false;
}

static bool grow_nodes(xxsnap_cap *cap, size_t need)
{
    size_t cap_new;
    int64_t *p;
    uint32_t *c;
    /* The largest element is 8 bytes; keep cap_new * 8 and the doubling in range. */
    const size_t limit = SIZE_MAX / sizeof(uint64_t) / 2;
    if (need < cap->capacity) return true;
    if (need >= limit) return false;
    cap_new = cap->capacity ? cap->capacity * 2 : 65536;
    while (cap_new <= need) cap_new *= 2;
    p = (int64_t *)realloc(cap->parents, cap_new * sizeof(int64_t));
    if (!p) return false;
    cap->parents = p;
    c = (uint32_t *)realloc(cap->children, cap_new * sizeof(uint32_t));
    if (!c) return false;
    memset(c + cap->capacity, 0, (cap_new - cap->capacity) * sizeof(uint32_t));
    cap->children = c;
    {
        uint64_t *h = (uint64_t *)realloc(cap->hashes, cap_new * sizeof(uint64_t));
        if (!h) return false;
        cap->hashes = h;
    }
    cap->capacity = cap_new;
    return true;
}

static bool commit_batch(xxsnap_cap *cap)
{
    if (xxsql_commit(cap->db) != XXSQL_OK) return db_fail(cap, "commit");
    if (xxsql_begin(cap->db) != XXSQL_OK) return db_fail(cap, "begin");
    cap->pending = 0;
    return true;
}

int64_t xxsnap_cap_emit(xxsnap_cap *cap, int64_t parent, const void *key, size_t key_size, const void *name, size_t name_size, int kind, int state, const char *error,
                        const xxsnap_value *values)
{
    xxsql_stmt *st = cap->node_stmt;
    int64_t id;
    int index;
    if (cap->db_failed) return 0;
    if (parent < 0 || parent >= cap->next_id) {
        snprintf(cap->error, sizeof(cap->error), "provider %s emitted a node with an unknown parent", cap->desc->name);
        cap->db_failed = true;
        return 0;
    }
    if (name_size > XXSNAP_MAX_NAME_BYTES) name_size = XXSNAP_MAX_NAME_BYTES;
    if (key_size > XXSNAP_MAX_NAME_BYTES) key_size = XXSNAP_MAX_NAME_BYTES;
    id = cap->next_id;
    if (!grow_nodes(cap, (size_t)id)) {
        snprintf(cap->error, sizeof(cap->error), "out of memory after %lld nodes", (long long)id);
        cap->db_failed = true;
        return 0;
    }
    if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, id) != XXSQL_OK || xxsql_bind_int64(st, 2, cap->desc->id) != XXSQL_OK ||
        xxsql_bind_int64(st, 3, parent) != XXSQL_OK || xxsql_bind_blob(st, 4, key_size ? key : NULL, key_size) != XXSQL_OK ||
        xxsql_bind_blob(st, 5, name_size ? name : NULL, name_size) != XXSQL_OK || xxsql_bind_int64(st, 6, kind) != XXSQL_OK ||
        xxsql_bind_int64(st, 7, state) != XXSQL_OK || (error ? xxsql_bind_text(st, 8, error, strlen(error)) : xxsql_bind_null(st, 8)) != XXSQL_OK ||
        xxsql_step(st) != XXSQL_DONE) {
        db_fail(cap, "insert node");
        return 0;
    }
    if (values) {
        size_t i;
        index = xxsnap_provider_index(cap->desc->id);
        st = cap->detail_stmt[index];
        if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, id) != XXSQL_OK) {
            db_fail(cap, "insert detail");
            return 0;
        }
        for (i = 0; i < cap->desc->field_count; ++i) {
            const xxsnap_value *v = &values[i];
            int col = (int)i + 2;
            xxsql_result r;
            if (v->type == XXSQL_INTEGER) r = xxsql_bind_int64(st, col, v->i);
            else if (v->type == XXSQL_TEXT) r = xxsql_bind_text(st, col, (const char *)v->p, v->size);
            else if (v->type == XXSQL_BLOB) r = xxsql_bind_blob(st, col, v->p, v->size);
            else r = xxsql_bind_null(st, col);
            if (r != XXSQL_OK) {
                db_fail(cap, "bind detail");
                return 0;
            }
        }
        if (xxsql_step(st) != XXSQL_DONE) {
            db_fail(cap, "insert detail");
            return 0;
        }
    }
    cap->parents[id] = parent;
    cap->children[id] = 0;
    cap->hashes[id] = xxsnap_row_hash(cap->desc, kind, state, key, key_size, name, name_size, values);
    if (parent) cap->children[parent]++;
    cap->next_id++;
    cap->provider_count++;
    if (++cap->pending >= XXSNAP_BATCH_ROWS && !commit_batch(cap)) return 0;
    if (cap->pd && cap->pd_level >= 0 && (cap->provider_count & 1023) == 0) xx_pd_set_current(cap->pd, cap->pd_level, cap->provider_count);
    return id;
}

bool xxsnap_cap_set_state(xxsnap_cap *cap, int64_t node, int state, const char *error)
{
    xxsql_stmt *st = cap->state_stmt;
    if (cap->db_failed || node <= 0 || node >= cap->next_id) return false;
    /* The hash saw the old state; mark the change (digests only ever get
     * less equal, never wrongly equal). */
    cap->hashes[node] ^= xxsnap_mix64(UINT64_C(0x5EED0000) + (uint64_t)state);
    if (xxsql_reset(st) != XXSQL_OK || xxsql_bind_int64(st, 1, node) != XXSQL_OK || xxsql_bind_int64(st, 2, state) != XXSQL_OK ||
        (error ? xxsql_bind_text(st, 3, error, strlen(error)) : xxsql_bind_null(st, 3)) != XXSQL_OK || xxsql_step(st) != XXSQL_DONE)
        return db_fail(cap, "update node state");
    return true;
}

/* ------------------------------------------------------- orchestration */

static bool prepare_statements(xxsnap_cap *cap)
{
    size_t i, j;
    if (xxsql_prepare(cap->db, "INSERT INTO node(id, provider, parent, sort_key, name, kind, state, error) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)", &cap->node_stmt, NULL) !=
        XXSQL_OK)
        return db_fail(cap, "prepare");
    if (xxsql_prepare(cap->db, "UPDATE node SET state=?2, error=?3 WHERE id=?1", &cap->state_stmt, NULL) != XXSQL_OK) return db_fail(cap, "prepare");
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        const xxsnap_provider_desc *d = xxsnap_provider_desc_at(i);
        xxsnap_sb sql;
        bool ok;
        xxsnap_sb_init(&sql);
        xxsnap_sb_printf(&sql, "INSERT INTO \"%s\"(id", d->table);
        for (j = 0; j < d->field_count; ++j) xxsnap_sb_printf(&sql, ", \"%s\"", d->fields[j].name);
        xxsnap_sb_puts(&sql, ") VALUES(?1");
        for (j = 0; j < d->field_count; ++j) xxsnap_sb_printf(&sql, ", ?%zu", j + 2);
        xxsnap_sb_puts(&sql, ")");
        ok = !sql.failed && xxsql_prepare(cap->db, sql.data, &cap->detail_stmt[i], NULL) == XXSQL_OK;
        xxsnap_sb_free(&sql);
        if (!ok) return db_fail(cap, "prepare");
    }
    return true;
}

static void finalize_statements(xxsnap_cap *cap)
{
    size_t i;
    if (cap->node_stmt) xxsql_finalize(cap->node_stmt);
    if (cap->state_stmt) xxsql_finalize(cap->state_stmt);
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i)
        if (cap->detail_stmt[i]) xxsql_finalize(cap->detail_stmt[i]);
    cap->node_stmt = cap->state_stmt = NULL;
    memset(cap->detail_stmt, 0, sizeof(cap->detail_stmt));
}

static bool meta_int(xxsql_db *db, const char *key, long long value)
{
    char text[32];
    snprintf(text, sizeof(text), "%lld", value);
    return xxsnap_db_set_meta(db, key, text);
}

static bool meta_list(xxsql_db *db, const char *key, const char *const *items, size_t count)
{
    xxsnap_sb sb;
    size_t i;
    bool ok;
    xxsnap_sb_init(&sb);
    for (i = 0; i < count; ++i) {
        if (i) xxsnap_sb_putc(&sb, '\n');
        xxsnap_sb_puts(&sb, items[i]);
    }
    ok = !sb.failed && xxsnap_db_set_meta(db, key, xxsnap_sb_cstr(&sb));
    xxsnap_sb_free(&sb);
    return ok;
}

static bool write_header(xxsnap_cap *cap, const xxsnap_host_info *host, uint32_t providers)
{
    xxsql_db *db = cap->db;
    const xxsnap_capture_options *o = cap->options;
    xxsnap_sb t;
    int64_t now = xxsnap_platform_now();
    bool ok = true;
    xxsnap_sb_init(&t);
    xxsnap_format_filetime(&t, now);
    ok &= xxsnap_db_set_meta(db, "schema", "xxsnapshot");
    ok &= meta_int(db, "schema_version", XXSNAP_SCHEMA_VERSION);
    ok &= xxsnap_db_set_meta(db, "tool", "xxsnapshot");
    ok &= xxsnap_db_set_meta(db, "tool_version", XXSNAP_VERSION_STRING);
    ok &= meta_int(db, "created", (long long)now);
    ok &= xxsnap_db_set_meta(db, "created_text", xxsnap_sb_cstr(&t));
    ok &= xxsnap_db_set_meta(db, "host", host->host);
    ok &= xxsnap_db_set_meta(db, "os", host->os);
    ok &= xxsnap_db_set_meta(db, "os_version", host->os_version);
    ok &= xxsnap_db_set_meta(db, "os_build", host->os_build);
    ok &= xxsnap_db_set_meta(db, "arch", host->arch);
    ok &= xxsnap_db_set_meta(db, "user", host->user);
    ok &= xxsnap_db_set_meta(db, "elevated", host->elevated ? "1" : "0");
    ok &= xxsnap_db_set_meta(db, "privileges", host->privileges);
    ok &= meta_int(db, "boot_time", (long long)host->boot_time);
    ok &= meta_int(db, "opt.providers", (long long)providers);
    ok &= meta_int(db, "opt.hash", (long long)o->hash);
    ok &= meta_int(db, "opt.hash_max_size", (long long)o->hash_max_size);
    ok &= meta_int(db, "opt.reg_inline_max", (long long)o->reg_inline_max);
    ok &= meta_int(db, "opt.deep", o->deep);
    ok &= meta_int(db, "opt.one_filesystem", o->one_filesystem);
    ok &= meta_int(db, "opt.hydrate", o->hydrate);
    ok &= meta_int(db, "opt.all_fixed_volumes", o->all_fixed_volumes);
    ok &= meta_int(db, "opt.process_modules", o->process_modules);
    ok &= meta_list(db, "opt.file_roots", o->file_roots, o->file_roots ? o->file_root_count : 0);
    ok &= meta_list(db, "opt.registry_roots", o->registry_roots, o->registry_roots ? o->registry_root_count : 0);
    ok &= meta_list(db, "opt.object_roots", o->object_roots, o->object_roots ? o->object_root_count : 0);
    ok &= meta_list(db, "opt.excludes", o->excludes, o->excludes ? o->exclude_count : 0);
    xxsnap_sb_free(&t);
    return ok;
}

static bool provider_row(xxsql_db *db, uint32_t id, const char *name, int64_t started)
{
    xxsql_stmt *st = NULL;
    bool ok;
    if (xxsql_prepare(db, "INSERT INTO provider(id, name, started, status) VALUES(?1, ?2, ?3, 'running')", &st, NULL) != XXSQL_OK) return false;
    ok = xxsql_bind_int64(st, 1, id) == XXSQL_OK && xxsql_bind_text(st, 2, name, strlen(name)) == XXSQL_OK && xxsql_bind_int64(st, 3, started) == XXSQL_OK &&
         xxsql_step(st) == XXSQL_DONE;
    xxsql_finalize(st);
    return ok;
}

static bool provider_done(xxsql_db *db, uint32_t id, uint64_t nodes, const char *status, const char *warning, const char *roots)
{
    xxsql_stmt *st = NULL;
    bool ok;
    if (xxsql_prepare(db, "UPDATE provider SET nodes=?2, finished=?3, status=?4, warning=?5, roots=?6 WHERE id=?1", &st, NULL) != XXSQL_OK) return false;
    ok = xxsql_bind_int64(st, 1, id) == XXSQL_OK && xxsql_bind_int64(st, 2, (int64_t)nodes) == XXSQL_OK && xxsql_bind_int64(st, 3, xxsnap_platform_now()) == XXSQL_OK &&
         xxsql_bind_text(st, 4, status, strlen(status)) == XXSQL_OK &&
         (warning && *warning ? xxsql_bind_text(st, 5, warning, strlen(warning)) : xxsql_bind_null(st, 5)) == XXSQL_OK &&
         (roots ? xxsql_bind_text(st, 6, roots, strlen(roots)) : xxsql_bind_null(st, 6)) == XXSQL_OK && xxsql_step(st) == XXSQL_DONE;
    xxsql_finalize(st);
    return ok;
}

/* children and descendants for every container, then the index. */
static bool finish_tree(xxsnap_cap *cap)
{
    xxsql_stmt *st = NULL;
    uint64_t *desc;
    int64_t id;
    size_t n = (size_t)cap->next_id;
    bool ok = true;
    desc = (uint64_t *)calloc(n ? n : 1, sizeof(uint64_t));
    if (!desc) {
        snprintf(cap->error, sizeof(cap->error), "out of memory");
        return false;
    }
    /* A child always has a larger id than its parent, so one backward pass
     * finishes every child before its parent: counts and subtree digests. */
    for (id = cap->next_id - 1; id >= 1; --id) {
        int64_t p = cap->parents[id];
        if (p > 0) {
            desc[p] += desc[id] + 1;
            cap->hashes[p] += xxsnap_mix64(cap->hashes[id] ^ UINT64_C(0x9E3779B97F4A7C15));
        }
    }
    if (xxsql_prepare(cap->db, "UPDATE node SET children=?2, descendants=?3, digest=?4 WHERE id=?1", &st, NULL) != XXSQL_OK) {
        free(desc);
        return db_fail(cap, "prepare");
    }
    for (id = 1; ok && id < cap->next_id; ++id) {
        if (!cap->children[id]) continue;
        if ((id & 65535) == 0 && cap->pd && xx_pd_is_stopped(cap->pd)) {
            ok = false;
            break;
        }
        ok = xxsql_reset(st) == XXSQL_OK && xxsql_bind_int64(st, 1, id) == XXSQL_OK && xxsql_bind_int64(st, 2, cap->children[id]) == XXSQL_OK &&
             xxsql_bind_int64(st, 3, (int64_t)desc[id]) == XXSQL_OK && xxsql_bind_int64(st, 4, (int64_t)cap->hashes[id]) == XXSQL_OK && xxsql_step(st) == XXSQL_DONE;
        if (ok && ++cap->pending >= XXSNAP_BATCH_ROWS) ok = commit_batch(cap);
    }
    xxsql_finalize(st);
    free(desc);
    if (!ok) return db_fail(cap, "update tree counts");
    if (xxsql_commit(cap->db) != XXSQL_OK) return db_fail(cap, "commit");
    if (xxsql_exec(cap->db, "CREATE INDEX node_children ON node(provider, parent, sort_key);") != XXSQL_OK) return db_fail(cap, "index");
    return true;
}

xxsnap_status xxsnap_capture(const xxsnap_capture_options *options, const char *path, struct xx_pd_struct *pd, char *error, size_t capacity)
{
    return xxsnap_capture_with(options, path, pd, NULL, NULL, error, capacity);
}

xxsnap_status xxsnap_capture_with(const xxsnap_capture_options *options, const char *path, struct xx_pd_struct *pd, xxsnap_capture_hook hook, void *hook_user,
                                  char *error, size_t capacity)
{
    xxsnap_capture_options defaults;
    xxsnap_cap cap;
    xxsnap_host_info host;
    xxsnap_sb partial, sql;
    xxsnap_status status = XXSNAP_OK;
    uint32_t requested, selected = 0;
    size_t i;
    int top_level = -1;

    if (error && capacity) error[0] = 0;
    if (!path || !*path) return XXSNAP_INVALID_ARGUMENT;
    if (!options) {
        xxsnap_capture_options_init(&defaults);
        options = &defaults;
    }
    memset(&cap, 0, sizeof(cap));
    cap.options = options;
    cap.pd = pd;
    cap.pd_level = -1;
    cap.next_id = 1;
    xxsnap_sb_init(&cap.warning);
    requested = options->providers ? options->providers & XXSNAP_PROVIDER_ALL : 0;
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i) {
        uint32_t bit = xxsnap_provider_at(i);
        if (requested ? (requested & bit) != 0 : (!hook && xxsnap_provider_available(bit))) selected |= bit;
    }
    if (!selected) {
        xxsnap_set_error(error, capacity, "no provider selected");
        return XXSNAP_INVALID_ARGUMENT;
    }
    for (i = 0; options->excludes && i < options->exclude_count; ++i)
        if (!xxsnap_patterns_add(&cap.excludes, options->excludes[i])) {
            xxsnap_set_error(error, capacity, "bad exclude pattern: %s", options->excludes[i]);
            xxsnap_patterns_free(&cap.excludes);
            return XXSNAP_INVALID_ARGUMENT;
        }

    xxsnap_sb_init(&partial);
    xxsnap_sb_printf(&partial, "%s.partial", path);
    xxsnap_sb_init(&sql);
    if (partial.failed || !xxsnap_schema_sql(&sql, false)) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    xxsnap_platform_remove(partial.data);
    if (xxsql_open(partial.data, XXSQL_OPEN_READWRITE | XXSQL_OPEN_CREATE, &cap.db) != XXSQL_OK) {
        xxsnap_set_error(error, capacity, "cannot create %s", partial.data);
        status = XXSNAP_IO_ERROR;
        goto done;
    }
    cap.output_path = partial.data;
    if (!configure_journal(&cap) || xxsql_exec(cap.db, "PRAGMA synchronous=OFF; PRAGMA page_size=8192;") != XXSQL_OK || xxsql_exec(cap.db, sql.data) != XXSQL_OK ||
        !prepare_statements(&cap)) {
        db_fail(&cap, "schema");
        status = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    xxsnap_platform_init();
    xxsnap_platform_host_info(&host, true);
    if (xxsql_begin(cap.db) != XXSQL_OK || !write_header(&cap, &host, selected)) {
        db_fail(&cap, "header");
        status = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    if (pd) top_level = xx_pd_enter_level(pd, XXSNAP_PROVIDER_COUNT, "capture");
    for (i = 0; i < XXSNAP_PROVIDER_COUNT && status == XXSNAP_OK; ++i) {
        uint32_t bit = xxsnap_provider_at(i);
        const xxsnap_provider_desc *d = xxsnap_provider_desc_at(i);
        xxsnap_status ps;
        const char *text;
        if (!(selected & bit)) continue;
        if (pd && top_level >= 0) {
            xx_pd_set_current(pd, top_level, i);
            snprintf(pd->records[top_level].status, sizeof(pd->records[0].status), "%s", d->name);
        }
        cap.desc = d;
        cap.provider_count = 0;
        xxsnap_sb_clear(&cap.warning);
        cap.warning_lines = 0;
        free(cap.roots);
        cap.roots = NULL;
        if (!provider_row(cap.db, bit, d->name, xxsnap_platform_now())) {
            db_fail(&cap, "provider");
            status = XXSNAP_DATABASE_ERROR;
            break;
        }
        if (!hook && (!d->available || !d->available())) {
            ps = XXSNAP_UNSUPPORTED;
        } else {
            cap.pd_level = pd ? xx_pd_enter_level(pd, 0, d->name) : -1;
            ps = hook ? hook(&cap, bit, hook_user) : d->capture(&cap);
            if (pd && cap.pd_level >= 0) xx_pd_leave_level(pd, cap.pd_level);
            cap.pd_level = -1;
        }
        if (cap.db_failed) ps = XXSNAP_DATABASE_ERROR;
        if (ps == XXSNAP_OK && pd && xx_pd_is_stopped(pd)) ps = XXSNAP_CANCELLED;
        if (ps == XXSNAP_CANCELLED || ps == XXSNAP_DATABASE_ERROR) {
            status = ps;
            break;
        }
        text = ps == XXSNAP_OK ? "ok" : xxsnap_status_string(ps);
        if (!provider_done(cap.db, bit, cap.provider_count, text, xxsnap_sb_cstr(&cap.warning), cap.roots)) {
            db_fail(&cap, "provider");
            status = XXSNAP_DATABASE_ERROR;
        }
    }
    if (pd && top_level >= 0) xx_pd_leave_level(pd, top_level);
    if (status == XXSNAP_OK) {
        finalize_statements(&cap);
        if (!finish_tree(&cap)) status = (pd && xx_pd_is_stopped(pd)) ? XXSNAP_CANCELLED : XXSNAP_DATABASE_ERROR;
    }
    if (status == XXSNAP_OK && xxsql_exec(cap.db, "PRAGMA journal_mode=DELETE;") != XXSQL_OK) {
        db_fail(&cap, "journal");
        status = XXSNAP_DATABASE_ERROR;
    }

done:
    finalize_statements(&cap);
    if (cap.db) {
        if (status != XXSNAP_OK) xxsql_rollback(cap.db);
        if (xxsql_close(cap.db) != XXSQL_OK && status == XXSNAP_OK) status = XXSNAP_DATABASE_ERROR;
    }
    if (status == XXSNAP_OK && pd && xx_pd_is_stopped(pd)) status = XXSNAP_CANCELLED; /* before publishing */
    if (status == XXSNAP_OK && !xxsnap_platform_rename_replace(partial.data, path)) {
        xxsnap_set_error(error, capacity, "cannot rename %s to %s", partial.data, path);
        status = XXSNAP_IO_ERROR;
    }
    if (status != XXSNAP_OK) {
        if (partial.data) xxsnap_platform_remove(partial.data);
        if (status == XXSNAP_CANCELLED) xxsnap_set_error(error, capacity, "cancelled");
        else if (cap.error[0]) xxsnap_set_error(error, capacity, "%s", cap.error);
        else if (error && capacity && !error[0]) xxsnap_set_error(error, capacity, "%s", xxsnap_status_string(status));
    }
    free(cap.parents);
    free(cap.children);
    free(cap.hashes);
    free(cap.roots);
    xxsnap_sb_free(&cap.warning);
    xxsnap_patterns_free(&cap.excludes);
    xxsnap_sb_free(&partial);
    xxsnap_sb_free(&sql);
    return status;
}
