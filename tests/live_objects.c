/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the objects provider (Windows): named objects in this
 * session's BaseNamedObjects, odd names (unpaired surrogate, NUL, a name that
 * does not fit the first directory query buffer), a drive letter redefined in
 * this logon's DosDevices directory, and a full capture of "\".
 * Dump mode for oracle comparisons: --dump <out.tsv> [root ...] writes one
 * "path TAB kind TAB type TAB state TAB [=target]" line per node. */
#ifdef _WIN32
#include <windows.h>
#endif
#include "test_common.h"

#ifndef _WIN32

int main(void)
{
    SKIP_TEST("the objects provider is Windows only");
}

#else

#define T_PREFIX "xxsnap_test_"

/* ------------------------------------------------------- native bits */

typedef struct t_ustr {
    USHORT Length, MaximumLength;
    WCHAR *Buffer;
} t_ustr;

typedef struct t_attr {
    ULONG Length;
    HANDLE RootDirectory;
    t_ustr *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor, *SecurityQualityOfService;
} t_attr;

typedef LONG(NTAPI *t_open_dir_fn)(HANDLE *, ACCESS_MASK, t_attr *);
typedef LONG(NTAPI *t_create_event_fn)(HANDLE *, ACCESS_MASK, t_attr *, int, BOOLEAN);
typedef LONG(NTAPI *t_create_link_fn)(HANDLE *, ACCESS_MASK, t_attr *, t_ustr *);
typedef LONG(NTAPI *t_close_fn)(HANDLE);

static void t_attr_init(t_attr *oa, t_ustr *us, const wchar_t *name, size_t length, ULONG attributes)
{
    us->Length = us->MaximumLength = (USHORT)(length * sizeof(wchar_t));
    us->Buffer = (WCHAR *)name;
    oa->Length = (ULONG)sizeof(*oa);
    oa->RootDirectory = NULL;
    oa->ObjectName = us;
    oa->Attributes = attributes;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQualityOfService = NULL;
}

static bool nt_dir_exists(const char *path)
{
    t_open_dir_fn open_dir = (t_open_dir_fn)xxsnap_win_ntdll("NtOpenDirectoryObject");
    t_close_fn close_fn = (t_close_fn)xxsnap_win_ntdll("NtClose");
    wchar_t *w = xxsnap_win_wide(path);
    t_ustr us;
    t_attr oa;
    HANDLE h = NULL;
    LONG st;
    if (!open_dir || !close_fn || !w) { free(w); return false; }
    t_attr_init(&oa, &us, w, wcslen(w), 0x40 /* OBJ_CASE_INSENSITIVE */);
    st = open_dir(&h, 0x0001 /* DIRECTORY_QUERY */, &oa);
    free(w);
    if (st < 0) return false;
    close_fn(h);
    return true;
}

/* A named event created with a counted name (NUL and lone surrogates allowed). */
static HANDLE nt_event(HANDLE root, const wchar_t *full, size_t length)
{
    t_create_event_fn create = (t_create_event_fn)xxsnap_win_ntdll("NtCreateEvent");
    t_ustr us;
    t_attr oa;
    HANDLE h = NULL;
    LONG st;
    if (!create || length > 32767) return NULL;
    t_attr_init(&oa, &us, full, length, 0);
    oa.RootDirectory = root;
    st = create(&h, EVENT_ALL_ACCESS, &oa, 0 /* NotificationEvent */, FALSE);
    if (st < 0) {
        fprintf(stderr, "NtCreateEvent (%zu characters): 0x%08lX\n", length, (unsigned long)st);
        return NULL;
    }
    return h;
}

/* Object directory / symbolic link with a counted name, relative to root
 * (NULL = absolute name). */
static HANDLE nt_directory(HANDLE root, const wchar_t *name, size_t length, LONG *status)
{
    t_open_dir_fn create = (t_open_dir_fn)xxsnap_win_ntdll("NtCreateDirectoryObject");
    t_ustr us;
    t_attr oa;
    HANDLE h = NULL;
    *status = -1;
    if (!create) return NULL;
    t_attr_init(&oa, &us, name, length, 0);
    oa.RootDirectory = root;
    *status = create(&h, 0xF000F /* DIRECTORY_ALL_ACCESS */, &oa);
    return *status < 0 ? NULL : h;
}

static HANDLE nt_symlink(HANDLE root, const wchar_t *name, size_t length, const wchar_t *target)
{
    t_create_link_fn create = (t_create_link_fn)xxsnap_win_ntdll("NtCreateSymbolicLinkObject");
    t_ustr us, ut;
    t_attr oa;
    HANDLE h = NULL;
    LONG st;
    if (!create) return NULL;
    t_attr_init(&oa, &us, name, length, 0);
    oa.RootDirectory = root;
    ut.Length = ut.MaximumLength = (USHORT)(wcslen(target) * sizeof(wchar_t));
    ut.Buffer = (WCHAR *)target;
    st = create(&h, 0xF0001 /* SYMBOLIC_LINK_ALL_ACCESS */, &oa, &ut);
    if (st < 0) {
        fprintf(stderr, "NtCreateSymbolicLinkObject: 0x%08lX\n", (unsigned long)st);
        return NULL;
    }
    return h;
}

/* ---------------------------------------------- drive letter cleanup */

static wchar_t g_letter;
static wchar_t g_marker[64];

static bool drive_is_ours(wchar_t letter)
{
    wchar_t dev[3], buf[1024];
    dev[0] = letter;
    dev[1] = L':';
    dev[2] = 0;
    if (!QueryDosDeviceW(dev, buf, (DWORD)XXSNAP_COUNTOF(buf))) return false;
    return !_wcsicmp(buf, L"\\??\\C:\\Windows") || !_wcsicmp(buf, L"\\??\\C:\\Users");
}

static void remove_drive(wchar_t letter)
{
    wchar_t dev[3];
    int i;
    dev[0] = letter;
    dev[1] = L':';
    dev[2] = 0;
    for (i = 0; i < 8 && drive_is_ours(letter); ++i) DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL);
}

static void remove_marker(const wchar_t *name)
{
    wchar_t buf[512];
    int i;
    for (i = 0; i < 8 && QueryDosDeviceW(name, buf, (DWORD)XXSNAP_COUNTOF(buf)); ++i)
        DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_RAW_TARGET_PATH, name, NULL);
}

static void cleanup_drive(void)
{
    if (g_letter) remove_drive(g_letter);
    if (g_marker[0]) remove_marker(g_marker);
    g_letter = 0;
    g_marker[0] = 0;
}

static BOOL WINAPI ctrl_handler(DWORD type)
{
    (void)type;
    cleanup_drive();
    return FALSE;
}

static LONG WINAPI crash_filter(EXCEPTION_POINTERS *info)
{
    (void)info;
    cleanup_drive();
    return EXCEPTION_CONTINUE_SEARCH;
}

/* A drive letter carries no prefix, so every definition goes with a marker
 * device "xxsnap_test_<pid>_drive_<letter>" defined first and removed last;
 * a crashed run leaves the marker, and the letter is removed only when it
 * still points to one of the two test targets. */
static void cleanup_leftovers(void)
{
    DWORD size = 65536, n = 0;
    wchar_t *buf = NULL, *p;
    int attempt;
    for (attempt = 0; attempt < 8; ++attempt) {
        buf = (wchar_t *)malloc(size * sizeof(wchar_t));
        if (!buf) return;
        n = QueryDosDeviceW(NULL, buf, size);
        if (n) break;
        free(buf);
        buf = NULL;
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return;
        size *= 2;
    }
    if (!buf) return;
    /* DefineDosDeviceW stores device names upper-cased. */
    for (p = buf; p < buf + n && *p; p += wcslen(p) + 1) {
        const wchar_t *d = NULL, *q;
        if (_wcsnicmp(p, L"xxsnap_test_", 12)) continue;
        for (q = p; *q; ++q)
            if (!_wcsnicmp(q, L"_drive_", 7)) d = q;
        if (d && d[7] && !d[8] && drive_is_ours(d[7])) {
            remove_drive(d[7]);
            fprintf(stderr, "removed leftover drive letter %lc: of an earlier run\n", (wint_t)d[7]);
        }
        remove_marker(p);
        fprintf(stderr, "removed leftover marker %ls\n", p);
    }
    free(buf);
}

/* ------------------------------------------------------------ helpers */

static double g_last_seconds;

static bool capture(const char *path, const char *const *roots, size_t count)
{
    xxsnap_capture_options o;
    char error[512];
    xxsnap_status st;
    LARGE_INTEGER t0, t1, f;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_OBJECTS;
    o.object_roots = roots;
    o.object_root_count = count;
    QueryPerformanceCounter(&t0);
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    QueryPerformanceCounter(&t1);
    QueryPerformanceFrequency(&f);
    g_last_seconds = (double)(t1.QuadPart - t0.QuadPart) / (double)f.QuadPart;
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

static xxsnap_diff *compare(const char *a, const char *b, bool with_volatile)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    xxsnap_status st;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    co.compare_volatile = with_volatile;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare %s -> %s: %s %s", a, b, xxsnap_status_string(st), error);
    return st == XXSNAP_OK ? d : NULL;
}

static bool flat_changes(const xxsnap_diff *d, xxsnap_change_list *out)
{
    xxsnap_diff_filter f;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_OBJECTS;
    f.flat = true;
    return xxsnap_diff_children(d, 0, &f, 0, 0, out) == XXSNAP_OK;
}

/* A field of a change row (after for added/modified, before for removed). */
static char *diff_field(const xxsnap_diff *d, int64_t id, const char *field, bool after)
{
    xxsnap_field_change_list fl;
    size_t i;
    char *r = NULL;
    if (xxsnap_diff_fields(d, id, &fl) != XXSNAP_OK) return NULL;
    for (i = 0; i < fl.count; ++i) {
        const char *s;
        if (strcmp(fl.items[i].field, field)) continue;
        s = after ? fl.items[i].after : fl.items[i].before;
        if (s) r = xxsnap_strdup(s);
        break;
    }
    xxsnap_field_change_list_free(&fl);
    return r;
}

static void snap_path(char *out, size_t capacity, const char *dir, const char *name)
{
    snprintf(out, capacity, "%s\\%s.xxsnap", dir, name);
}

/* ------------------------------------------------- reading a snapshot */

typedef struct snap_row {
    char *path, *type, *target, *error;
    int kind, state;
    int64_t parent;
} snap_row;

typedef struct snap_table {
    snap_row *rows;            /* index = node id; path NULL = no node */
    size_t count;
} snap_table;

static void snap_free(snap_table *t)
{
    size_t i;
    for (i = 0; i < t->count; ++i) {
        free(t->rows[i].path);
        free(t->rows[i].type);
        free(t->rows[i].target);
        free(t->rows[i].error);
    }
    free(t->rows);
    memset(t, 0, sizeof(*t));
}

static char *column_escaped(xxsql_stmt *st, int col)
{
    xxsnap_sb sb;
    size_t n = 0;
    const void *p;
    if (xxsql_column_type(st, col) == XXSQL_NULL) return NULL;
    p = xxsql_column_blob(st, col, &n);
    xxsnap_sb_init(&sb);
    if (!xxsnap_escape_name(&sb, p ? p : "", p ? n : 0)) { xxsnap_sb_free(&sb); return NULL; }
    return xxsnap_sb_take(&sb);
}

static bool snap_load(const char *file, snap_table *t)
{
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    char error[512];
    xxsnap_sb label, path;
    bool ok = true;
    memset(t, 0, sizeof(*t));
    if (xxsnap_db_open_verified(file, false, &db, error, sizeof(error)) != XXSNAP_OK) {
        CHECK_MSG(false, "open %s: %s", file, error);
        return false;
    }
    if (xxsql_prepare(db, "SELECT n.id, n.parent, n.name, n.kind, n.state, n.error, d.type, d.target FROM node n "
                          "LEFT JOIN object d ON d.id = n.id WHERE n.provider = 4 ORDER BY n.id", &st, NULL) != XXSQL_OK) {
        CHECK_MSG(false, "prepare: %s", xxsql_error(db));
        xxsql_close(db);
        return false;
    }
    xxsnap_sb_init(&label);
    xxsnap_sb_init(&path);
    while (ok && xxsql_step(st) == XXSQL_ROW) {
        int64_t id = xxsql_column_int64(st, 0), parent = xxsql_column_int64(st, 1);
        size_t n = 0;
        const void *name = xxsql_column_blob(st, 2, &n);
        snap_row *r;
        if (id <= 0 || id > 100000000) { ok = false; break; }
        if ((size_t)id >= t->count) {
            size_t cap = t->count ? t->count : 1024;
            snap_row *p;
            while (cap <= (size_t)id) cap *= 2;
            p = (snap_row *)realloc(t->rows, cap * sizeof(snap_row));
            if (!p) { ok = false; break; }
            memset(p + t->count, 0, (cap - t->count) * sizeof(snap_row));
            t->rows = p;
            t->count = cap;
        }
        r = &t->rows[id];
        xxsnap_sb_clear(&label);
        xxsnap_escape_name(&label, name ? name : "", name ? n : 0);
        xxsnap_join_path(&path, (parent > 0 && (size_t)parent < t->count && t->rows[parent].path) ? t->rows[parent].path : "",
                         '\\', xxsnap_sb_cstr(&label));
        r->path = xxsnap_strdup(xxsnap_sb_cstr(&path));
        r->parent = parent;
        r->kind = (int)xxsql_column_int64(st, 3);
        r->state = (int)xxsql_column_int64(st, 4);
        r->error = xxsql_column_type(st, 5) == XXSQL_NULL ? NULL : xxsnap_strdup(xxsql_column_text(st, 5, NULL));
        r->type = column_escaped(st, 6);
        r->target = column_escaped(st, 7);
        if (!r->path) ok = false;
    }
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&path);
    xxsql_finalize(st);
    xxsql_close(db);
    CHECK_MSG(ok, "reading %s failed", file);
    return ok;
}

static const snap_row *snap_find(const snap_table *t, const char *path)
{
    size_t i;
    for (i = 0; i < t->count; ++i)
        if (t->rows[i].path && !strcmp(t->rows[i].path, path)) return &t->rows[i];
    return NULL;
}

typedef struct snap_stats {
    uint64_t nodes, roots, dirs, links, others, denied, errors, links_without_target, links_without_time;
} snap_stats;

static void snap_count(const snap_table *t, snap_stats *s)
{
    size_t i;
    memset(s, 0, sizeof(*s));
    for (i = 0; i < t->count; ++i) {
        const snap_row *r = &t->rows[i];
        if (!r->path) continue;
        s->nodes++;
        if (!r->parent) s->roots++;
        if (r->kind == XXSNAP_KIND_OBJ_DIRECTORY) s->dirs++;
        else if (r->kind == XXSNAP_KIND_OBJ_SYMLINK) {
            s->links++;
            if (!r->target) s->links_without_target++;
        } else s->others++;
        if (r->state == XXSNAP_STATE_DENIED) s->denied++;
        else if (r->state == XXSNAP_STATE_ERROR) s->errors++;
    }
}

static const char *kind_word(int kind)
{
    return kind == XXSNAP_KIND_OBJ_DIRECTORY ? "dir" : kind == XXSNAP_KIND_OBJ_SYMLINK ? "link" : "other";
}

static char *snapshot_warning(const char *file)
{
    xxsnap_snapshot *s = NULL;
    char error[256], *r = NULL;
    const char *w;
    if (xxsnap_open(file, &s, error, sizeof(error)) != XXSNAP_OK) return NULL;
    w = xxsnap_provider_warning(s, XXSNAP_PROVIDER_OBJECTS);
    if (w) r = xxsnap_strdup(w);
    xxsnap_close(s);
    return r;
}

static int64_t file_size(const char *path)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    wchar_t *w = xxsnap_win_wide(path);
    int64_t n = -1;
    if (w && GetFileAttributesExW(w, GetFileExInfoStandard, &a))
        n = (int64_t)(((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow);
    free(w);
    return n;
}

/* --------------------------------------------- expected change checks */

typedef struct expect {
    const char *name;       /* display name */
    const char *type;
    bool found;
} expect;

/* Our changes (names with prefix) must be exactly the expected ones with
 * the expected change kind and type; other processes' churn is counted. */
static void check_ours(const xxsnap_diff *d, const char *root, const char *prefix, expect *e, size_t n, int change,
                       const char *what)
{
    xxsnap_change_list l;
    size_t i, j, ours = 0, foreign[6] = { 0, 0, 0, 0, 0, 0 };
    xxsnap_sb want;
    if (!flat_changes(d, &l)) { CHECK_MSG(false, "%s: cannot list changes", what); return; }
    xxsnap_sb_init(&want);
    for (j = 0; j < n; ++j) e[j].found = false;
    for (i = 0; i < l.count; ++i) {
        const xxsnap_change *c = &l.items[i];
        char *type;
        if (strncmp(c->name, prefix, strlen(prefix))) {
            if (c->change >= 0 && c->change < 6) foreign[c->change]++;
            continue;
        }
        ours++;
        for (j = 0; j < n; ++j)
            if (!strcmp(c->name, e[j].name)) break;
        CHECK_MSG(j < n, "%s: unexpected change of ours: %s %.200s", what, xxsnap_change_name(c->change), c->path);
        if (j == n) continue;
        CHECK_MSG(!e[j].found, "%s: %s reported twice", what, e[j].name);
        e[j].found = true;
        CHECK_MSG(c->change == change, "%s: %.200s is %s", what, c->name, xxsnap_change_name(c->change));
        CHECK_MSG(c->kind == XXSNAP_KIND_OBJ_OTHER, "%s: %.200s kind %d", what, c->name, c->kind);
        CHECK_MSG(!c->inherited, "%s: %.200s inherited", what, c->name);
        xxsnap_join_path(&want, root, '\\', e[j].name);
        CHECK_MSG(!strcmp(c->path, xxsnap_sb_cstr(&want)), "%s: path %.200s", what, c->path);
        type = diff_field(d, c->id, "type", change != XXSNAP_CHANGE_REMOVED);
        CHECK_MSG(type && !strcmp(type, e[j].type), "%s: %.200s type %s, expected %s", what, c->name,
                  type ? type : "(null)", e[j].type);
        free(type);
    }
    for (j = 0; j < n; ++j) CHECK_MSG(e[j].found, "%s: %.200s not reported", what, e[j].name);
    printf("%s: %zu changes of ours (%zu expected); other processes meanwhile: +%zu -%zu *%zu\n", what, ours, n,
           foreign[XXSNAP_CHANGE_ADDED], foreign[XXSNAP_CHANGE_REMOVED], foreign[XXSNAP_CHANGE_MODIFIED]);
    xxsnap_sb_free(&want);
    xxsnap_change_list_free(&l);
}

/* ----------------------------------------------------- named objects */

static void test_named_objects(const char *dir, const char *bno, DWORD pid)
{
    char a[600], b[600], c[600], prefix[64], names[3][96], display[3][96];
    const char *roots[1];
    static const char *const suffix[3] = { "event", "mutex", "section" };
    expect e[3];
    HANDLE h[3] = { NULL, NULL, NULL };
    wchar_t *w;
    xxsnap_diff *d;
    size_t i;

    roots[0] = bno;
    snprintf(prefix, sizeof(prefix), T_PREFIX "%lu_", (unsigned long)pid);
    snap_path(a, sizeof(a), dir, "bno_a");
    snap_path(b, sizeof(b), dir, "bno_b");
    snap_path(c, sizeof(c), dir, "bno_c");
    for (i = 0; i < 3; ++i) {
        snprintf(names[i], sizeof(names[i]), "%s%s", prefix, suffix[i]);
        snprintf(display[i], sizeof(display[i]), "%s", names[i]);
        e[i].name = display[i];
        e[i].found = false;
    }
    e[0].type = "Event";
    e[1].type = "Mutant";
    e[2].type = "Section";

    if (!capture(a, roots, 1)) return;
    printf("BaseNamedObjects capture A: %.3f s\n", g_last_seconds);
    w = xxsnap_win_wide(names[0]);
    h[0] = w ? CreateEventW(NULL, TRUE, FALSE, w) : NULL;
    CHECK_MSG(h[0] && GetLastError() != ERROR_ALREADY_EXISTS, "CreateEventW: %lu", GetLastError());
    free(w);
    w = xxsnap_win_wide(names[1]);
    h[1] = w ? CreateMutexW(NULL, FALSE, w) : NULL;
    CHECK_MSG(h[1] && GetLastError() != ERROR_ALREADY_EXISTS, "CreateMutexW: %lu", GetLastError());
    free(w);
    w = xxsnap_win_wide(names[2]);
    h[2] = w ? CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, w) : NULL;
    CHECK_MSG(h[2] && GetLastError() != ERROR_ALREADY_EXISTS, "CreateFileMappingW: %lu", GetLastError());
    free(w);
    capture(b, roots, 1);
    for (i = 0; i < 3; ++i)
        if (h[i]) CloseHandle(h[i]);
    capture(c, roots, 1);

    d = compare(a, b, false);
    if (d) {
        check_ours(d, bno, prefix, e, 3, XXSNAP_CHANGE_ADDED, "A->B");
        if (g_failures) test_dump(d);
        xxsnap_diff_close(d);
    }
    d = compare(b, c, false);
    if (d) {
        check_ours(d, bno, prefix, e, 3, XXSNAP_CHANGE_REMOVED, "B->C");
        xxsnap_diff_close(d);
    }
    {
        snap_table t;
        if (snap_load(b, &t)) {
            snap_stats s;
            snap_count(&t, &s);
            CHECK(s.roots == 1);
            CHECK_MSG(t.count > 1 && t.rows[1].path && !strcmp(t.rows[1].path, bno) && t.rows[1].state == XXSNAP_STATE_OK,
                      "root of B: %s", t.count > 1 && t.rows[1].path ? t.rows[1].path : "(none)");
            printf("BaseNamedObjects B: %llu nodes (%llu directories, %llu symbolic links, %llu other)\n",
                   (unsigned long long)s.nodes, (unsigned long long)s.dirs, (unsigned long long)s.links,
                   (unsigned long long)s.others);
            snap_free(&t);
        }
    }
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
    xxsnap_platform_remove(c);
}

/* ------------------------------------------------------------ odd names */

static void test_odd_names(const char *dir, const char *bno, DWORD pid)
{
    char a[600], b[600], prefix[64], display[2][96], *long_display = NULL;
    const char *roots[1];
    expect e[3];
    HANDLE h[3] = { NULL, NULL, NULL };
    wchar_t *wbno = xxsnap_win_wide(bno), *full = NULL;
    size_t bno_len, base, i, long_len;
    xxsnap_diff *d;
    char tail[64];

    roots[0] = bno;
    snprintf(prefix, sizeof(prefix), T_PREFIX "%lu_", (unsigned long)pid);
    snap_path(a, sizeof(a), dir, "odd_a");
    snap_path(b, sizeof(b), dir, "odd_b");
    if (!wbno) { CHECK(false); return; }
    bno_len = wcslen(wbno);
    full = (wchar_t *)malloc(32768 * sizeof(wchar_t));
    if (!full) { free(wbno); CHECK(false); return; }
    wmemcpy(full, wbno, bno_len);
    full[bno_len] = L'\\';
    base = bno_len + 1;
    for (i = 0; prefix[i]; ++i) full[base + i] = (wchar_t)prefix[i];
    base += i;

    /* "<prefix>odd_" + U+D800 + "x", "<prefix>nul" + U+0000 + "x", and a name
     * filling the whole 32766-character path (the oversized-entry trap itself
     * is tested in test_structure, in a directory of its own). */
    snprintf(display[0], sizeof(display[0]), "%sodd_\\uD800x", prefix);
    snprintf(display[1], sizeof(display[1]), "%snul\\x00x", prefix);
    long_len = 32766 - base;
    long_display = (char *)malloc(strlen(prefix) + long_len + 1);
    if (!long_display) { free(full); free(wbno); CHECK(false); return; }
    snprintf(long_display, strlen(prefix) + 6, "%slong_", prefix);
    memset(long_display + strlen(prefix) + 5, 'L', long_len - 5);
    long_display[strlen(prefix) + long_len] = 0;
    e[0].name = display[0];
    e[1].name = display[1];
    e[2].name = long_display;
    e[0].type = e[1].type = e[2].type = "Event";

    if (!capture(a, roots, 1)) goto done;
    snprintf(tail, sizeof(tail), "odd_");
    for (i = 0; tail[i]; ++i) full[base + i] = (wchar_t)tail[i];
    full[base + i] = (wchar_t)0xD800;
    full[base + i + 1] = L'x';
    h[0] = nt_event(NULL, full, base + i + 2);
    snprintf(tail, sizeof(tail), "nul");
    for (i = 0; tail[i]; ++i) full[base + i] = (wchar_t)tail[i];
    full[base + i] = 0;
    full[base + i + 1] = L'x';
    h[1] = nt_event(NULL, full, base + i + 2);
    snprintf(tail, sizeof(tail), "long_");
    for (i = 0; tail[i]; ++i) full[base + i] = (wchar_t)tail[i];
    for (; i < long_len; ++i) full[base + i] = L'L';
    h[2] = nt_event(NULL, full, base + long_len);
    CHECK_MSG(h[0] && h[1] && h[2], "odd-name events: %p %p %p", (void *)h[0], (void *)h[1], (void *)h[2]);
    printf("odd names: long name %zu characters\n", strlen(long_display));
    capture(b, roots, 1);
    for (i = 0; i < 3; ++i)
        if (h[i]) CloseHandle(h[i]);
    d = compare(a, b, false);
    if (d) {
        check_ours(d, bno, prefix, e, 3, XXSNAP_CHANGE_ADDED, "odd names");
        xxsnap_diff_close(d);
    }
done:
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
    free(long_display);
    free(full);
    free(wbno);
}

/* -------------------------------------------- drive letter symlink */

static bool logon_dosdevices(char *out, size_t capacity)
{
    HANDLE token;
    TOKEN_STATISTICS ts;
    DWORD got = 0;
    bool ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    ok = GetTokenInformation(token, TokenStatistics, &ts, (DWORD)sizeof(ts), &got) != 0;
    CloseHandle(token);
    if (!ok) return false;
    snprintf(out, capacity, "\\Sessions\\0\\DosDevices\\%08lx-%08lx", (unsigned long)ts.AuthenticationId.HighPart,
             (unsigned long)ts.AuthenticationId.LowPart);
    return true;
}

static wchar_t pick_drive(void)
{
    DWORD mask = GetLogicalDrives();
    wchar_t l, dev[3], buf[512];
    dev[1] = L':';
    dev[2] = 0;
    for (l = L'Z'; l >= L'D'; --l) {
        if (mask & (1u << (l - L'A'))) continue;
        dev[0] = l;
        if (QueryDosDeviceW(dev, buf, (DWORD)XXSNAP_COUNTOF(buf))) continue;
        return l;
    }
    return 0;
}

static void test_symlink(const char *dir, DWORD pid)
{
    char root[128], x[600], y[600], marker[64], want[200], *s;
    const char *roots[1];
    wchar_t dev[3], buf[512], *wm;
    bool existed;
    xxsnap_diff *d;
    xxsnap_change_list l;

    if (!logon_dosdevices(root, sizeof(root))) { CHECK_MSG(false, "TokenStatistics: %lu", GetLastError()); return; }
    roots[0] = root;
    existed = nt_dir_exists(root);
    g_letter = pick_drive();
    CHECK_MSG(g_letter != 0, "no free drive letter");
    if (!g_letter) return;
    dev[0] = g_letter;
    dev[1] = L':';
    dev[2] = 0;
    snprintf(marker, sizeof(marker), T_PREFIX "%lu_drive_%c", (unsigned long)pid, (char)g_letter);
    wm = xxsnap_win_wide(marker);
    if (!wm) { g_letter = 0; CHECK(false); return; }
    wcsncpy(g_marker, wm, XXSNAP_COUNTOF(g_marker) - 1);
    free(wm);
    CHECK_MSG(DefineDosDeviceW(DDD_RAW_TARGET_PATH, g_marker, L"\\Device\\Null"), "marker: %lu", GetLastError());
    CHECK_MSG(nt_dir_exists(root), "logon DosDevices directory %s does not exist", root);
    printf("symlink: logon DosDevices %s (existed before: %s), drive %lc:\n", root, existed ? "yes" : "no",
           (wint_t)g_letter);
    snap_path(x, sizeof(x), dir, "dos_x");
    snap_path(y, sizeof(y), dir, "dos_y");

    CHECK_MSG(DefineDosDeviceW(0, dev, L"C:\\Windows"), "DefineDosDeviceW: %lu", GetLastError());
    CHECK(QueryDosDeviceW(dev, buf, (DWORD)XXSNAP_COUNTOF(buf)) && !_wcsicmp(buf, L"\\??\\C:\\Windows"));
    capture(x, roots, 1);
    CHECK_MSG(DefineDosDeviceW(DDD_REMOVE_DEFINITION, dev, NULL), "remove: %lu", GetLastError());
    CHECK_MSG(DefineDosDeviceW(0, dev, L"C:\\Users"), "DefineDosDeviceW: %lu", GetLastError());
    CHECK(QueryDosDeviceW(dev, buf, (DWORD)XXSNAP_COUNTOF(buf)) && !_wcsicmp(buf, L"\\??\\C:\\Users"));
    capture(y, roots, 1);
    {
        wchar_t copy[64];
        wcscpy(copy, g_marker);
        cleanup_drive();
        CHECK_MSG(!QueryDosDeviceW(dev, buf, (DWORD)XXSNAP_COUNTOF(buf)), "drive letter still defined");
        CHECK_MSG(!QueryDosDeviceW(copy, buf, (DWORD)XXSNAP_COUNTOF(buf)), "marker still defined");
    }

    snprintf(want, sizeof(want), "%s\\%c:", root, (char)dev[0]);
    {
        snap_table t;
        if (snap_load(x, &t)) {
            const snap_row *r = snap_find(&t, want);
            snap_stats st;
            snap_count(&t, &st);
            CHECK_MSG(r != NULL, "%s not in snapshot X", want);
            if (r) {
                CHECK(r->kind == XXSNAP_KIND_OBJ_SYMLINK && r->state == XXSNAP_STATE_OK);
                CHECK_MSG(r->type && !strcmp(r->type, "SymbolicLink"), "type %s", r->type ? r->type : "(null)");
                CHECK_MSG(r->target && !strcmp(r->target, "\\??\\C:\\Windows"), "target %s", r->target ? r->target : "(null)");
            }
            printf("symlink: DosDevices X: %llu nodes (%llu symbolic links)\n", (unsigned long long)st.nodes,
                   (unsigned long long)st.links);
            snap_free(&t);
        }
    }
    {
        xxsnap_snapshot *snap = NULL;
        char error[256];
        if (xxsnap_open(x, &snap, error, sizeof(error)) == XXSNAP_OK) {
            xxsnap_node_list top, kids;
            size_t i, k;
            bool seen = false;
            if (xxsnap_children(snap, XXSNAP_PROVIDER_OBJECTS, 0, 0, 0, &top) == XXSNAP_OK) {
                if (top.count == 1 &&
                    xxsnap_children(snap, XXSNAP_PROVIDER_OBJECTS, top.items[0].id, 0, 0, &kids) == XXSNAP_OK) {
                    for (i = 0; i < kids.count; ++i) {
                        xxsnap_field_list fl;
                        if (kids.items[i].name[0] != (char)dev[0] || strcmp(kids.items[i].name + 1, ":")) continue;
                        if (xxsnap_node_fields(snap, kids.items[i].id, &fl) != XXSNAP_OK) continue;
                        for (k = 0; k < fl.count; ++k)
                            if (!strcmp(fl.items[k].name, "created")) {
                                SYSTEMTIME now;
                                char year[8];
                                GetSystemTime(&now);
                                snprintf(year, sizeof(year), "%04u", (unsigned)now.wYear);
                                seen = true;
                                CHECK_MSG(fl.items[k].value && !strncmp(fl.items[k].value, year, 4), "created %s",
                                          fl.items[k].value ? fl.items[k].value : "(null)");
                                if (fl.items[k].value) printf("symlink: created %s\n", fl.items[k].value);
                            }
                        xxsnap_field_list_free(&fl);
                    }
                    xxsnap_node_list_free(&kids);
                }
                xxsnap_node_list_free(&top);
            }
            CHECK_MSG(seen, "no created field for the drive letter");
            xxsnap_close(snap);
        } else CHECK_MSG(false, "open X: %s", error);
    }

    d = compare(x, y, false);
    if (d) {
        xxsnap_change c;
        size_t i;
        CHECK(flat_changes(d, &l));
        CHECK_MSG(l.count == 1, "X->Y: %zu changes, expected 1", l.count);
        for (i = 0; i < l.count; ++i)
            if (strcmp(l.items[i].path, want))
                fprintf(stderr, "  other change: %s %s\n", xxsnap_change_name(l.items[i].change), l.items[i].path);
        xxsnap_change_list_free(&l);
        if (test_find_change(d, XXSNAP_PROVIDER_OBJECTS, want, &c)) {
            CHECK_MSG(c.change == XXSNAP_CHANGE_MODIFIED, "%s is %s", c.path, xxsnap_change_name(c.change));
            CHECK(c.kind == XXSNAP_KIND_OBJ_SYMLINK);
            s = diff_field(d, c.id, "target", false);
            CHECK_MSG(s && !strcmp(s, "\\??\\C:\\Windows"), "before %s", s ? s : "(null)");
            printf("symlink: %s target %s", c.path, s ? s : "(null)");
            free(s);
            s = diff_field(d, c.id, "target", true);
            CHECK_MSG(s && !strcmp(s, "\\??\\C:\\Users"), "after %s", s ? s : "(null)");
            printf(" -> %s\n", s ? s : "(null)");
            free(s);
            s = diff_field(d, c.id, "created", true);
            CHECK_MSG(s == NULL, "created reported without --compare-volatile: %s", s ? s : "");
            free(s);
            test_change_free(&c);
        } else CHECK_MSG(false, "%s not reported", want);
        xxsnap_diff_close(d);
    }
    d = compare(x, y, true);
    if (d) {
        if (flat_changes(d, &l)) {
            if (l.count) {
                s = diff_field(d, l.items[0].id, "created", true);
                printf("symlink: with volatile fields: %zu changes, created after = %s\n", l.count, s ? s : "(unchanged)");
                free(s);
            }
            xxsnap_change_list_free(&l);
        }
        xxsnap_diff_close(d);
    }
    xxsnap_platform_remove(x);
    xxsnap_platform_remove(y);
}

/* ------------------------------------- directories we create ourselves */

#define T_DEEP 260

/* A directory whose name holds a NUL, with a symbolic link named with a lone
 * surrogate and an event inside (children are opened relative to their
 * parent with counted names, so this must walk), and a chain of T_DEEP
 * nested directories that ends at the provider's depth bound. */
static void test_structure(const char *dir, const char *bno, DWORD pid)
{
    char path[600], prefix[64], *warning;
    const char *roots[1];
    wchar_t *wbno = xxsnap_win_wide(bno), name[160];
    HANDLE odd = NULL, link = NULL, ev = NULL, long_link = NULL, deep[T_DEEP + 1];
    wchar_t long_target[3100];
    char long_target_text[3100];
    size_t n, i, base;
    LONG st;
    int depth;
    snap_table t;
    xxsnap_sb want;

    memset(deep, 0, sizeof(deep));
    roots[0] = bno;
    snprintf(prefix, sizeof(prefix), T_PREFIX "%lu_", (unsigned long)pid);
    snap_path(path, sizeof(path), dir, "structure");
    if (!wbno) { CHECK(false); return; }
    n = wcslen(wbno);
    wmemcpy(name, wbno, n);
    name[n++] = L'\\';
    for (i = 0; prefix[i]; ++i) name[n++] = (wchar_t)prefix[i];
    base = n;
    wmemcpy(name + n, L"dir", 3);
    n += 3;
    name[n++] = 0;
    name[n++] = L'x';
    odd = nt_directory(NULL, name, n, &st);
    if (!odd) {
        printf("structure: cannot create a directory in %s (0x%08lX); skipped\n", bno, (unsigned long)st);
        free(wbno);
        return;
    }
    {
        wchar_t lname[4] = { L'l', L'n', L'k', (wchar_t)0xD800 };
        link = nt_symlink(odd, lname, 4, L"\\Device\\Null");
        ev = nt_event(odd, L"ev", 2);
        /* A 3000-character target: more than the first 1 KB target buffer. */
        wcscpy(long_target, L"\\Device\\");
        strcpy(long_target_text, "\\Device\\");
        for (i = 8; i < 3008; ++i) {
            long_target[i] = L'T';
            long_target_text[i] = 'T';
        }
        long_target[i] = 0;
        long_target_text[i] = 0;
        long_link = nt_symlink(odd, L"longlink", 8, long_target);
    }
    CHECK_MSG(link && ev && long_link, "objects inside the odd directory: %p %p %p", (void *)link, (void *)ev,
              (void *)long_link);
    wmemcpy(name + base, L"deep", 4);
    deep[0] = nt_directory(NULL, name, base + 4, &st);
    CHECK_MSG(deep[0] != NULL, "deep root: 0x%08lX", (unsigned long)st);
    for (depth = 1; deep[0] && depth <= T_DEEP; ++depth) {
        deep[depth] = nt_directory(deep[depth - 1], L"d", 1, &st);
        if (!deep[depth]) { CHECK_MSG(false, "nested directory %d: 0x%08lX", depth, (unsigned long)st); break; }
    }

    capture(path, roots, 1);
    for (depth = T_DEEP; depth >= 0; --depth)
        if (deep[depth]) CloseHandle(deep[depth]);
    if (ev) CloseHandle(ev);
    if (link) CloseHandle(link);
    if (long_link) CloseHandle(long_link);
    CloseHandle(odd);
    free(wbno);

    xxsnap_sb_init(&want);
    if (snap_load(path, &t)) {
        const snap_row *r;
        size_t deepest = 0, cut = 0;
        xxsnap_sb_printf(&want, "%s\\%sdir\\x00x", bno, prefix);
        r = snap_find(&t, xxsnap_sb_cstr(&want));
        CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_DIRECTORY && r->state == XXSNAP_STATE_OK, "%s: %s", want.data,
                  r ? (r->error ? r->error : "ok") : "missing");
        xxsnap_sb_puts(&want, "\\lnk\\uD800");
        r = snap_find(&t, xxsnap_sb_cstr(&want));
        CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_SYMLINK && r->state == XXSNAP_STATE_OK && r->target &&
                  !strcmp(r->target, "\\Device\\Null"), "%s: %s", want.data, r ? (r->target ? r->target : "no target") : "missing");
        xxsnap_sb_clear(&want);
        xxsnap_sb_printf(&want, "%s\\%sdir\\x00x\\ev", bno, prefix);
        r = snap_find(&t, xxsnap_sb_cstr(&want));
        CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_OTHER && r->type && !strcmp(r->type, "Event"), "%s", want.data);
        xxsnap_sb_clear(&want);
        xxsnap_sb_printf(&want, "%s\\%sdir\\x00x\\longlink", bno, prefix);
        r = snap_find(&t, xxsnap_sb_cstr(&want));
        CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_SYMLINK && r->target && !strcmp(r->target, long_target_text),
                  "%s: target %.40s... (%zu characters)", want.data, r && r->target ? r->target : "(none)",
                  r && r->target ? strlen(r->target) : (size_t)0);
        /* The chain: root (depth 0) -> deep (1) -> d (2) ...; a directory at
         * depth 256 is recorded with an error and not walked. */
        xxsnap_sb_clear(&want);
        xxsnap_sb_printf(&want, "%s\\%sdeep", bno, prefix);
        for (i = 0; i < t.count; ++i) {
            const snap_row *q = &t.rows[i];
            size_t levels = 1;
            const char *p;
            if (!q->path || strncmp(q->path, want.data, want.size)) continue;
            for (p = q->path + want.size; (p = strstr(p, "\\d")) != NULL; p += 2) ++levels;
            if (levels > deepest) deepest = levels;
            if (q->state == XXSNAP_STATE_ERROR) {
                ++cut;
                CHECK_MSG(levels == 256 && q->error && strstr(q->error, "depth limit"), "cut at depth %zu: %s", levels,
                          q->error ? q->error : "");
            }
        }
        CHECK_MSG(deepest == 256 && cut == 1, "deepest %zu, cut %zu", deepest, cut);
        printf("structure: NUL-named directory walked, lone-surrogate symbolic link read, chain of %d directories "
               "recorded to depth %zu (one node at the bound)\n", T_DEEP + 1, deepest);
        snap_free(&t);
    }
    warning = snapshot_warning(path);
    CHECK_MSG(warning && strstr(warning, "depth limit"), "depth warning missing: %s", warning ? warning : "(none)");
    free(warning);
    xxsnap_sb_free(&want);
    xxsnap_platform_remove(path);
}

#define T_BIG 32766

/* The NtQueryDirectoryObject zero-entry trap: a directory whose only entry
 * is an event with a T_BIG-character name (the longest name NtCreateEvent
 * accepts; 32767 fails with STATUS_OBJECT_NAME_INVALID). Its entry (two
 * counted strings, the terminating entry, the name and "Event") needs more
 * than the first 64 KB query buffer, so the first call returns no entry and
 * the context does not advance; without growing the buffer the walk would
 * never end. */
static void test_trap(const char *dir, const char *bno, DWORD pid)
{
    char path[600], root[200], *warning, *expected;
    const char *roots[1];
    wchar_t *wroot, *big;
    HANDLE d = NULL, ev = NULL;
    LONG st;
    size_t i;
    snap_table t;

    snprintf(root, sizeof(root), "%s\\" T_PREFIX "%lu_big", bno, (unsigned long)pid);
    roots[0] = root;
    snap_path(path, sizeof(path), dir, "trap");
    wroot = xxsnap_win_wide(root);
    big = (wchar_t *)malloc(T_BIG * sizeof(wchar_t));
    expected = (char *)malloc(strlen(root) + T_BIG + 2);
    if (!wroot || !big || !expected) { free(wroot); free(big); free(expected); CHECK(false); return; }
    for (i = 0; i < T_BIG; ++i) big[i] = L'B';
    snprintf(expected, strlen(root) + 2, "%s\\", root);
    memset(expected + strlen(root) + 1, 'B', T_BIG);
    expected[strlen(root) + 1 + T_BIG] = 0;
    d = nt_directory(NULL, wroot, wcslen(wroot), &st);
    if (d) ev = nt_event(d, big, T_BIG);
    CHECK_MSG(d && ev, "trap objects: directory 0x%08lX, event %p", (unsigned long)st, (void *)ev);
    if (d && ev) {
        capture(path, roots, 1);
        printf("trap: one entry of %u bytes, capture %.3f s\n",
               (unsigned)(2 * 2 * sizeof(t_ustr) + (T_BIG + 1) * 2 + 12), g_last_seconds);
        if (snap_load(path, &t)) {
            const snap_row *r = snap_find(&t, expected);
            CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_OTHER && r->type && !strcmp(r->type, "Event"),
                      "%d-character event not captured", T_BIG);
            snap_free(&t);
        }
        warning = snapshot_warning(path);
        CHECK_MSG(warning && strstr(warning, "larger than the query buffer"), "trap note missing: %s",
                  warning ? warning : "(no warning)");
        if (warning) printf("trap: provider warning: %s", warning);
        free(warning);
        xxsnap_platform_remove(path);
    }
    if (ev) CloseHandle(ev);
    if (d) CloseHandle(d);
    free(wroot);
    free(big);
    free(expected);
}

/* ---------------------------------------- roots, excludes, cancelling */

static void test_roots_and_excludes(const char *dir)
{
    char path[600], *warning;
    static const char *const roots[] = { "\\GLOBAL??\\", "\\global??", "\\KnownDlls", "\\xxsnap_no_such_directory" };
    static const char *const excludes[] = { "objects:\\Sessions", "objects:\\RPC Control\\*", "objects:\\KnownDlls" };
    xxsnap_capture_options o;
    xxsnap_node_list top;
    xxsnap_snapshot *s = NULL;
    snap_table t;
    char error[512];
    xx_pd_struct pd = xx_pd_init();
    xxsnap_status st;
    size_t i;

    snap_path(path, sizeof(path), dir, "roots");
    capture(path, roots, XXSNAP_COUNTOF(roots));
    if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) {
        if (xxsnap_children(s, XXSNAP_PROVIDER_OBJECTS, 0, 0, 0, &top) == XXSNAP_OK) {
            CHECK_MSG(top.count == 3, "%zu top-level nodes", top.count);
            for (i = 0; i < top.count; ++i) {
                const xxsnap_node_info *n = &top.items[i];
                if (!strcmp(n->name, "\\GLOBAL??") || !strcmp(n->name, "\\KnownDlls"))
                    CHECK_MSG(n->state == XXSNAP_STATE_OK && n->children > 10, "%s: state %d, %lld children", n->name,
                              n->state, (long long)n->children);
                else
                    CHECK_MSG(!strcmp(n->name, "\\xxsnap_no_such_directory") && n->state == XXSNAP_STATE_ERROR && n->error,
                              "unexpected root %s state %d", n->name, n->state);
            }
            xxsnap_node_list_free(&top);
        }
        warning = xxsnap_provider_warning(s, XXSNAP_PROVIDER_OBJECTS) ? xxsnap_strdup(xxsnap_provider_warning(s, XXSNAP_PROVIDER_OBJECTS)) : NULL;
        CHECK_MSG(warning && strstr(warning, "duplicate object root ignored"), "warning: %s", warning ? warning : "(none)");
        free(warning);
        xxsnap_close(s);
    } else CHECK_MSG(false, "open roots: %s", error);
    xxsnap_platform_remove(path);

    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_OBJECTS;
    o.excludes = excludes;
    o.exclude_count = XXSNAP_COUNTOF(excludes);
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture with excludes: %s", error);
    if (st == XXSNAP_OK && snap_load(path, &t)) {
        const snap_row *rpc = snap_find(&t, "\\RPC Control");
        size_t sessions = 0, rpc_children = 0, known = 0;
        for (i = 0; i < t.count; ++i) {
            const snap_row *q = &t.rows[i];
            if (!q->path) continue;
            if (!strncmp(q->path, "\\Sessions", 9) && (q->path[9] == 0 || q->path[9] == '\\')) ++sessions;
            if (!strncmp(q->path, "\\KnownDlls", 10) && (q->path[10] == 0 || q->path[10] == '\\')) ++known;
            if (!strncmp(q->path, "\\RPC Control\\", 13)) ++rpc_children;
        }
        CHECK_MSG(sessions == 0 && known == 0 && rpc && rpc_children == 0, "excludes: sessions %zu, knowndlls %zu, rpc %s, rpc children %zu",
                  sessions, known, rpc ? "present" : "missing", rpc_children);
        {
            snap_stats ss;
            snap_count(&t, &ss);
            printf("excludes: \\Sessions and \\KnownDlls subtrees and \\RPC Control children skipped (%llu nodes left)\n",
                   (unsigned long long)ss.nodes);
        }
        snap_free(&t);
    }
    xxsnap_platform_remove(path);

    xx_pd_stop(&pd);
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_OBJECTS;
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancelled capture: %s", xxsnap_status_string(st));
    CHECK(!xxsnap_platform_exists(path));
}

/* ------------------------------------------------------- full capture */

static void print_stats(const char *what, const snap_stats *s, double seconds, int64_t size)
{
    printf("%s: %.3f s, %lld bytes, %llu nodes: %llu directories, %llu symbolic links, %llu other; "
           "%llu denied, %llu error; %llu symbolic links without target\n",
           what, seconds, (long long)size, (unsigned long long)s->nodes, (unsigned long long)s->dirs,
           (unsigned long long)s->links, (unsigned long long)s->others, (unsigned long long)s->denied,
           (unsigned long long)s->errors, (unsigned long long)s->links_without_target);
}

static void test_full(const char *dir)
{
    char path[600], *warning;
    snap_table t;
    snap_stats s;
    const snap_row *r;
    double seconds;
    size_t i;
    snap_path(path, sizeof(path), dir, "full");
    if (!capture(path, NULL, 0)) return;
    seconds = g_last_seconds;
    if (!snap_load(path, &t)) { xxsnap_platform_remove(path); return; }
    snap_count(&t, &s);
    print_stats("full capture of \\", &s, seconds, file_size(path));
    CHECK(s.roots == 1);
    CHECK_MSG(t.count > 1 && t.rows[1].path && !strcmp(t.rows[1].path, "\\") && t.rows[1].state == XXSNAP_STATE_OK, "root");
    CHECK_MSG(s.dirs >= 20 && s.links >= 50 && s.others >= 500, "too few nodes");
    r = snap_find(&t, "\\GLOBAL??");
    CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_DIRECTORY && r->state == XXSNAP_STATE_OK, "\\GLOBAL??");
    r = snap_find(&t, "\\GLOBAL??\\C:");
    CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_SYMLINK && r->target && !strncmp(r->target, "\\Device\\", 8),
              "\\GLOBAL??\\C: %s", r && r->target ? r->target : "(missing)");
    r = snap_find(&t, "\\KnownDlls\\kernel32.dll");
    CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_OTHER && r->type && !strcmp(r->type, "Section"), "\\KnownDlls\\kernel32.dll");
    r = snap_find(&t, "\\ObjectTypes\\Directory");
    CHECK_MSG(r && r->kind == XXSNAP_KIND_OBJ_OTHER && r->type && !strcmp(r->type, "Type"), "\\ObjectTypes\\Directory");
    for (i = 0; i < t.count; ++i) {
        const snap_row *q = &t.rows[i];
        if (q->path && q->state != XXSNAP_STATE_OK && q->kind == XXSNAP_KIND_OBJ_DIRECTORY)
            printf("  %s %s: %s\n", q->state == XXSNAP_STATE_DENIED ? "denied" : "error", q->path, q->error ? q->error : "");
    }
    warning = snapshot_warning(path);
    if (warning) printf("full capture warning:\n%s", warning);
    free(warning);
    snap_free(&t);
    xxsnap_platform_remove(path);
}

/* ---------------------------------------------------------- dump mode */

static int dump_mode(const char *out, const char *const *roots, size_t count)
{
    char *tmp = xxsnap_platform_temp_path("-objects-dump.xxsnap");
    snap_table t;
    snap_stats s;
    FILE *f;
    size_t i;
    double seconds;
    if (!tmp) return 1;
    if (!capture(tmp, count ? roots : NULL, count)) { free(tmp); return 1; }
    seconds = g_last_seconds;
    if (!snap_load(tmp, &t)) { xxsnap_platform_remove(tmp); free(tmp); return 1; }
    snap_count(&t, &s);
    print_stats("dump", &s, seconds, file_size(tmp));
    f = xxsnap_platform_fopen(out, "wb");
    if (f) {
        for (i = 0; i < t.count; ++i) {
            const snap_row *r = &t.rows[i];
            if (!r->path) continue;
            /* "=" marks a stored target, so an empty target differs from none. */
            fprintf(f, "%s\t%s\t%s\t%d\t%s%s\n", r->path, kind_word(r->kind), r->type ? r->type : "", r->state,
                    r->target ? "=" : "", r->target ? r->target : "");
        }
        fclose(f);
    } else fprintf(stderr, "cannot write %s\n", out);
    snap_free(&t);
    xxsnap_platform_remove(tmp);
    free(tmp);
    return f ? 0 : 1;
}

int main(int argc, char **argv)
{
    char *dir, bno[64];
    DWORD pid = GetCurrentProcessId(), session = 0;
    wchar_t *w;

    if (!xxsnap_provider_available(XXSNAP_PROVIDER_OBJECTS)) SKIP_TEST("objects provider not available");
    if (argc >= 3 && !strcmp(argv[1], "--dump")) return dump_mode(argv[2], (const char *const *)(argv + 3), (size_t)(argc - 3));
    if (argc == 2 && !strcmp(argv[1], "--simulate-crash")) {
        /* Leaves a marker and a drive letter behind, as a crashed run would;
         * the next normal run must remove both. */
        char marker[64];
        wchar_t dev[3], *wm;
        dev[0] = pick_drive();
        dev[1] = L':';
        dev[2] = 0;
        snprintf(marker, sizeof(marker), T_PREFIX "%lu_drive_%c", (unsigned long)pid, (char)dev[0]);
        wm = xxsnap_win_wide(marker);
        if (!dev[0] || !wm || !DefineDosDeviceW(DDD_RAW_TARGET_PATH, wm, L"\\Device\\Null") ||
            !DefineDosDeviceW(0, dev, L"C:\\Windows"))
            return 1;
        printf("left %s and %lc: behind\n", marker, (wint_t)dev[0]);
        fflush(stdout);
        TerminateProcess(GetCurrentProcess(), 3);
    }

    cleanup_leftovers();
    atexit(cleanup_drive);
    SetConsoleCtrlHandler(ctrl_handler, TRUE);
    SetUnhandledExceptionFilter(crash_filter);

    dir = xxsnap_platform_temp_path("-objects");
    if (!dir) return 1;
    w = xxsnap_win_wide(dir);
    if (!w || !CreateDirectoryW(w, NULL)) { free(w); free(dir); return 1; }
    if (!ProcessIdToSessionId(pid, &session)) session = 0;
    if (session) snprintf(bno, sizeof(bno), "\\Sessions\\%lu\\BaseNamedObjects", (unsigned long)session);
    else snprintf(bno, sizeof(bno), "\\BaseNamedObjects");
    printf("pid %lu, session %lu, %s\n", (unsigned long)pid, (unsigned long)session, bno);

    test_named_objects(dir, bno, pid);
    test_odd_names(dir, bno, pid);
    test_symlink(dir, pid);
    test_structure(dir, bno, pid);
    test_trap(dir, bno, pid);
    test_roots_and_excludes(dir);
    test_full(dir);
    cleanup_drive();

    RemoveDirectoryW(w);
    free(w);
    free(dir);
    return test_result("xxsnapshot_live_objects");
}

#endif
