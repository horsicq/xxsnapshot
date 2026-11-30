/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the drivers provider. Nothing is loaded or installed:
 *  1. two captures in a row compare with no change (no volatile noise);
 *  2. well-known drivers are present and loaded (Windows: ntoskrnl.exe,
 *     ntfs.sys and tcpip.sys, the last two with their service and start type);
 *  3. a driver service that is not loaded exists (picked from the capture);
 *  4. elevated: at least one minifilter record has an altitude.
 * A third capture with --hash full checks hashing and its cost.
 * XXSNAP_LIVE_DRIVERS_DUMP=<file> writes every record as tab-separated text
 * for the oracle scripts. Snapshot files carry the "-live-drivers-" marker and
 * leftovers of an earlier crashed run are removed first. */
#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <unistd.h>
#endif
#include "test_common.h"

#define MARKER "-live-drivers-"

typedef struct rec {
    char *name, *path, *service, *start_type, *state, *altitude, *version, *depends, *extra, *error;
    int node_state, loaded;
    int64_t size, instances;
    bool has_instances, has_sha, has_base;
} rec;

typedef struct rec_list {
    rec *items;
    size_t count;
} rec_list;

static char *col_text(xxsql_stmt *st, int col)
{
    size_t n = 0;
    const char *t;
    if (xxsql_column_type(st, col) == XXSQL_NULL) return NULL;
    t = xxsql_column_text(st, col, &n);
    return t ? xxsnap_strndup(t, n) : NULL;
}

static void recs_free(rec_list *l)
{
    size_t i;
    for (i = 0; i < l->count; ++i) {
        rec *r = &l->items[i];
        free(r->name); free(r->path); free(r->service); free(r->start_type); free(r->state);
        free(r->altitude); free(r->version); free(r->depends); free(r->extra); free(r->error);
    }
    free(l->items);
    memset(l, 0, sizeof(*l));
}

static bool recs_load(const char *path, rec_list *out)
{
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    size_t cap = 0;
    bool ok = true;
    memset(out, 0, sizeof(*out));
    if (xxsql_open(path, XXSQL_OPEN_READONLY, &db) != XXSQL_OK) return false;
    if (xxsql_prepare(db,
            "SELECT n.name, n.state, n.error, d.path, d.loaded, d.size, d.service, d.start_type, d.state, d.altitude,"
            " d.instances, d.version, d.depends, d.sha256 IS NOT NULL, d.base IS NOT NULL, d.extra"
            " FROM node n JOIN driver d ON d.id = n.id WHERE n.provider = 32 ORDER BY n.sort_key, n.name",
            &st, NULL) != XXSQL_OK) {
        fprintf(stderr, "prepare: %s\n", xxsql_error(db));
        xxsql_close(db);
        return false;
    }
    while (xxsql_step(st) == XXSQL_ROW) {
        rec *r;
        if (out->count == cap) {
            size_t n = cap ? cap * 2 : 256;
            rec *p = (rec *)realloc(out->items, n * sizeof(rec));
            if (!p) { ok = false; break; }
            out->items = p;
            cap = n;
        }
        r = &out->items[out->count++];
        memset(r, 0, sizeof(*r));
        r->name = col_text(st, 0);
        r->node_state = (int)xxsql_column_int64(st, 1);
        r->error = col_text(st, 2);
        r->path = col_text(st, 3);
        r->loaded = (int)xxsql_column_int64(st, 4);
        r->size = xxsql_column_int64(st, 5);
        r->service = col_text(st, 6);
        r->start_type = col_text(st, 7);
        r->state = col_text(st, 8);
        r->altitude = col_text(st, 9);
        r->has_instances = xxsql_column_type(st, 10) != XXSQL_NULL;
        r->instances = xxsql_column_int64(st, 10);
        r->version = col_text(st, 11);
        r->depends = col_text(st, 12);
        r->has_sha = xxsql_column_int64(st, 13) != 0;
        r->has_base = xxsql_column_int64(st, 14) != 0;
        r->extra = col_text(st, 15);
    }
    xxsql_finalize(st);
    xxsql_close(db);
    return ok;
}

#ifdef _WIN32
static const rec *recs_find(const rec_list *l, const char *name)
{
    size_t i;
    for (i = 0; i < l->count; ++i)
        if (l->items[i].name && !xxsnap_ascii_casecmp(l->items[i].name, name)) return &l->items[i];
    return NULL;
}
#endif

/* Elevated administrator: the token is elevated and Administrators is an
 * enabled group (a "basic user" Safer token claims elevation but has
 * Administrators as deny-only). */
static bool elevated(void)
{
#ifdef _WIN32
    HANDLE token;
    TOKEN_ELEVATION e;
    DWORD got = 0;
    bool r = false;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID admins = NULL;
    BOOL member = FALSE;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &got)) r = e.TokenIsElevated != 0;
        CloseHandle(token);
    }
    if (r && AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                      &admins)) {
        if (!CheckTokenMembership(NULL, admins, &member)) member = FALSE;
        FreeSid(admins);
        r = member != FALSE;
    }
    return r;
#else
    return geteuid() == 0;
#endif
}

/* Removes snapshot files left by an earlier crashed run of this test. */
static void remove_leftovers(void)
{
#ifdef _WIN32
    wchar_t dir[MAX_PATH + 1], pattern[MAX_PATH + 64], full[MAX_PATH + 300];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    if (!n || n > MAX_PATH) return;
    _snwprintf(pattern, XXSNAP_COUNTOF(pattern), L"%sxxsnap-*" L"-live-drivers-" L"*", dir);
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        _snwprintf(full, XXSNAP_COUNTOF(full), L"%s%s", dir, fd.cFileName);
        full[XXSNAP_COUNTOF(full) - 1] = 0;
        if (DeleteFileW(full)) fprintf(stderr, "removed leftover %ls\n", fd.cFileName);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
#else
    const char *dir = getenv("TMPDIR");
    DIR *d;
    struct dirent *e;
    if (!dir || !*dir) dir = "/tmp";
    d = opendir(dir);
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        char full[4096];
        if (strncmp(e->d_name, "xxsnap-", 7) || !strstr(e->d_name, MARKER)) continue;
        snprintf(full, sizeof(full), "%s/%s", dir, e->d_name);
        if (unlink(full) == 0) fprintf(stderr, "removed leftover %s\n", e->d_name);
    }
    closedir(d);
#endif
}

static double seconds_since(int64_t t0) { return (double)(xxsnap_platform_now() - t0) / 1e7; }

static bool capture(const char *path, xxsnap_hash_mode hash, double *seconds)
{
    xxsnap_capture_options o;
    char error[512];
    xxsnap_status st;
    int64_t t0 = xxsnap_platform_now();
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_DRIVERS;
    o.hash = hash;
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    *seconds = seconds_since(t0);
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

static long long file_size(const char *path)
{
    FILE *f = xxsnap_platform_fopen(path, "rb");
    long long n;
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fclose(f);
    return n;
}

static void print_warning(const char *path, bool is_elevated)
{
    xxsnap_snapshot *s = NULL;
    char error[256];
    const char *status, *warning;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) {
        CHECK_MSG(false, "open %s: %s", path, error);
        return;
    }
    status = xxsnap_provider_status(s, XXSNAP_PROVIDER_DRIVERS);
    warning = xxsnap_provider_warning(s, XXSNAP_PROVIDER_DRIVERS);
    printf("provider status: %s\n", status ? status : "(none)");
    printf("provider warning:\n%s", warning ? warning : "(none)\n");
    printf("nodes: %llu\n", (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_DRIVERS));
    CHECK(status && !strcmp(status, "ok"));
#ifdef _WIN32
    if (!is_elevated) CHECK_MSG(warning && strstr(warning, "minifilters"), "no minifilter warning when not elevated");
#else
    (void)is_elevated;
#endif
    xxsnap_close(s);
}

/* A cancelled capture returns XXSNAP_CANCELLED and leaves no file. */
static void check_cancel(const char *path)
{
    xxsnap_capture_options o;
    xx_pd_struct pd = xx_pd_init();
    char error[512], partial[700];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_DRIVERS;
    xx_pd_stop(&pd);
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancelled capture: %s", xxsnap_status_string(st));
    snprintf(partial, sizeof(partial), "%s.partial", path);
    CHECK(!xxsnap_platform_exists(path));
    CHECK(!xxsnap_platform_exists(partial));
}

/* Capture-time excludes drop the matching records. */
static void check_exclude(const char *path, const char *full_path, const rec_list *full)
{
    xxsnap_capture_options o;
    /* On Linux and macOS the patterns match nothing and the count must be equal. */
    static const char *const excl[] = { "drivers:ntoskrnl.exe", "drivers:*.dll" };
    char error[512];
    rec_list l;
    size_t i, expected = 0, dlls = 0;
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_DRIVERS;
    o.excludes = excl;
    o.exclude_count = XXSNAP_COUNTOF(excl);
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture with excludes: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK || !recs_load(path, &l)) return;
    for (i = 0; i < full->count; ++i) {
        const char *n = full->items[i].name;
        size_t len = n ? strlen(n) : 0;
        bool dll = len > 4 && !xxsnap_ascii_casecmp(n + len - 4, ".dll");
        if (dll) dlls++;
        if (!dll && xxsnap_ascii_casecmp(n ? n : "", "ntoskrnl.exe")) expected++;
    }
    for (i = 0; i < l.count; ++i) {
        const char *n = l.items[i].name;
        size_t len = n ? strlen(n) : 0;
        CHECK_MSG(xxsnap_ascii_casecmp(n ? n : "", "ntoskrnl.exe") && !(len > 4 && !xxsnap_ascii_casecmp(n + len - 4, ".dll")),
                  "excluded record %s captured", n ? n : "(null)");
    }
    printf("excludes: %zu records (%zu without ntoskrnl.exe and %zu .dll records)\n", l.count, expected, dlls);
    CHECK_MSG(l.count == expected, "%zu records with excludes, expected %zu", l.count, expected);
    /* the excluded records are exactly what a compare with the full capture adds */
    {
        xxsnap_compare_options co;
        xxsnap_diff *d = NULL;
        xxsnap_summary s;
        int pi = xxsnap_provider_index(XXSNAP_PROVIDER_DRIVERS);
        xxsnap_compare_options_init(&co);
        co.providers = XXSNAP_PROVIDER_DRIVERS;
        st = xxsnap_compare(path, full_path, &co, NULL, NULL, &d, error, sizeof(error));
        CHECK_MSG(st == XXSNAP_OK, "compare excluded/full: %s", error);
        if (st == XXSNAP_OK) {
            char *text = test_report(d, XXSNAP_FORMAT_TEXT, false, false);
            CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
            CHECK_MSG(s.total[pi][XXSNAP_CHANGE_ADDED] == full->count - l.count &&
                      s.total[pi][XXSNAP_CHANGE_REMOVED] == 0 && s.total[pi][XXSNAP_CHANGE_MODIFIED] == 0,
                      "excluded vs full: +%llu -%llu *%llu, expected +%zu", (unsigned long long)s.total[pi][XXSNAP_CHANGE_ADDED],
                      (unsigned long long)s.total[pi][XXSNAP_CHANGE_REMOVED],
                      (unsigned long long)s.total[pi][XXSNAP_CHANGE_MODIFIED], full->count - l.count);
            if (text) {
                const char *line = strstr(text, "ntoskrnl.exe");
                if (line) {
                    const char *start = line, *end = strchr(line, '\n');
                    while (start > text && start[-1] != '\n') --start;
                    printf("report line: %.*s\n", (int)(end ? end - start : (ptrdiff_t)strlen(start)), start);
                }
            }
            free(text);
            xxsnap_diff_close(d);
        }
    }
    recs_free(&l);
    xxsnap_platform_remove(path);
}

static uint64_t count_changes(const char *a, const char *b, bool volatile_too, bool dump)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    xxsnap_summary s;
    char error[512];
    xxsnap_status st;
    uint64_t sum = 0;
    int k, pi = xxsnap_provider_index(XXSNAP_PROVIDER_DRIVERS);
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_DRIVERS;
    co.compare_volatile = volatile_too;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return (uint64_t)-1;
    CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
    for (k = 1; k < 6; ++k) sum += s.total[pi][k];
    if (sum && dump) test_dump(d);
    xxsnap_diff_close(d);
    return sum;
}

static void dump_tsv(const rec_list *l, const char *path)
{
    FILE *f = xxsnap_platform_fopen(path, "wb");
    size_t i;
    if (!f) { fprintf(stderr, "cannot write %s\n", path); return; }
    fputs("name\tpath\tloaded\tsize\tservice\tstart_type\tstate\taltitude\tinstances\tversion\tsha256\tdepends\textra\n", f);
    for (i = 0; i < l->count; ++i) {
        const rec *r = &l->items[i];
        fprintf(f, "%s\t%s\t%d\t%lld\t%s\t%s\t%s\t%s\t", r->name ? r->name : "", r->path ? r->path : "", r->loaded,
                (long long)r->size, r->service ? r->service : "", r->start_type ? r->start_type : "",
                r->state ? r->state : "", r->altitude ? r->altitude : "");
        if (r->has_instances) fprintf(f, "%lld", (long long)r->instances);
        fprintf(f, "\t%s\t%d\t%s\t%s\n", r->version ? r->version : "", r->has_sha ? 1 : 0, r->depends ? r->depends : "",
                r->extra ? r->extra : "");
    }
    fclose(f);
    printf("dump: %zu records written to %s\n", l->count, path);
}

static void check_records(const rec_list *l, bool is_elevated)
{
    size_t i, loaded = 0, services = 0, both = 0, filters = 0, module_only = 0, service_only = 0, versions = 0;
    size_t bases = 0, denied = 0;
    const rec *unloaded = NULL;
    for (i = 0; i < l->count; ++i) {
        const rec *r = &l->items[i];
        if (r->loaded) loaded++;
        if (r->service) services++;
        if (r->loaded && r->service) both++;
        if (r->loaded && !r->service) module_only++;
        if (!r->loaded && r->service) service_only++;
        if (r->altitude || r->has_instances) filters++;
        if (r->version) versions++;
        if (r->has_base) bases++;
        if (r->node_state != XXSNAP_STATE_OK) denied++;
        if (!r->loaded && r->service && r->start_type && !unloaded) unloaded = r;
        CHECK_MSG(r->name && *r->name, "record %zu without a name", i);
    }
    printf("records: %zu total, %zu loaded, %zu with a service, %zu both, %zu loaded without a service, "
           "%zu services not loaded, %zu minifilters, %zu with a file version, %zu with a base address, "
           "%zu unreadable\n", l->count, loaded, services, both, module_only, service_only, filters, versions, bases,
           denied);
    CHECK(l->count > 0);
    CHECK(loaded > 0);
#ifdef _WIN32
    {
        static const char *const required[] = { "ntoskrnl.exe", "ntfs.sys", "tcpip.sys" };
        size_t k;
        CHECK(services > 0 && both > 0);
        for (k = 0; k < XXSNAP_COUNTOF(required); ++k) {
            const rec *r = recs_find(l, required[k]);
            CHECK_MSG(r != NULL, "%s missing", required[k]);
            if (!r) continue;
            printf("%-12s path=%s loaded=%d size=%lld service=%s start=%s state=%s version=%s extra=%s\n", required[k],
                   r->path ? r->path : "-", r->loaded, (long long)r->size, r->service ? r->service : "-",
                   r->start_type ? r->start_type : "-", r->state ? r->state : "-", r->version ? r->version : "-",
                   r->extra ? r->extra : "-");
            CHECK_MSG(r->loaded == 1, "%s not loaded", required[k]);
            CHECK_MSG(r->path && strlen(r->path) > 3 && r->path[1] == ':' && r->path[2] == '\\', "%s path %s",
                      required[k], r->path ? r->path : "(null)");
            CHECK_MSG(r->version != NULL, "%s has no version", required[k]);
            if (k > 0) {
                CHECK_MSG(r->service != NULL, "%s has no service", required[k]);
                CHECK_MSG(r->start_type != NULL, "%s has no start type", required[k]);
                CHECK_MSG(r->state && !strcmp(r->state, "running"), "%s state %s", required[k],
                          r->state ? r->state : "(null)");
            } else {
                CHECK_MSG(r->service == NULL, "ntoskrnl.exe has service %s", r->service);
            }
        }
        {
            const rec *t = recs_find(l, "tcpip.sys");
            if (t && t->service) CHECK_MSG(!xxsnap_ascii_casecmp(t->service, "Tcpip"), "tcpip.sys service %s", t->service);
        }
    }
    CHECK_MSG(unloaded != NULL, "no driver service that is not loaded");
#endif
    if (unloaded)
        printf("not loaded:  %s path=%s service=%s start=%s state=%s\n", unloaded->name, unloaded->path ? unloaded->path : "-",
               unloaded->service, unloaded->start_type, unloaded->state ? unloaded->state : "-");
#ifdef _WIN32
    if (is_elevated) {
        CHECK_MSG(filters > 0, "elevated, but no minifilter record");
        for (i = 0; i < l->count; ++i) {
            const rec *r = &l->items[i];
            if (!r->altitude) continue;
            printf("minifilter:  %-14s altitude %-10s instances ", r->service ? r->service : r->name, r->altitude);
            if (r->has_instances) printf("%lld\n", (long long)r->instances);
            else printf("-\n");
        }
    } else {
        printf("not elevated: minifilter check skipped\n");
    }
#else
    (void)is_elevated;
#endif
}

int main(void)
{
    char *a = NULL, *b = NULL, *h = NULL, *x = NULL;
    double ta = 0, tb = 0, th = 0;
    rec_list la, lh;
    bool is_elevated = elevated();
    const char *dump = getenv("XXSNAP_LIVE_DRIVERS_DUMP");
    uint64_t changes;

    memset(&la, 0, sizeof(la));
    memset(&lh, 0, sizeof(lh));
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_DRIVERS)) SKIP_TEST("drivers provider not available on this system");
    remove_leftovers();
    a = xxsnap_platform_temp_path(MARKER "a.xxsnap");
    b = xxsnap_platform_temp_path(MARKER "b.xxsnap");
    h = xxsnap_platform_temp_path(MARKER "hash.xxsnap");
    x = xxsnap_platform_temp_path(MARKER "x.xxsnap");
    if (!a || !b || !h || !x) { free(a); free(b); free(h); free(x); return 1; }
    printf("elevated: %s\n", is_elevated ? "yes" : "no");

    if (capture(a, XXSNAP_HASH_NONE, &ta) && capture(b, XXSNAP_HASH_NONE, &tb)) {
        printf("capture time: %.3f s, %.3f s; snapshot size %lld bytes\n", ta, tb, file_size(a));
        print_warning(a, is_elevated);
        changes = count_changes(a, b, false, true);
        printf("changes between two captures: %llu\n", (unsigned long long)changes);
        CHECK_MSG(changes == 0, "%llu changes between two captures in a row", (unsigned long long)changes);
        changes = count_changes(a, b, true, false);
        printf("changes with volatile fields compared: %llu (informational)\n", (unsigned long long)changes);
        if (recs_load(a, &la)) {
            check_records(&la, is_elevated);
            if (dump && *dump) dump_tsv(&la, dump);
            check_exclude(x, a, &la);
        } else {
            CHECK_MSG(false, "cannot read %s", a);
        }
    }
    check_cancel(x);
    if (capture(h, XXSNAP_HASH_FULL, &th)) {
        size_t i, hashed = 0, with_file = 0;
        printf("capture time with --hash full: %.3f s; snapshot size %lld bytes\n", th, file_size(h));
        if (recs_load(h, &lh)) {
            for (i = 0; i < lh.count; ++i) {
                if (lh.items[i].has_sha) hashed++;
                if (lh.items[i].version) with_file++;
            }
            printf("hashed: %zu of %zu records (%zu have a file version)\n", hashed, lh.count, with_file);
            CHECK(hashed > 0);
#ifdef _WIN32
            {
                const rec *k = recs_find(&lh, "ntoskrnl.exe");
                CHECK_MSG(k && k->has_sha, "ntoskrnl.exe not hashed");
            }
#endif
        }
    }

    recs_free(&la);
    recs_free(&lh);
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
    xxsnap_platform_remove(h);
    xxsnap_platform_remove(x);
    free(a);
    free(b);
    free(h);
    free(x);
    return test_result("xxsnapshot_live_drivers");
}
