/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the services provider.
 *
 * 1. plist reader self-test (every platform): embedded XML and bplist00
 *    samples parse to the expected values; truncated, oversized, deeply
 *    nested, cyclic, out-of-range and randomly damaged inputs fail cleanly.
 * 2. Windows, elevated: a demand-start test service "xxsnapshot_test_<pid>"
 *    is created, changed (disabled, new display name) and deleted between
 *    four captures; the diffs must show it added, modified and removed. The
 *    service is never started, and it is deleted on every path (also stale
 *    ones left by an earlier crashed run, matched by that exact prefix).
 *
 * "--capture <path>" only captures the services provider into path (used by
 * the sc / Win32_Service oracle script). Exit codes: 0 pass, 1 fail, 77 skip. */
#ifdef _WIN32
#include <windows.h>
#endif
#include "test_common.h"
#include "providers/plist.h"

#include <time.h>

#include "plist_selftest.inc"

/* ================================================== snapshot helpers */

static double now_seconds(void)
{
#ifdef _WIN32
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart / (double)f.QuadPart;
#else
    struct timespec ts;   /* C11 timespec_get: no POSIX feature macro needed */
    if (!timespec_get(&ts, TIME_UTC)) return 0;
    return (double)ts.tv_sec + ts.tv_nsec / 1e9;
#endif
}

static long long file_size(const char *path)
{
    FILE *f = xxsnap_platform_fopen(path, "rb");
    long long n = -1;
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) == 0) n = (long long)ftell(f);
    fclose(f);
    return n;
}

/* Captures the services provider into path; prints time, count, size and
 * the provider's warning. */
static bool capture_services(const char *path, const char *label, uint64_t *count)
{
    xxsnap_capture_options o;
    xxsnap_snapshot *s = NULL;
    char error[512];
    xxsnap_status st;
    double t0, t1;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_SERVICES;
    t0 = now_seconds();
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    t1 = now_seconds();
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", label, xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return false;
    st = xxsnap_open(path, &s, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "open %s: %s %s", label, xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return false;
    if (count) *count = xxsnap_node_count(s, XXSNAP_PROVIDER_SERVICES);
    printf("capture %s: %.3f s, %llu services, %lld bytes, status %s\n", label, t1 - t0,
           (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_SERVICES), file_size(path),
           xxsnap_provider_status(s, XXSNAP_PROVIDER_SERVICES) ? xxsnap_provider_status(s, XXSNAP_PROVIDER_SERVICES) : "?");
    if (xxsnap_provider_warning(s, XXSNAP_PROVIDER_SERVICES))
        printf("  warning: %s", xxsnap_provider_warning(s, XXSNAP_PROVIDER_SERVICES));
    xxsnap_close(s);
    return true;
}

static int capture_only(const char *path)
{
    uint64_t count = 0;
    if (!capture_services(path, "oracle", &count)) return 1;
    return 0;
}

#ifdef _WIN32

/* ======================================================== service test */

#define TEST_PREFIX L"xxsnapshot_test_"
#define FILE_PREFIX "xxsnapshot_live_services_"

static wchar_t g_service[64];

static void delete_service_by_name(const wchar_t *name)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE h;
    if (!scm) return;
    h = OpenServiceW(scm, name, DELETE);
    if (h) {
        DeleteService(h);
        CloseServiceHandle(h);
    }
    CloseServiceHandle(scm);
}

static BOOL WINAPI on_console_event(DWORD type)
{
    (void)type;
    if (g_service[0]) delete_service_by_name(g_service);
    return FALSE;
}

/* Services left by an earlier crashed run: exactly the test prefix. */
static size_t delete_stale_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    BYTE *buf = NULL;
    DWORD size = 256 * 1024, need = 0, count = 0, resume = 0, i;
    size_t deleted = 0, prefix = wcslen(TEST_PREFIX);
    int calls;
    if (!scm) return 0;
    buf = (BYTE *)malloc(size);
    for (calls = 0; buf && calls < 64; ++calls) {
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf, size, &need, &count,
                                        &resume, NULL);
        if (!ok && GetLastError() != ERROR_MORE_DATA) break;
        for (i = 0; i < count; ++i) {
            const ENUM_SERVICE_STATUS_PROCESSW *e = &((const ENUM_SERVICE_STATUS_PROCESSW *)buf)[i];
            if (e->lpServiceName && !wcsncmp(e->lpServiceName, TEST_PREFIX, prefix)) {
                SC_HANDLE h = OpenServiceW(scm, e->lpServiceName, DELETE);
                if (h) {
                    if (DeleteService(h)) ++deleted;
                    CloseServiceHandle(h);
                }
            }
        }
        if (ok) break;
    }
    free(buf);
    CloseServiceHandle(scm);
    return deleted;
}

static char *exe_dir(void)
{
    wchar_t path[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(NULL, path, (DWORD)XXSNAP_COUNTOF(path));
    while (n > 0 && path[n - 1] != L'\\' && path[n - 1] != L'/') --n;
    if (!n) return xxsnap_strdup(".");
    return xxsnap_win_wtf8_dup(path, n - 1);
}

static void delete_stale_files(const char *dir)
{
    xxsnap_sb sb;
    wchar_t *pattern, *wdir;
    WIN32_FIND_DATAW fd;
    HANDLE h;
    xxsnap_sb_init(&sb);
    xxsnap_sb_printf(&sb, "%s\\" FILE_PREFIX "*", dir);
    pattern = xxsnap_win_wide(xxsnap_sb_cstr(&sb));
    wdir = xxsnap_win_wide(dir);
    xxsnap_sb_free(&sb);
    if (pattern && wdir && (h = FindFirstFileW(pattern, &fd)) != INVALID_HANDLE_VALUE) {
        do {
            wchar_t full[MAX_PATH * 3];
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            if (_snwprintf(full, XXSNAP_COUNTOF(full), L"%ls\\%ls", wdir, fd.cFileName) > 0) DeleteFileW(full);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    free(pattern);
    free(wdir);
}

static void check_change(const xxsnap_diff *d, const char *path, int change)
{
    xxsnap_change c;
    if (!test_find_change(d, XXSNAP_PROVIDER_SERVICES, path, &c)) {
        CHECK_MSG(false, "no change for %s (expected %s)", path, xxsnap_change_name(change));
        return;
    }
    CHECK_MSG(c.change == change, "%s: change %s, expected %s", path, xxsnap_change_name(c.change), xxsnap_change_name(change));
    test_change_free(&c);
}

/* Checks one field of a change; before/after NULL = not checked, "" with
 * want_absent = must be absent. */
static bool has_field(const xxsnap_diff *d, const char *path, const char *field, const char *before, const char *after)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    size_t i;
    bool ok = false;
    if (!test_find_change(d, XXSNAP_PROVIDER_SERVICES, path, &c)) return false;
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i) {
            if (strcmp(fl.items[i].field, field)) continue;
            ok = (!before || (fl.items[i].before && !strcmp(fl.items[i].before, before))) &&
                 (!after || (fl.items[i].after && !strcmp(fl.items[i].after, after)));
            if (!ok)
                fprintf(stderr, "  %s %s: '%s' -> '%s'\n", path, field, fl.items[i].before ? fl.items[i].before : "(null)",
                        fl.items[i].after ? fl.items[i].after : "(null)");
        }
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return ok;
}

static size_t field_count(const xxsnap_diff *d, const char *path)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    size_t n = 0;
    if (!test_find_change(d, XXSNAP_PROVIDER_SERVICES, path, &c)) return 0;
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        n = fl.count;
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return n;
}

/* Prints the changes other than the test service (services that changed by
 * themselves while the test ran). */
static void print_other_changes(const xxsnap_diff *d, const char *label, const char *test_path)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    size_t i, shown = 0, other = 0;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_SERVICES;
    f.flat = true;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) return;
    for (i = 0; i < list.count; ++i) {
        if (list.items[i].change == XXSNAP_CHANGE_CONTEXT || !strcmp(list.items[i].path, test_path)) continue;
        if (shown++ < 8)
            printf("  %s other change: %s %s%s%s\n", label, xxsnap_change_name(list.items[i].change), list.items[i].path,
                   list.items[i].summary ? "  " : "", list.items[i].summary ? list.items[i].summary : "");
        ++other;
    }
    printf("%s: %zu changes besides the test service\n", label, other);
    xxsnap_change_list_free(&list);
}

static xxsnap_diff *compare_files(const char *a, const char *b, const char *label)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    xxsnap_status st;
    double t0 = now_seconds();
    xxsnap_compare_options_init(&co);
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare %s: %s %s", label, xxsnap_status_string(st), error);
    if (st == XXSNAP_OK) printf("compare %s: %.3f s\n", label, now_seconds() - t0);
    return st == XXSNAP_OK ? d : NULL;
}

/* Per-user service rows in a capture: instance keys, template rows, display
 * names without the logon suffix. */
static void check_user_services(const char *path)
{
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    size_t instances = 0, templates = 0, bad_key = 0, bad_display = 0, orphans = 0, rows = 0, no_config = 0;
    if (xxsql_open(path, XXSQL_OPEN_READONLY, &db) != XXSQL_OK) { CHECK_MSG(false, "cannot open %s", path); return; }
    if (xxsql_prepare(db,
            "SELECT n.sort_key, n.name, s.type, s.instance, s.display, s.start_type, "
            "(SELECT count(*) FROM node t JOIN service ts ON ts.id = t.id WHERE t.provider = n.provider "
            "AND t.sort_key = substr(n.sort_key, 1, length(n.sort_key) - 9) AND (ts.type & 128) = 0) "
            "FROM node n JOIN service s ON s.id = n.id WHERE n.provider = 16",
            &st, NULL) != XXSQL_OK) {
        CHECK_MSG(false, "query: %s", xxsql_error(db));
        xxsql_close(db);
        return;
    }
    while (xxsql_step(st) == XXSQL_ROW) {
        size_t klen = 0, nlen = 0, ilen = 0, dlen = 0;
        const uint8_t *key = (const uint8_t *)xxsql_column_blob(st, 0, &klen);
        const char *name = (const char *)xxsql_column_blob(st, 1, &nlen);
        int64_t type = xxsql_column_int64(st, 2);
        const char *inst = xxsql_column_text(st, 3, &ilen);
        const char *disp = xxsql_column_text(st, 4, &dlen);
        ++rows;
        if (xxsql_column_type(st, 5) == XXSQL_NULL) ++no_config;
        if (type & 0x80) {
            ++instances;
            if (klen < 9 || memcmp(key + klen - 9, "\0INSTANCE", 9) || !inst || nlen <= ilen + 1 ||
                memcmp(name + nlen - ilen, inst, ilen) || name[nlen - ilen - 1] != '_')
                ++bad_key;
            if (disp && inst && dlen > ilen && !memcmp(disp + dlen - ilen, inst, ilen)) ++bad_display;
            if (xxsql_column_int64(st, 6) != 1) ++orphans;
        } else {
            if (type & 0x40) ++templates;
            if (klen >= 9 && !memcmp(key + klen - 9, "\0INSTANCE", 9)) ++bad_key;
        }
    }
    xxsql_finalize(st);
    xxsql_close(db);
    printf("user services: %zu templates, %zu instances (%zu without a template row); %zu of %zu rows without configuration\n",
           templates, instances, orphans, no_config, rows);
    CHECK_MSG(bad_key == 0, "%zu rows with a wrong instance key/suffix", bad_key);
    CHECK_MSG(bad_display == 0, "%zu instance display names still carry the suffix", bad_display);
    CHECK(rows > 50);
}

/* What the compare engine reports for one per-user instance whose logon
 * suffix changed (synthetic snapshots through the capture hook). */
typedef struct logon_case {
    const char *suffix;
} logon_case;

static xxsnap_status logon_hook(xxsnap_cap *cap, uint32_t provider, void *user)
{
    const logon_case *lc = (const logon_case *)user;
    xxsnap_value v[XXSNAP_SVC_FIELD_COUNT];
    char name[64];
    static const char key[] = "ONESYNCSVC\0INSTANCE";
    size_t i;
    if (provider != XXSNAP_PROVIDER_SERVICES) return XXSNAP_OK;
    for (i = 0; i < XXSNAP_SVC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    snprintf(name, sizeof(name), "OneSyncSvc_%s", lc->suffix);
    xxsnap_v_str(&v[XXSNAP_SVC_DISPLAY], "OneSyncSvc");
    xxsnap_v_int(&v[XXSNAP_SVC_TYPE], 0xE0);
    xxsnap_v_str(&v[XXSNAP_SVC_START_TYPE], "auto (delayed)");
    xxsnap_v_str(&v[XXSNAP_SVC_STATE], "running");
    xxsnap_v_int(&v[XXSNAP_SVC_PID], lc->suffix[0]);
    xxsnap_v_str(&v[XXSNAP_SVC_INSTANCE], lc->suffix);
    return xxsnap_cap_emit(cap, 0, key, sizeof(key) - 1, name, strlen(name), XXSNAP_KIND_SERVICE, XXSNAP_STATE_OK, NULL, v)
               ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

static void logon_suffix_probe(const char *dir)
{
    xxsnap_capture_options o;
    logon_case a = { "1a2b3c" }, b = { "4d5e6f" };
    xxsnap_sb pa, pb;
    xxsnap_diff *d = NULL;
    xxsnap_summary s;
    char error[256];
    int pi = xxsnap_provider_index(XXSNAP_PROVIDER_SERVICES);
    xxsnap_sb_init(&pa);
    xxsnap_sb_init(&pb);
    xxsnap_sb_printf(&pa, "%s\\" FILE_PREFIX "logon_a.xxsnap", dir);
    xxsnap_sb_printf(&pb, "%s\\" FILE_PREFIX "logon_b.xxsnap", dir);
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_SERVICES;
    if (xxsnap_capture_with(&o, pa.data, NULL, logon_hook, &a, error, sizeof(error)) == XXSNAP_OK &&
        xxsnap_capture_with(&o, pb.data, NULL, logon_hook, &b, error, sizeof(error)) == XXSNAP_OK &&
        xxsnap_compare(pa.data, pb.data, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK &&
        xxsnap_diff_summary(d, &s) == XXSNAP_OK) {
        CHECK(s.top[pi][XXSNAP_CHANGE_ADDED] == 0 && s.top[pi][XXSNAP_CHANGE_REMOVED] == 0);
        /* The core treats an instance's name like its volatile suffix. */
        CHECK_MSG(s.top[pi][XXSNAP_CHANGE_MODIFIED] == 0, "logon suffix reported as a change");
        printf("logon suffix probe (synthetic OneSyncSvc_1a2b3c -> OneSyncSvc_4d5e6f): added %llu, removed %llu, modified %llu%s\n",
               (unsigned long long)s.top[pi][XXSNAP_CHANGE_ADDED], (unsigned long long)s.top[pi][XXSNAP_CHANGE_REMOVED],
               (unsigned long long)s.top[pi][XXSNAP_CHANGE_MODIFIED],
               s.top[pi][XXSNAP_CHANGE_MODIFIED] ? " (the core reports the name change; see the lane report)" : "");
        if (s.top[pi][XXSNAP_CHANGE_MODIFIED]) test_dump(d);
    } else {
        CHECK_MSG(false, "logon probe: %s", error);
    }
    if (d) xxsnap_diff_close(d);
    xxsnap_platform_remove(pa.data);
    xxsnap_platform_remove(pb.data);
    xxsnap_sb_free(&pa);
    xxsnap_sb_free(&pb);
}

/* Returns 77 when the test cannot run (not elevated). */
static int test_services(void)
{
    SC_HANDLE scm = NULL, svc = NULL;
    wchar_t binary_w[MAX_PATH * 2];
    char *dir = NULL, *binary = NULL, name[64];
    xxsnap_sb pa, pb, pc, pd;
    xxsnap_diff *d = NULL;
    uint64_t na = 0, nb = 0, nc = 0, nd = 0;
    size_t stale;
    int result = 0, i;
    DWORD n;

    xxsnap_sb_init(&pa);
    xxsnap_sb_init(&pb);
    xxsnap_sb_init(&pc);
    xxsnap_sb_init(&pd);
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED) {
            fprintf(stderr, "SKIP: the service test needs an elevated process (OpenSCManager: access denied)\n");
            return 77;
        }
        CHECK_MSG(false, "OpenSCManager: %lu", (unsigned long)err);
        return 1;
    }
    swprintf(g_service, XXSNAP_COUNTOF(g_service), TEST_PREFIX L"%lu", (unsigned long)GetCurrentProcessId());
    snprintf(name, sizeof(name), "xxsnapshot_test_%lu", (unsigned long)GetCurrentProcessId());
    SetConsoleCtrlHandler(on_console_event, TRUE);
    stale = delete_stale_services();
    if (stale) printf("deleted %zu stale test services\n", stale);
    dir = exe_dir();
    if (!dir) { CHECK(false); goto cleanup; }
    delete_stale_files(dir);
    xxsnap_sb_printf(&pa, "%s\\" FILE_PREFIX "%lu_A.xxsnap", dir, (unsigned long)GetCurrentProcessId());
    xxsnap_sb_printf(&pb, "%s\\" FILE_PREFIX "%lu_B.xxsnap", dir, (unsigned long)GetCurrentProcessId());
    xxsnap_sb_printf(&pc, "%s\\" FILE_PREFIX "%lu_C.xxsnap", dir, (unsigned long)GetCurrentProcessId());
    xxsnap_sb_printf(&pd, "%s\\" FILE_PREFIX "%lu_D.xxsnap", dir, (unsigned long)GetCurrentProcessId());
    n = ExpandEnvironmentStringsW(L"%SystemRoot%\\System32\\cmd.exe /c exit 0", binary_w, (DWORD)XXSNAP_COUNTOF(binary_w));
    if (!n || n > XXSNAP_COUNTOF(binary_w)) { CHECK(false); goto cleanup; }
    binary = xxsnap_win_wtf8_dup(binary_w, wcslen(binary_w));

    /* A: before. */
    if (!capture_services(pa.data, "A (before)", &na)) goto cleanup;
    check_user_services(pa.data);

    /* B: created (demand start, never started). */
    svc = CreateServiceW(scm, g_service, L"xxsnapshot test", DELETE | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG,
                         SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_IGNORE, binary_w, NULL, NULL,
                         NULL, NULL, NULL);
    CHECK_MSG(svc != NULL, "CreateService: %lu", (unsigned long)GetLastError());
    if (!svc) goto cleanup;
    if (!capture_services(pb.data, "B (created)", &nb)) goto cleanup;

    /* C: disabled and renamed. */
    CHECK_MSG(ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_DISABLED, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL,
                                   NULL, NULL, L"xxsnapshot test changed"),
              "ChangeServiceConfig: %lu", (unsigned long)GetLastError());
    if (!capture_services(pc.data, "C (changed)", &nc)) goto cleanup;

    /* D: deleted. The SCM removes the service once the last handle closes. */
    CHECK_MSG(DeleteService(svc), "DeleteService: %lu", (unsigned long)GetLastError());
    CloseServiceHandle(svc);
    svc = NULL;
    for (i = 0; i < 100; ++i) {
        SC_HANDLE h = OpenServiceW(scm, g_service, SERVICE_QUERY_STATUS);
        if (!h) break;
        CloseServiceHandle(h);
        Sleep(50);
    }
    CHECK_MSG(i < 100, "the test service is still listed 5 s after DeleteService");
    if (!capture_services(pd.data, "D (deleted)", &nd)) goto cleanup;

    /* A -> B: added, with its configuration. */
    d = compare_files(pa.data, pb.data, "A->B");
    if (d) {
        check_change(d, name, XXSNAP_CHANGE_ADDED);
        CHECK(has_field(d, name, "display", NULL, "xxsnapshot test"));
        CHECK(has_field(d, name, "start_type", NULL, "demand"));
        CHECK(has_field(d, name, "state", NULL, "stopped"));
        CHECK(has_field(d, name, "type", NULL, "0x10"));
        CHECK(has_field(d, name, "binary", NULL, binary));
        CHECK(has_field(d, name, "account", NULL, "LocalSystem"));
        CHECK(has_field(d, name, "extra", NULL, "delayed=0; sid=none; triggers=0"));
        print_other_changes(d, "A->B", name);
        xxsnap_diff_close(d);
    }
    /* B -> C: start type and display name changed, nothing else. */
    d = compare_files(pb.data, pc.data, "B->C");
    if (d) {
        check_change(d, name, XXSNAP_CHANGE_MODIFIED);
        CHECK(has_field(d, name, "start_type", "demand", "disabled"));
        CHECK(has_field(d, name, "display", "xxsnapshot test", "xxsnapshot test changed"));
        CHECK_MSG(field_count(d, name) == 2, "B->C: %zu changed fields, expected 2", field_count(d, name));
        print_other_changes(d, "B->C", name);
        xxsnap_diff_close(d);
    }
    /* C -> D: removed. */
    d = compare_files(pc.data, pd.data, "C->D");
    if (d) {
        check_change(d, name, XXSNAP_CHANGE_REMOVED);
        CHECK(has_field(d, name, "start_type", "disabled", NULL));
        print_other_changes(d, "C->D", name);
        xxsnap_diff_close(d);
    }
    /* A -> D: the test service left nothing behind. */
    d = compare_files(pa.data, pd.data, "A->D");
    if (d) {
        xxsnap_change c;
        bool found = test_find_change(d, XXSNAP_PROVIDER_SERVICES, name, &c);
        CHECK_MSG(!found, "A->D still lists the test service");
        if (found) test_change_free(&c);
        xxsnap_diff_close(d);
    }
    CHECK(nb == na + 1 || nb > na);
    CHECK(nd + 1 == nc || nd < nc);
    logon_suffix_probe(dir);

cleanup:
    if (svc) {
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    delete_service_by_name(g_service);
    if (scm) CloseServiceHandle(scm);
    if (pa.data) xxsnap_platform_remove(pa.data);
    if (pb.data) xxsnap_platform_remove(pb.data);
    if (pc.data) xxsnap_platform_remove(pc.data);
    if (pd.data) xxsnap_platform_remove(pd.data);
    xxsnap_sb_free(&pa);
    xxsnap_sb_free(&pb);
    xxsnap_sb_free(&pc);
    xxsnap_sb_free(&pd);
    free(dir);
    free(binary);
    SetConsoleCtrlHandler(on_console_event, FALSE);
    g_service[0] = 0;
    return result;
}

#endif

int main(int argc, char **argv)
{
    int services = 0;
    if (argc >= 3 && !strcmp(argv[1], "--capture")) return capture_only(argv[2]);
    test_plist();
#ifdef _WIN32
    services = test_services();
#else
    if (xxsnap_provider_available(XXSNAP_PROVIDER_SERVICES)) {
        char *path = xxsnap_platform_temp_path("-live-services.xxsnap");
        uint64_t count = 0;
        if (path) {
            capture_services(path, "smoke", &count);
            xxsnap_platform_remove(path);
            free(path);
        }
    } else {
        services = 77;
    }
#endif
    if (services == 77 && !g_failures) {
        printf("live_services: plist checks passed (%d checks); service part skipped\n", g_checks);
        return 77;
    }
    return test_result("live_services");
}
