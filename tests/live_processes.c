/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the processes provider (Windows).
 *
 * 1. A child process (this exe with "--child-sleep <unique>") is started
 *    between snapshots A and B and terminated before C: A->B must show it
 *    added with the right path, command line, parent and user; B->C removed.
 * 2. Modules: a system DLL that is not loaded yet is loaded between two
 *    captures with process_modules on; the diff must show it added under
 *    this process.
 * 3. An exclude removes this process from a capture.
 * 4. Oracles: tasklist and Win32_Process (CIM) right before and after a
 *    capture; pid set, image name, parent pid and command line are compared
 *    for the processes present in both oracle runs.
 *
 * Files are created next to the exe (or in %XXSNAP_LIVE_DIR%) with the prefix
 * xxsnap_lp_<pid>_ and removed at the end, also on failure; leftovers of an
 * earlier crashed run (whose pid is gone) are removed first. A child left by a
 * crashed run exits by itself after 60 seconds. */
#include "test_common.h"

#ifndef _WIN32
int main(void)
{
    SKIP_TEST("the live processes test runs on Windows only");
}
#else

#include <windows.h>

#define LP_CHILD_ARG "--child-sleep"
#define LP_CHILD_ARG_W L"--child-sleep"
#define S(x) ((x) ? (x) : "")
#define LP_CHILD_SLEEP_MS 60000

static wchar_t g_dir[MAX_PATH * 4];      /* work directory, no trailing backslash */
static char g_dir_utf8[MAX_PATH * 12];
static char g_prefix[64];                /* xxsnap_lp_<pid>_ */
static char g_exe[MAX_PATH * 12];        /* this exe, UTF-8 */
static char g_exe_name[MAX_PATH * 4];    /* file name part */
static char g_user[512];                 /* DOMAIN\name of this process */
static HANDLE g_child = NULL;

/* ------------------------------------------------------------- helpers */

static double now_ms(void)
{
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
}

static char *utf8_of(const wchar_t *w, size_t n)
{
    return xxsnap_win_wtf8_dup(w, n);
}

static void work_path(char *out, size_t capacity, const char *suffix)
{
    snprintf(out, capacity, "%s\\%s%s", g_dir_utf8, g_prefix, suffix);
}

static void remove_file(const char *path)
{
    char partial[MAX_PATH * 12 + 16];
    xxsnap_platform_remove(path);
    snprintf(partial, sizeof(partial), "%s.partial", path);
    xxsnap_platform_remove(partial);
}

static bool pid_alive(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    DWORD code = 0;
    bool alive;
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;
    alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

/* Removes xxsnap_lp_* files: ours (own = true), or those of dead pids. */
static void cleanup_files(bool own)
{
    wchar_t pattern[MAX_PATH * 4 + 32];
    WIN32_FIND_DATAW fd;
    HANDLE f;
    swprintf(pattern, XXSNAP_COUNTOF(pattern), L"%ls\\xxsnap_lp_*", g_dir);
    f = FindFirstFileW(pattern, &fd);
    if (f == INVALID_HANDLE_VALUE) return;
    do {
        unsigned long pid = wcstoul(fd.cFileName + 10, NULL, 10);
        wchar_t full[MAX_PATH * 4 + MAX_PATH];
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (own ? pid != GetCurrentProcessId() : (pid == GetCurrentProcessId() || pid_alive((DWORD)pid))) continue;
        swprintf(full, XXSNAP_COUNTOF(full), L"%ls\\%ls", g_dir, fd.cFileName);
        if (!own) fprintf(stderr, "removing leftover %ls\n", fd.cFileName);
        DeleteFileW(full);
    } while (FindNextFileW(f, &fd));
    FindClose(f);
}

static bool own_user(char *out, size_t capacity)
{
    HANDLE token;
    union { TOKEN_USER tu; uint8_t raw[512]; } buf;
    DWORD got = 0, nn = 256, dn = 256;
    wchar_t name[256], domain[256];
    SID_NAME_USE use;
    char *a, *b;
    out[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    if (!GetTokenInformation(token, TokenUser, &buf, sizeof(buf), &got)) { CloseHandle(token); return false; }
    CloseHandle(token);
    if (!LookupAccountSidW(NULL, buf.tu.User.Sid, name, &nn, domain, &dn, &use)) return false;
    a = utf8_of(domain, wcslen(domain));
    b = utf8_of(name, wcslen(name));
    if (a && b) {
        if (a[0]) snprintf(out, capacity, "%s\\%s", a, b);
        else snprintf(out, capacity, "%s", b);
    }
    free(a);
    free(b);
    return out[0] != 0;
}

static bool setup_paths(void)
{
    wchar_t exe[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(NULL, exe, (DWORD)XXSNAP_COUNTOF(exe));
    char *s;
    const wchar_t *env;
    wchar_t *slash;
    if (!n || n >= XXSNAP_COUNTOF(exe)) return false;
    s = utf8_of(exe, n);
    if (!s) return false;
    snprintf(g_exe, sizeof(g_exe), "%s", s);
    free(s);
    slash = wcsrchr(exe, L'\\');
    if (!slash) return false;
    s = utf8_of(slash + 1, wcslen(slash + 1));
    if (!s) return false;
    snprintf(g_exe_name, sizeof(g_exe_name), "%s", s);
    free(s);
    env = _wgetenv(L"XXSNAP_LIVE_DIR");
    if (env && *env) {
        wcsncpy(g_dir, env, XXSNAP_COUNTOF(g_dir) - 1);
    } else {
        *slash = 0;
        wcsncpy(g_dir, exe, XXSNAP_COUNTOF(g_dir) - 1);
    }
    n = (DWORD)wcslen(g_dir);
    while (n && (g_dir[n - 1] == L'\\' || g_dir[n - 1] == L'/')) g_dir[--n] = 0;
    s = utf8_of(g_dir, wcslen(g_dir));
    if (!s) return false;
    snprintf(g_dir_utf8, sizeof(g_dir_utf8), "%s", s);
    free(s);
    snprintf(g_prefix, sizeof(g_prefix), "xxsnap_lp_%lu_", GetCurrentProcessId());
    return true;
}

static int64_t file_size(const char *path)
{
    wchar_t *w = xxsnap_win_wide(path);
    WIN32_FILE_ATTRIBUTE_DATA a;
    int64_t size = -1;
    if (w && GetFileAttributesExW(w, GetFileExInfoStandard, &a))
        size = ((int64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow;
    free(w);
    return size;
}

/* ------------------------------------------------------------ capture */

static bool capture(const char *path, bool modules, const char *const *excludes, size_t exclude_count,
                    double *ms, uint64_t *nodes)
{
    xxsnap_capture_options o;
    char error[512];
    xxsnap_status st;
    double t0;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_PROCESSES;
    o.process_modules = modules;
    o.excludes = excludes;
    o.exclude_count = exclude_count;
    t0 = now_ms();
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    if (ms) *ms = now_ms() - t0;
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return false;
    if (nodes) {
        xxsnap_snapshot *s = NULL;
        *nodes = 0;
        if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) {
            const char *w = xxsnap_provider_warning(s, XXSNAP_PROVIDER_PROCESSES);
            *nodes = xxsnap_node_count(s, XXSNAP_PROVIDER_PROCESSES);
            CHECK_MSG(!strcmp(xxsnap_provider_status(s, XXSNAP_PROVIDER_PROCESSES), "ok"), "provider status %s",
                      xxsnap_provider_status(s, XXSNAP_PROVIDER_PROCESSES));
            if (w && *w) printf("  provider warning: %s", w);
            xxsnap_close(s);
        } else CHECK_MSG(false, "open %s: %s", path, error);
    }
    return true;
}

static xxsnap_diff *compare(const char *a, const char *b, const char *diff_path)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    xxsnap_status st;
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_PROCESSES;
    st = xxsnap_compare(a, b, &co, diff_path, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK && d, "compare: %s %s", xxsnap_status_string(st), error);
    return st == XXSNAP_OK ? d : NULL;
}

static const char *field_value(const xxsnap_field_change_list *fl, const char *name, bool after)
{
    size_t i;
    for (i = 0; i < fl->count; ++i)
        if (!strcmp(fl->items[i].field, name)) return after ? fl->items[i].after : fl->items[i].before;
    return NULL;
}

static const char *node_field(const xxsnap_field_list *fl, const char *name)
{
    size_t i;
    for (i = 0; i < fl->count; ++i)
        if (!strcmp(fl->items[i].name, name)) return fl->items[i].value;
    return NULL;
}

static bool icontains(const char *s, const char *needle) { return s && xxsnap_ascii_icontains(s, needle); }
static bool iequal(const char *a, const char *b) { return a && b && !xxsnap_ascii_casecmp(a, b); }

/* Counts changes of one kind at the top level; with kind PROCESS only. */
static size_t count_changes(const xxsnap_diff *d, int change)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    size_t i, n = 0;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_PROCESSES;
    f.flat = true;
    f.changes = 1u << change;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) return 0;
    for (i = 0; i < list.count; ++i)
        if (list.items[i].kind == XXSNAP_KIND_PROCESS) ++n;
    xxsnap_change_list_free(&list);
    return n;
}

/* Finds the added (or removed) process with the unique argument; checks
 * there is exactly one. */
static char *snapshot_field(const char *path, DWORD pid, const char *field);

static bool find_child(const xxsnap_diff *d, int change, const char *unique, DWORD child_pid, bool full_checks,
                       const char *b_path, const char *own_integrity, DWORD own_session)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    size_t i, matches = 0;
    bool after = change == XXSNAP_CHANGE_ADDED;
    char label[MAX_PATH * 4];
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_PROCESSES;
    f.flat = true;
    f.changes = 1u << change;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) { CHECK(false); return false; }
    snprintf(label, sizeof(label), "%s (%lu)", g_exe_name, child_pid);
    for (i = 0; i < list.count; ++i) {
        xxsnap_field_change_list fl;
        const char *path, *cmd, *ppid, *user, *pid;
        if (list.items[i].kind != XXSNAP_KIND_PROCESS) continue;
        if (xxsnap_diff_fields(d, list.items[i].id, &fl) != XXSNAP_OK) continue;
        path = field_value(&fl, "path", after);
        cmd = field_value(&fl, "cmdline", after);
        if (iequal(path, g_exe) && cmd && strstr(cmd, unique)) {
            char want[32];
            ++matches;
            pid = field_value(&fl, "pid", after);
            ppid = field_value(&fl, "ppid", after);
            user = field_value(&fl, "user", after);
            snprintf(want, sizeof(want), "%lu", child_pid);
            CHECK_MSG(pid && !strcmp(pid, want), "child pid %s, expected %s", pid ? pid : "(null)", want);
            CHECK_MSG(!strcmp(list.items[i].path, label), "child label \"%s\", expected \"%s\"", list.items[i].path, label);
            if (full_checks) {
                const char *integrity = field_value(&fl, "integrity", after);
                const char *arch = field_value(&fl, "arch", after);
                const char *session = field_value(&fl, "session", after);
                char *partial = snapshot_field(b_path, child_pid, "partial");   /* hidden: not in the diff */
                const char *threads = field_value(&fl, "threads", after);
                const char *expected_arch =
#if defined(_M_ARM64)
                    "arm64";
#elif defined(_M_X64)
                    "x64";
#else
                    "x86";
#endif
                snprintf(want, sizeof(want), "%lu", GetCurrentProcessId());
                CHECK_MSG(ppid && !strcmp(ppid, want), "child ppid %s, expected %s", ppid ? ppid : "(null)", want);
                CHECK_MSG(user && !strcmp(user, g_user), "child user \"%s\", expected \"%s\"", user ? user : "(null)", g_user);
                CHECK_MSG(integrity && own_integrity && !strcmp(integrity, own_integrity), "child integrity %s, own %s",
                          integrity ? integrity : "(null)", own_integrity ? own_integrity : "(null)");
                CHECK_MSG(arch && !strcmp(arch, expected_arch), "child arch %s", arch ? arch : "(null)");
                snprintf(want, sizeof(want), "%lu", own_session);
                CHECK_MSG(session && !strcmp(session, want), "child session %s, expected %s", session ? session : "(null)", want);
                CHECK_MSG(partial && !strcmp(partial, "no"), "child partial %s", partial ? partial : "(null)");
                CHECK_MSG(threads && atoi(threads) >= 1, "child threads %s", threads ? threads : "(null)");
                printf("  child: %s  ppid %s  user %s  integrity %s  arch %s  session %s\n  cmdline: %s\n",
                       list.items[i].path, ppid, user, integrity ? integrity : "-", arch ? arch : "-",
                       session ? session : "-", cmd);
                free(partial);
            }
        }
        xxsnap_field_change_list_free(&fl);
    }
    xxsnap_change_list_free(&list);
    CHECK_MSG(matches == 1, "%zu %s processes with the unique argument, expected 1", matches, xxsnap_change_name(change));
    return matches == 1;
}

/* Looks up one field of the process with the given pid in a snapshot. */
static char *snapshot_field(const char *path, DWORD pid, const char *field)
{
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top;
    char error[256], want[32];
    char *result = NULL;
    size_t i;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) return NULL;
    snprintf(want, sizeof(want), "%lu", pid);
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK) {
        for (i = 0; i < top.count && !result; ++i) {
            xxsnap_field_list fl;
            const char *p, *v;
            if (xxsnap_node_fields(s, top.items[i].id, &fl) != XXSNAP_OK) continue;
            p = node_field(&fl, "pid");
            if (p && !strcmp(p, want)) {
                v = node_field(&fl, field);
                result = xxsnap_strdup(v ? v : "");
            }
            xxsnap_field_list_free(&fl);
        }
        xxsnap_node_list_free(&top);
    }
    xxsnap_close(s);
    return result;
}

/* Lists the partial rows of a snapshot with the fields they lack. */
static void report_partial(const char *path)
{
    static const char *const names[] = { "path", "cmdline", "user", "integrity", "arch" };
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top;
    char error[256];
    size_t i, k, n = 0;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) return;
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK) {
        for (i = 0; i < top.count; ++i) {
            xxsnap_field_list fl;
            const char *p;
            if (xxsnap_node_fields(s, top.items[i].id, &fl) != XXSNAP_OK) continue;
            p = node_field(&fl, "partial");
            if (p && !strcmp(p, "yes")) {
                printf("  partial: %s lacks", top.items[i].name);
                for (k = 0; k < XXSNAP_COUNTOF(names); ++k)
                    if (!node_field(&fl, names[k])) printf(" %s", names[k]);
                p = node_field(&fl, "path");
                if (p) printf("; path %s", p);
                p = node_field(&fl, "user");
                if (p) printf("; user %s", p);
                printf("\n");
                ++n;
            }
            xxsnap_field_list_free(&fl);
        }
        printf("partial rows: %zu of %zu\n", n, top.count);
        xxsnap_node_list_free(&top);
    }
    xxsnap_close(s);
}

/* ------------------------------------------------------------ child */

static bool start_child(const char *unique, DWORD *pid)
{
    wchar_t *exe = xxsnap_win_wide(g_exe), *arg = xxsnap_win_wide(unique);
    wchar_t cmd[MAX_PATH * 4 + 256];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    BOOL ok;
    if (!exe || !arg) { free(exe); free(arg); return false; }
    swprintf(cmd, XXSNAP_COUNTOF(cmd), L"\"%ls\" " LP_CHILD_ARG_W L" %ls", exe, arg);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    /* No console at all: nothing flashes on the desktop, no conhost child. */
    ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi);
    free(exe);
    free(arg);
    if (!ok) return false;
    CloseHandle(pi.hThread);
    g_child = pi.hProcess;
    *pid = pi.dwProcessId;
    return true;
}

static void stop_child(void)
{
    if (!g_child) return;
    TerminateProcess(g_child, 0);
    WaitForSingleObject(g_child, 10000);
    CloseHandle(g_child);
    g_child = NULL;
}

/* ------------------------------------------------------------ modules */

static void test_modules(void)
{
    static const wchar_t *const candidates[] = {
        L"dbghelp.dll", L"version.dll", L"wtsapi32.dll", L"dwmapi.dll", L"winmm.dll", L"mpr.dll",
    };
    char m1[MAX_PATH * 12], m2[MAX_PATH * 12], dpath[MAX_PATH * 12], label[MAX_PATH * 4];
    char *module_path = NULL;
    const wchar_t *chosen = NULL;
    HMODULE mod = NULL;
    xxsnap_diff *d;
    double ms1 = 0, ms2 = 0;
    uint64_t n1 = 0, n2 = 0;
    size_t i;

    for (i = 0; i < XXSNAP_COUNTOF(candidates); ++i)
        if (!GetModuleHandleW(candidates[i])) { chosen = candidates[i]; break; }
    if (!chosen) { printf("modules: every candidate DLL is already loaded; module test skipped\n"); return; }
    work_path(m1, sizeof(m1), "m1.xxsnap");
    work_path(m2, sizeof(m2), "m2.xxsnap");
    work_path(dpath, sizeof(dpath), "m.xxsnapdiff");
    if (!capture(m1, true, NULL, 0, &ms1, &n1)) return;
    mod = LoadLibraryW(chosen);
    CHECK_MSG(mod != NULL, "LoadLibraryW(%ls) failed: %lu", chosen, GetLastError());
    if (!mod) return;
    {
        wchar_t w[MAX_PATH * 4];
        DWORD n = GetModuleFileNameW(mod, w, (DWORD)XXSNAP_COUNTOF(w));
        module_path = n ? utf8_of(w, n) : NULL;
    }
    capture(m2, true, NULL, 0, &ms2, &n2);
    FreeLibrary(mod);
    printf("modules: capture with modules %.0f ms (%llu nodes, %lld bytes), %.0f ms (%llu nodes); loaded %s\n", ms1,
           (unsigned long long)n1, (long long)file_size(m1), ms2, (unsigned long long)n2,
           module_path ? module_path : "?");

    /* this process in M2: partial no, its own exe and ntdll among its modules */
    {
        xxsnap_snapshot *s = NULL;
        char error[256], want[32];
        snprintf(want, sizeof(want), "%lu", GetCurrentProcessId());
        if (xxsnap_open(m2, &s, error, sizeof(error)) == XXSNAP_OK) {
            xxsnap_node_list top;
            size_t denied = 0, with_modules = 0;
            bool found = false;
            if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK) {
                for (i = 0; i < top.count; ++i) {
                    xxsnap_field_list fl;
                    const char *p;
                    if (top.items[i].state != XXSNAP_STATE_OK) {
                        ++denied;
                        printf("  modules denied: %s: %s\n", top.items[i].name, S(top.items[i].error));
                    }
                    if (top.items[i].children > 0) ++with_modules;
                    if (xxsnap_node_fields(s, top.items[i].id, &fl) != XXSNAP_OK) continue;
                    p = node_field(&fl, "pid");
                    if (p && !strcmp(p, want)) {
                        xxsnap_node_list kids;
                        bool exe = false, ntdll = false, target = false;
                        size_t k;
                        found = true;
                        CHECK(top.items[i].state == XXSNAP_STATE_OK);
                        if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, top.items[i].id, 0, 0, &kids) == XXSNAP_OK) {
                            for (k = 0; k < kids.count; ++k) {
                                CHECK(kids.items[k].kind == XXSNAP_KIND_MODULE);
                                if (iequal(kids.items[k].name, g_exe)) exe = true;
                                if (icontains(kids.items[k].name, "\\ntdll.dll")) ntdll = true;
                                if (module_path && iequal(kids.items[k].name, module_path)) target = true;
                            }
                            printf("modules: this process has %zu modules in M2\n", kids.count);
                            xxsnap_node_list_free(&kids);
                        }
                        CHECK_MSG(exe, "own exe not among own modules");
                        CHECK_MSG(ntdll, "ntdll.dll not among own modules");
                        CHECK_MSG(target, "loaded module not among own modules in M2");
                    }
                    xxsnap_field_list_free(&fl);
                }
                printf("modules: %zu processes with modules, %zu with modules denied (of %zu)\n", with_modules, denied,
                       top.count);
                xxsnap_node_list_free(&top);
            }
            CHECK_MSG(found, "own process not in M2");
            xxsnap_close(s);
        }
    }

    d = compare(m1, m2, dpath);
    if (d) {
        xxsnap_diff_filter f;
        xxsnap_change_list top;
        bool own_found = false, target_added = false;
        size_t others = 0;
        memset(&f, 0, sizeof(f));
        f.providers = XXSNAP_PROVIDER_PROCESSES;
        snprintf(label, sizeof(label), "%s (%lu)", g_exe_name, GetCurrentProcessId());
        if (xxsnap_diff_children(d, 0, &f, 0, 0, &top) == XXSNAP_OK) {
            for (i = 0; i < top.count; ++i) {
                xxsnap_change_list kids;
                size_t k;
                if (strcmp(top.items[i].path, label)) continue;
                own_found = true;
                CHECK_MSG(top.items[i].change == XXSNAP_CHANGE_CONTEXT, "own process change %s",
                          xxsnap_change_name(top.items[i].change));
                if (xxsnap_diff_children(d, top.items[i].id, &f, 0, 0, &kids) != XXSNAP_OK) continue;
                for (k = 0; k < kids.count; ++k) {
                    const xxsnap_change *ch = &kids.items[k];
                    char expected_path[1200];
                    snprintf(expected_path, sizeof(expected_path), "%s > %s", label, module_path ? module_path : "");
                    /* name = module path; path = "image (pid) > module path" */
                    if (ch->kind == XXSNAP_KIND_MODULE && ch->change == XXSNAP_CHANGE_ADDED && module_path &&
                        iequal(ch->name, module_path) && iequal(ch->path, expected_path))
                        target_added = true;
                    else {
                        ++others;
                        printf("  other module change under this process: %c %s\n", xxsnap_change_symbol(ch->change),
                               ch->path);
                    }
                }
                xxsnap_change_list_free(&kids);
            }
            xxsnap_change_list_free(&top);
        }
        CHECK_MSG(own_found, "no context row for %s in the module diff", label);
        CHECK_MSG(target_added, "module %s not reported as added under this process", module_path ? module_path : "?");
        printf("modules: %s added under this process: %s (%zu other module changes here)\n", module_path ? module_path : "?",
               target_added ? "yes" : "NO", others);
        if (!target_added) test_dump(d);
        xxsnap_diff_close(d);
    }
    free(module_path);
}

/* ------------------------------------------------------------ oracles */

typedef struct orow {
    unsigned long pid, ppid;
    char *image, *cmd;          /* NULL when that oracle did not give it */
} orow;

typedef struct oset {
    orow *rows;
    size_t count, capacity;
} oset;

static void oset_free(oset *s)
{
    size_t i;
    for (i = 0; i < s->count; ++i) {
        free(s->rows[i].image);
        free(s->rows[i].cmd);
    }
    free(s->rows);
    memset(s, 0, sizeof(*s));
}

static orow *oset_add(oset *s)
{
    if (s->count == s->capacity) {
        size_t nc = s->capacity ? s->capacity * 2 : 256;
        orow *n = (orow *)realloc(s->rows, nc * sizeof(orow));
        if (!n) return NULL;
        s->rows = n;
        s->capacity = nc;
    }
    memset(&s->rows[s->count], 0, sizeof(orow));
    return &s->rows[s->count++];
}

static const orow *oset_find(const oset *s, unsigned long pid)
{
    size_t i;
    for (i = 0; i < s->count; ++i)
        if (s->rows[i].pid == pid) return &s->rows[i];
    return NULL;
}

/* Runs a command line with stdout captured (no window), up to timeout. */
static char *run_capture(const wchar_t *command, DWORD timeout_ms, size_t *size)
{
    SECURITY_ATTRIBUTES sa;
    HANDLE rd = NULL, wr = NULL, nul;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t *cmd = _wcsdup(command);
    xxsnap_sb out;
    double deadline = now_ms() + timeout_ms;
    bool done = false;
    *size = 0;
    if (!cmd) return NULL;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&rd, &wr, &sa, 0)) { free(cmd); return NULL; }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    nul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = wr;
    si.hStdError = nul;
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
        free(cmd);
        return NULL;
    }
    CloseHandle(wr);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    free(cmd);
    CloseHandle(pi.hThread);
    xxsnap_sb_init(&out);
    for (;;) {
        DWORD avail = 0, got = 0;
        char buf[65536];
        if (!PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL)) break;   /* writer closed: done */
        if (avail) {
            if (!ReadFile(rd, buf, avail < sizeof(buf) ? avail : (DWORD)sizeof(buf), &got, NULL) || !got) break;
            xxsnap_sb_append(&out, buf, got);
            continue;
        }
        if (done) break;
        if (WaitForSingleObject(pi.hProcess, 20) == WAIT_OBJECT_0) done = true;   /* drain once more */
        if (now_ms() > deadline) { TerminateProcess(pi.hProcess, 1); break; }
    }
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    *size = out.size;
    return xxsnap_sb_take(&out);
}

/* Minimal CSV record reader (quoted fields, "" escapes, CRLF). */
static bool csv_record(const char *s, size_t n, size_t *pos, char **fields, size_t max_fields, size_t *count)
{
    size_t i = *pos;
    xxsnap_sb f;
    *count = 0;
    while (i < n && (s[i] == '\r' || s[i] == '\n')) ++i;
    if (i >= n) { *pos = i; return false; }
    xxsnap_sb_init(&f);
    for (;;) {
        bool quoted = false;
        xxsnap_sb_clear(&f);
        if (i < n && s[i] == '"') { quoted = true; ++i; }
        while (i < n) {
            if (quoted) {
                if (s[i] == '"') {
                    if (i + 1 < n && s[i + 1] == '"') { xxsnap_sb_putc(&f, '"'); i += 2; continue; }
                    quoted = false;
                    ++i;
                    continue;
                }
                xxsnap_sb_putc(&f, s[i++]);
            } else {
                if (s[i] == ',' || s[i] == '\r' || s[i] == '\n') break;
                xxsnap_sb_putc(&f, s[i++]);
            }
        }
        if (*count < max_fields) fields[(*count)++] = xxsnap_strdup(xxsnap_sb_cstr(&f));
        if (i < n && s[i] == ',') { ++i; continue; }
        break;
    }
    while (i < n && s[i] == '\r') ++i;
    if (i < n && s[i] == '\n') ++i;
    *pos = i;
    xxsnap_sb_free(&f);
    return true;
}

static char *escaped(const char *text)
{
    xxsnap_sb sb;
    xxsnap_sb_init(&sb);
    xxsnap_escape_name(&sb, text, strlen(text));
    return xxsnap_sb_take(&sb);
}

/* tasklist /fo csv /nh: "image","pid",... in the console (OEM) code page. */
static bool oracle_tasklist(oset *out)
{
    size_t size = 0, pos = 0;
    char *raw = run_capture(L"tasklist.exe /fo csv /nh", 60000, &size);
    char *text;
    int wn;
    wchar_t *w;
    if (!raw || !size) { free(raw); return false; }
    wn = MultiByteToWideChar(CP_OEMCP, 0, raw, (int)size, NULL, 0);
    w = (wchar_t *)malloc(((size_t)wn + 1) * sizeof(wchar_t));
    if (!w) { free(raw); return false; }
    MultiByteToWideChar(CP_OEMCP, 0, raw, (int)size, w, wn);
    text = utf8_of(w, (size_t)wn);
    free(w);
    free(raw);
    if (!text) return false;
    for (;;) {
        char *fields[8];
        size_t n = 0, i;
        if (!csv_record(text, strlen(text), &pos, fields, 8, &n)) break;
        if (n >= 2) {
            orow *r = oset_add(out);
            if (r) {
                r->pid = strtoul(fields[1], NULL, 10);
                r->image = escaped(fields[0]);
            }
        }
        for (i = 0; i < n; ++i) free(fields[i]);
    }
    free(text);
    return out->count > 0;
}

static bool oracle_cim(oset *out)
{
    size_t size = 0, pos = 0;
    char *text = run_capture(
        L"powershell.exe -NoProfile -NonInteractive -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        L"Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,CommandLine | "
        L"ConvertTo-Csv -NoTypeInformation\"",
        120000, &size);
    bool header = true;
    if (!text || !size) { free(text); return false; }
    if (size >= 3 && (uint8_t)text[0] == 0xEF && (uint8_t)text[1] == 0xBB && (uint8_t)text[2] == 0xBF) pos = 3;
    for (;;) {
        char *fields[8];
        size_t n = 0, i;
        if (!csv_record(text, size, &pos, fields, 8, &n)) break;
        if (header) header = false;
        else if (n >= 3) {
            orow *r = oset_add(out);
            if (r) {
                r->pid = strtoul(fields[0], NULL, 10);
                r->ppid = strtoul(fields[1], NULL, 10);
                r->cmd = escaped(fields[2]);
            }
        }
        for (i = 0; i < n; ++i) free(fields[i]);
    }
    free(text);
    return out->count > 0;
}

static void test_oracles(void)
{
    oset t1, t2, c1, c2;
    char path[MAX_PATH * 12];
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top;
    char error[256];
    double t0, ms;
    size_t i, stable = 0, missing = 0, extra = 0, image_bad = 0, ppid_bad = 0;
    size_t cmd_equal = 0, cmd_capture_only = 0, cmd_oracle_only = 0, cmd_bad = 0, partial = 0, partial_cmd_missing = 0;
    size_t shown = 0;
    memset(&t1, 0, sizeof(t1));
    memset(&t2, 0, sizeof(t2));
    memset(&c1, 0, sizeof(c1));
    memset(&c2, 0, sizeof(c2));
    work_path(path, sizeof(path), "o.xxsnap");

    t0 = now_ms();
    if (!oracle_tasklist(&t1) || !oracle_cim(&c1)) {
        printf("oracle: tasklist or PowerShell CIM not available; oracle comparison skipped\n");
        goto done;
    }
    ms = now_ms() - t0;
    capture(path, false, NULL, 0, NULL, NULL);
    t0 = now_ms();
    if (!oracle_tasklist(&t2) || !oracle_cim(&c2)) {
        printf("oracle: second oracle run failed; comparison skipped\n");
        goto done;
    }
    printf("oracle: tasklist+CIM took %.0f ms and %.0f ms; tasklist %zu/%zu rows, CIM %zu/%zu rows\n", ms,
           now_ms() - t0, t1.count, t2.count, c1.count, c2.count);
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); goto done; }
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) != XXSNAP_OK) { CHECK(false); goto done; }

    /* Capture rows by pid. */
    {
        orow *cap = (orow *)calloc(top.count ? top.count : 1, sizeof(orow));
        size_t ncap = 0;
        if (!cap) { xxsnap_node_list_free(&top); goto done; }
        for (i = 0; i < top.count; ++i) {
            xxsnap_field_list fl;
            const char *v;
            if (xxsnap_node_fields(s, top.items[i].id, &fl) != XXSNAP_OK) continue;
            v = node_field(&fl, "pid");
            cap[ncap].pid = v ? strtoul(v, NULL, 10) : 0;
            v = node_field(&fl, "ppid");
            cap[ncap].ppid = v ? strtoul(v, NULL, 10) : 0;
            v = node_field(&fl, "image");
            cap[ncap].image = xxsnap_strdup(v ? v : "");
            v = node_field(&fl, "cmdline");
            cap[ncap].cmd = v ? xxsnap_strdup(v) : NULL;
            v = node_field(&fl, "partial");
            if (v && !strcmp(v, "yes")) {
                ++partial;
                if (!cap[ncap].cmd) ++partial_cmd_missing;
            }
            ++ncap;
            xxsnap_field_list_free(&fl);
        }
        /* Stable = in both tasklist runs (same image) and both CIM runs
         * (same parent and command line). */
        for (i = 0; i < t1.count; ++i) {
            const orow *a = &t1.rows[i], *b = oset_find(&t2, a->pid), *ca = oset_find(&c1, a->pid),
                       *cb = oset_find(&c2, a->pid), *k = NULL;
            size_t j;
            if (!b || !ca || !cb || strcmp(S(a->image), S(b->image)) || ca->ppid != cb->ppid || strcmp(S(ca->cmd), S(cb->cmd)))
                continue;
            ++stable;
            for (j = 0; j < ncap; ++j)
                if (cap[j].pid == a->pid) { k = &cap[j]; break; }
            if (!k) {
                ++missing;
                printf("  oracle: pid %lu (%s) missing from the capture\n", a->pid, a->image);
                continue;
            }
            if (strcmp(k->image, a->image)) {
                ++image_bad;
                printf("  oracle: pid %lu image \"%s\" vs tasklist \"%s\"%s\n", a->pid, k->image, a->image,
                       strchr(a->image, '?') ? " (tasklist code page)" : "");
            }
            if (k->ppid != ca->ppid) {
                ++ppid_bad;
                printf("  oracle: pid %lu ppid %lu vs CIM %lu\n", a->pid, k->ppid, ca->ppid);
            }
            if (k->cmd && !strcmp(k->cmd, ca->cmd)) ++cmd_equal;
            else if (!k->cmd && !ca->cmd[0]) ++cmd_equal;
            else if (k->cmd && k->cmd[0] && !ca->cmd[0]) {
                ++cmd_capture_only;
                if (shown++ < 8) printf("  oracle: pid %lu %s: command line only in the capture (CIM empty)\n", a->pid, k->image);
            } else if ((!k->cmd || !k->cmd[0]) && ca->cmd[0]) {
                ++cmd_oracle_only;
                printf("  oracle: pid %lu %s: command line only from CIM: %s\n", a->pid, k->image, ca->cmd);
            } else {
                ++cmd_bad;
                printf("  oracle: pid %lu %s: command line differs\n    capture: %s\n    CIM:     %s\n", a->pid, k->image,
                       k->cmd ? k->cmd : "(null)", ca->cmd);
            }
        }
        for (i = 0; i < ncap; ++i)
            if (!oset_find(&t1, cap[i].pid) && !oset_find(&t2, cap[i].pid)) ++extra;
        printf("oracle: %zu captured, %zu stable in the oracles; pid set: %zu missing, %zu only in the capture "
               "(started/exited around the capture); image mismatches %zu; ppid mismatches %zu\n",
               ncap, stable, missing, extra, image_bad, ppid_bad);
        printf("oracle: command line: %zu equal, %zu only in the capture (CIM could not read them), %zu only in CIM, "
               "%zu different; capture partial rows %zu (%zu without command line)\n",
               cmd_equal, cmd_capture_only, cmd_oracle_only, cmd_bad, partial, partial_cmd_missing);
        CHECK_MSG(stable > 10, "only %zu stable oracle processes", stable);
        CHECK_MSG(missing == 0, "%zu stable processes missing from the capture", missing);
        CHECK_MSG(image_bad == 0, "%zu image name mismatches", image_bad);
        CHECK_MSG(ppid_bad == 0, "%zu parent pid mismatches", ppid_bad);
        CHECK_MSG(cmd_bad == 0, "%zu command line mismatches", cmd_bad);
        for (i = 0; i < ncap; ++i) {
            free(cap[i].image);
            free(cap[i].cmd);
        }
        free(cap);
    }
    xxsnap_node_list_free(&top);

done:
    if (s) xxsnap_close(s);
    oset_free(&t1);
    oset_free(&t2);
    oset_free(&c1);
    oset_free(&c2);
}

/* --------------------------------------------------------------- main */

static void test_exclude(void)
{
    char path[MAX_PATH * 12], pattern[MAX_PATH * 4 + 32];
    const char *excludes[1];
    char *own, *system;
    uint64_t n = 0;
    snprintf(pattern, sizeof(pattern), "processes:%s (%lu)", g_exe_name, GetCurrentProcessId());
    excludes[0] = pattern;
    work_path(path, sizeof(path), "x.xxsnap");
    if (!capture(path, false, excludes, 1, NULL, &n)) return;
    own = snapshot_field(path, GetCurrentProcessId(), "pid");
    system = snapshot_field(path, 4, "image");
    CHECK_MSG(own == NULL, "excluded process is in the snapshot");
    CHECK_MSG(system && !strcmp(system, "System"), "pid 4 image %s", system ? system : "(null)");
    printf("exclude: \"%s\" -> own process %s, %llu processes kept\n", pattern, own ? "PRESENT" : "absent",
           (unsigned long long)n);
    free(own);
    free(system);
}

/* Cancellation from inside the provider loop: an observer requests the stop
 * after a few hundred stop polls (the provider polls per process and per
 * module). Nothing may be left on disk. */
static int g_observer_calls;

static bool stop_observer(const xx_pd_struct *pd, void *user)
{
    (void)pd;
    (void)user;
    return ++g_observer_calls > 300;
}

static void test_cancel(void)
{
    char path[MAX_PATH * 12], partial[MAX_PATH * 12 + 16], error[256];
    xx_pd_struct pd = xx_pd_init();
    xx_pd_observer prev;
    xxsnap_capture_options o;
    xxsnap_status st;
    work_path(path, sizeof(path), "k.xxsnap");
    snprintf(partial, sizeof(partial), "%s.partial", path);
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_PROCESSES;
    o.process_modules = true;
    g_observer_calls = 0;
    prev = xx_pd_set_observer(&pd, stop_observer, NULL);
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    xx_pd_set_observer(prev.progress, prev.callback, prev.user_data);
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancelled capture returned %s (%s)", xxsnap_status_string(st), error);
    CHECK_MSG(!xxsnap_platform_exists(path) && !xxsnap_platform_exists(partial), "cancelled capture left a file");
    printf("cancel: %s after %d stop polls (\"%s\")\n", xxsnap_status_string(st), g_observer_calls, error);
}

static bool token_elevated(HANDLE token)
{
    TOKEN_ELEVATION e;
    DWORD got = 0;
    return GetTokenInformation(token, TokenElevation, &e, sizeof(e), &got) && e.TokenIsElevated;
}

/* Child mode: capture with modules under a filtered (UAC-like, medium)
 * token into the parent's u.xxsnap. Exit 0 = ok, 2 = capture failed,
 * 3 = still elevated. */
static int unelevated_child(unsigned long parent)
{
    HANDLE token;
    char path[MAX_PATH * 12];
    xxsnap_capture_options o;
    char error[256];
    if (!setup_paths()) return 2;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        bool elevated = token_elevated(token);
        CloseHandle(token);
        if (elevated) return 3;
    }
    snprintf(g_prefix, sizeof(g_prefix), "xxsnap_lp_%lu_", parent);
    work_path(path, sizeof(path), "u.xxsnap");
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_PROCESSES;
    o.process_modules = true;
    return xxsnap_capture(&o, path, NULL, error, sizeof(error)) == XXSNAP_OK ? 0 : 2;
}

static void test_unelevated(uint64_t elevated_count)
{
    HANDLE token = NULL, restricted = NULL;
    SID_IDENTIFIER_AUTHORITY label_authority = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID medium = NULL;
    TOKEN_MANDATORY_LABEL tml;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t *exe = NULL, cmd[MAX_PATH * 4 + 128];
    char path[MAX_PATH * 12], error[256], want[32];
    DWORD code = 1;
    BOOL ok = FALSE;
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top;
    size_t i, partial = 0, denied = 0, with_modules = 0;
    bool own_found = false;
    double t0;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                          &token))
        return;
    if (!token_elevated(token)) {
        printf("unelevated: this run is not elevated; the captures above are already unelevated\n");
        CloseHandle(token);
        return;
    }
    if (!CreateRestrictedToken(token, DISABLE_MAX_PRIVILEGE | LUA_TOKEN, 0, NULL, 0, NULL, 0, NULL, &restricted) ||
        !AllocateAndInitializeSid(&label_authority, 1, SECURITY_MANDATORY_MEDIUM_RID, 0, 0, 0, 0, 0, 0, 0, &medium)) {
        printf("unelevated: cannot build a filtered token (%lu); skipped\n", GetLastError());
        goto done;
    }
    tml.Label.Sid = medium;
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    if (!SetTokenInformation(restricted, TokenIntegrityLevel, &tml, sizeof(tml) + GetLengthSid(medium))) {
        printf("unelevated: cannot lower the integrity level (%lu); skipped\n", GetLastError());
        goto done;
    }
    exe = xxsnap_win_wide(g_exe);
    if (!exe) goto done;
    swprintf(cmd, XXSNAP_COUNTOF(cmd), L"\"%ls\" --unelevated-capture %lu", exe, GetCurrentProcessId());
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    t0 = now_ms();
    ok = CreateProcessAsUserW(restricted, exe, cmd, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, NULL, &si, &pi);
    if (!ok) ok = CreateProcessWithTokenW(restricted, 0, exe, cmd, DETACHED_PROCESS, NULL, NULL, &si, &pi);
    if (!ok) {
        printf("unelevated: cannot start the filtered child (%lu); skipped\n", GetLastError());
        goto done;
    }
    CloseHandle(pi.hThread);
    if (WaitForSingleObject(pi.hProcess, 120000) != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 9);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CHECK_MSG(code == 0, "unelevated child exit code %lu", code);
    if (code != 0) goto done;
    work_path(path, sizeof(path), "u.xxsnap");
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); goto done; }
    CHECK(!strcmp(S(xxsnap_meta(s, "elevated")), "0"));
    CHECK(!strcmp(S(xxsnap_provider_status(s, XXSNAP_PROVIDER_PROCESSES)), "ok"));
    snprintf(want, sizeof(want), "%lu", pi.dwProcessId);
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK) {
        for (i = 0; i < top.count; ++i) {
            xxsnap_field_list fl;
            const char *p;
            if (top.items[i].state != XXSNAP_STATE_OK) ++denied;
            if (top.items[i].children > 0) ++with_modules;
            if (xxsnap_node_fields(s, top.items[i].id, &fl) != XXSNAP_OK) continue;
            p = node_field(&fl, "partial");
            if (p && !strcmp(p, "yes")) ++partial;
            p = node_field(&fl, "pid");
            if (p && !strcmp(p, want)) {
                const char *integrity = node_field(&fl, "integrity"), *part = node_field(&fl, "partial");
                own_found = true;
                CHECK_MSG(integrity && !strcmp(integrity, "medium"), "filtered child integrity %s", S(integrity));
                CHECK_MSG(part && !strcmp(part, "no"), "filtered child partial %s", S(part));
                CHECK_MSG(top.items[i].state == XXSNAP_STATE_OK && top.items[i].children > 0,
                          "filtered child modules: state %d, %lld modules", top.items[i].state,
                          (long long)top.items[i].children);
            }
            xxsnap_field_list_free(&fl);
        }
        CHECK_MSG(own_found, "the filtered child is not in its own capture");
        CHECK_MSG(top.count * 10 >= elevated_count * 9, "unelevated capture has %zu processes, elevated %llu", top.count,
                  (unsigned long long)elevated_count);
        printf("unelevated: %zu processes in %.0f ms (incl. process start); %zu partial, %zu with modules, %zu modules "
               "denied\n  warning: %s",
               top.count, now_ms() - t0, partial, with_modules, denied,
               S(xxsnap_provider_warning(s, XXSNAP_PROVIDER_PROCESSES)));
        xxsnap_node_list_free(&top);
    }

done:
    if (s) xxsnap_close(s);
    free(exe);
    if (medium) FreeSid(medium);
    if (restricted) CloseHandle(restricted);
    CloseHandle(token);
}

int main(int argc, char **argv)
{
    char a[MAX_PATH * 12], b[MAX_PATH * 12], c[MAX_PATH * 12], dab[MAX_PATH * 12], dbc[MAX_PATH * 12];
    char unique[96];
    char *own_integrity = NULL, *own_path = NULL, *own_partial = NULL;
    DWORD child_pid = 0, own_session = 0;
    double ms_a = 0, ms_b = 0, ms_c = 0;
    uint64_t n_a = 0, n_b = 0, n_c = 0;
    xxsnap_diff *d;

    if (argc >= 3 && !strcmp(argv[1], LP_CHILD_ARG)) {
        Sleep(LP_CHILD_SLEEP_MS);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "--unelevated-capture")) return unelevated_child(strtoul(argv[2], NULL, 10));
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_PROCESSES)) SKIP_TEST("processes provider not available");
    if (!setup_paths()) SKIP_TEST("cannot determine the exe path");
    if (!own_user(g_user, sizeof(g_user))) SKIP_TEST("cannot determine the current user");
    ProcessIdToSessionId(GetCurrentProcessId(), &own_session);
    cleanup_files(false);
    printf("live processes: exe %s, user %s, pid %lu, work dir %s\n", g_exe, g_user, GetCurrentProcessId(), g_dir_utf8);

    snprintf(unique, sizeof(unique), "xxsnap_lp_%lu_%llu", GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    work_path(a, sizeof(a), "a.xxsnap");
    work_path(b, sizeof(b), "b.xxsnap");
    work_path(c, sizeof(c), "c.xxsnap");
    work_path(dab, sizeof(dab), "ab.xxsnapdiff");
    work_path(dbc, sizeof(dbc), "bc.xxsnapdiff");

    if (capture(a, false, NULL, 0, &ms_a, &n_a)) {
        printf("capture A: %llu processes in %.0f ms, %lld bytes\n", (unsigned long long)n_a, ms_a, (long long)file_size(a));
        CHECK_MSG(n_a > 10, "only %llu processes", (unsigned long long)n_a);
        report_partial(a);
        if (!start_child(unique, &child_pid)) CHECK_MSG(false, "cannot start the child: %lu", GetLastError());
        else {
            Sleep(500);   /* let the child finish its start-up */
            capture(b, false, NULL, 0, &ms_b, &n_b);
            stop_child();
            capture(c, false, NULL, 0, &ms_c, &n_c);
            printf("capture B: %llu processes in %.0f ms; capture C: %llu processes in %.0f ms\n",
                   (unsigned long long)n_b, ms_b, (unsigned long long)n_c, ms_c);

            own_integrity = snapshot_field(b, GetCurrentProcessId(), "integrity");
            own_path = snapshot_field(b, GetCurrentProcessId(), "path");
            own_partial = snapshot_field(b, GetCurrentProcessId(), "partial");
            CHECK_MSG(own_path && iequal(own_path, g_exe), "own path %s", own_path ? own_path : "(null)");
            CHECK_MSG(own_partial && !strcmp(own_partial, "no"), "own partial %s", own_partial ? own_partial : "(null)");

            d = compare(a, b, dab);
            if (d) {
                size_t added = count_changes(d, XXSNAP_CHANGE_ADDED), removed = count_changes(d, XXSNAP_CHANGE_REMOVED),
                       modified = count_changes(d, XXSNAP_CHANGE_MODIFIED);
                if (!find_child(d, XXSNAP_CHANGE_ADDED, unique, child_pid, true, b, own_integrity, own_session)) test_dump(d);
                printf("A->B: child added; unrelated changes: %zu added, %zu removed, %zu modified\n",
                       added ? added - 1 : 0, removed, modified);
                xxsnap_diff_close(d);
            }
            d = compare(b, c, dbc);
            if (d) {
                size_t added = count_changes(d, XXSNAP_CHANGE_ADDED), removed = count_changes(d, XXSNAP_CHANGE_REMOVED),
                       modified = count_changes(d, XXSNAP_CHANGE_MODIFIED);
                if (!find_child(d, XXSNAP_CHANGE_REMOVED, unique, child_pid, false, NULL, NULL, 0)) test_dump(d);
                printf("B->C: child removed; unrelated changes: %zu added, %zu removed, %zu modified\n", added,
                       removed ? removed - 1 : 0, modified);
                xxsnap_diff_close(d);
            }
        }
    }
    stop_child();

    test_modules();
    test_exclude();
    test_cancel();
    test_unelevated(n_a);
    test_oracles();

    free(own_integrity);
    free(own_path);
    free(own_partial);
    {
        static const char *const suffixes[] = { "a.xxsnap", "b.xxsnap", "c.xxsnap", "ab.xxsnapdiff", "bc.xxsnapdiff",
                                                "m1.xxsnap", "m2.xxsnap", "m.xxsnapdiff", "x.xxsnap", "o.xxsnap",
                                                "k.xxsnap", "u.xxsnap" };
        size_t i;
        for (i = 0; i < XXSNAP_COUNTOF(suffixes); ++i) {
            char p[MAX_PATH * 12];
            work_path(p, sizeof(p), suffixes[i]);
            remove_file(p);
        }
        cleanup_files(true);
    }
    return test_result("xxsnapshot_live_processes");
}

#endif
