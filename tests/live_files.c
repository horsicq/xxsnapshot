/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the files provider (Windows). Builds a tree under
 * %TEMP%\xxsnap_live_files_<pid>, captures it, changes it, captures again and
 * checks the exact diff (without and with content hashes and deep details),
 * capture-time excludes, thread-count independence and the `dir /s /b /a`
 * entry count. Removes everything it creates, also on failure (--keep keeps
 * the tree for inspection).
 *
 * Extra modes used for oracle runs and measurements:
 *   live_files --dump <root> <snapshot> <out.txt> [threads]
 *       capture root, write "kind<TAB>state<TAB>path" per node (UTF-8)
 *   live_files --measure <threads> <snapshot>
 *       default capture of the system drive; prints wall time, nodes, file
 *       size and peak working set, then deletes the snapshot */
#ifdef _WIN32
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#endif
#include "test_common.h"

#include <xxfclib/algo/sha/xx_sha.h>

#ifndef _WIN32
int main(void)
{
    SKIP_TEST("the files live test is Windows only");
}
#else

#define PREFIX L"xxsnap_live_files_"
#define BIG 32768

static wchar_t g_temp[MAX_PATH + 1];      /* %TEMP% with a trailing backslash */
static wchar_t g_base[1024], g_tree[1024];
static char g_base_u8[2048], g_tree_u8[2048];
static bool g_keep, g_have_symlink, g_have_tags;

/* ------------------------------------------------------------ file helpers */

static wchar_t *lp(const wchar_t *rel)   /* \\?\<tree>\<rel>, caller frees */
{
    wchar_t *p = (wchar_t *)malloc(BIG * sizeof(wchar_t));
    if (!p) return NULL;
    _snwprintf(p, BIG, L"\\\\?\\%ls%ls%ls", g_tree, rel && *rel ? L"\\" : L"", rel ? rel : L"");
    p[BIG - 1] = 0;
    return p;
}

static bool mkdir_rel(const wchar_t *rel)
{
    wchar_t *p = lp(rel);
    bool ok = p && (CreateDirectoryW(p, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    free(p);
    CHECK_MSG(ok, "mkdir %ls", rel);
    return ok;
}

static bool write_rel(const wchar_t *rel, const char *data)
{
    wchar_t *p = lp(rel);
    HANDLE h = p ? CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL) : INVALID_HANDLE_VALUE;
    DWORD got = 0, n = (DWORD)strlen(data);
    bool ok = h != INVALID_HANDLE_VALUE && WriteFile(h, data, n, &got, NULL) && got == n;
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    free(p);
    CHECK_MSG(ok, "write %ls: %lu", rel, GetLastError());
    return ok;
}

static bool get_times(const wchar_t *rel, FILETIME t[3])
{
    wchar_t *p = lp(rel);
    HANDLE h = p ? CreateFileW(p, FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)
                 : INVALID_HANDLE_VALUE;
    bool ok = h != INVALID_HANDLE_VALUE && GetFileTime(h, &t[0], &t[1], &t[2]);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    free(p);
    CHECK_MSG(ok, "get times %ls", rel);
    return ok;
}

static bool set_times(const wchar_t *rel, const FILETIME t[3])
{
    wchar_t *p = lp(rel);
    HANDLE h = p ? CreateFileW(p, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)
                 : INVALID_HANDLE_VALUE;
    bool ok = h != INVALID_HANDLE_VALUE && SetFileTime(h, &t[0], &t[1], &t[2]);
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    free(p);
    CHECK_MSG(ok, "set times %ls", rel);
    return ok;
}

#define TEST_TAG 0x00001234u     /* a third-party, non-surrogate reparse tag no filter handles */
static const GUID g_test_guid = { 0x6b1f7c0e, 0x2d4a, 0x4e55, { 0x9a, 0x61, 0x0c, 0x3e, 0x58, 0x7d, 0x11, 0x2f } };

/* Sets (set = true) or deletes the test reparse tag on a file or folder. */
static bool test_tag(const wchar_t *path, bool set)
{
    REPARSE_GUID_DATA_BUFFER b;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    DWORD got;
    bool ok;
    if (h == INVALID_HANDLE_VALUE) return false;
    memset(&b, 0, sizeof(b));
    b.ReparseTag = TEST_TAG;
    b.ReparseGuid = g_test_guid;
    b.ReparseDataLength = set ? 4 : 0;
    if (set) memcpy(b.GenericReparseBuffer.DataBuffer, "xxsn", 4);
    ok = DeviceIoControl(h, set ? FSCTL_SET_REPARSE_POINT : FSCTL_DELETE_REPARSE_POINT, &b,
                         REPARSE_GUID_DATA_BUFFER_HEADER_SIZE + b.ReparseDataLength, NULL, 0, &got, NULL) != 0;
    CloseHandle(h);
    return ok;
}

/* Removes a tree without following junctions or symbolic links. */
static void rm_tree(const wchar_t *path)
{
    DWORD a = GetFileAttributesW(path);
    WIN32_FIND_DATAW fd;
    HANDLE h;
    wchar_t *buf;
    size_t n;
    if (a == INVALID_FILE_ATTRIBUTES) return;
    if (a & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(path, a & ~(DWORD)FILE_ATTRIBUTE_READONLY);
    if (!(a & FILE_ATTRIBUTE_DIRECTORY)) { DeleteFileW(path); return; }
    if (a & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (RemoveDirectoryW(path)) return;
        /* a non-empty folder with the test tag: drop the tag, then empty it */
        if (!test_tag(path, false)) return;
    }
    buf = (wchar_t *)malloc(BIG * sizeof(wchar_t));
    if (!buf) return;
    n = wcslen(path);
    if (n + 3 < BIG) {
        _snwprintf(buf, BIG, L"%ls\\*", path);
        buf[BIG - 1] = 0;
        h = FindFirstFileW(buf, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
                if (n + 2 + wcslen(fd.cFileName) >= BIG) continue;
                _snwprintf(buf, BIG, L"%ls\\%ls", path, fd.cFileName);
                buf[BIG - 1] = 0;
                rm_tree(buf);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    free(buf);
    RemoveDirectoryW(path);
}

/* Removes leftovers of earlier runs whose process is gone. */
static void remove_leftovers(void)
{
    wchar_t pattern[MAX_PATH * 2], path[MAX_PATH * 2];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    _snwprintf(pattern, XXSNAP_COUNTOF(pattern), L"%ls%ls*", g_temp, PREFIX);
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        DWORD pid = (DWORD)wcstoul(fd.cFileName + wcslen(PREFIX), NULL, 10);
        HANDLE proc = pid ? OpenProcess(SYNCHRONIZE, FALSE, pid) : NULL;
        bool alive = proc && WaitForSingleObject(proc, 0) == WAIT_TIMEOUT;
        if (proc) CloseHandle(proc);
        if (alive && pid != GetCurrentProcessId()) continue;
        _snwprintf(path, XXSNAP_COUNTOF(path), L"\\\\?\\%ls%ls", g_temp, fd.cFileName);
        path[XXSNAP_COUNTOF(path) - 1] = 0;
        rm_tree(path);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

typedef struct mount_buffer {
    ULONG tag;
    USHORT data_length, reserved;
    USHORT sub_offset, sub_length, print_offset, print_length;
    wchar_t path[1024];
} mount_buffer;

static bool make_junction(const wchar_t *rel, const wchar_t *target_win32)
{
    wchar_t *p = lp(rel);
    mount_buffer b;
    HANDLE h;
    DWORD got;
    size_t tl = wcslen(target_win32);
    bool ok;
    if (!p || !CreateDirectoryW(p, NULL)) { free(p); CHECK_MSG(false, "junction dir"); return false; }
    h = CreateFileW(p, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(p);
    if (h == INVALID_HANDLE_VALUE) { CHECK_MSG(false, "open junction"); return false; }
    memset(&b, 0, sizeof(b));
    b.tag = IO_REPARSE_TAG_MOUNT_POINT;
    _snwprintf(b.path, 512, L"\\??\\%ls", target_win32);
    b.sub_offset = 0;
    b.sub_length = (USHORT)((tl + 4) * sizeof(wchar_t));
    b.print_offset = (USHORT)(b.sub_length + sizeof(wchar_t));
    b.print_length = (USHORT)(tl * sizeof(wchar_t));
    memcpy((char *)b.path + b.print_offset, target_win32, b.print_length);
    b.data_length = (USHORT)(8 + b.sub_length + 2 + b.print_length + 2);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, &b, 8 + b.data_length, NULL, 0, &got, NULL) != 0;
    CloseHandle(h);
    CHECK_MSG(ok, "set junction: %lu", GetLastError());
    return ok;
}

/* ------------------------------------------------------------ the tree */

#define LONG_SEG L"LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL"   /* 60 */
#define LONG_DIR L"long\\" LONG_SEG L"1\\" LONG_SEG L"2\\" LONG_SEG L"3\\" LONG_SEG L"4\\" LONG_SEG L"5"

static bool build_tree(void)
{
    wchar_t target[1100];
    bool ok = true;
    ok &= mkdir_rel(L"");
    ok &= write_rel(L"a.txt", "hello");
    ok &= write_rel(L"same.txt", "abcdefgh");
    ok &= write_rel(L"del.txt", "x");
    ok &= write_rel(L"hide.txt", "h");
    ok &= write_rel(L"ren_old.txt", "r");
    ok &= write_rel(L"kindchg", "k");
    ok &= write_rel(L"ads.txt", "main");
    ok &= write_rel(L"ads.txt:s1", "stream data");
    ok &= write_rel(L"ads2.txt", "main2");
    ok &= mkdir_rel(L"dir1");
    ok &= write_rel(L"dir1\\x.txt", "x");
    ok &= mkdir_rel(L"dir1\\sub");
    ok &= write_rel(L"dir1\\sub\\deep.txt", "deep");
    ok &= mkdir_rel(L"gone");
    ok &= write_rel(L"gone\\g1.txt", "1");
    ok &= mkdir_rel(L"gone\\g2");
    ok &= write_rel(L"gone\\g2\\g3.txt", "3");
    _snwprintf(target, XXSNAP_COUNTOF(target), L"%ls\\dir1", g_tree);
    ok &= make_junction(L"junc", target);
    {
        wchar_t *p = lp(L"slink.txt");
        g_have_symlink = p && (CreateSymbolicLinkW(p, L"a.txt", 0x2 /* ALLOW_UNPRIVILEGED_CREATE */) ||
                               CreateSymbolicLinkW(p, L"a.txt", 0));
        free(p);
        if (!g_have_symlink) printf("note: symbolic links cannot be created here; that part is skipped\n");
    }
    ok &= mkdir_rel(L"long");
    ok &= mkdir_rel(L"long\\" LONG_SEG L"1");
    ok &= mkdir_rel(L"long\\" LONG_SEG L"1\\" LONG_SEG L"2");
    ok &= mkdir_rel(L"long\\" LONG_SEG L"1\\" LONG_SEG L"2\\" LONG_SEG L"3");
    ok &= mkdir_rel(L"long\\" LONG_SEG L"1\\" LONG_SEG L"2\\" LONG_SEG L"3\\" LONG_SEG L"4");
    ok &= mkdir_rel(LONG_DIR);
    ok &= write_rel(LONG_DIR L"\\longfile.txt", "long");
    ok &= write_rel(L"bad\xD800name.txt", "surrogate");
    /* non-surrogate reparse points (like cloud files) are files and folders
     * with a tag; with no filter handling the tag they cannot be opened */
    ok &= mkdir_rel(L"tagdir");                 /* NTFS tags only empty folders */
    ok &= write_rel(L"tagfile.txt", "tagged");
    {
        wchar_t *p = lp(L"tagdir"), *q = lp(L"tagfile.txt");
        g_have_tags = p && q && test_tag(p, true) && test_tag(q, true);
        if (!g_have_tags) printf("note: test reparse tags cannot be set here (%lu); that part is skipped\n", GetLastError());
        free(p);
        free(q);
    }
    return ok;
}

/* Nodes below the root after build_tree. */
static int64_t tree_nodes(void) { return 27 + (g_have_symlink ? 1 : 0); }

static bool mutate_tree(void)
{
    FILETIME t[3];
    wchar_t *a, *b;
    bool ok = true;
    ok &= write_rel(L"new.txt", "new");
    { wchar_t *p = lp(L"del.txt"); ok &= p && DeleteFileW(p); free(p); }
    ok &= write_rel(L"a.txt", "hello world!");
    /* same size, same times, other content: only a content hash sees it */
    ok &= get_times(L"same.txt", t);
    ok &= write_rel(L"same.txt", "abcdefgX");
    ok &= set_times(L"same.txt", t);
    { wchar_t *p = lp(L"hide.txt"); ok &= p && SetFileAttributesW(p, FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_HIDDEN); free(p); }
    a = lp(L"ren_old.txt");
    b = lp(L"ren_new.txt");
    ok &= a && b && MoveFileW(a, b);
    free(a);
    free(b);
    { wchar_t *p = lp(L"gone"); rm_tree(p); ok &= GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES; free(p); }
    { wchar_t *p = lp(L"kindchg"); ok &= p && DeleteFileW(p); free(p); }
    ok &= mkdir_rel(L"kindchg");
    ok &= write_rel(L"kindchg\\k1.txt", "k1");
    /* a new stream with the file times restored: only deep mode sees it */
    ok &= get_times(L"ads2.txt", t);
    ok &= write_rel(L"ads2.txt:extra", "0123456789");
    ok &= set_times(L"ads2.txt", t);
    CHECK_MSG(ok, "mutate");
    return ok;
}

/* --------------------------------------------------------- capture/inspect */

static bool capture(const char *path, xxsnap_hash_mode hash, bool deep, const char *exclude, unsigned threads)
{
    xxsnap_capture_options o;
    const char *roots[1] = { g_tree_u8 };
    const char *ex[1];
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.file_roots = roots;
    o.file_root_count = 1;
    o.hash = hash;
    o.deep = deep;
    o.threads = threads;
    if (exclude) { ex[0] = exclude; o.excludes = ex; o.exclude_count = 1; }
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

/* Node by path relative to the root ("" = the root), "/"-separated display
 * names (a display name can hold a backslash: "bad\uD800name.txt"). */
static int64_t find_node(const xxsnap_snapshot *s, const char *rel, int *kind)
{
    xxsnap_node_list l;
    int64_t id = 0;
    const char *p = rel;
    char part[1024];
    if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &l) != XXSNAP_OK) return 0;
    if (l.count == 1) { id = l.items[0].id; if (kind) *kind = l.items[0].kind; }
    xxsnap_node_list_free(&l);
    while (id && *p) {
        size_t n = strcspn(p, "/"), i;
        int64_t next = 0;
        if (n >= sizeof(part)) return 0;
        memcpy(part, p, n);
        part[n] = 0;
        p += n;
        if (*p) ++p;
        if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, id, 0, 0, &l) != XXSNAP_OK) return 0;
        for (i = 0; i < l.count; ++i)
            if (!strcmp(l.items[i].name, part)) { next = l.items[i].id; if (kind) *kind = l.items[i].kind; break; }
        xxsnap_node_list_free(&l);
        id = next;
    }
    return id;
}

static char *node_field(const xxsnap_snapshot *s, int64_t id, const char *field)
{
    xxsnap_field_list f;
    char *out = NULL;
    size_t i;
    if (xxsnap_node_fields(s, id, &f) != XXSNAP_OK) return NULL;
    for (i = 0; i < f.count; ++i)
        if (!strcmp(f.items[i].name, field) && f.items[i].value) { out = xxsnap_strdup(f.items[i].value); break; }
    xxsnap_field_list_free(&f);
    return out;
}

static void check_field(const xxsnap_snapshot *s, const char *rel, const char *field, const char *expect)
{
    int kind = 0;
    int64_t id = find_node(s, rel, &kind);
    char *v = id ? node_field(s, id, field) : NULL;
    if (!id) CHECK_MSG(false, "node %s missing", rel);
    else if (!expect) CHECK_MSG(v != NULL, "%s: %s unknown", rel, field);
    else CHECK_MSG(v && !strcmp(v, expect), "%s: %s is '%s', expected '%s'", rel, field, v ? v : "(null)", expect);
    free(v);
}

static void check_kind(const xxsnap_snapshot *s, const char *rel, int expect)
{
    int kind = 0;
    int64_t id = find_node(s, rel, &kind);
    CHECK_MSG(id != 0, "node %s missing", rel);
    if (id) CHECK_MSG(kind == expect, "%s: kind %s, expected %s", rel, xxsnap_kind_name(kind), xxsnap_kind_name(expect));
}

static void sha_hex(const char *text, char *out)
{
    uint8_t d[32];
    int i;
    xx_sha256_memory(text, strlen(text), d);
    for (i = 0; i < 32; ++i) sprintf(out + i * 2, "%02x", d[i]);
}

static void check_snapshot_a(const char *path, bool deep)
{
    xxsnap_snapshot *s = NULL;
    char error[256], rel[1200], hex[65];
    xxsnap_node_list top;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); return; }
    CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top) == XXSNAP_OK);
    CHECK_MSG(top.count == 1, "roots %zu", top.count);
    if (top.count == 1) {
        CHECK_MSG(!strcmp(top.items[0].name, g_tree_u8), "root name '%s'", top.items[0].name);
        CHECK_MSG(top.items[0].descendants == tree_nodes(), "descendants %lld, expected %lld",
                  (long long)top.items[0].descendants, (long long)tree_nodes());
        CHECK(top.items[0].kind == XXSNAP_KIND_DIR && top.items[0].state == XXSNAP_STATE_OK);
    }
    xxsnap_node_list_free(&top);
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_FILES) == (uint64_t)tree_nodes() + 1, "node count %llu",
              (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_FILES));
    check_kind(s, "", XXSNAP_KIND_DIR);
    check_kind(s, "a.txt", XXSNAP_KIND_FILE);
    check_kind(s, "dir1/sub/deep.txt", XXSNAP_KIND_FILE);
    check_kind(s, "junc", XXSNAP_KIND_JUNCTION);
    snprintf(rel, sizeof(rel), "%s\\dir1", g_tree_u8);
    check_field(s, "junc", "target", rel);
    CHECK_MSG(find_node(s, "junc/x.txt", NULL) == 0, "junction was followed");
    if (g_have_symlink) {
        check_kind(s, "slink.txt", XXSNAP_KIND_SYMLINK);
        check_field(s, "slink.txt", "target", "a.txt");
    }
    check_kind(s, "bad\\uD800name.txt", XXSNAP_KIND_FILE);
    check_field(s, "a.txt", "size", "5");
    check_field(s, "a.txt", "attributes", "0x00000020 (A)");
    check_field(s, "dir1", "attributes", "0x00000010 (D)");
    check_field(s, "junc", "reparse_tag", "0xA0000003 (mount point)");
    {
        char *p = xxsnap_strdup("long/" "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL1/"
                                "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL2/"
                                "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL3/"
                                "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL4/"
                                "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL5/longfile.txt");
        CHECK(strlen(g_tree_u8) + 1 + strlen(p) > 260);
        check_kind(s, p, XXSNAP_KIND_FILE);
        check_field(s, p, "size", "4");
        free(p);
    }
    if (g_have_tags) {
        int64_t id = find_node(s, "tagdir", NULL);
        xxsnap_node_list l;
        check_kind(s, "tagdir", XXSNAP_KIND_DIR);
        check_kind(s, "tagfile.txt", XXSNAP_KIND_FILE);
        check_field(s, "tagdir", "reparse_tag", "0x00001234");
        check_field(s, "tagfile.txt", "reparse_tag", "0x00001234");
        /* the folder is recorded with the reason it could not be listed */
        if (find_node(s, "", NULL) && xxsnap_children(s, XXSNAP_PROVIDER_FILES, find_node(s, "", NULL), 0, 0, &l) == XXSNAP_OK) {
            size_t i;
            for (i = 0; i < l.count; ++i)
                if (l.items[i].id == id) {
                    CHECK_MSG(l.items[i].state == XXSNAP_STATE_ERROR && l.items[i].error &&
                                  strstr(l.items[i].error, "0x00000780"),
                              "tagdir state %d error %s", l.items[i].state, l.items[i].error ? l.items[i].error : "(none)");
                }
            xxsnap_node_list_free(&l);
        }
    }
    if (deep) {
        const char *warn = xxsnap_provider_warning(s, XXSNAP_PROVIDER_FILES);
        if (g_have_tags) {
            int64_t id = find_node(s, "tagfile.txt", NULL);
            char *v = id ? node_field(s, id, "sha256") : NULL;
            CHECK_MSG(v == NULL, "tagged file hashed: %s", v);
            free(v);
            CHECK_MSG(warn && strstr(warn, "1 files not hashed: open or read failed"), "warning: %s", warn ? warn : "(none)");
        }
        sha_hex("hello", hex);
        check_field(s, "a.txt", "sha256", hex);
        sha_hex("abcdefgh", hex);
        check_field(s, "same.txt", "sha256", hex);
        check_field(s, "ads.txt", "streams", "s1:11");
        check_field(s, "a.txt", "streams", "");
        check_field(s, "a.txt", "links", "1");
        check_field(s, "a.txt", "owner", NULL);
        check_field(s, "a.txt", "security", NULL);
        check_field(s, "a.txt", "changed", NULL);
        check_field(s, "dir1", "owner", NULL);
        check_field(s, "junc", "security", NULL);
    } else {
        int64_t id = find_node(s, "a.txt", NULL);
        char *v = id ? node_field(s, id, "sha256") : NULL;
        CHECK_MSG(v == NULL, "hash without hashing: %s", v);
        free(v);
    }
    xxsnap_close(s);
}

/* ------------------------------------------------------------- the diff */

typedef struct expect {
    const char *rel;   /* "" = the root */
    int change;
    bool inherited;
    bool hit;
} expect;

static void check_exact(const xxsnap_diff *d, expect *ex, size_t n)
{
    xxsnap_diff_filter f;
    xxsnap_change_list l;
    size_t i, j, root_len = strlen(g_tree_u8);
    bool bad = false;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_FILES;
    f.flat = true;
    f.include_inherited = true;
    for (j = 0; j < n; ++j) ex[j].hit = false;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &l) != XXSNAP_OK) { CHECK_MSG(false, "diff children"); return; }
    for (i = 0; i < l.count; ++i) {
        const xxsnap_change *c = &l.items[i];
        const char *rel;
        bool found = false;
        if (c->change == XXSNAP_CHANGE_CONTEXT) continue;
        if (strncmp(c->path, g_tree_u8, root_len) || (c->path[root_len] && c->path[root_len] != '\\')) {
            CHECK_MSG(false, "change outside the tree: %s", c->path);
            bad = true;
            continue;
        }
        rel = c->path[root_len] ? c->path + root_len + 1 : "";
        for (j = 0; j < n; ++j) {
            if (strcmp(ex[j].rel, rel)) continue;
            found = true;
            ex[j].hit = true;
            CHECK_MSG(c->change == ex[j].change, "%s: %s, expected %s", rel, xxsnap_change_name(c->change),
                      xxsnap_change_name(ex[j].change));
            CHECK_MSG(c->inherited == ex[j].inherited, "%s: inherited %d", rel, (int)c->inherited);
            if (c->change != ex[j].change || c->inherited != ex[j].inherited) bad = true;
        }
        if (!found) { CHECK_MSG(false, "unexpected change: %s %s", xxsnap_change_name(c->change), c->path); bad = true; }
    }
    for (j = 0; j < n; ++j)
        if (!ex[j].hit) { CHECK_MSG(false, "missing change: %s %s", xxsnap_change_name(ex[j].change), ex[j].rel); bad = true; }
    xxsnap_change_list_free(&l);
    if (bad) test_dump(d);
}

/* Every changed field of one change: "field=before->after;" sorted as listed. */
static char *change_fields(const xxsnap_diff *d, const char *rel)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    xxsnap_sb sb;
    char path[2400];
    size_t i;
    snprintf(path, sizeof(path), "%s\\%s", g_tree_u8, rel);
    if (!test_find_change(d, XXSNAP_PROVIDER_FILES, path, &c)) return NULL;
    xxsnap_sb_init(&sb);
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i)
            xxsnap_sb_printf(&sb, "%s=%s->%s;", fl.items[i].field, fl.items[i].before ? fl.items[i].before : "(null)",
                             fl.items[i].after ? fl.items[i].after : "(null)");
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return xxsnap_sb_take(&sb);
}

static bool has_field_change(const char *fields, const char *field)
{
    char key[64];
    snprintf(key, sizeof(key), "%s=", field);
    return fields && (strncmp(fields, key, strlen(key)) == 0 || strstr(fields, key) != NULL);
}

static void compare_and_check(const char *a, const char *b, bool full)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512], *f;
    xxsnap_status st;
    expect ex[16] = {
        { "a.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "del.txt", XXSNAP_CHANGE_REMOVED, false, false },
        { "hide.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "ren_old.txt", XXSNAP_CHANGE_REMOVED, false, false },
        { "ren_new.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "new.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "gone", XXSNAP_CHANGE_REMOVED, false, false },
        { "gone\\g1.txt", XXSNAP_CHANGE_REMOVED, true, false },
        { "gone\\g2", XXSNAP_CHANGE_REMOVED, true, false },
        { "gone\\g2\\g3.txt", XXSNAP_CHANGE_REMOVED, true, false },
        { "kindchg", XXSNAP_CHANGE_KIND_CHANGED, false, false },
        { "kindchg\\k1.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "same.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "ads2.txt", XXSNAP_CHANGE_MODIFIED, false, false },
    };
    size_t n = full ? 14 : 12;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    check_exact(d, ex, n);
    {
        xxsnap_summary s;
        CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
        CHECK_MSG(s.top[0][XXSNAP_CHANGE_ADDED] == 3 && s.top[0][XXSNAP_CHANGE_REMOVED] == 3 &&
                  s.total[0][XXSNAP_CHANGE_REMOVED] == 6 && s.top[0][XXSNAP_CHANGE_KIND_CHANGED] == 1 &&
                  s.top[0][XXSNAP_CHANGE_MODIFIED] == (full ? 4u : 2u),
                  "summary +%llu -%llu (-%llu total) *%llu ~%llu", (unsigned long long)s.top[0][1],
                  (unsigned long long)s.top[0][2], (unsigned long long)s.total[0][2], (unsigned long long)s.top[0][3],
                  (unsigned long long)s.top[0][4]);
    }
    f = change_fields(d, "a.txt");
    CHECK_MSG(f && strstr(f, "size=5->12;") && has_field_change(f, "modified"), "a.txt fields: %s", f ? f : "(none)");
    CHECK_MSG(f && (has_field_change(f, "sha256") == full), "a.txt sha256: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "hide.txt");
    CHECK_MSG(f && !strcmp(f, "attributes=0x00000020 (A)->0x00000022 (HA);"), "hide.txt fields: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "kindchg");
    CHECK_MSG(f && strstr(f, "kind=file->directory;"), "kindchg fields: %s", f ? f : "(none)");
    free(f);
    if (full) {
        char before[65], after[65], want[200];
        sha_hex("abcdefgh", before);
        sha_hex("abcdefgX", after);
        snprintf(want, sizeof(want), "sha256=%s->%s;", before, after);
        f = change_fields(d, "same.txt");
        CHECK_MSG(f && !strcmp(f, want), "same.txt fields: %s", f ? f : "(none)");
        free(f);
        f = change_fields(d, "ads2.txt");
        CHECK_MSG(f && !strcmp(f, "streams=->extra:10;"), "ads2.txt fields: %s", f ? f : "(none)");
        free(f);
    }
    xxsnap_diff_close(d);
}

static void compare_empty(const char *a, const char *b, const char *what)
{
    xxsnap_diff *d = NULL;
    xxsnap_compare_options co;
    xxsnap_summary s;
    char error[512];
    uint64_t sum = 0;
    int k;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    if (xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error)) != XXSNAP_OK) {
        CHECK_MSG(false, "compare %s: %s", what, error);
        return;
    }
    xxsnap_diff_summary(d, &s);
    for (k = 1; k < 6; ++k) sum += s.total[0][k];
    CHECK_MSG(sum == 0, "%s: %llu changes", what, (unsigned long long)sum);
    if (sum) test_dump(d);
    xxsnap_diff_close(d);
}

static void check_exclude(const char *a, const char *c)
{
    xxsnap_snapshot *s = NULL;
    char error[256];
    xxsnap_diff *d = NULL;
    xxsnap_compare_options co;
    if (xxsnap_open(c, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s", c); return; }
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_FILES) == (uint64_t)tree_nodes() + 1 - 4, "excluded count %llu",
              (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_FILES));
    CHECK(find_node(s, "dir1", NULL) == 0);
    CHECK(find_node(s, "junc", NULL) != 0);
    xxsnap_close(s);
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    if (xxsnap_compare(a, c, &co, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK) {
        expect ex[4] = {
            { "dir1", XXSNAP_CHANGE_REMOVED, false, false },
            { "dir1\\x.txt", XXSNAP_CHANGE_REMOVED, true, false },
            { "dir1\\sub", XXSNAP_CHANGE_REMOVED, true, false },
            { "dir1\\sub\\deep.txt", XXSNAP_CHANGE_REMOVED, true, false },
        };
        xxsnap_change ch;
        char path[2400];
        snprintf(path, sizeof(path), "%s\\dir1", g_tree_u8);
        check_exact(d, ex, 4);
        if (test_find_change(d, XXSNAP_PROVIDER_FILES, path, &ch)) {
            CHECK_MSG(ch.subtree == 3, "dir1 subtree %lld", (long long)ch.subtree);
            test_change_free(&ch);
        }
        xxsnap_diff_close(d);
    } else CHECK_MSG(false, "compare exclude: %s", error);
}

/* Cancellation in the middle of a walk: a timer thread stops the capture. */
static DWORD WINAPI stop_later(LPVOID param)
{
    Sleep(100);
    xx_pd_stop((xx_pd_struct *)param);
    return 0;
}

static void check_cancel(const char *path, unsigned threads, xxsnap_hash_mode hash)
{
    xxsnap_capture_options o;
    xx_pd_struct pd = xx_pd_init();
    wchar_t windir[MAX_PATH];
    char root[MAX_PATH * 3], partial[2500], error[512];
    const char *roots[1] = { root };
    HANDLE t;
    LARGE_INTEGER f, t0, t1;
    xxsnap_status st;
    double seconds;
    char *u;
    UINT n = GetWindowsDirectoryW(windir, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    u = xxsnap_win_wtf8_dup(windir, n);
    snprintf(root, sizeof(root), "%s", u ? u : "C:\\Windows");
    free(u);
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.file_roots = roots;
    o.file_root_count = 1;
    o.threads = threads;
    o.hash = hash;
    t = CreateThread(NULL, 0, stop_later, &pd, 0, NULL);
    if (!t) return;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    QueryPerformanceCounter(&t1);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    seconds = (double)(t1.QuadPart - t0.QuadPart) / (double)f.QuadPart;
    snprintf(partial, sizeof(partial), "%s.partial", path);
    printf("cancel (threads %u, hash %d): %s after %.3f s\n", threads, (int)hash, xxsnap_status_string(st), seconds);
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancel: %s %s", xxsnap_status_string(st), error);
    CHECK_MSG(seconds < 3.0, "cancel took %.2f s", seconds);
    CHECK(!xxsnap_platform_exists(path));
    CHECK(!xxsnap_platform_exists(partial));
    if (xxsnap_platform_exists(path)) xxsnap_platform_remove(path);
}

/* `dir /s /b /a` line count of the tree. */
static long dir_count(const wchar_t *dir)
{
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd, wr;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    wchar_t cmd[2400];
    char buf[65536];
    DWORD got;
    long lines = 0;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    _snwprintf(cmd, XXSNAP_COUNTOF(cmd), L"cmd.exe /d /c dir /s /b /a \"%ls\"", dir);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return -1;
    }
    CloseHandle(wr);
    while (ReadFile(rd, buf, sizeof(buf), &got, NULL) && got) {
        DWORD i;
        for (i = 0; i < got; ++i) if (buf[i] == '\n') ++lines;
    }
    CloseHandle(rd);
    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return lines;
}

/* ------------------------------------------------------------ extra modes */

static void dump_tree(const xxsnap_snapshot *s, int64_t parent, const char *path, FILE *out, uint64_t *n)
{
    xxsnap_node_list l;
    size_t i;
    if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, parent, 0, 0, &l) != XXSNAP_OK) return;
    for (i = 0; i < l.count; ++i) {
        xxsnap_sb p;
        char *tag = node_field(s, l.items[i].id, "reparse_tag");
        xxsnap_sb_init(&p);
        xxsnap_join_path(&p, path, '\\', l.items[i].name);
        fprintf(out, "%d\t%d\t%s\t%s\n", l.items[i].kind, l.items[i].state, tag ? tag : "-", xxsnap_sb_cstr(&p));
        free(tag);
        ++*n;
        if (l.items[i].children > 0) dump_tree(s, l.items[i].id, xxsnap_sb_cstr(&p), out, n);
        xxsnap_sb_free(&p);
    }
    xxsnap_node_list_free(&l);
}

static int mode_dump(int argc, char **argv)
{
    xxsnap_capture_options o;
    const char *roots[1];
    char error[512];
    xxsnap_snapshot *s = NULL;
    FILE *out;
    uint64_t n = 0;
    xxsnap_status st;
    LARGE_INTEGER f, t0, t1;
    if (argc < 5) { fprintf(stderr, "usage: --dump <root> <snapshot> <out.txt> [threads]\n"); return 2; }
    roots[0] = argv[2];
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.file_roots = roots;
    o.file_root_count = 1;
    o.threads = argc > 5 ? (uint32_t)atoi(argv[5]) : 0;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    st = xxsnap_capture(&o, argv[3], NULL, error, sizeof(error));
    QueryPerformanceCounter(&t1);
    if (st != XXSNAP_OK) { fprintf(stderr, "capture: %s %s\n", xxsnap_status_string(st), error); return 1; }
    if (xxsnap_open(argv[3], &s, error, sizeof(error)) != XXSNAP_OK) { fprintf(stderr, "open: %s\n", error); return 1; }
    out = xxsnap_platform_fopen(argv[4], "wb");
    if (!out) { xxsnap_close(s); return 1; }
    dump_tree(s, 0, "", out, &n);
    fclose(out);
    printf("nodes %llu, capture %.2f s\nwarning:\n%s\n", (unsigned long long)n,
           (double)(t1.QuadPart - t0.QuadPart) / (double)f.QuadPart,
           xxsnap_provider_warning(s, XXSNAP_PROVIDER_FILES) ? xxsnap_provider_warning(s, XXSNAP_PROVIDER_FILES) : "(none)");
    xxsnap_close(s);
    return 0;
}

static double g_walk_seconds;

/* Runs the real provider and times it (the rest of a capture is the writer's
 * finishing work: tree counts, index, ANALYZE). */
static xxsnap_status timed_files(xxsnap_cap *cap, uint32_t provider, void *user)
{
    LARGE_INTEGER f, t0, t1;
    xxsnap_status st;
    (void)provider;
    (void)user;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    st = xxsnap_files_capture(cap);
    QueryPerformanceCounter(&t1);
    g_walk_seconds = (double)(t1.QuadPart - t0.QuadPart) / (double)f.QuadPart;
    return st;
}

static int mode_measure(int argc, char **argv)
{
    xxsnap_capture_options o;
    char error[512];
    xxsnap_snapshot *s = NULL;
    xxsnap_status st;
    LARGE_INTEGER f, t0, t1;
    PROCESS_MEMORY_COUNTERS pmc;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    wchar_t *w;
    unsigned long long size = 0, nodes = 0;
    const char *roots[1];
    bool keep = false;
    int i;
    if (argc < 4) { fprintf(stderr, "usage: --measure <threads> <snapshot> [--root R] [--keep]\n"); return 2; }
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.threads = (uint32_t)atoi(argv[2]);
    for (i = 4; i < argc; ++i) {
        if (!strcmp(argv[i], "--keep")) keep = true;
        else if (!strcmp(argv[i], "--root") && i + 1 < argc) {
            roots[0] = argv[++i];
            o.file_roots = roots;
            o.file_root_count = 1;
        }
    }
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    st = xxsnap_capture_with(&o, argv[3], NULL, timed_files, NULL, error, sizeof(error));
    QueryPerformanceCounter(&t1);
    memset(&pmc, 0, sizeof(pmc));
    pmc.cb = sizeof(pmc);
    GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc));
    if (st != XXSNAP_OK) { fprintf(stderr, "capture: %s %s\n", xxsnap_status_string(st), error); return 1; }
    w = xxsnap_win_wide(argv[3]);
    if (w && GetFileAttributesExW(w, GetFileExInfoStandard, &fa))
        size = ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
    free(w);
    if (xxsnap_open(argv[3], &s, error, sizeof(error)) == XXSNAP_OK) {
        const char *warn = xxsnap_provider_warning(s, XXSNAP_PROVIDER_FILES);
        nodes = xxsnap_node_count(s, XXSNAP_PROVIDER_FILES);
        printf("threads %s: wall %.2f s (walk + emit %.2f s), nodes %llu, file %llu bytes (%.1f MB), "
               "peak working set %.1f MB\n",
               argv[2], (double)(t1.QuadPart - t0.QuadPart) / (double)f.QuadPart, g_walk_seconds, nodes, size,
               (double)size / 1048576.0, (double)pmc.PeakWorkingSetSize / 1048576.0);
        printf("warning:\n%s\n", warn ? warn : "(none)");
        xxsnap_close(s);
    }
    if (!keep) xxsnap_platform_remove(argv[3]);
    return 0;
}

/* --------------------------------------------------------------- main */

int main(int argc, char **argv)
{
    char a[2400], a2[2400], a1[2400], b[2400], b2[2400], c[2400];
    DWORD n;
    int i;
    if (argc > 1 && !strcmp(argv[1], "--dump")) return mode_dump(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "--measure")) return mode_measure(argc, argv);
    for (i = 1; i < argc; ++i) if (!strcmp(argv[i], "--keep")) g_keep = true;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider not available");

    n = GetTempPathW(MAX_PATH + 1, g_temp);
    if (!n || n > MAX_PATH) SKIP_TEST("no temp directory");
    {
        wchar_t longer[MAX_PATH + 1];
        DWORD m = GetLongPathNameW(g_temp, longer, MAX_PATH + 1);
        if (m && m <= MAX_PATH) wcscpy(g_temp, longer);
    }
    remove_leftovers();
    _snwprintf(g_base, XXSNAP_COUNTOF(g_base), L"%ls%ls%lu", g_temp, PREFIX, GetCurrentProcessId());
    _snwprintf(g_tree, XXSNAP_COUNTOF(g_tree), L"%ls\\tree", g_base);
    {
        char *u = xxsnap_win_wtf8_dup(g_base, wcslen(g_base));
        snprintf(g_base_u8, sizeof(g_base_u8), "%s", u ? u : "");
        free(u);
        u = xxsnap_win_wtf8_dup(g_tree, wcslen(g_tree));
        snprintf(g_tree_u8, sizeof(g_tree_u8), "%s", u ? u : "");
        free(u);
    }
    if (!CreateDirectoryW(g_base, NULL)) SKIP_TEST("cannot create %s", g_base_u8);
    snprintf(a, sizeof(a), "%s\\a.xxsnap", g_base_u8);
    snprintf(a1, sizeof(a1), "%s\\a1.xxsnap", g_base_u8);
    snprintf(a2, sizeof(a2), "%s\\a2.xxsnap", g_base_u8);
    snprintf(b, sizeof(b), "%s\\b.xxsnap", g_base_u8);
    snprintf(b2, sizeof(b2), "%s\\b2.xxsnap", g_base_u8);
    snprintf(c, sizeof(c), "%s\\c.xxsnap", g_base_u8);

    if (build_tree()) {
        char ex[2400];
        long lines;
        bool ok = capture(a, XXSNAP_HASH_NONE, false, NULL, 0) && capture(a1, XXSNAP_HASH_NONE, false, NULL, 1) &&
                  capture(a2, XXSNAP_HASH_FULL, true, NULL, 0);
        snprintf(ex, sizeof(ex), "files:%s\\dir1", g_tree_u8);
        ok = ok && capture(c, XXSNAP_HASH_NONE, false, ex, 0);
        if (ok) {
            check_snapshot_a(a, false);
            check_snapshot_a(a2, true);
            compare_empty(a, a1, "threads auto vs threads 1");
            check_exclude(a, c);
        }
        /* oracle: dir lists the same entries, plus the contents of the
         * junction, which it follows (3 entries below dir1) */
        lines = dir_count(g_tree);
        printf("dir /s /b /a: %ld lines, capture: %lld nodes below the root\n", lines, (long long)tree_nodes());
        CHECK_MSG(lines == tree_nodes() + 3, "dir count %ld, expected %lld", lines, (long long)tree_nodes() + 3);
        if (ok && mutate_tree() && capture(b, XXSNAP_HASH_NONE, false, NULL, 0) &&
            capture(b2, XXSNAP_HASH_FULL, true, NULL, 0)) {
            compare_and_check(a, b, false);
            compare_and_check(a2, b2, true);
        }
        snprintf(ex, sizeof(ex), "%s\\cancel.xxsnap", g_base_u8);
        check_cancel(ex, 0, XXSNAP_HASH_NONE);
        check_cancel(ex, 1, XXSNAP_HASH_FULL);
    }
    if (!g_keep) {
        wchar_t p[1100];
        _snwprintf(p, XXSNAP_COUNTOF(p), L"\\\\?\\%ls", g_base);
        rm_tree(p);
        CHECK_MSG(GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES, "cleanup left %s", g_base_u8);
    } else printf("kept %s\n", g_base_u8);
    return test_result("xxsnapshot_live_files");
}

#endif
