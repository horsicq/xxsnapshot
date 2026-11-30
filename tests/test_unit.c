/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Unit tests: helpers, synthetic snapshots through the capture hook, the
 * compare engine, diff reading, reports, and damaged/tampered files. */
#ifdef _WIN32
#include <windows.h>
#endif
#include "test_common.h"

#include <xxfclib/algo/sha/xx_sha.h>

#include <time.h>

/* ------------------------------------------------------------ helpers */

static void test_glob(void)
{
    CHECK(xxsnap_glob_match("?:\\pagefile.sys", "C:\\pagefile.sys", true));
    CHECK(xxsnap_glob_match("?:\\pagefile.sys", "c:\\PAGEFILE.SYS", true));
    CHECK(!xxsnap_glob_match("?:\\pagefile.sys", "c:\\PAGEFILE.SYS", false));
    CHECK(!xxsnap_glob_match("?:\\pagefile.sys", "C:\\x\\pagefile.sys", true));
    CHECK(xxsnap_glob_match("?:\\Users\\*\\NTUSER.DAT*", "C:\\Users\\hors\\NTUSER.DAT{abc}.TM.blf", true));
    CHECK(!xxsnap_glob_match("?:\\Users\\*\\NTUSER.DAT*", "C:\\Users\\a\\b\\NTUSER.DAT", true));
    CHECK(xxsnap_glob_match("HKLM\\SYSTEM\\*ControlSet*\\Services\\bam\\**", "HKLM\\SYSTEM\\ControlSet001\\Services\\bam\\State\\x", true));
    CHECK(!xxsnap_glob_match("HKLM\\SYSTEM\\*ControlSet*\\Services\\bam\\**", "HKLM\\SYSTEM\\ControlSet001\\Services\\bam", true));
    CHECK(xxsnap_glob_match("**\\DeliveryOptimization", "C:\\Windows\\a\\b\\DeliveryOptimization", true));
    CHECK(xxsnap_glob_match("/proc", "/proc", false));
    CHECK(!xxsnap_glob_match("/proc", "/proc/1", false));
    CHECK(xxsnap_glob_match("*", "", false));
    CHECK(!xxsnap_glob_match("a*b*c*d*e*f*g*h*i*j*k", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", false));
    {
        /* Review case: the built-in RPC pattern against a hostile name must
         * stay within the work budget (and fail). */
        char text[4200];
        size_t i;
        clock_t t0 = clock();
        memcpy(text, "\\RPC Control\\", 13);
        for (i = 13; i < sizeof(text) - 3; ++i) text[i] = '-';
        memcpy(text + sizeof(text) - 3, "/x", 3);
        CHECK(!xxsnap_glob_match("\\RPC Control\\*-*-*-*-*", text, true));
        CHECK_MSG(clock() - t0 < CLOCKS_PER_SEC / 2, "glob took %ld ticks", (long)(clock() - t0));
        CHECK(!xxsnap_glob_match("*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a", "aaaa", false));
    }
}

static void test_escape_and_time(void)
{
    xxsnap_sb sb;
    static const uint8_t wtf8_lone[] = { 'a', 0xED, 0xA0, 0x80, 'b' };
    static const uint8_t bad[] = { 'x', 0xFF, 0, 'y' };
    xxsnap_sb_init(&sb);
    xxsnap_escape_name(&sb, wtf8_lone, sizeof(wtf8_lone));
    CHECK_MSG(!strcmp(sb.data, "a\\uD800b"), "%s", sb.data);
    xxsnap_sb_clear(&sb);
    xxsnap_escape_name(&sb, bad, sizeof(bad));
    CHECK_MSG(!strcmp(sb.data, "x\\xFF\\x00y"), "%s", sb.data);
    xxsnap_sb_clear(&sb);
    xxsnap_escape_name(&sb, "\xC3\xA9t\xC3\xA9", 5);
    CHECK(!strcmp(sb.data, "\xC3\xA9t\xC3\xA9"));
    xxsnap_sb_clear(&sb);
    xxsnap_format_filetime(&sb, xxsnap_unix_to_filetime(0, 0));
    CHECK_MSG(!strcmp(sb.data, "1970-01-01 00:00:00Z"), "%s", sb.data);
    xxsnap_sb_clear(&sb);
    xxsnap_format_filetime(&sb, xxsnap_unix_to_filetime(1763719331, 500));
    CHECK_MSG(!strcmp(sb.data, "2025-11-21 10:02:11.0000005Z"), "%s", sb.data);
    xxsnap_sb_clear(&sb);
    xxsnap_format_filetime(&sb, 0);
    CHECK_MSG(!strcmp(sb.data, "1601-01-01 00:00:00Z"), "%s", sb.data);
    xxsnap_sb_clear(&sb);
    xxsnap_join_path(&sb, "C:\\", '\\', "x");
    CHECK(!strcmp(sb.data, "C:\\x"));
    xxsnap_join_path(&sb, "HKLM", '\\', "SOFTWARE");
    CHECK(!strcmp(sb.data, "HKLM\\SOFTWARE"));
    xxsnap_join_path(&sb, "", 0, "p");
    CHECK(!strcmp(sb.data, "p"));
    xxsnap_sb_free(&sb);
    CHECK(xxsnap_provider_from_name("registry") == XXSNAP_PROVIDER_REGISTRY);
    CHECK(xxsnap_provider_from_name("nope") == 0);
}

/* -------------------------------------------------- synthetic snapshots */

typedef struct scenario {
    int variant;            /* 0 = A, 1 = B */
} scenario;

static int64_t emit_file(xxsnap_cap *cap, int64_t parent, const char *name, int kind, int64_t size, int64_t mtime,
                         int state)
{
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    xxsnap_sb key;
    size_t i;
    int64_t id;
    for (i = 0; i < XXSNAP_FILE_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_FILE_ATTRIBUTES], kind == XXSNAP_KIND_DIR ? 0x10 : 0x20);
    xxsnap_v_int(&v[XXSNAP_FILE_SIZE], size);
    xxsnap_v_int(&v[XXSNAP_FILE_MODIFIED], mtime);
    xxsnap_v_int(&v[XXSNAP_FILE_CREATED], 7);
    xxsnap_v_int(&v[XXSNAP_FILE_ACCESSED], mtime * 3);
    xxsnap_sb_init(&key);
    xxsnap_key_ascii_upper(&key, name, strlen(name));
    id = xxsnap_cap_emit(cap, parent, key.data, key.size, name, strlen(name), kind, state,
                         state ? "Access is denied" : NULL, v);
    xxsnap_sb_free(&key);
    return id;
}

static int64_t emit_reg(xxsnap_cap *cap, int64_t parent, const char *name, int kind, int64_t type,
                        const void *data, size_t size, size_t inline_max, int64_t last_write)
{
    xxsnap_value v[XXSNAP_REG_FIELD_COUNT];
    xxsnap_sb key;
    size_t i;
    int64_t id;
    uint8_t digest[32];
    for (i = 0; i < XXSNAP_REG_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    if (kind == XXSNAP_KIND_REG_VALUE) {
        xxsnap_v_int(&v[XXSNAP_REG_TYPE], type);
        xxsnap_v_int(&v[XXSNAP_REG_SIZE], (int64_t)size);
        if (size <= inline_max) xxsnap_v_blob(&v[XXSNAP_REG_DATA], data, size);
        else {
            xx_sha256_memory(data, size, digest);
            xxsnap_v_blob(&v[XXSNAP_REG_SHA256], digest, 32);
        }
    } else xxsnap_v_int(&v[XXSNAP_REG_LAST_WRITE], last_write);
    xxsnap_sb_init(&key);
    xxsnap_sb_putc(&key, kind == XXSNAP_KIND_REG_VALUE ? 2 : 1);
    {
        xxsnap_sb up;
        xxsnap_sb_init(&up);
        xxsnap_key_ascii_upper(&up, name, strlen(name));
        xxsnap_sb_append(&key, up.data, up.size);
        xxsnap_sb_free(&up);
    }
    id = xxsnap_cap_emit(cap, parent, key.data, key.size, name, strlen(name), kind, 0, NULL, v);
    xxsnap_sb_free(&key);
    return id;
}

static int64_t emit_proc(xxsnap_cap *cap, int64_t pid, int64_t start, const char *image, const char *cmd)
{
    xxsnap_value v[XXSNAP_PROC_FIELD_COUNT];
    uint8_t key[16];
    char path[128];
    size_t i;
    for (i = 0; i < XXSNAP_PROC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    snprintf(path, sizeof(path), "C:\\bin\\%s", image);
    xxsnap_v_int(&v[XXSNAP_PROC_PID], pid);
    xxsnap_v_int(&v[XXSNAP_PROC_START_TIME], start);
    xxsnap_v_int(&v[XXSNAP_PROC_PPID], 4);
    xxsnap_v_str(&v[XXSNAP_PROC_IMAGE], image);
    xxsnap_v_str(&v[XXSNAP_PROC_PATH], path);
    xxsnap_v_str(&v[XXSNAP_PROC_CMDLINE], cmd);
    xxsnap_v_int(&v[XXSNAP_PROC_THREADS], start % 7);
    xxsnap_put_be64(key, (uint64_t)pid);
    xxsnap_put_be64(key + 8, (uint64_t)start);
    return xxsnap_cap_emit(cap, 0, key, 16, image, strlen(image), XXSNAP_KIND_PROCESS, 0, NULL, v);
}

static void utf16(const char *ascii, uint8_t *out, size_t *size)
{
    size_t i, n = strlen(ascii);
    for (i = 0; i < n; ++i) { out[i * 2] = (uint8_t)ascii[i]; out[i * 2 + 1] = 0; }
    out[n * 2] = out[n * 2 + 1] = 0;
    *size = n * 2 + 2;
}

static int64_t emit_hashed(xxsnap_cap *cap, int64_t parent, const char *name, int64_t size, uint8_t seed,
                           int64_t inode)
{
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    xxsnap_sb key;
    uint8_t digest[32];
    size_t i;
    int64_t id;
    for (i = 0; i < XXSNAP_FILE_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    for (i = 0; i < 32; ++i) digest[i] = (uint8_t)(seed + i);
    xxsnap_v_int(&v[XXSNAP_FILE_SIZE], size);
    xxsnap_v_int(&v[XXSNAP_FILE_MODIFIED], 5);
    xxsnap_v_blob(&v[XXSNAP_FILE_SHA256], digest, 32);
    if (inode) {
        xxsnap_v_int(&v[XXSNAP_FILE_INODE], inode);
        xxsnap_v_int(&v[XXSNAP_FILE_DEVICE], 77);
    }
    xxsnap_sb_init(&key);
    xxsnap_key_ascii_upper(&key, name, strlen(name));
    id = xxsnap_cap_emit(cap, parent, key.data, key.size, name, strlen(name), XXSNAP_KIND_FILE, 0, NULL, v);
    xxsnap_sb_free(&key);
    return id;
}

static bool has_field(const xxsnap_diff *d, uint32_t provider, const char *path, const char *field, const char *before,
                      const char *after);
static void path_of(char *out, size_t cap, const char *rel);

/* Variants 2 (before) and 3 (after) of the move scenario. */
static xxsnap_status move_hook(xxsnap_cap *cap, uint32_t provider, void *user)
{
    const scenario *s = (const scenario *)user;
    bool b = s->variant == 3;
    int64_t root, dir, old_dir;
    (void)provider;
    root = emit_file(cap, 0, xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES)->sep == '\\' ? "C:\\" : "/", XXSNAP_KIND_DIR, 0, 1, 0);
    dir = emit_file(cap, root, "Dir", XXSNAP_KIND_DIR, 0, 1, 0);
    if (!b) {
        emit_hashed(cap, dir, "moveme.bin", 10, 1, 0);        /* moved by content */
        emit_hashed(cap, dir, "same.bin", 10, 9, 0);          /* unchanged */
        old_dir = emit_file(cap, root, "old", XXSNAP_KIND_DIR, 0, 1, 0);
        emit_hashed(cap, old_dir, "f.bin", 20, 3, 1234);      /* moved by file id */
        emit_hashed(cap, dir, "lone.bin", 30, 5, 0);          /* removed, no match */
    } else {
        emit_hashed(cap, root, "moved.bin", 10, 1, 0);
        emit_hashed(cap, dir, "same.bin", 10, 9, 0);
        old_dir = emit_file(cap, root, "new", XXSNAP_KIND_DIR, 0, 1, 0);
        emit_hashed(cap, old_dir, "g.bin", 20, 99, 1234);
        emit_hashed(cap, dir, "other.bin", 30, 6, 0);         /* added, different content */
    }
    return XXSNAP_OK;
}

static void test_moves(const char *dir)
{
    xxsnap_capture_options o;
    xxsnap_diff *d = NULL;
    scenario s;
    char a[600], b[600], error[256], p[256], q[256];
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    snprintf(a, sizeof(a), "%s/ma.xxsnap", dir);
    snprintf(b, sizeof(b), "%s/mb.xxsnap", dir);
    s.variant = 2;
    CHECK(xxsnap_capture_with(&o, a, NULL, move_hook, &s, error, sizeof(error)) == XXSNAP_OK);
    s.variant = 3;
    CHECK(xxsnap_capture_with(&o, b, NULL, move_hook, &s, error, sizeof(error)) == XXSNAP_OK);
    CHECK(xxsnap_compare(a, b, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK);
    if (!d) return;
    path_of(p, sizeof(p), "moved.bin");
    path_of(q, sizeof(q), "Dir/moveme.bin");
    CHECK(has_field(d, XXSNAP_PROVIDER_FILES, p, "moved_from", q, NULL));
    CHECK(has_field(d, XXSNAP_PROVIDER_FILES, q, "moved_to", NULL, p));
    path_of(p, sizeof(p), "new/g.bin");
    path_of(q, sizeof(q), "old/f.bin");
    CHECK(has_field(d, XXSNAP_PROVIDER_FILES, p, "moved_from", q, NULL));
    path_of(p, sizeof(p), "Dir/other.bin");
    CHECK(!has_field(d, XXSNAP_PROVIDER_FILES, p, "moved_from", NULL, NULL));
    path_of(p, sizeof(p), "Dir/lone.bin");
    CHECK(!has_field(d, XXSNAP_PROVIDER_FILES, p, "moved_to", NULL, NULL));
    CHECK(xxsnap_diff_meta(d, "moves") && !strcmp(xxsnap_diff_meta(d, "moves"), "2"));
    if (g_failures) test_dump(d);
    xxsnap_diff_close(d);
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
}

/* Variants 4 and 5: a 1200-level chain; B changes a file at level 900 and
 * one below the compare depth limit. Must not overflow the stack. */
static xxsnap_status deep_hook(xxsnap_cap *cap, uint32_t provider, void *user)
{
    const scenario *s = (const scenario *)user;
    bool b = s->variant == 5;
    int64_t parent;
    int level;
    char name[16];
    (void)provider;
    parent = emit_file(cap, 0, xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES)->sep == '\\' ? "C:\\" : "/", XXSNAP_KIND_DIR, 0, 1, 0);
    for (level = 1; level <= 1200 && parent; ++level) {
        snprintf(name, sizeof(name), "d%d", level);
        if (level == 900) emit_file(cap, parent, "f900", XXSNAP_KIND_FILE, b ? 2 : 1, 1, 0);
        if (level == 1100) emit_file(cap, parent, "f1100", XXSNAP_KIND_FILE, b ? 2 : 1, 1, 0);
        parent = emit_file(cap, parent, name, XXSNAP_KIND_DIR, 0, 1, 0);
    }
    return parent ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

static void test_deep(const char *dir)
{
    xxsnap_capture_options o;
    xxsnap_diff *d = NULL;
    xxsnap_summary sum;
    scenario s;
    char a[600], b[600], error[256];
    const char *w;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    snprintf(a, sizeof(a), "%s/da.xxsnap", dir);
    snprintf(b, sizeof(b), "%s/db.xxsnap", dir);
    s.variant = 4;
    CHECK(xxsnap_capture_with(&o, a, NULL, deep_hook, &s, error, sizeof(error)) == XXSNAP_OK);
    s.variant = 5;
    CHECK(xxsnap_capture_with(&o, b, NULL, deep_hook, &s, error, sizeof(error)) == XXSNAP_OK);
    CHECK(xxsnap_compare(a, b, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK);
    if (!d) return;
    CHECK(xxsnap_diff_summary(d, &sum) == XXSNAP_OK);
    CHECK_MSG(sum.top[0][XXSNAP_CHANGE_MODIFIED] == 1, "deep modified %llu", (unsigned long long)sum.top[0][XXSNAP_CHANGE_MODIFIED]);
    w = xxsnap_diff_meta(d, "warnings");
    CHECK(w && strstr(w, "deeper than"));
    xxsnap_diff_close(d);
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
}

static xxsnap_status scenario_hook(xxsnap_cap *cap, uint32_t provider, void *user)
{
    const scenario *s = (const scenario *)user;
    bool b = s->variant == 1;
    if (provider == XXSNAP_PROVIDER_FILES) {
        int64_t root, dir, sub, gone, g3, locked, nw, kind, dm;
        root = emit_file(cap, 0, xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES)->sep == '\\' ? "C:\\" : "/", XXSNAP_KIND_DIR, 0, 1, 0);
        emit_file(cap, root, "a.txt", XXSNAP_KIND_FILE, b ? 2 : 1, b ? 200 : 100, 0);
        emit_file(cap, root, "same.txt", XXSNAP_KIND_FILE, 5, 100, 0);
        dir = emit_file(cap, root, "Dir", XXSNAP_KIND_DIR, 0, b ? 9 : 8, 0);
        emit_file(cap, dir, "x", XXSNAP_KIND_FILE, 1, 1, 0);
        sub = emit_file(cap, dir, "sub", XXSNAP_KIND_DIR, 0, 1, 0);
        emit_file(cap, sub, b ? "z" : "y", XXSNAP_KIND_FILE, 1, 1, 0);
        if (!b) {
            gone = emit_file(cap, root, "gone", XXSNAP_KIND_DIR, 0, 1, 0);
            emit_file(cap, gone, "g1", XXSNAP_KIND_FILE, 1, 1, 0);
            emit_file(cap, gone, "g2", XXSNAP_KIND_FILE, 1, 1, 0);
            g3 = emit_file(cap, gone, "g3", XXSNAP_KIND_DIR, 0, 1, 0);
            emit_file(cap, g3, "g4", XXSNAP_KIND_FILE, 1, 1, 0);
        } else {
            nw = emit_file(cap, root, "new", XXSNAP_KIND_DIR, 0, 1, 0);
            emit_file(cap, nw, "n1", XXSNAP_KIND_FILE, 1, 1, 0);
            emit_file(cap, nw, "n2", XXSNAP_KIND_FILE, 1, 1, 0);
        }
        emit_file(cap, root, b ? "case.txt" : "Case.txt", XXSNAP_KIND_FILE, 3, 1, 0);
        kind = emit_file(cap, root, "kindchg", b ? XXSNAP_KIND_DIR : XXSNAP_KIND_FILE, b ? 0 : 3, 1, 0);
        if (b) emit_file(cap, kind, "k1", XXSNAP_KIND_FILE, 1, 1, 0);
        locked = emit_file(cap, root, "locked", XXSNAP_KIND_DIR, 0, 1, b ? XXSNAP_STATE_DENIED : 0);
        if (!b) emit_file(cap, locked, "l1", XXSNAP_KIND_FILE, 1, 1, 0);
        emit_file(cap, root, "noise.tmp", XXSNAP_KIND_FILE, b ? 2 : 1, 1, 0);
        dm = emit_file(cap, root, "dirmtime", XXSNAP_KIND_DIR, 0, b ? 2 : 1, 0);
        emit_file(cap, dm, "c", XXSNAP_KIND_FILE, 1, 1, 0);
        xxsnap_cap_set_roots(cap, "C:\\");
        return xxsnap_cap_count(cap) ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
    }
    if (provider == XXSNAP_PROVIDER_REGISTRY) {
        uint8_t data[64], big[5000];
        size_t size, i;
        uint32_t dw = b ? 2 : 1;
        int64_t hklm, sw, foo;
        hklm = emit_reg(cap, 0, "HKLM", XXSNAP_KIND_REG_KEY, 0, NULL, 0, 0, 1);
        sw = emit_reg(cap, hklm, "SOFTWARE", XXSNAP_KIND_REG_KEY, 0, NULL, 0, 0, 1);
        foo = emit_reg(cap, sw, "Foo", XXSNAP_KIND_REG_KEY, 0, NULL, 0, 0, 1);
        utf16(b ? "C:\\B" : "C:\\A", data, &size);
        emit_reg(cap, foo, "InstallDir", XXSNAP_KIND_REG_VALUE, 1, data, size, 4096, 0);
        emit_reg(cap, foo, "", XXSNAP_KIND_REG_VALUE, 4, &dw, 4, 4096, 0);
        for (i = 0; i < sizeof(big); ++i) big[i] = (uint8_t)(i * 7 + (b && i == 4000 ? 1 : 0));
        emit_reg(cap, foo, "Big", XXSNAP_KIND_REG_VALUE, 3, big, sizeof(big), 4096, 0);
        emit_reg(cap, foo, "Same", XXSNAP_KIND_REG_KEY, 0, NULL, 0, 0, 5);
        emit_reg(cap, foo, "Same", XXSNAP_KIND_REG_VALUE, 4, &i, 4, 4096, 0);
        /* REG_SZ "1" in A, REG_DWORD 1 in B: a value type change */
        if (b) emit_reg(cap, foo, "TypeChg", XXSNAP_KIND_REG_VALUE, 4, &dw, 4, 4096, 0);
        else { utf16("1", data, &size); emit_reg(cap, foo, "TypeChg", XXSNAP_KIND_REG_VALUE, 1, data, size, 4096, 0); }
        emit_reg(cap, sw, "Bar", XXSNAP_KIND_REG_KEY, 0, NULL, 0, 0, b ? 2 : 1);
        return XXSNAP_OK;
    }
    if (provider == XXSNAP_PROVIDER_PROCESSES) {
        emit_proc(cap, 10, 1000, "a.exe", "a");
        emit_proc(cap, 20, b ? 2500 : 2000, "b.exe", "b -x");
        if (b) emit_proc(cap, 30, 3000, "c.exe", "c");
        return XXSNAP_OK;
    }
    return XXSNAP_OK;
}

static bool make_snapshot(const char *path, int variant)
{
    xxsnap_capture_options o;
    scenario s;
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES | XXSNAP_PROVIDER_REGISTRY | XXSNAP_PROVIDER_PROCESSES;
    s.variant = variant;
    st = xxsnap_capture_with(&o, path, NULL, scenario_hook, &s, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

static void check_change(const xxsnap_diff *d, uint32_t provider, const char *path, int change, bool inherited)
{
    xxsnap_change c;
    if (!test_find_change(d, provider, path, &c)) {
        CHECK_MSG(false, "no change for %s", path);
        return;
    }
    CHECK_MSG(c.change == change, "%s: change %s, expected %s", path, xxsnap_change_name(c.change), xxsnap_change_name(change));
    CHECK_MSG(c.inherited == inherited, "%s: inherited %d", path, (int)c.inherited);
    test_change_free(&c);
}

static void check_absent(const xxsnap_diff *d, uint32_t provider, const char *path)
{
    xxsnap_change c;
    bool found = test_find_change(d, provider, path, &c);
    CHECK_MSG(!found || c.change == XXSNAP_CHANGE_CONTEXT, "unexpected change for %s: %s", path,
              found ? xxsnap_change_name(c.change) : "");
    if (found) test_change_free(&c);
}

static bool has_field(const xxsnap_diff *d, uint32_t provider, const char *path, const char *field, const char *before,
                      const char *after)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    size_t i;
    bool ok = false;
    if (!test_find_change(d, provider, path, &c)) return false;
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i) {
            if (strcmp(fl.items[i].field, field)) continue;
            ok = (!before || (fl.items[i].before && !strcmp(fl.items[i].before, before))) &&
                 (!after || (fl.items[i].after && !strcmp(fl.items[i].after, after)));
            if (!ok) fprintf(stderr, "  %s %s: '%s' -> '%s'\n", path, field, fl.items[i].before ? fl.items[i].before : "(null)",
                             fl.items[i].after ? fl.items[i].after : "(null)");
        }
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return ok;
}

static void path_of(char *out, size_t cap, const char *rel)
{
    char sep = xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES)->sep;
    size_t i;
    snprintf(out, cap, "%s%s", sep == '\\' ? "C:\\" : "/", rel);
    for (i = 0; out[i]; ++i) if (out[i] == '/' && sep == '\\' && i > 0) out[i] = '\\';
}

static void test_compare(const char *a, const char *b, const char *dir)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    xxsnap_summary s;
    char error[512], p[256], diffpath[512];
    const char *excl[] = { NULL };
    char excl_text[64];
    xxsnap_status st;
    char *text;

    path_of(p, sizeof(p), "noise.tmp");
    snprintf(excl_text, sizeof(excl_text), "files:%s", p);
    excl[0] = excl_text;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    co.excludes = excl;
    co.exclude_count = 1;
    snprintf(diffpath, sizeof(diffpath), "%s/ab.xxsnapdiff", dir);
    st = xxsnap_compare(a, b, &co, diffpath, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
    CHECK_MSG(s.top[0][XXSNAP_CHANGE_MODIFIED] == 2, "files modified %llu", (unsigned long long)s.top[0][XXSNAP_CHANGE_MODIFIED]);
    CHECK_MSG(s.top[0][XXSNAP_CHANGE_REMOVED] == 2, "files removed %llu", (unsigned long long)s.top[0][XXSNAP_CHANGE_REMOVED]);
    CHECK_MSG(s.total[0][XXSNAP_CHANGE_REMOVED] == 6, "files removed total %llu", (unsigned long long)s.total[0][XXSNAP_CHANGE_REMOVED]);
    CHECK_MSG(s.top[0][XXSNAP_CHANGE_ADDED] == 3, "files added %llu", (unsigned long long)s.top[0][XXSNAP_CHANGE_ADDED]);
    CHECK_MSG(s.total[0][XXSNAP_CHANGE_ADDED] == 5, "files added total %llu", (unsigned long long)s.total[0][XXSNAP_CHANGE_ADDED]);
    CHECK(s.top[0][XXSNAP_CHANGE_KIND_CHANGED] == 1);
    CHECK(s.top[0][XXSNAP_CHANGE_ACCESS_CHANGED] == 1);

    path_of(p, sizeof(p), "a.txt");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_MODIFIED, false);
    CHECK(has_field(d, XXSNAP_PROVIDER_FILES, p, "size", "1", "2"));
    path_of(p, sizeof(p), "same.txt");
    check_absent(d, XXSNAP_PROVIDER_FILES, p);
    path_of(p, sizeof(p), "Dir/sub/y");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_REMOVED, false);
    path_of(p, sizeof(p), "Dir/sub/z");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_ADDED, false);
    path_of(p, sizeof(p), "Dir");
    check_absent(d, XXSNAP_PROVIDER_FILES, p);          /* only its directory mtime changed */
    path_of(p, sizeof(p), "gone");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_REMOVED, false);
    path_of(p, sizeof(p), "gone/g3/g4");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_REMOVED, true);
    path_of(p, sizeof(p), "new/n2");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_ADDED, true);
    path_of(p, sizeof(p), "case.txt");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_MODIFIED, false);
    CHECK(has_field(d, XXSNAP_PROVIDER_FILES, p, "name", "Case.txt", "case.txt"));
    path_of(p, sizeof(p), "kindchg");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_KIND_CHANGED, false);
    path_of(p, sizeof(p), "kindchg/k1");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_ADDED, false);
    path_of(p, sizeof(p), "locked");
    check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_ACCESS_CHANGED, false);
    path_of(p, sizeof(p), "locked/l1");
    check_absent(d, XXSNAP_PROVIDER_FILES, p);
    path_of(p, sizeof(p), "noise.tmp");
    check_absent(d, XXSNAP_PROVIDER_FILES, p);
    path_of(p, sizeof(p), "dirmtime");
    check_absent(d, XXSNAP_PROVIDER_FILES, p);

    /* registry */
    check_change(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\InstallDir", XXSNAP_CHANGE_MODIFIED, false);
    CHECK(has_field(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\InstallDir", "data", "\"C:\\A\"", "\"C:\\B\""));
    check_change(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\(Default)", XXSNAP_CHANGE_MODIFIED, false);
    CHECK(has_field(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\(Default)", "data", "0x00000001 (1)", "0x00000002 (2)"));
    check_change(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\Big", XXSNAP_CHANGE_MODIFIED, false);
    check_absent(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\Same");
    check_change(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\TypeChg", XXSNAP_CHANGE_KIND_CHANGED, false);
    CHECK(has_field(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Foo\\TypeChg", "type", "REG_SZ", "REG_DWORD"));
    check_absent(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Bar");

    /* processes: b.exe restarted (new start time) is removed + added */
    CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
    CHECK_MSG(s.top[3][XXSNAP_CHANGE_ADDED] == 2 && s.top[3][XXSNAP_CHANGE_REMOVED] == 1, "proc +%llu -%llu",
              (unsigned long long)s.top[3][XXSNAP_CHANGE_ADDED], (unsigned long long)s.top[3][XXSNAP_CHANGE_REMOVED]);
    check_change(d, XXSNAP_PROVIDER_PROCESSES, "c.exe (30)", XXSNAP_CHANGE_ADDED, false);

    /* tree access: top level of files is the root context row */
    {
        xxsnap_change_list top, kids;
        xxsnap_diff_filter f;
        uint64_t n = 0;
        memset(&f, 0, sizeof(f));
        f.providers = XXSNAP_PROVIDER_FILES;
        CHECK(xxsnap_diff_children(d, 0, &f, 0, 0, &top) == XXSNAP_OK);
        CHECK(top.count == 1);
        if (top.count == 1) {
            CHECK(top.items[0].change == XXSNAP_CHANGE_CONTEXT);
            CHECK(xxsnap_diff_children(d, top.items[0].id, &f, 0, 0, &kids) == XXSNAP_OK);
            CHECK_MSG(kids.count == 7, "root children %zu", kids.count);
            f.changes = 1u << XXSNAP_CHANGE_ACCESS_CHANGED;
            xxsnap_change_list_free(&kids);
            CHECK(xxsnap_diff_children(d, top.items[0].id, &f, 0, 0, &kids) == XXSNAP_OK);
            CHECK_MSG(kids.count == 1, "access-filtered children %zu", kids.count);
            xxsnap_change_list_free(&kids);
            CHECK(xxsnap_diff_count(d, top.items[0].id, &f, &n) == XXSNAP_OK && n == 1);
        }
        xxsnap_change_list_free(&top);
        memset(&f, 0, sizeof(f));
        f.path_contains = "SUB";
        CHECK(xxsnap_diff_count(d, 0, &f, &n) == XXSNAP_OK);
        CHECK_MSG(n == 2, "path filter count %llu", (unsigned long long)n);
    }

    text = test_report(d, XXSNAP_FORMAT_TEXT, false, true);
    CHECK(text != NULL);
    if (text) {
        path_of(p, sizeof(p), "gone");
        CHECK(strstr(text, "(+4 inside)") != NULL);
        CHECK(strstr(text, p) != NULL);
        CHECK(strstr(text, "[registry]") != NULL);
        CHECK(strstr(text, "size: 1 -> 2") != NULL);
        CHECK(strstr(text, "g4") == NULL);
    }
    free(text);
    text = test_report(d, XXSNAP_FORMAT_TEXT, true, false);
    CHECK(text && strstr(text, "g4") != NULL);
    free(text);
    text = test_report(d, XXSNAP_FORMAT_JSON, false, false);
    CHECK(text && text[0] == '{' && strstr(text, "\"changes\"") && strstr(text, "\"kind changed\""));
    free(text);
    text = test_report(d, XXSNAP_FORMAT_CSV, false, false);
    CHECK(text && !strncmp(text, "provider,change,kind,path", 25));
    free(text);
    if (g_failures) test_dump(d);
    xxsnap_diff_close(d);

    /* reopen from disk */
    CHECK(xxsnap_diff_open(diffpath, &d, error, sizeof(error)) == XXSNAP_OK);
    if (d) {
        CHECK(xxsnap_diff_meta(d, "a.host") != NULL);
        xxsnap_diff_close(d);
    }

    /* registry key times only with key_times; processes by image */
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    co.key_times = true;
    co.process_match = XXSNAP_PROCESS_MATCH_IMAGE;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare 2: %s", error);
    if (st == XXSNAP_OK) {
        check_change(d, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Bar", XXSNAP_CHANGE_MODIFIED, false);
        CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
        CHECK_MSG(s.top[3][XXSNAP_CHANGE_ADDED] == 1 && s.top[3][XXSNAP_CHANGE_REMOVED] == 0, "image mode +%llu -%llu",
                  (unsigned long long)s.top[3][XXSNAP_CHANGE_ADDED], (unsigned long long)s.top[3][XXSNAP_CHANGE_REMOVED]);
        path_of(p, sizeof(p), "noise.tmp");
        check_change(d, XXSNAP_PROVIDER_FILES, p, XXSNAP_CHANGE_MODIFIED, false);
        {
            const char *tmp = xxsnap_diff_path(d);
            char *copy = xxsnap_strdup(tmp);
            CHECK(copy && xxsnap_platform_exists(copy));
            xxsnap_diff_close(d);
            CHECK(copy && !xxsnap_platform_exists(copy));   /* temporary diff removed */
            free(copy);
        }
    }

    /* identical snapshots: nothing */
    st = xxsnap_compare(a, a, NULL, NULL, NULL, &d, error, sizeof(error));
    CHECK(st == XXSNAP_OK);
    if (st == XXSNAP_OK) {
        int pi, k;
        uint64_t sum = 0;
        xxsnap_diff_summary(d, &s);
        for (pi = 0; pi < XXSNAP_PROVIDER_COUNT; ++pi)
            for (k = 1; k < 6; ++k) sum += s.total[pi][k];
        CHECK_MSG(sum == 0, "self compare found %llu changes", (unsigned long long)sum);
        /* subtree digests let the walk skip everything below the roots */
        CHECK(xxsnap_diff_meta(d, "skipped_identical") && atoll(xxsnap_diff_meta(d, "skipped_identical")) > 0);
        xxsnap_diff_close(d);
    }

    /* Same result with digests disabled (forcing any field disables them). */
    {
        xxsnap_summary with, without;
        static const char *const force[] = { "files.inode" };
        int pi, k;
        bool same = true;
        xxsnap_compare_options_init(&co);
        co.no_default_noise = true;
        CHECK(xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK);
        if (d) { xxsnap_diff_summary(d, &with); xxsnap_diff_close(d); }
        co.compare_fields = force;
        co.compare_field_count = 1;
        CHECK(xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK);
        if (d) {
            xxsnap_diff_summary(d, &without);
            CHECK(!xxsnap_diff_meta(d, "skipped_identical") || !strcmp(xxsnap_diff_meta(d, "skipped_identical"), "0"));
            xxsnap_diff_close(d);
        }
        for (pi = 0; pi < XXSNAP_PROVIDER_COUNT; ++pi)
            for (k = 1; k < 6; ++k)
                if (with.top[pi][k] != without.top[pi][k] || with.total[pi][k] != without.total[pi][k]) same = false;
        CHECK_MSG(same, "digest skipping changed the result");
    }
}

/* Walk a provider tree building child paths from the parent's path and check
 * each one against xxsnap_node_path. Returns the number of nodes walked. */
static size_t walk_paths(const xxsnap_snapshot *s, uint32_t provider, int64_t parent, const char *parent_path, char sep)
{
    xxsnap_node_list l;
    size_t i, walked = 0;
    if (xxsnap_children(s, provider, parent, 0, 0, &l) != XXSNAP_OK) { CHECK(!"children"); return 0; }
    for (i = 0; i < l.count; ++i) {
        char *built = xxsnap_child_path(parent_path, sep, l.items[i].name);
        char *full = xxsnap_node_path(s, l.items[i].id);
        CHECK_MSG(built && full && !strcmp(built, full), "%s vs %s", built ? built : "(null)", full ? full : "(null)");
        ++walked;
        if (l.items[i].children > 0 && built) walked += walk_paths(s, provider, l.items[i].id, built, sep);
        xxsnap_free(built);
        xxsnap_free(full);
    }
    xxsnap_node_list_free(&l);
    return walked;
}

static void test_browse(const char *a)
{
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top, kids;
    xxsnap_field_list fields;
    char error[256];
    CHECK(xxsnap_open(a, &s, error, sizeof(error)) == XXSNAP_OK);
    if (!s) return;
    CHECK(xxsnap_providers(s) == (XXSNAP_PROVIDER_FILES | XXSNAP_PROVIDER_REGISTRY | XXSNAP_PROVIDER_PROCESSES));
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_FILES) == 19, "%llu", (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_FILES));
    CHECK(xxsnap_meta(s, "schema") && !strcmp(xxsnap_meta(s, "schema"), "xxsnapshot"));
    CHECK(xxsnap_provider_status(s, XXSNAP_PROVIDER_FILES) && !strcmp(xxsnap_provider_status(s, XXSNAP_PROVIDER_FILES), "ok"));
    CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top) == XXSNAP_OK && top.count == 1);
    if (top.count == 1) {
        CHECK_MSG(top.items[0].descendants == 18, "%lld", (long long)top.items[0].descendants);
        CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, top.items[0].id, 1, 2, &kids) == XXSNAP_OK);
        CHECK(kids.count == 2);
        if (kids.count == 2) {
            char *path = xxsnap_node_path(s, kids.items[0].id);
            CHECK(path != NULL);
            free(path);
            CHECK(xxsnap_node_fields(s, kids.items[0].id, &fields) == XXSNAP_OK && fields.count >= 4);
            xxsnap_field_list_free(&fields);
        }
        xxsnap_node_list_free(&kids);
    }
    xxsnap_node_list_free(&top);
    CHECK(xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK && top.count == 2);
    if (top.count == 2) CHECK(!strcmp(top.items[0].name, "a.exe (10)"));
    xxsnap_node_list_free(&top);
    CHECK(walk_paths(s, XXSNAP_PROVIDER_FILES, 0, NULL, xxsnap_path_separator(s, XXSNAP_PROVIDER_FILES)) == 19);
    CHECK(walk_paths(s, XXSNAP_PROVIDER_REGISTRY, 0, NULL, xxsnap_path_separator(s, XXSNAP_PROVIDER_REGISTRY)) ==
          xxsnap_node_count(s, XXSNAP_PROVIDER_REGISTRY));
    CHECK(walk_paths(s, XXSNAP_PROVIDER_PROCESSES, 0, NULL, xxsnap_path_separator(s, XXSNAP_PROVIDER_PROCESSES)) ==
          xxsnap_node_count(s, XXSNAP_PROVIDER_PROCESSES));
    xxsnap_close(s);
}

/* ---------------------------------------------- damaged/tampered files */

static uint8_t *read_all(const char *path, size_t *size)
{
    FILE *f = xxsnap_platform_fopen(path, "rb");
    uint8_t *data;
    long n;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    data = (uint8_t *)malloc((size_t)n + 1);
    if (data && fread(data, 1, (size_t)n, f) != (size_t)n) { free(data); data = NULL; }
    fclose(f);
    *size = (size_t)n;
    return data;
}

static bool write_all(const char *path, const uint8_t *data, size_t size)
{
    FILE *f = xxsnap_platform_fopen(path, "wb");
    bool ok;
    if (!f) return false;
    ok = fwrite(data, 1, size, f) == size;
    return fclose(f) == 0 && ok;
}

static void test_damaged(const char *a, const char *b, const char *dir)
{
    size_t size = 0, i;
    uint8_t *orig = read_all(a, &size), *copy;
    char path[512], error[256];
    xxsnap_snapshot *s;
    xxsql_db *db = NULL;
    int opened = 0, rejected = 0;
    static const char *const tamper[] = {
        "CREATE VIEW v AS SELECT 1;",
        "CREATE TRIGGER t AFTER INSERT ON meta BEGIN SELECT 1; END;",
        "UPDATE meta SET value='2' WHERE key='schema_version';",
        "CREATE TABLE extra(x);",
        "DROP INDEX node_children;",
        "ANALYZE;",                                                     /* planner statistics */
        "UPDATE node SET sort_key = CAST(sort_key AS TEXT) WHERE id = 2;",  /* storage class */
        "UPDATE node SET parent = id WHERE id = 3;",                    /* parent cycle */
        "UPDATE node SET name = 5 WHERE id = 4;",
    };
    CHECK(orig != NULL && size > 4096);
    if (!orig) return;
    copy = (uint8_t *)malloc(size);
    snprintf(path, sizeof(path), "%s/damaged.xxsnap", dir);
    /* truncations */
    for (i = 0; i < 8; ++i) {
        size_t n = i == 0 ? 0 : i == 1 ? 50 : i == 2 ? 100 : i == 3 ? 4096 : i == 4 ? size / 2 : i == 5 ? size - 1 :
                   i == 6 ? size - 4096 : 8192;
        write_all(path, orig, n);
        s = NULL;
        if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) { ++opened; xxsnap_close(s); }
        else ++rejected;
    }
    /* bit flips across the file; must never crash, and whatever opens must
     * still compare cleanly or fail with a status */
    for (i = 0; i < 160; ++i) {
        size_t off = (i * 2654435761u) % size;
        xxsnap_diff *d = NULL;
        memcpy(copy, orig, size);
        copy[off] ^= (uint8_t)(1u << (i % 8));
        write_all(path, copy, size);
        s = NULL;
        if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) {
            xxsnap_node_list l;
            ++opened;
            if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &l) == XXSNAP_OK) xxsnap_node_list_free(&l);
            xxsnap_close(s);
            if (xxsnap_compare(path, b, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK) xxsnap_diff_close(d);
        } else ++rejected;
    }
    printf("damaged files: %d opened, %d rejected\n", opened, rejected);
    CHECK(rejected > 0);
    /* tampering with an intact copy */
    for (i = 0; i < XXSNAP_COUNTOF(tamper); ++i) {
        write_all(path, orig, size);
        db = NULL;
        CHECK(xxsql_open(path, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
        if (db) {
            CHECK_MSG(xxsql_exec(db, tamper[i]) == XXSQL_OK, "%s: %s", tamper[i], xxsql_error(db));
            xxsql_close(db);
        }
        s = NULL;
        CHECK_MSG(xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_BAD_FORMAT, "tamper accepted: %s", tamper[i]);
        if (s) xxsnap_close(s);
    }
    /* a diff file is not a snapshot and the reverse */
    s = NULL;
    snprintf(path, sizeof(path), "%s/ab.xxsnapdiff", dir);
    CHECK(xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_BAD_FORMAT);
    {
        xxsnap_diff *d = NULL;
        CHECK(xxsnap_diff_open(a, &d, error, sizeof(error)) == XXSNAP_BAD_FORMAT);
        if (d) xxsnap_diff_close(d);
    }
    snprintf(path, sizeof(path), "%s/damaged.xxsnap", dir);
    xxsnap_platform_remove(path);
    free(copy);
    free(orig);
}

static void test_cancel(const char *dir)
{
    xxsnap_capture_options o;
    scenario sc;
    xx_pd_struct pd = xx_pd_init();
    char path[512], partial[600], error[256];
    xxsnap_status st;
    snprintf(path, sizeof(path), "%s/cancel.xxsnap", dir);
    snprintf(partial, sizeof(partial), "%s.partial", path);
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    sc.variant = 0;
    xx_pd_stop(&pd);
    st = xxsnap_capture_with(&o, path, &pd, scenario_hook, &sc, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancel: %s", xxsnap_status_string(st));
    CHECK(!xxsnap_platform_exists(path));
    CHECK(!xxsnap_platform_exists(partial));
}

int main(void)
{
    char *dir = xxsnap_platform_temp_path("-unit");
    char a[600], b[600];
    test_glob();
    test_escape_and_time();
    if (!dir) return 1;
#ifdef _WIN32
    {
        wchar_t *w = xxsnap_win_wide(dir);
        CreateDirectoryW(w, NULL);
        free(w);
    }
#else
    {
        char cmd[700];
        snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", dir);
        if (system(cmd) != 0) return 1;
    }
#endif
    snprintf(a, sizeof(a), "%s/a.xxsnap", dir);
    snprintf(b, sizeof(b), "%s/b.xxsnap", dir);
    if (make_snapshot(a, 0) && make_snapshot(b, 1)) {
        test_browse(a);
        test_compare(a, b, dir);
        test_damaged(a, b, dir);
    }
    test_moves(dir);
    test_deep(dir);
    test_cancel(dir);
    if (!g_failures) {
        char p[700];
        snprintf(p, sizeof(p), "%s/ab.xxsnapdiff", dir);
        xxsnap_platform_remove(p);
        xxsnap_platform_remove(a);
        xxsnap_platform_remove(b);
#ifdef _WIN32
        {
            wchar_t *w = xxsnap_win_wide(dir);
            RemoveDirectoryW(w);
            free(w);
        }
#endif
    } else fprintf(stderr, "test files kept in %s\n", dir);
    free(dir);
    return test_result("xxsnapshot_unit");
}
