/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the registry provider. Builds a tree under
 * HKCU\Software\xxsnapshot_test_<pid> through the native API (every value
 * type, an empty default value, a value and a key whose names hold a NUL
 * character, a registry link, keys with a class, a key denied by its DACL,
 * a value above the inline cap), captures it, changes it, captures again and
 * asserts the exact change set with the formatted before/after strings, with
 * key_times off and on. A capture under a token without privileges checks the
 * denied state. The test key is removed in every path (and leftovers of a
 * crashed run). Then the default roots (HKLM + HKU) are captured once and
 * measured.
 *
 * "--oracle-dump <root> <file>" captures one root and writes its keys and
 * values (path, name, type, size, data) for the reg.exe oracle script.
 * "--no-full" skips the default-roots capture; XXSNAP_LIVE_VERBOSE=1 prints
 * every diff report. */
#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#endif
#include "test_common.h"

#ifndef _WIN32

int main(void)
{
    SKIP_TEST("the registry provider is Windows only");
}

#else

#include <xxfclib/algo/sha/xx_sha.h>

#include <wchar.h>

/* ------------------------------------------------------ native API */

typedef LONG t_status;

typedef struct t_ustr {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} t_ustr;

typedef struct t_oattr {
    ULONG Length;
    HANDLE RootDirectory;
    t_ustr *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor, SecurityQualityOfService;
} t_oattr;

typedef struct t_key_basic {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex, NameLength;
    WCHAR Name[1];
} t_key_basic;

typedef t_status(NTAPI *t_create_key_fn)(HANDLE *, ACCESS_MASK, t_oattr *, ULONG, t_ustr *, ULONG, ULONG *);
typedef t_status(NTAPI *t_open_key_fn)(HANDLE *, ACCESS_MASK, t_oattr *);
typedef t_status(NTAPI *t_set_value_fn)(HANDLE, t_ustr *, ULONG, ULONG, PVOID, ULONG);
typedef t_status(NTAPI *t_delete_value_fn)(HANDLE, t_ustr *);
typedef t_status(NTAPI *t_delete_key_fn)(HANDLE);
typedef t_status(NTAPI *t_enum_key_fn)(HANDLE, ULONG, int, PVOID, ULONG, ULONG *);
typedef t_status(NTAPI *t_close_fn)(HANDLE);
typedef t_status(NTAPI *t_set_security_fn)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef t_status(NTAPI *t_current_user_fn)(t_ustr *);
typedef void(NTAPI *t_free_ustr_fn)(t_ustr *);

static struct {
    t_create_key_fn create_key;
    t_open_key_fn open_key;
    t_set_value_fn set_value;
    t_delete_value_fn delete_value;
    t_delete_key_fn delete_key;
    t_enum_key_fn enum_key;
    t_close_fn close;
    t_set_security_fn set_security;
    t_current_user_fn current_user;
    t_free_ustr_fn free_ustr;
} nt;

#define T_OBJ_CASE_INSENSITIVE 0x40u
#define T_OBJ_OPENLINK 0x100u
#define T_REG_OPTION_CREATE_LINK 0x2u
#define WLEN(lit) (sizeof(lit) / sizeof(wchar_t) - 1)   /* literal length, embedded NULs included */

static bool nt_resolve(void)
{
    HMODULE m = GetModuleHandleW(L"ntdll.dll");
    if (!m) return false;
    nt.create_key = (t_create_key_fn)(void *)GetProcAddress(m, "NtCreateKey");
    nt.open_key = (t_open_key_fn)(void *)GetProcAddress(m, "NtOpenKey");
    nt.set_value = (t_set_value_fn)(void *)GetProcAddress(m, "NtSetValueKey");
    nt.delete_value = (t_delete_value_fn)(void *)GetProcAddress(m, "NtDeleteValueKey");
    nt.delete_key = (t_delete_key_fn)(void *)GetProcAddress(m, "NtDeleteKey");
    nt.enum_key = (t_enum_key_fn)(void *)GetProcAddress(m, "NtEnumerateKey");
    nt.close = (t_close_fn)(void *)GetProcAddress(m, "NtClose");
    nt.set_security = (t_set_security_fn)(void *)GetProcAddress(m, "NtSetSecurityObject");
    nt.current_user = (t_current_user_fn)(void *)GetProcAddress(m, "RtlFormatCurrentUserKeyPath");
    nt.free_ustr = (t_free_ustr_fn)(void *)GetProcAddress(m, "RtlFreeUnicodeString");
    return nt.create_key && nt.open_key && nt.set_value && nt.delete_value && nt.delete_key && nt.enum_key &&
           nt.close && nt.set_security && nt.current_user && nt.free_ustr;
}

static t_ustr ustr(const wchar_t *s, size_t n)
{
    t_ustr u;
    u.Length = u.MaximumLength = (USHORT)(n * sizeof(wchar_t));
    u.Buffer = (PWSTR)s;
    return u;
}

static HANDLE key_open(HANDLE parent, const wchar_t *name, size_t n, ACCESS_MASK access, bool open_link)
{
    t_ustr un = ustr(name, n);
    t_oattr oa;
    HANDLE h = NULL;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.RootDirectory = parent;
    oa.ObjectName = &un;
    oa.Attributes = T_OBJ_CASE_INSENSITIVE | (open_link ? T_OBJ_OPENLINK : 0u);
    return nt.open_key(&h, access, &oa) >= 0 ? h : NULL;
}

static HANDLE key_create(HANDLE parent, const wchar_t *name, size_t n, const wchar_t *cls, ULONG options)
{
    t_ustr un = ustr(name, n), uc;
    t_oattr oa;
    HANDLE h = NULL;
    ULONG disposition = 0;
    t_status st;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.RootDirectory = parent;
    oa.ObjectName = &un;
    oa.Attributes = T_OBJ_CASE_INSENSITIVE;
    if (cls) uc = ustr(cls, wcslen(cls));
    st = nt.create_key(&h, KEY_ALL_ACCESS, &oa, 0, cls ? &uc : NULL, options, &disposition);
    CHECK_MSG(st >= 0, "NtCreateKey: 0x%08lX", (unsigned long)st);
    return st >= 0 ? h : NULL;
}

static bool set_value(HANDLE key, const wchar_t *name, size_t n, ULONG type, const void *data, ULONG size)
{
    t_ustr un = ustr(name, n);
    t_status st = nt.set_value(key, &un, 0, type, (PVOID)(data ? data : ""), size);
    CHECK_MSG(st >= 0, "NtSetValueKey type %lu: 0x%08lX", type, (unsigned long)st);
    return st >= 0;
}

static bool set_text(HANDLE key, const wchar_t *name, size_t n, ULONG type, const wchar_t *text)
{
    return set_value(key, name, n, type, text, (ULONG)((wcslen(text) + 1) * sizeof(wchar_t)));
}

static bool set_dword(HANDLE key, const wchar_t *name, size_t n, DWORD x)
{
    return set_value(key, name, n, REG_DWORD, &x, sizeof(x));
}

static bool delete_value(HANDLE key, const wchar_t *name, size_t n)
{
    t_ustr un = ustr(name, n);
    t_status st = nt.delete_value(key, &un);
    CHECK_MSG(st >= 0, "NtDeleteValueKey: 0x%08lX", (unsigned long)st);
    return st >= 0;
}

/* Deletes a key and everything below it, links included (opened with
 * OBJ_OPENLINK, so a link is removed and its target left alone). A key whose
 * DACL denies the walk gets a NULL DACL first. */
static bool key_delete_tree(HANDLE parent, const wchar_t *name, size_t n)
{
    const ACCESS_MASK access = DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE;
    HANDLE h = key_open(parent, name, n, access, true);
    t_status st;
    if (!h) {
        HANDLE w = key_open(parent, name, n, WRITE_DAC, true);
        if (w) {
            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
            nt.set_security(w, DACL_SECURITY_INFORMATION, &sd);
            nt.close(w);
        }
        h = key_open(parent, name, n, access, true);
        if (!h) return false;
    }
    for (;;) {
        union { t_key_basic k; uint8_t raw[1200]; } info;
        ULONG got = 0;
        if (nt.enum_key(h, 0, 0, &info, sizeof(info), &got) < 0) break;
        if (!key_delete_tree(h, info.k.Name, info.k.NameLength / sizeof(wchar_t))) break;
    }
    st = nt.delete_key(h);
    nt.close(h);
    return st >= 0;
}

/* --------------------------------------------------------- set-up */

typedef struct live {
    HANDLE software;            /* HKCU\Software */
    HANDLE base;                /* HKCU\Software\xxsnapshot_test_<pid> */
    wchar_t base_name[64];
    wchar_t *user_path;         /* \REGISTRY\USER\<sid> */
    char root[128];             /* "HKCU\Software\xxsnapshot_test_<pid>" */
    char target1[512], target2[512];
    char user_utf8[256];        /* \REGISTRY\USER\<sid> */
    char dir[512];
    uint8_t big[10240], small[100];
    bool denied_readable_a;     /* the Denied key was readable in capture A (elevated) */
} live;

static wchar_t *current_user_path(void)
{
    t_ustr u;
    wchar_t *out = NULL;
    memset(&u, 0, sizeof(u));
    if (nt.current_user(&u) >= 0 && u.Buffer) {
        size_t n = u.Length / sizeof(wchar_t);
        out = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
        if (out) {
            memcpy(out, u.Buffer, n * sizeof(wchar_t));
            out[n] = 0;
        }
        nt.free_ustr(&u);
    }
    return out;
}

/* Process with this pid that is another copy of this test. */
static bool other_test_alive(DWORD pid)
{
    HANDLE p;
    wchar_t image[MAX_PATH];
    DWORD n = MAX_PATH, code = 0;
    bool alive = false;
    if (pid == GetCurrentProcessId()) return false;
    p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) return false;
    if (GetExitCodeProcess(p, &code) && code == STILL_ACTIVE && QueryFullProcessImageNameW(p, 0, image, &n))
        alive = wcsstr(image, L"xxsnapshot_live_registry") != NULL;
    CloseHandle(p);
    return alive;
}

static void remove_stale(HANDLE software)
{
    static const wchar_t prefix[] = L"xxsnapshot_test_";
    ULONG index = 0;
    for (;;) {
        union { t_key_basic k; uint8_t raw[1200]; } info;
        wchar_t name[600];
        ULONG got = 0;
        size_t n;
        if (nt.enum_key(software, index, 0, &info, sizeof(info), &got) < 0) break;
        n = info.k.NameLength / sizeof(wchar_t);
        if (n > WLEN(prefix) && n < XXSNAP_COUNTOF(name) && !wcsncmp(info.k.Name, prefix, WLEN(prefix))) {
            DWORD pid = 0;
            size_t i;
            memcpy(name, info.k.Name, n * sizeof(wchar_t));
            name[n] = 0;
            for (i = WLEN(prefix); i < n && name[i] >= L'0' && name[i] <= L'9'; ++i) pid = pid * 10 + (DWORD)(name[i] - L'0');
            if (!other_test_alive(pid) && key_delete_tree(software, name, n)) {
                printf("removed leftover key HKCU\\Software\\%ls\n", name);
                continue;   /* same index: the list shifted */
            }
        }
        ++index;
    }
}

static void fill_data(live *t)
{
    size_t i;
    for (i = 0; i < sizeof(t->big); ++i) t->big[i] = (uint8_t)(i * 31 + 7);
    for (i = 0; i < sizeof(t->small); ++i) t->small[i] = (uint8_t)(200 - i);
}

/* Tree of snapshot A. Returns false when something could not be created. */
static bool build_a(live *t)
{
    static const BYTE bin[] = { 1, 2, 3 }, none[] = { 0xAA }, dwbe[] = { 1, 2, 3, 4 };
    static const wchar_t multi[] = L"a\0b\0";
    uint64_t q = 0x1122334455667788ull;
    HANDLE b = t->base, k, s;
    bool ok = true;
    PSECURITY_DESCRIPTOR sd = NULL;
    wchar_t target[600];

    ok &= set_value(b, L"", 0, REG_SZ, "", 0);                               /* empty default value */
    ok &= set_text(b, L"T_SZ", 4, REG_SZ, L"alpha");
    ok &= set_text(b, L"T_EXPAND", 8, REG_EXPAND_SZ, L"%SystemRoot%\\a");
    ok &= set_value(b, L"T_BIN", 5, REG_BINARY, bin, sizeof(bin));
    ok &= set_dword(b, L"T_DW", 4, 1);
    ok &= set_value(b, L"T_DWBE", 6, REG_DWORD_BIG_ENDIAN, dwbe, sizeof(dwbe));
    ok &= set_value(b, L"T_MULTI", 7, REG_MULTI_SZ, multi, sizeof(multi));
    ok &= set_value(b, L"T_QWORD", 7, REG_QWORD, &q, sizeof(q));
    ok &= set_value(b, L"T_NONE", 6, REG_NONE, none, sizeof(none));
    ok &= set_text(b, L"U_SZ", 4, REG_SZ, L"alpha");
    ok &= set_text(b, L"U_EXPAND", 8, REG_EXPAND_SZ, L"%SystemRoot%\\a");
    ok &= set_value(b, L"U_BIN", 5, REG_BINARY, bin, sizeof(bin));
    ok &= set_dword(b, L"U_DW", 4, 1);
    ok &= set_value(b, L"U_DWBE", 6, REG_DWORD_BIG_ENDIAN, dwbe, sizeof(dwbe));
    ok &= set_value(b, L"U_MULTI", 7, REG_MULTI_SZ, multi, sizeof(multi));
    ok &= set_value(b, L"U_QWORD", 7, REG_QWORD, &q, sizeof(q));
    ok &= set_value(b, L"U_NONE", 6, REG_NONE, none, sizeof(none));
    ok &= set_text(b, L"TypeChg", 7, REG_SZ, L"42");
    ok &= set_text(b, L"GoneVal", 7, REG_SZ, L"x");
    ok &= set_value(b, L"BigToSmall", 10, REG_BINARY, t->big, sizeof(t->big));
    ok &= set_value(b, L"SmallToBig", 10, REG_BINARY, t->small, sizeof(t->small));
    ok &= set_value(b, L"BigChg", 6, REG_BINARY, t->big, sizeof(t->big));
    ok &= set_value(b, L"BigSame", 7, REG_BINARY, t->big, sizeof(t->big));
    ok &= set_dword(b, L"nul\0val", WLEN(L"nul\0val"), 7);
    ok &= set_dword(b, L"nul\0chg", WLEN(L"nul\0chg"), 1);
    ok &= set_dword(b, L"Same", 4, 1);
    ok &= set_text(b, L"ExclVal", 7, REG_SZ, L"a");

    if ((k = key_create(b, L"Same", 4, NULL, 0)) != NULL) { ok &= set_dword(k, L"inner", 5, 1); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"key\0nul", WLEN(L"key\0nul"), NULL, 0)) != NULL) {
        ok &= set_text(k, L"inner", 5, REG_SZ, L"in");
        nt.close(k);
    } else ok = false;
    if ((k = key_create(b, L"Classy", 6, L"ClassA", 0)) != NULL) nt.close(k); else ok = false;
    if ((k = key_create(b, L"ClassChg", 8, L"ClassA", 0)) != NULL) nt.close(k); else ok = false;
    if ((k = key_create(b, L"Touched", 7, NULL, 0)) != NULL) { ok &= set_dword(k, L"v", 1, 1); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"Quiet", 5, NULL, 0)) != NULL) { ok &= set_dword(k, L"q", 1, 1); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"DefKey", 6, NULL, 0)) != NULL) { ok &= set_value(k, L"", 0, REG_SZ, "", 0); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"OldKey", 6, NULL, 0)) != NULL) {
        ok &= set_dword(k, L"a", 1, 1);
        ok &= set_dword(k, L"b", 1, 2);
        if ((s = key_create(k, L"Sub", 3, NULL, 0)) != NULL) { ok &= set_dword(s, L"c", 1, 3); nt.close(s); } else ok = false;
        nt.close(k);
    } else ok = false;
    if ((k = key_create(b, L"Target1", 7, NULL, 0)) != NULL) { ok &= set_dword(k, L"t", 1, 1); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"Target2", 7, NULL, 0)) != NULL) { ok &= set_dword(k, L"t", 1, 2); nt.close(k); } else ok = false;
    if ((k = key_create(b, L"Excl", 4, NULL, 0)) != NULL) { ok &= set_dword(k, L"e", 1, 1); nt.close(k); } else ok = false;
    /* a registry link to Target1, never followed by the capture */
    swprintf(target, XXSNAP_COUNTOF(target), L"%ls\\Software\\%ls\\Target1", t->user_path, t->base_name);
    if ((k = key_create(b, L"Link", 4, NULL, T_REG_OPTION_CREATE_LINK)) != NULL) {
        ok &= set_value(k, L"SymbolicLinkValue", 17, REG_LINK, target, (ULONG)(wcslen(target) * sizeof(wchar_t)));
        nt.close(k);
    } else ok = false;
    /* a key whose DACL denies everyone the walk (elevated captures still read it with SeBackupPrivilege) */
    if ((k = key_create(b, L"Denied", 6, NULL, 0)) != NULL) {
        ok &= set_dword(k, L"d", 1, 1);
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:(D;;0x9;;;WD)(A;;KA;;;WD)", SDDL_REVISION_1, &sd, NULL)) {
            t_status st = nt.set_security(k, DACL_SECURITY_INFORMATION, sd);
            CHECK_MSG(st >= 0, "NtSetSecurityObject: 0x%08lX", (unsigned long)st);
            LocalFree(sd);
        } else ok = false;
        nt.close(k);
    } else ok = false;
    return ok;
}

/* Changes between A and B. */
static bool mutate_b(live *t)
{
    static const BYTE bin[] = { 1, 2, 4 }, none[] = { 0xBB }, dwbe[] = { 1, 2, 3, 5 };
    static const wchar_t multi[] = L"a\0c\0";
    uint64_t q = 0x1122334455667789ull;
    HANDLE b = t->base, k, s;
    bool ok = true;
    uint8_t changed[sizeof(t->big)];
    wchar_t target[600];

    ok &= set_text(b, L"T_SZ", 4, REG_SZ, L"beta");
    ok &= set_text(b, L"T_EXPAND", 8, REG_EXPAND_SZ, L"%SystemRoot%\\b");
    ok &= set_value(b, L"T_BIN", 5, REG_BINARY, bin, sizeof(bin));
    ok &= set_dword(b, L"T_DW", 4, 2);
    ok &= set_value(b, L"T_DWBE", 6, REG_DWORD_BIG_ENDIAN, dwbe, sizeof(dwbe));
    ok &= set_value(b, L"T_MULTI", 7, REG_MULTI_SZ, multi, sizeof(multi));
    ok &= set_value(b, L"T_QWORD", 7, REG_QWORD, &q, sizeof(q));
    ok &= set_value(b, L"T_NONE", 6, REG_NONE, none, sizeof(none));
    ok &= set_dword(b, L"TypeChg", 7, 42);
    ok &= delete_value(b, L"GoneVal", 7);
    ok &= set_text(b, L"NewVal", 6, REG_SZ, L"new");
    ok &= set_value(b, L"BigToSmall", 10, REG_BINARY, t->small, sizeof(t->small));
    ok &= set_value(b, L"SmallToBig", 10, REG_BINARY, t->big, sizeof(t->big));
    memcpy(changed, t->big, sizeof(changed));
    changed[5000] ^= 0xFF;
    ok &= set_value(b, L"BigChg", 6, REG_BINARY, changed, sizeof(changed));
    ok &= set_dword(b, L"nul\0chg", WLEN(L"nul\0chg"), 2);
    ok &= set_dword(b, L"Same", 4, 2);
    ok &= set_text(b, L"ExclVal", 7, REG_SZ, L"b");
    if ((k = key_open(b, L"key\0nul", WLEN(L"key\0nul"), KEY_SET_VALUE, false)) != NULL) {
        ok &= set_dword(k, L"inner2", 6, 5);
        nt.close(k);
    } else { CHECK_MSG(false, "cannot open the key with a NUL in its name"); ok = false; }
    ok &= key_delete_tree(b, L"ClassChg", 8);
    if ((k = key_create(b, L"ClassChg", 8, L"ClassB", 0)) != NULL) nt.close(k); else ok = false;
    if ((k = key_open(b, L"Touched", 7, KEY_SET_VALUE, false)) != NULL) {
        ok &= set_dword(k, L"tmp", 3, 9);
        ok &= delete_value(k, L"tmp", 3);
        nt.close(k);
    } else ok = false;
    if ((k = key_open(b, L"DefKey", 6, KEY_SET_VALUE, false)) != NULL) {
        ok &= set_text(k, L"", 0, REG_SZ, L"x");
        nt.close(k);
    } else ok = false;
    ok &= key_delete_tree(b, L"OldKey", 6);
    if ((k = key_create(b, L"NewKey", 6, NULL, 0)) != NULL) {
        ok &= set_dword(k, L"nv", 2, 1);
        if ((s = key_create(k, L"Deep", 4, NULL, 0)) != NULL) { ok &= set_dword(s, L"dv", 2, 2); nt.close(s); } else ok = false;
        nt.close(k);
    } else ok = false;
    if ((k = key_open(b, L"Excl", 4, KEY_SET_VALUE, false)) != NULL) { ok &= set_dword(k, L"e", 1, 2); nt.close(k); } else ok = false;
    swprintf(target, XXSNAP_COUNTOF(target), L"%ls\\Software\\%ls\\Target2", t->user_path, t->base_name);
    if ((k = key_open(b, L"Link", 4, KEY_SET_VALUE, true)) != NULL) {
        ok &= set_value(k, L"SymbolicLinkValue", 17, REG_LINK, target, (ULONG)(wcslen(target) * sizeof(wchar_t)));
        nt.close(k);
    } else { CHECK_MSG(false, "cannot open the link key"); ok = false; }
    return ok;
}

/* -------------------------------------------------------- capture */

static bool capture(const live *t, const char *path, const char *root, bool with_excludes, char *error, size_t cap)
{
    xxsnap_capture_options o;
    const char *roots[1];
    char ex1[256], ex2[256];
    const char *excludes[2];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_REGISTRY;
    roots[0] = root;
    o.registry_roots = roots;
    o.registry_root_count = 1;
    if (with_excludes) {
        snprintf(ex1, sizeof(ex1), "registry:%s\\Excl", t->root);
        snprintf(ex2, sizeof(ex2), "registry:%s\\ExclVal", t->root);
        excludes[0] = ex1;
        excludes[1] = ex2;
        o.excludes = excludes;
        o.exclude_count = 2;
    }
    st = xxsnap_capture(&o, path, NULL, error, cap);
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

/* Node below the top-level node `root` by display names; kind 0 = any. */
static bool find_node(xxsnap_snapshot *s, const char *root, const char *const *parts, size_t n, int last_kind,
                      xxsnap_node_info *out)
{
    xxsnap_node_list l;
    int64_t parent = 0;
    size_t level, i;
    bool found = false;
    for (level = 0; level <= n; ++level) {
        const char *want = level == 0 ? root : parts[level - 1];
        int kind = level == n ? last_kind : 0;
        found = false;
        if (xxsnap_children(s, XXSNAP_PROVIDER_REGISTRY, parent, 0, 0, &l) != XXSNAP_OK) return false;
        for (i = 0; i < l.count; ++i) {
            if (strcmp(l.items[i].name, want) || (kind && l.items[i].kind != kind) ||
                (level < n && l.items[i].kind == XXSNAP_KIND_REG_VALUE))
                continue;
            parent = l.items[i].id;
            if (level == n) {
                *out = l.items[i];
                out->name = xxsnap_strdup(l.items[i].name);
                out->error = l.items[i].error ? xxsnap_strdup(l.items[i].error) : NULL;
            }
            found = true;
            break;
        }
        xxsnap_node_list_free(&l);
        if (!found) return false;
    }
    return found;
}

static char *node_field(xxsnap_snapshot *s, int64_t id, const char *field)
{
    xxsnap_field_list fl;
    char *out = NULL;
    size_t i;
    if (xxsnap_node_fields(s, id, &fl) != XXSNAP_OK) return NULL;
    for (i = 0; i < fl.count; ++i)
        if (!strcmp(fl.items[i].name, field) && fl.items[i].value) out = xxsnap_strdup(fl.items[i].value);
    xxsnap_field_list_free(&fl);
    return out;
}

static void check_node_field(xxsnap_snapshot *s, int64_t id, const char *what, const char *field, const char *expected)
{
    char *v = node_field(s, id, field);
    if (!expected) CHECK_MSG(v == NULL, "%s: field %s is '%s', expected none", what, field, v);
    else CHECK_MSG(v && !strcmp(v, expected), "%s: field %s is '%s', expected '%s'", what, field, v ? v : "(none)", expected);
    free(v);
}

static void hex_of(char *out, const uint8_t *p, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; ++i) { out[i * 2] = digits[p[i] >> 4]; out[i * 2 + 1] = digits[p[i] & 15]; }
    out[n * 2] = 0;
}

static void sha_text(char *out, const uint8_t *p, size_t n)
{
    uint8_t d[32];
    xx_sha256_memory(p, n, d);
    memcpy(out, "sha256 ", 7);
    hex_of(out + 7, d, 32);
}

/* What the report shows for a 100-byte REG_BINARY: 64 bytes of hex and the size. */
static void short_hex(char *out, const uint8_t *p, size_t n)
{
    hex_of(out, p, n > 64 ? 64 : n);
    if (n > 64) sprintf(out + 128, "... (%zu bytes)", n);
}

static void check_snapshot_a(live *t, const char *path)
{
    xxsnap_snapshot *s = NULL;
    xxsnap_node_info n;
    char error[256], text[600], *lw;
    const char *p[2];
    uint64_t expected_nodes;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open A: %s", error); return; }
    memset(&n, 0, sizeof(n));
    p[0] = "Denied";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n)) {
        t->denied_readable_a = n.state == XXSNAP_STATE_OK;
        printf("Denied key in capture A: %s%s%s\n", n.state == XXSNAP_STATE_OK ? "readable" : "denied",
               n.error ? ": " : "", n.error ? n.error : "");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "Denied missing");
    /* 1 root + 26 values + 24 keys and values below it (Excl and ExclVal are
     * excluded); an unelevated capture cannot read the Denied key's value */
    expected_nodes = t->denied_readable_a ? 51 : 50;
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_REGISTRY) == expected_nodes, "A has %llu nodes, expected %llu",
              (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_REGISTRY), (unsigned long long)expected_nodes);
    CHECK(xxsnap_provider_status(s, XXSNAP_PROVIDER_REGISTRY) && !strcmp(xxsnap_provider_status(s, XXSNAP_PROVIDER_REGISTRY), "ok"));
    if (find_node(s, t->root, NULL, 0, XXSNAP_KIND_REG_KEY, &n)) {
        CHECK(n.parent == 0 && n.state == XXSNAP_STATE_OK);
        lw = node_field(s, n.id, "last_write");
        CHECK(lw != NULL);
        free(lw);
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "root node %s missing", t->root);
    /* the link: recorded with its target, not walked */
    p[0] = "Link";
    if (find_node(s, t->root, p, 1, 0, &n)) {
        CHECK_MSG(n.kind == XXSNAP_KIND_REG_LINK, "Link kind %d", n.kind);
        CHECK_MSG(n.children == 0, "Link has %lld children", (long long)n.children);
        check_node_field(s, n.id, "Link", "link_target", t->target1);
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "Link missing");
    p[0] = "Classy";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n)) {
        check_node_field(s, n.id, "Classy", "class", "ClassA");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "Classy missing");
    p[0] = "Quiet";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n)) {
        check_node_field(s, n.id, "Quiet", "class", NULL);
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "Quiet missing");
    /* names with NUL characters, stored exactly and shown escaped */
    p[0] = "key\\x00nul";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n)) {
        CHECK_MSG(n.children == 1, "key\\x00nul has %lld children", (long long)n.children);
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "key\\x00nul missing");
    p[0] = "nul\\x00val";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_VALUE, &n)) {
        check_node_field(s, n.id, "nul\\x00val", "data", "0x00000007 (7)");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "nul\\x00val missing");
    /* the empty default value: known, empty data */
    p[0] = "(Default)";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_VALUE, &n)) {
        check_node_field(s, n.id, "(Default)", "type", "REG_SZ");
        check_node_field(s, n.id, "(Default)", "size", "0");
        check_node_field(s, n.id, "(Default)", "data", "\"\"");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "(Default) missing");
    /* above the inline cap: hash only */
    p[0] = "BigSame";
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_VALUE, &n)) {
        sha_text(text, t->big, sizeof(t->big));
        check_node_field(s, n.id, "BigSame", "data", NULL);
        check_node_field(s, n.id, "BigSame", "sha256", text + 7);
        check_node_field(s, n.id, "BigSame", "size", "10240");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "BigSame missing");
    /* a key and a value with the same name are two nodes */
    p[0] = "Same";
    memset(&n, 0, sizeof(n));
    CHECK(find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n));
    free(n.name); free(n.error);
    memset(&n, 0, sizeof(n));
    CHECK(find_node(s, t->root, p, 1, XXSNAP_KIND_REG_VALUE, &n));
    free(n.name); free(n.error);
    /* excluded at capture time */
    p[0] = "Excl";
    CHECK(!find_node(s, t->root, p, 1, 0, &n));
    p[0] = "ExclVal";
    CHECK(!find_node(s, t->root, p, 1, 0, &n));
    xxsnap_close(s);
}

/* -------------------------------------------------------- compare */

static bool has_field(const xxsnap_diff *d, const char *path, const char *field, const char *before, const char *after)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    size_t i;
    bool ok = false, seen = false;
    if (!test_find_change(d, XXSNAP_PROVIDER_REGISTRY, path, &c)) {
        fprintf(stderr, "  no change for %s\n", path);
        return false;
    }
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i) {
            if (strcmp(fl.items[i].field, field)) continue;
            seen = true;
            ok = (before ? (fl.items[i].before && !strcmp(fl.items[i].before, before)) : !fl.items[i].before) &&
                 (after ? (fl.items[i].after && !strcmp(fl.items[i].after, after)) : !fl.items[i].after);
            if (!ok)
                fprintf(stderr, "  %s %s: '%s' -> '%s', expected '%s' -> '%s'\n", path, field,
                        fl.items[i].before ? fl.items[i].before : "(null)", fl.items[i].after ? fl.items[i].after : "(null)",
                        before ? before : "(null)", after ? after : "(null)");
        }
        xxsnap_field_change_list_free(&fl);
    }
    if (!seen) fprintf(stderr, "  %s: no field %s\n", path, field);
    test_change_free(&c);
    return ok;
}

static bool lacks_field(const xxsnap_diff *d, const char *path, const char *field)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    size_t i;
    bool found = false;
    if (!test_find_change(d, XXSNAP_PROVIDER_REGISTRY, path, &c)) return true;
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i) if (!strcmp(fl.items[i].field, field)) found = true;
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return !found;
}

static int cmp_str(const void *a, const void *b) { return strcmp(*(const char *const *)a, *(const char *const *)b); }

/* Every change row that is not context, as "<symbol> <path>", against the
 * expected list (paths relative to the root; "" = the root itself). */
static void check_change_set(const live *t, const xxsnap_diff *d, const char *const *expected, size_t n, const char *what)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    char **got = NULL, **want = NULL;
    size_t i, j, ng = 0;
    bool same;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_REGISTRY;
    f.flat = true;
    f.include_inherited = true;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) { CHECK_MSG(false, "%s: list changes", what); return; }
    got = (char **)calloc(list.count + 1, sizeof(char *));
    want = (char **)calloc(n + 1, sizeof(char *));
    if (!got || !want) { free(got); free(want); xxsnap_change_list_free(&list); CHECK(false); return; }
    for (i = 0; i < list.count; ++i) {
        xxsnap_sb sb;
        if (list.items[i].change == XXSNAP_CHANGE_CONTEXT) continue;
        xxsnap_sb_init(&sb);
        xxsnap_sb_printf(&sb, "%c %s", xxsnap_change_symbol(list.items[i].change), list.items[i].path);
        got[ng++] = xxsnap_sb_take(&sb);
    }
    for (i = 0; i < n; ++i) {
        xxsnap_sb sb;
        xxsnap_sb_init(&sb);
        if (expected[i][2]) xxsnap_sb_printf(&sb, "%c %s\\%s", expected[i][0], t->root, expected[i] + 2);
        else xxsnap_sb_printf(&sb, "%c %s", expected[i][0], t->root);
        want[i] = xxsnap_sb_take(&sb);
    }
    qsort(got, ng, sizeof(char *), cmp_str);
    qsort(want, n, sizeof(char *), cmp_str);
    same = ng == n;
    for (i = 0, j = 0; i < ng || j < n;) {
        int r = i >= ng ? 1 : j >= n ? -1 : strcmp(got[i], want[j]);
        if (r == 0) { ++i; ++j; continue; }
        same = false;
        if (r < 0) fprintf(stderr, "  %s: unexpected change: %s\n", what, got[i++]);
        else fprintf(stderr, "  %s: missing change: %s\n", what, want[j++]);
    }
    CHECK_MSG(same, "%s: %zu changes, expected %zu", what, ng, n);
    for (i = 0; i < ng; ++i) free(got[i]);
    for (i = 0; i < n; ++i) free(want[i]);
    free(got);
    free(want);
    xxsnap_change_list_free(&list);
}

static void check_compare(live *t, const char *a, const char *b)
{
    static const char *const expected[] = {
        "* T_SZ", "* T_EXPAND", "* T_BIN", "* T_DW", "* T_DWBE", "* T_MULTI", "* T_QWORD", "* T_NONE",
        "~ TypeChg", "* BigToSmall", "* SmallToBig", "* BigChg", "* nul\\x00chg", "* Same", "* DefKey\\(Default)",
        "* ClassChg", "* Link",
        "+ NewVal", "+ key\\x00nul\\inner2", "+ NewKey", "+ NewKey\\nv", "+ NewKey\\Deep", "+ NewKey\\Deep\\dv",
        "- GoneVal", "- OldKey", "- OldKey\\a", "- OldKey\\b", "- OldKey\\Sub", "- OldKey\\Sub\\c",
    };
    static const char *const key_time_extra[] = { "* ", "* Touched", "* key\\x00nul", "* DefKey" };
    const char *with_times[XXSNAP_COUNTOF(expected) + XXSNAP_COUNTOF(key_time_extra)];
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    xxsnap_summary sum;
    char error[512], p[300], before[700], after[700];
    xxsnap_status st;
    size_t i;
    uint8_t changed[sizeof(t->big)];
    char *text;

    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    check_change_set(t, d, expected, XXSNAP_COUNTOF(expected), "key_times off");
    CHECK(xxsnap_diff_summary(d, &sum) == XXSNAP_OK);
    CHECK_MSG(sum.top[1][XXSNAP_CHANGE_MODIFIED] == 16, "modified %llu", (unsigned long long)sum.top[1][XXSNAP_CHANGE_MODIFIED]);
    CHECK_MSG(sum.top[1][XXSNAP_CHANGE_ADDED] == 3 && sum.total[1][XXSNAP_CHANGE_ADDED] == 6, "added %llu/%llu",
              (unsigned long long)sum.top[1][XXSNAP_CHANGE_ADDED], (unsigned long long)sum.total[1][XXSNAP_CHANGE_ADDED]);
    CHECK_MSG(sum.top[1][XXSNAP_CHANGE_REMOVED] == 2 && sum.total[1][XXSNAP_CHANGE_REMOVED] == 6, "removed %llu/%llu",
              (unsigned long long)sum.top[1][XXSNAP_CHANGE_REMOVED], (unsigned long long)sum.total[1][XXSNAP_CHANGE_REMOVED]);
    /* a value type change (TypeChg) is a kind change, PLAN section 7 */
    CHECK(sum.top[1][XXSNAP_CHANGE_KIND_CHANGED] == 1 && sum.top[1][XXSNAP_CHANGE_ACCESS_CHANGED] == 0);

#define FIELD(rel, field, b4, af) do { snprintf(p, sizeof(p), "%s\\%s", t->root, rel); \
        CHECK_MSG(has_field(d, p, field, b4, af), "%s %s", rel, field); } while (0)
    FIELD("T_SZ", "data", "\"alpha\"", "\"beta\"");
    FIELD("T_EXPAND", "data", "\"%SystemRoot%\\a\"", "\"%SystemRoot%\\b\"");
    FIELD("T_BIN", "data", "010203", "010204");
    FIELD("T_DW", "data", "0x00000001 (1)", "0x00000002 (2)");
    FIELD("T_DWBE", "data", "0x01020304 (16909060)", "0x01020305 (16909061)");
    FIELD("T_MULTI", "data", "\"a\", \"b\"", "\"a\", \"c\"");
    snprintf(before, sizeof(before), "0x1122334455667788 (%llu)", 0x1122334455667788ull);
    snprintf(after, sizeof(after), "0x1122334455667789 (%llu)", 0x1122334455667789ull);
    FIELD("T_QWORD", "data", before, after);
    FIELD("T_NONE", "data", "aa", "bb");
    FIELD("TypeChg", "type", "REG_SZ", "REG_DWORD");
    FIELD("TypeChg", "size", "6", "4");
    FIELD("TypeChg", "data", "\"42\"", "0x0000002A (42)");
    sha_text(before, t->big, sizeof(t->big));
    short_hex(after, t->small, sizeof(t->small));
    FIELD("BigToSmall", "size", "10240", "100");
    FIELD("BigToSmall", "data", before, after);
    FIELD("SmallToBig", "size", "100", "10240");
    FIELD("SmallToBig", "data", after, before);
    memcpy(changed, t->big, sizeof(changed));
    changed[5000] ^= 0xFF;
    sha_text(after, changed, sizeof(changed));
    FIELD("BigChg", "data", before, after);
    FIELD("nul\\x00chg", "data", "0x00000001 (1)", "0x00000002 (2)");
    FIELD("Same", "data", "0x00000001 (1)", "0x00000002 (2)");
    FIELD("DefKey\\(Default)", "data", "\"\"", "\"x\"");
    FIELD("DefKey\\(Default)", "size", "0", "4");
    FIELD("ClassChg", "class", "ClassA", "ClassB");
    FIELD("Link", "link_target", t->target1, t->target2);
    FIELD("NewVal", "data", NULL, "\"new\"");
    FIELD("NewVal", "type", NULL, "REG_SZ");
    FIELD("key\\x00nul\\inner2", "data", NULL, "0x00000005 (5)");
    FIELD("GoneVal", "data", "\"x\"", NULL);
    FIELD("OldKey\\Sub\\c", "data", "0x00000003 (3)", NULL);
    snprintf(p, sizeof(p), "%s\\ClassChg", t->root);
    CHECK_MSG(lacks_field(d, p, "last_write"), "ClassChg reports last_write without key_times");
    {
        xxsnap_change c;
        snprintf(p, sizeof(p), "%s\\OldKey", t->root);
        if (test_find_change(d, XXSNAP_PROVIDER_REGISTRY, p, &c)) {
            CHECK_MSG(c.subtree == 4, "OldKey subtree %lld", (long long)c.subtree);
            test_change_free(&c);
        }
        snprintf(p, sizeof(p), "%s\\NewKey", t->root);
        if (test_find_change(d, XXSNAP_PROVIDER_REGISTRY, p, &c)) {
            CHECK_MSG(c.subtree == 3, "NewKey subtree %lld", (long long)c.subtree);
            test_change_free(&c);
        }
    }
    text = test_report(d, XXSNAP_FORMAT_TEXT, false, true);
    CHECK(text && strstr(text, "[registry]") && strstr(text, "T_DW") && strstr(text, "0x00000001 (1) -> 0x00000002 (2)"));
    free(text);
    if (g_failures || getenv("XXSNAP_LIVE_VERBOSE")) test_dump(d);
    xxsnap_diff_close(d);

    /* key_times: last-write-only keys appear, and changed keys gain the field */
    for (i = 0; i < XXSNAP_COUNTOF(expected); ++i) with_times[i] = expected[i];
    for (i = 0; i < XXSNAP_COUNTOF(key_time_extra); ++i) with_times[XXSNAP_COUNTOF(expected) + i] = key_time_extra[i];
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    co.key_times = true;
    d = NULL;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare key_times: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    check_change_set(t, d, with_times, XXSNAP_COUNTOF(with_times), "key_times on");
    snprintf(p, sizeof(p), "%s\\Touched", t->root);
    CHECK(!lacks_field(d, p, "last_write"));
    snprintf(p, sizeof(p), "%s\\ClassChg", t->root);
    CHECK(!lacks_field(d, p, "last_write"));
    snprintf(p, sizeof(p), "%s\\Quiet", t->root);
    {
        xxsnap_change c;
        bool found = test_find_change(d, XXSNAP_PROVIDER_REGISTRY, p, &c);
        CHECK_MSG(!found, "Quiet reported with key_times");
        if (found) test_change_free(&c);
    }
    if (g_failures || getenv("XXSNAP_LIVE_VERBOSE")) test_dump(d);
    xxsnap_diff_close(d);
#undef FIELD
}

/* Capture C under a token without privileges: the Denied key is denied and
 * has no children; compared with B that is the only change. */
static void check_denied(live *t, const char *b, const char *c_path)
{
    HANDLE process = NULL, restricted = NULL, imp = NULL;
    char error[512];
    bool impersonating = false, ok;
    xxsnap_snapshot *s = NULL;
    xxsnap_node_info n;
    const char *p[1] = { "Denied" };
    static const char *const expected[] = { "! Denied" };

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE,
                          &process) ||
        !CreateRestrictedToken(process, DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &restricted) ||
        !DuplicateTokenEx(restricted, TOKEN_IMPERSONATE | TOKEN_QUERY, NULL, SecurityImpersonation, TokenImpersonation, &imp) ||
        !SetThreadToken(NULL, imp)) {
        printf("denied check skipped: no restricted token (%lu)\n", GetLastError());
    } else impersonating = true;
    if (process) CloseHandle(process);
    if (restricted) CloseHandle(restricted);
    if (imp) CloseHandle(imp);
    if (!impersonating) return;
    ok = capture(t, c_path, t->root, true, error, sizeof(error));
    RevertToSelf();
    if (!ok) return;
    if (xxsnap_open(c_path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open C: %s", error); return; }
    if (find_node(s, t->root, p, 1, XXSNAP_KIND_REG_KEY, &n)) {
        CHECK_MSG(n.state == XXSNAP_STATE_DENIED, "Denied state %d in C", n.state);
        CHECK_MSG(n.error && strstr(n.error, "0xC0000022"), "Denied error '%s'", n.error ? n.error : "(none)");
        CHECK_MSG(n.children == 0, "Denied has %lld children in C", (long long)n.children);
        {
            char *lw = node_field(s, n.id, "last_write");   /* from the parent's enumeration */
            CHECK_MSG(lw != NULL, "denied key without last_write");
            free(lw);
        }
        printf("Denied key in capture C: %s\n", n.error ? n.error : "(no error text)");
        free(n.name); free(n.error);
    } else CHECK_MSG(false, "Denied missing in C");
    {
        const char *w = xxsnap_provider_warning(s, XXSNAP_PROVIDER_REGISTRY);
        CHECK_MSG(w && strstr(w, "1 registry keys denied"), "warning '%s'", w ? w : "(none)");
    }
    xxsnap_close(s);
    if (t->denied_readable_a) {
        xxsnap_compare_options co;
        xxsnap_diff *d = NULL;
        xxsnap_status st;
        xxsnap_compare_options_init(&co);
        co.no_default_noise = true;
        st = xxsnap_compare(b, c_path, &co, NULL, NULL, &d, error, sizeof(error));
        CHECK_MSG(st == XXSNAP_OK, "compare B C: %s", error);
        if (st == XXSNAP_OK) {
            check_change_set(t, d, expected, 1, "B vs restricted C");
            if (g_failures || getenv("XXSNAP_LIVE_VERBOSE")) test_dump(d);
            xxsnap_diff_close(d);
        }
    }
}

/* Root strings: HKCR is rejected, a missing and an unknown root are skipped
 * with a warning, a repeated root once; an HKCU subkey and a native
 * \REGISTRY path are captured as top-level nodes named as given. */
static void check_roots(live *t)
{
    char path[600], error[512], quiet[256], native[600], missing[128];
    const char *roots[6];
    xxsnap_capture_options o;
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list l;
    xxsnap_status st;
    xxsql_db *db = NULL;
    xxsql_stmt *q = NULL;
    snprintf(path, sizeof(path), "%s-roots.xxsnap", t->dir);
    snprintf(quiet, sizeof(quiet), "%s\\Quiet", t->root);
    snprintf(native, sizeof(native), "%s\\Software\\xxsnapshot_test_%lu\\Classy", t->user_utf8, GetCurrentProcessId());
    snprintf(missing, sizeof(missing), "HKLM\\SOFTWARE\\xxsnapshot_missing_%lu", GetCurrentProcessId());
    roots[0] = "HKCR";
    roots[1] = missing;
    roots[2] = "HKXX\\Foo";
    roots[3] = quiet;
    roots[4] = native;
    roots[5] = quiet;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_REGISTRY;
    o.registry_roots = roots;
    o.registry_root_count = XXSNAP_COUNTOF(roots);
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "roots capture: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) {
        const char *w = xxsnap_provider_warning(s, XXSNAP_PROVIDER_REGISTRY);
        CHECK_MSG(w && strstr(w, "HKCR skipped: HKCR is a merged view"), "warning: %s", w ? w : "(none)");
        CHECK_MSG(w && strstr(w, "does not exist") && strstr(w, missing), "warning: %s", w ? w : "(none)");
        CHECK_MSG(w && strstr(w, "HKXX\\Foo skipped: unknown root"), "warning: %s", w ? w : "(none)");
        CHECK_MSG(w && strstr(w, "given twice"), "warning: %s", w ? w : "(none)");
        CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_REGISTRY) == 3, "roots capture has %llu nodes",
                  (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_REGISTRY));
        if (xxsnap_children(s, XXSNAP_PROVIDER_REGISTRY, 0, 0, 0, &l) == XXSNAP_OK) {
            CHECK_MSG(l.count == 2, "%zu top-level nodes", l.count);
            if (l.count == 2) {
                /* sorted by folded name: "HKCU..." (0x48) before "\REGISTRY..." (0x5C) */
                CHECK_MSG(!strcmp(l.items[0].name, quiet), "first root '%s'", l.items[0].name);
                CHECK_MSG(!strcmp(l.items[1].name, native), "second root '%s'", l.items[1].name);
                CHECK(l.items[0].kind == XXSNAP_KIND_REG_KEY && l.items[0].children == 1);
                CHECK(l.items[1].kind == XXSNAP_KIND_REG_KEY && l.items[1].children == 0);
            }
            xxsnap_node_list_free(&l);
        }
        xxsnap_close(s);
    } else CHECK_MSG(false, "open roots capture: %s", error);
    /* the provider row lists the roots that were captured */
    if (xxsql_open(path, XXSQL_OPEN_READONLY, &db) == XXSQL_OK) {
        if (xxsql_prepare(db, "SELECT roots FROM provider WHERE id = 2", &q, NULL) == XXSQL_OK) {
            if (xxsql_step(q) == XXSQL_ROW) {
                size_t n = 0;
                const char *r = xxsql_column_text(q, 0, &n);
                char want[900];
                snprintf(want, sizeof(want), "%s\n%s", quiet, native);
                CHECK_MSG(r && n == strlen(want) && !memcmp(r, want, n), "provider roots '%.*s'", (int)n, r ? r : "");
            } else CHECK(false);
            xxsql_finalize(q);
        }
        xxsql_close(db);
    }
    xxsnap_platform_remove(path);
}

/* ------------------------------------------------------ cancellation */

typedef struct cancel_state {
    ULONGLONG requested;
} cancel_state;

/* Runs on the capture thread inside the progress helpers: asks to stop once
 * 20000 nodes were reported. */
static bool cancel_observer(const xx_pd_struct *pd, void *user)
{
    cancel_state *cs = (cancel_state *)user;
    size_t i;
    for (i = 0; i < XXSNAP_COUNTOF(pd->records); ++i) {
        if (pd->records[i].current >= 20000) {
            if (!cs->requested) cs->requested = GetTickCount64();
            return true;
        }
    }
    return false;
}

static void check_cancel(const live *t)
{
    xx_pd_struct pd = xx_pd_init();
    xx_pd_observer prev;
    cancel_state cs;
    xxsnap_capture_options o;
    const char *roots[1] = { "HKLM" };
    char path[600], partial[700], error[512];
    xxsnap_status st;
    ULONGLONG done;
    snprintf(path, sizeof(path), "%s-cancel.xxsnap", t->dir);
    snprintf(partial, sizeof(partial), "%s.partial", path);
    memset(&cs, 0, sizeof(cs));
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_REGISTRY;
    o.registry_roots = roots;
    o.registry_root_count = 1;
    prev = xx_pd_set_observer(&pd, cancel_observer, &cs);
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    done = GetTickCount64();
    xx_pd_set_observer(prev.progress, prev.callback, prev.user_data);
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancelled capture returned %s", xxsnap_status_string(st));
    CHECK(cs.requested != 0);
    CHECK_MSG(cs.requested && done - cs.requested < 2000, "stopped %llu ms after the request",
              (unsigned long long)(done - cs.requested));
    CHECK(!xxsnap_platform_exists(path) && !xxsnap_platform_exists(partial));
    if (cs.requested) printf("cancel: stopped %llu ms after the request\n", (unsigned long long)(done - cs.requested));
    if (st == XXSNAP_OK) xxsnap_platform_remove(path);
}

/* ------------------------------------------------- default roots */

/* The real provider, timed: the rest of a capture is the core's finishing
 * work (tree counts, index, ANALYZE). */
static xxsnap_status timed_provider(xxsnap_cap *cap, uint32_t provider, void *user)
{
    ULONGLONG t = GetTickCount64();
    xxsnap_status st = provider == XXSNAP_PROVIDER_REGISTRY ? xxsnap_registry_capture(cap) : XXSNAP_OK;
    *(ULONGLONG *)user = GetTickCount64() - t;
    return st;
}

static void full_capture(void)
{
    char *path = xxsnap_platform_temp_path("-full.xxsnap");
    char error[512];
    xxsnap_capture_options o;
    xxsnap_status st;
    ULONGLONG t0, t1, provider_ms = 0;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    wchar_t *w;
    unsigned long long size = 0, keys = 0, values = 0, links = 0, denied = 0, errors = 0;
    xxsql_db *db = NULL;
    xxsql_stmt *q = NULL;
    xxsnap_snapshot *s = NULL;
    if (!path) { CHECK(false); return; }
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_REGISTRY;
    t0 = GetTickCount64();
    st = xxsnap_capture_with(&o, path, NULL, timed_provider, &provider_ms, error, sizeof(error));
    t1 = GetTickCount64();
    CHECK_MSG(st == XXSNAP_OK, "default capture: %s %s", xxsnap_status_string(st), error);
    if (st == XXSNAP_OK) {
        w = xxsnap_win_wide(path);
        if (w && GetFileAttributesExW(w, GetFileExInfoStandard, &fa))
            size = ((unsigned long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow;
        free(w);
        if (xxsql_open(path, XXSQL_OPEN_READONLY, &db) == XXSQL_OK &&
            xxsql_prepare(db, "SELECT kind, state, COUNT(*) FROM node WHERE provider=2 GROUP BY kind, state", &q, NULL) == XXSQL_OK) {
            while (xxsql_step(q) == XXSQL_ROW) {
                int64_t kind = xxsql_column_int64(q, 0), state = xxsql_column_int64(q, 1);
                unsigned long long count = (unsigned long long)xxsql_column_int64(q, 2);
                if (kind == XXSNAP_KIND_REG_VALUE) values += count;
                else if (kind == XXSNAP_KIND_REG_LINK) links += count;
                else keys += count;
                if (state == XXSNAP_STATE_DENIED) denied += count;
                if (state == XXSNAP_STATE_ERROR) errors += count;
            }
            xxsql_finalize(q);
            q = NULL;
            /* HKLM\SYSTEM\CurrentControlSet and HKU\S-1-5-18 are links */
            if (xxsql_prepare(db,
                    "SELECT g.name, n.kind, r.link_target, n.children FROM node n JOIN reg r ON r.id = n.id JOIN node p ON p.id = n.parent "
                    "LEFT JOIN node g ON g.id = p.parent WHERE n.provider = 2 AND "
                    "((n.name = CAST('CurrentControlSet' AS BLOB) AND p.name = CAST('SYSTEM' AS BLOB) AND p.parent = g.id AND g.parent = 0) "
                    "OR (n.name = CAST('S-1-5-18' AS BLOB) AND p.parent = 0))", &q, NULL) == XXSQL_OK) {
                int found = 0;
                while (xxsql_step(q) == XXSQL_ROW) {
                    size_t tn = 0;
                    const char *target = xxsql_column_text(q, 2, &tn);
                    CHECK_MSG(xxsql_column_int64(q, 1) == XXSNAP_KIND_REG_LINK, "a known link is kind %lld",
                              (long long)xxsql_column_int64(q, 1));
                    CHECK_MSG(xxsql_column_int64(q, 3) == 0, "a link has %lld children (walked)",
                              (long long)xxsql_column_int64(q, 3));
                    printf("  link: %.*s\n", (int)tn, target ? target : "(no target)");
                    ++found;
                }
                CHECK_MSG(found == 2, "found %d of the 2 known links", found);
                xxsql_finalize(q);
            }
        }
        if (db) xxsql_close(db);
        printf("default roots (HKLM + HKU): %.1f s (provider walk %.1f s, core finishing %.1f s), %llu keys, %llu values, "
               "%llu links, %llu denied, %llu error, %.1f MB\n",
               (double)(t1 - t0) / 1000.0, (double)provider_ms / 1000.0, (double)(t1 - t0 - provider_ms) / 1000.0, keys,
               values, links, denied, errors, (double)size / (1024.0 * 1024.0));
        if (xxsnap_open(path, &s, error, sizeof(error)) == XXSNAP_OK) {
            const char *wtext = xxsnap_provider_warning(s, XXSNAP_PROVIDER_REGISTRY);
            printf("  warning: %s\n", wtext ? wtext : "(none)");
            xxsnap_close(s);
        }
        CHECK(keys > 1000 && values > 1000);
    }
    xxsnap_platform_remove(path);
    free(path);
}

/* ------------------------------------------------------ oracle dump */

static void dump_tree(xxsnap_snapshot *s, FILE *f, int64_t parent, const char *path, uint64_t *count)
{
    xxsnap_node_list l;
    size_t i;
    if (xxsnap_children(s, XXSNAP_PROVIDER_REGISTRY, parent, 0, 0, &l) != XXSNAP_OK) return;
    for (i = 0; i < l.count; ++i) {
        const xxsnap_node_info *n = &l.items[i];
        xxsnap_sb child;
        xxsnap_sb_init(&child);
        xxsnap_join_path(&child, path, '\\', n->name);
        ++*count;
        if (n->kind == XXSNAP_KIND_REG_VALUE) {
            xxsnap_field_list fl;
            const char *type = "?", *size = "?";
            const xxsnap_field *data = NULL, *sha = NULL;
            size_t j;
            if (xxsnap_node_fields(s, n->id, &fl) == XXSNAP_OK) {
                for (j = 0; j < fl.count; ++j) {
                    if (!strcmp(fl.items[j].name, "type") && fl.items[j].value) type = fl.items[j].value;
                    else if (!strcmp(fl.items[j].name, "size") && fl.items[j].value) size = fl.items[j].value;
                    else if (!strcmp(fl.items[j].name, "data")) data = &fl.items[j];
                    else if (!strcmp(fl.items[j].name, "sha256")) sha = &fl.items[j];
                }
                fprintf(f, "V\t%s\t%s\t%s\t%s\t", path, n->name, type, size);
                if (data) {
                    const uint8_t *b = (const uint8_t *)data->blob;
                    for (j = 0; j < data->blob_size; ++j) fprintf(f, "%02x", b[j]);
                } else if (sha && sha->value) fprintf(f, "sha256:%s", sha->value);
                fputc('\n', f);
                xxsnap_field_list_free(&fl);
            }
        } else {
            fprintf(f, "%c\t%s\t%s\n", n->kind == XXSNAP_KIND_REG_LINK ? 'L' : n->state ? 'D' : 'K', child.data,
                    n->error ? n->error : "");
            if (n->children) dump_tree(s, f, n->id, child.data, count);
        }
        xxsnap_sb_free(&child);
    }
    xxsnap_node_list_free(&l);
}

static int oracle_dump(const char *root, const char *out)
{
    char *path = xxsnap_platform_temp_path("-oracle.xxsnap");
    char error[512];
    xxsnap_capture_options o;
    const char *roots[1];
    xxsnap_snapshot *s = NULL;
    FILE *f;
    uint64_t count = 0;
    ULONGLONG t0;
    xxsnap_status st;
    if (!path) return 1;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_REGISTRY;
    roots[0] = root;
    o.registry_roots = roots;
    o.registry_root_count = 1;
    t0 = GetTickCount64();
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    if (st != XXSNAP_OK) { fprintf(stderr, "capture: %s %s\n", xxsnap_status_string(st), error); free(path); return 1; }
    printf("captured %s in %llu ms\n", root, (unsigned long long)(GetTickCount64() - t0));
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { fprintf(stderr, "open: %s\n", error); return 1; }
    f = xxsnap_platform_fopen(out, "wb");
    if (!f) { xxsnap_close(s); return 1; }
    dump_tree(s, f, 0, "", &count);
    fclose(f);
    printf("%llu nodes, warning: %s\n", (unsigned long long)count,
           xxsnap_provider_warning(s, XXSNAP_PROVIDER_REGISTRY) ? xxsnap_provider_warning(s, XXSNAP_PROVIDER_REGISTRY) : "(none)");
    xxsnap_close(s);
    xxsnap_platform_remove(path);
    free(path);
    return 0;
}

/* ------------------------------------------------------------ main */

static void run(live *t)
{
    char a[600], b[600], c[600], error[512];
    snprintf(a, sizeof(a), "%s-a.xxsnap", t->dir);
    snprintf(b, sizeof(b), "%s-b.xxsnap", t->dir);
    snprintf(c, sizeof(c), "%s-c.xxsnap", t->dir);
    fill_data(t);
    if (!build_a(t)) { CHECK_MSG(false, "test tree not created"); return; }
    if (!capture(t, a, t->root, true, error, sizeof(error))) return;
    check_snapshot_a(t, a);
    Sleep(100);   /* later last-write times than A's */
    if (mutate_b(t) && capture(t, b, t->root, true, error, sizeof(error))) {
        check_compare(t, a, b);
        check_denied(t, b, c);
    }
    check_roots(t);
    check_cancel(t);
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
    xxsnap_platform_remove(c);
}

int main(int argc, char **argv)
{
    live *t;
    wchar_t software_path[400];
    bool full = !(argc >= 2 && !strcmp(argv[1], "--no-full"));
    if (argc >= 4 && !strcmp(argv[1], "--oracle-dump")) return oracle_dump(argv[2], argv[3]);
    if (!xxsnap_registry_available()) SKIP_TEST("registry provider not available");
    if (!nt_resolve()) SKIP_TEST("ntdll registry functions not found");
    t = (live *)calloc(1, sizeof(live));
    if (!t) return 1;
    t->user_path = current_user_path();
    if (!t->user_path) { free(t); SKIP_TEST("no current user key path"); }
    swprintf(software_path, XXSNAP_COUNTOF(software_path), L"%ls\\Software", t->user_path);
    t->software = key_open(NULL, software_path, wcslen(software_path),
                           KEY_CREATE_SUB_KEY | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, false);
    if (!t->software) { free(t->user_path); free(t); SKIP_TEST("cannot open HKCU\\Software"); }
    remove_stale(t->software);
    swprintf(t->base_name, XXSNAP_COUNTOF(t->base_name), L"xxsnapshot_test_%lu", GetCurrentProcessId());
    snprintf(t->root, sizeof(t->root), "HKCU\\Software\\xxsnapshot_test_%lu", GetCurrentProcessId());
    {
        char *u = xxsnap_win_wtf8_dup(t->user_path, wcslen(t->user_path));
        snprintf(t->target1, sizeof(t->target1), "%s\\Software\\xxsnapshot_test_%lu\\Target1", u ? u : "", GetCurrentProcessId());
        snprintf(t->target2, sizeof(t->target2), "%s\\Software\\xxsnapshot_test_%lu\\Target2", u ? u : "", GetCurrentProcessId());
        snprintf(t->user_utf8, sizeof(t->user_utf8), "%s", u ? u : "");
        free(u);
    }
    {
        char *dir = xxsnap_platform_temp_path("-live-registry");
        snprintf(t->dir, sizeof(t->dir), "%s", dir ? dir : "xxsnap-live-registry");
        free(dir);
    }
    t->base = key_create(t->software, t->base_name, wcslen(t->base_name), NULL, 0);
    if (t->base) {
        run(t);
        nt.close(t->base);
        t->base = NULL;
    }
    CHECK_MSG(key_delete_tree(t->software, t->base_name, wcslen(t->base_name)), "test key not removed");
    {
        HANDLE left = key_open(t->software, t->base_name, wcslen(t->base_name), KEY_QUERY_VALUE, true);
        CHECK_MSG(left == NULL, "test key still present");
        if (left) nt.close(left);
    }
    nt.close(t->software);
    if (full) full_capture();
    free(t->user_path);
    free(t);
    return test_result("xxsnapshot_live_registry");
}

#endif
