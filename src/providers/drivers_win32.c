/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Drivers provider, Windows. One flat record per driver image, merged from:
 *  - loaded kernel modules: NtQuerySystemInformation(SystemModuleInformation);
 *  - driver services: EnumServicesStatusExW(SERVICE_DRIVER) + QueryServiceConfigW;
 *  - file system minifilters (elevated only): fltlib FilterFindFirst/FilterFindNext.
 * Services sharing one image become one record (the others are listed in
 * "extra"). Modules match services by normalized image path, then by file name
 * equal to the service name + ".sys"; minifilters match by service name.
 * Key = upcased normalized image path (the service's path when there is a
 * service, so loading or unloading a driver keeps its record), else the
 * upcased service or filter name. */
#include "../xxsnap_internal.h"

#if defined(_WIN32)

#include <windows.h>
#include <winsvc.h>
#include <winver.h>

#include <xxfclib/algo/sha/xx_sha.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define DRV_NONE ((size_t)-1)
#define DRV_SYSTEM_MODULE_INFORMATION 11u
#define DRV_STATUS_INFO_LENGTH_MISMATCH ((LONG)0xC0000004L)
#define DRV_MODULE_BUFFER_MAX (64u * 1024u * 1024u)
#define DRV_HASH_LIMIT (64ull * 1024u * 1024u)
#define DRV_IO_CHUNK (256u * 1024u)
#define DRV_FLT_AGGREGATE_STANDARD 2 /* FilterAggregateStandardInformation */
#define DRV_FLT_IS_MINIFILTER 0x1u
#define DRV_FLT_IS_LEGACY 0x2u
#define DRV_FLT_BUFFER_MAX (1024u * 1024u)
#define DRV_HR_NO_MORE_ITEMS ((HRESULT)0x80070103L)
#define DRV_HR_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AL)
#define DRV_WARN_LIST_MAX 400

#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif
#define DRV_PLACEHOLDER_ATTRIBUTES (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)

/* RTL_PROCESS_MODULES as returned for SystemModuleInformation. */
typedef struct drv_rtl_module {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} drv_rtl_module;

typedef struct drv_rtl_modules {
    ULONG NumberOfModules;
    drv_rtl_module Modules[1];
} drv_rtl_modules;

/* FILTER_AGGREGATE_STANDARD_INFORMATION (fltUserStructures.h). Offsets are
 * relative to the start of the entry, lengths are in bytes. */
typedef struct drv_flt_info {
    ULONG NextEntryOffset;
    ULONG Flags;
    union {
        struct {
            ULONG Flags;
            ULONG FrameID;
            ULONG NumberOfInstances;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            USHORT FilterAltitudeLength;
            USHORT FilterAltitudeBufferOffset;
        } MiniFilter;
        struct {
            ULONG Flags;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            USHORT FilterAltitudeLength;
            USHORT FilterAltitudeBufferOffset;
        } LegacyFilter;
    } Type;
} drv_flt_info;

typedef LONG(NTAPI *drv_nt_qsi_fn)(ULONG, PVOID, ULONG, PULONG);
typedef DWORD(WINAPI *drv_ver_size_fn)(LPCWSTR, LPDWORD);
typedef BOOL(WINAPI *drv_ver_info_fn)(LPCWSTR, DWORD, DWORD, LPVOID);
typedef BOOL(WINAPI *drv_ver_query_fn)(LPCVOID, LPCWSTR, LPVOID *, PUINT);
typedef HRESULT(WINAPI *drv_flt_first_fn)(int, LPVOID, DWORD, LPDWORD, LPHANDLE);
typedef HRESULT(WINAPI *drv_flt_next_fn)(HANDLE, int, LPVOID, DWORD, LPDWORD);
typedef HRESULT(WINAPI *drv_flt_close_fn)(HANDLE);

typedef struct drv_module {
    wchar_t *path; /* normalized DOS path */
    uint8_t *key;
    size_t key_size;
    uint64_t base;
    uint32_t size, load_order;
    size_t record;
    bool duplicate;
} drv_module;

typedef struct drv_service {
    wchar_t *name, *display, *path, *group, *depends;
    uint8_t *key;
    size_t key_size;
    DWORD type, state, start, error_control, tag;
    bool have_config, config_denied;
    char *config_error;
    int rank; /* 0 = name equals the image's file stem */
    size_t record;
} drv_service;

typedef struct drv_filter {
    wchar_t *name, *altitude;
    ULONG instances, frame;
    bool legacy;
} drv_filter;

typedef struct drv_record {
    const uint8_t *key; /* borrowed, or owned_key */
    size_t key_size;
    uint8_t *owned_key;
    const wchar_t *path; /* borrowed; NULL for a filter without a service */
    size_t module, service, filter;
    size_t group_start, group_count; /* services in order[] sharing the image */
} drv_record;

typedef struct drv_ctx {
    xxsnap_cap *cap;
    drv_module *modules;
    size_t module_count;
    drv_service *services;
    size_t service_count, service_capacity;
    drv_filter *filters;
    size_t filter_count, filter_capacity;
    drv_record *records;
    size_t record_count, record_capacity;
    drv_service **order;
    wchar_t *dev_targets[26];
    size_t dev_lengths[26];
    bool dev_loaded;
    wchar_t windir[MAX_PATH];
    size_t windir_length;
    bool wow64;
    HMODULE version_dll;
    drv_ver_size_fn ver_size;
    drv_ver_info_fn ver_info;
    drv_ver_query_fn ver_query;
    bool hash;
    uint64_t hash_limit;
    uint8_t *io;
    bool got_modules, got_services, got_filters, out_of_memory;
    size_t bad_modules, dup_modules, shared_services, config_failures, hash_failures, hash_too_big;
    xxsnap_sb dup_names, shared_names, config_first, hash_first;
} drv_ctx;

/* ------------------------------------------------------------ helpers */

static wchar_t *drv_wdup_bytes(const void *data, size_t chars)
{
    wchar_t *p;
    if (chars > ((size_t)-1) / sizeof(wchar_t) - 1) return NULL;
    p = (wchar_t *)malloc((chars + 1) * sizeof(wchar_t));
    if (!p) return NULL;
    if (chars) memcpy(p, data, chars * sizeof(wchar_t));
    p[chars] = 0;
    return p;
}

static wchar_t *drv_wdup(const wchar_t *s)
{
    return s ? drv_wdup_bytes(s, wcslen(s)) : NULL;
}

static wchar_t *drv_wcat(const wchar_t *a, size_t an, const wchar_t *b, size_t bn)
{
    wchar_t *p;
    if (an > ((size_t)-1) / sizeof(wchar_t) / 2 || bn > ((size_t)-1) / sizeof(wchar_t) / 2) return NULL;
    p = (wchar_t *)malloc((an + bn + 1) * sizeof(wchar_t));
    if (!p) return NULL;
    if (an) memcpy(p, a, an * sizeof(wchar_t));
    if (bn) memcpy(p + an, b, bn * sizeof(wchar_t));
    p[an + bn] = 0;
    return p;
}

static bool drv_make_key(const wchar_t *text, uint8_t **key, size_t *size)
{
    xxsnap_sb sb;
    xxsnap_sb_init(&sb);
    if (!xxsnap_win_key(&sb, text, wcslen(text))) {
        xxsnap_sb_free(&sb);
        return false;
    }
    *size = sb.size;
    *key = (uint8_t *)xxsnap_sb_take(&sb);
    return *key != NULL;
}

static int drv_key_cmp(const uint8_t *a, size_t an, const uint8_t *b, size_t bn)
{
    size_t n = an < bn ? an : bn;
    int r = n ? memcmp(a, b, n) : 0;
    if (r) return r;
    return an < bn ? -1 : an > bn;
}

static const wchar_t *drv_file_part(const wchar_t *path)
{
    const wchar_t *p, *last = path;
    for (p = path; *p; ++p)
        if (*p == L'\\' || *p == L'/') last = p + 1;
    return last;
}

/* True when file equals name + ".sys" (case-insensitive). */
static bool drv_is_service_file(const wchar_t *file, const wchar_t *name)
{
    size_t n = wcslen(name);
    return wcslen(file) == n + 4 && !_wcsnicmp(file, name, n) && !_wcsicmp(file + n, L".sys");
}

static int drv_rank(const wchar_t *name, const wchar_t *path)
{
    const wchar_t *file = drv_file_part(path), *dot = wcsrchr(file, L'.');
    size_t stem = dot ? (size_t)(dot - file) : wcslen(file);
    return (wcslen(name) == stem && !_wcsnicmp(name, file, stem)) ? 0 : 1;
}

/* Appends "item" to a short comma-separated list used in warnings. */
static void drv_list_add(xxsnap_sb *list, const char *item)
{
    if (list->size >= DRV_WARN_LIST_MAX) {
        if (list->size < DRV_WARN_LIST_MAX + 5) xxsnap_sb_puts(list, ", ...");
        return;
    }
    if (list->size) xxsnap_sb_puts(list, ", ");
    xxsnap_sb_puts(list, item);
}

static void drv_list_add_w(xxsnap_sb *list, const wchar_t *item, const wchar_t *suffix_file)
{
    char *a = xxsnap_win_wtf8_dup(item, wcslen(item));
    char *b = suffix_file ? xxsnap_win_wtf8_dup(suffix_file, wcslen(suffix_file)) : NULL;
    xxsnap_sb t;
    xxsnap_sb_init(&t);
    xxsnap_sb_puts(&t, a ? a : "?");
    if (b) xxsnap_sb_printf(&t, " (%s)", b);
    drv_list_add(list, xxsnap_sb_cstr(&t));
    xxsnap_sb_free(&t);
    free(a);
    free(b);
}

static void drv_hresult_text(char *out, size_t capacity, HRESULT hr)
{
    unsigned long code = (unsigned long)hr;
    if ((code & 0xFFFF0000ul) == 0x80070000ul) xxsnap_win_error_text(out, capacity, code & 0xFFFFul);
    else snprintf(out, capacity, "HRESULT 0x%08lX", code);
}

/* Loads a DLL from the system directory only. */
static HMODULE drv_load_system_dll(const wchar_t *name)
{
    wchar_t path[MAX_PATH + 64];
    UINT n = GetSystemDirectoryW(path, MAX_PATH);
    size_t len = wcslen(name);
    if (n == 0 || n >= MAX_PATH || (size_t)n + 1 + len >= XXSNAP_COUNTOF(path)) return NULL;
    path[n] = L'\\';
    memcpy(path + n + 1, name, (len + 1) * sizeof(wchar_t));
    return LoadLibraryW(path);
}

/* --------------------------------------------------- path normalization */

static wchar_t *drv_expand(const wchar_t *text)
{
    DWORD size = 512;
    int tries;
    for (tries = 0; tries < 4; ++tries) {
        wchar_t *buf = (wchar_t *)malloc(size * sizeof(wchar_t));
        DWORD n;
        if (!buf) return NULL;
        n = ExpandEnvironmentStringsW(text, buf, size);
        if (n == 0) {
            free(buf);
            return NULL;
        }
        if (n <= size) return buf;
        free(buf);
        if (n > 32768) return NULL;
        size = n;
    }
    return NULL;
}

static void drv_load_devices(drv_ctx *c)
{
    wchar_t drive[3] = L"A:", target[1024];
    int i;
    c->dev_loaded = true;
    for (i = 0; i < 26; ++i) {
        DWORD n;
        size_t len;
        drive[0] = (wchar_t)(L'A' + i);
        n = QueryDosDeviceW(drive, target, (DWORD)XXSNAP_COUNTOF(target));
        if (n == 0) continue;
        len = wcsnlen(target, n);
        if (!len || len >= XXSNAP_COUNTOF(target)) continue;
        c->dev_targets[i] = drv_wdup_bytes(target, len);
        c->dev_lengths[i] = c->dev_targets[i] ? len : 0;
    }
}

/* "\Device\HarddiskVolume3\x" -> "C:\x" through the drive letter map. */
static wchar_t *drv_map_device(drv_ctx *c, const wchar_t *path, size_t n)
{
    int i;
    if (!c->dev_loaded) drv_load_devices(c);
    for (i = 0; i < 26; ++i) {
        size_t tl = c->dev_lengths[i];
        wchar_t drive[2];
        if (!c->dev_targets[i] || tl >= n || path[tl] != L'\\' || _wcsnicmp(path, c->dev_targets[i], tl)) continue;
        drive[0] = (wchar_t)(L'A' + i);
        drive[1] = L':';
        return drv_wcat(drive, 2, path + tl, n - tl);
    }
    return NULL;
}

/* Normalized DOS path of a service ImagePath or a module FullPathName.
 * Handled here: quotes, %variables%, \Device\ volume paths and paths relative
 * to \SystemRoot (the kernel's rule for ImagePath without a leading
 * backslash); the core helper does \SystemRoot\, \??\, \\?\ and \DosDevices\.
 * Returns NULL for an empty path or when out of memory. */
static wchar_t *drv_normalize(drv_ctx *c, const wchar_t *path, size_t length)
{
    wchar_t *work, *tmp, *result;
    size_t n;
    char *u8;
    while (length && (path[length - 1] == 0 || path[length - 1] == L' ' || path[length - 1] == L'\t')) --length;
    while (length && (path[0] == L' ' || path[0] == L'\t')) {
        ++path;
        --length;
    }
    if (length && path[0] == L'"') {
        size_t end = 1;
        while (end < length && path[end] != L'"') ++end;
        path += 1;
        length = end - 1;
    }
    if (!length) return NULL;
    work = drv_wdup_bytes(path, length);
    if (!work) return NULL;
    n = length;
    if (wmemchr(work, L'%', n)) {
        tmp = drv_expand(work);
        if (tmp) {
            free(work);
            work = tmp;
            n = wcslen(work);
        }
    }
    if (n >= 8 && !_wcsnicmp(work, L"\\Device\\", 8)) {
        tmp = drv_map_device(c, work, n);
        if (tmp) {
            free(work);
            work = tmp;
            n = wcslen(work);
        }
    } else if (n && work[0] != L'\\' && !(n >= 2 && work[1] == L':')) {
        tmp = drv_wcat(L"\\SystemRoot\\", 12, work, n);
        free(work);
        if (!tmp) return NULL;
        work = tmp;
        n += 12;
    }
    u8 = xxsnap_win_normalize_image_path(work, n);
    free(work);
    if (!u8) return NULL;
    result = xxsnap_win_wide(u8);
    free(u8);
    if (result && !result[0]) {
        free(result);
        result = NULL;
    }
    return result;
}

/* Path to use for file access: the System32 alias "Sysnative" under WOW64
 * (a 32-bit build would otherwise read SysWOW64), and the \\?\ form for long
 * paths. NULL = use the path as it is. */
static wchar_t *drv_access_path(const drv_ctx *c, const wchar_t *path)
{
    size_t n = wcslen(path);
    if (c->wow64 && c->windir_length && n > c->windir_length + 10 && !_wcsnicmp(path, c->windir, c->windir_length) &&
        !_wcsnicmp(path + c->windir_length, L"\\System32\\", 10)) {
        wchar_t *head = drv_wcat(c->windir, c->windir_length, L"\\Sysnative\\", 11);
        wchar_t *full = head ? drv_wcat(head, c->windir_length + 11, path + c->windir_length + 10, n - c->windir_length - 10) : NULL;
        free(head);
        return full;
    }
    if (n >= MAX_PATH - 12 && n >= 3 && path[1] == L':' && path[2] == L'\\') return drv_wcat(L"\\\\?\\", 4, path, n);
    return NULL;
}

/* -------------------------------------------------------- kernel modules */

static void drv_collect_modules(drv_ctx *c)
{
    drv_nt_qsi_fn qsi = (drv_nt_qsi_fn)xxsnap_win_ntdll("NtQuerySystemInformation");
    ULONG size = 128u * 1024u, need = 0, count, i;
    size_t avail, max;
    uint8_t *buf = NULL;
    LONG st = -1;
    int tries;
    char err[256];
    const drv_rtl_modules *mods;

    if (!qsi) {
        xxsnap_cap_warning(c->cap, "kernel modules: NtQuerySystemInformation not found");
        return;
    }
    xxsnap_cap_status(c->cap, "kernel modules");
    for (tries = 0; tries < 12; ++tries) {
        buf = (uint8_t *)malloc(size);
        if (!buf) {
            c->out_of_memory = true;
            return;
        }
        need = 0;
        st = qsi(DRV_SYSTEM_MODULE_INFORMATION, buf, size, &need);
        if (st != DRV_STATUS_INFO_LENGTH_MISMATCH) break;
        free(buf);
        buf = NULL;
        if (size >= DRV_MODULE_BUFFER_MAX) break;
        size = need > size ? need + 16384u : size * 2u;
        if (size > DRV_MODULE_BUFFER_MAX || size < need) size = DRV_MODULE_BUFFER_MAX;
    }
    if (!buf || st < 0) {
        xxsnap_win_error_text(err, sizeof(err), (unsigned long)st);
        xxsnap_cap_warning(c->cap, "kernel modules: NtQuerySystemInformation(SystemModuleInformation): %s", err);
        free(buf);
        return;
    }
    avail = (need && need <= size) ? need : size;
    if (avail < offsetof(drv_rtl_modules, Modules)) {
        xxsnap_cap_warning(c->cap, "kernel modules: short answer (%lu bytes)", (unsigned long)avail);
        free(buf);
        return;
    }
    mods = (const drv_rtl_modules *)buf;
    count = mods->NumberOfModules;
    max = (avail - offsetof(drv_rtl_modules, Modules)) / sizeof(drv_rtl_module);
    if (count > max) {
        xxsnap_cap_warning(c->cap, "kernel modules: %lu reported, %lu fit the answer", (unsigned long)count, (unsigned long)max);
        count = (ULONG)max;
    }
    c->modules = (drv_module *)calloc(count ? count : 1, sizeof(drv_module));
    if (!c->modules) {
        c->out_of_memory = true;
        free(buf);
        return;
    }
    for (i = 0; i < count; ++i) {
        const drv_rtl_module *m = &mods->Modules[i];
        drv_module *dm = &c->modules[c->module_count];
        size_t len = strnlen((const char *)m->FullPathName, sizeof(m->FullPathName));
        int wn = len ? MultiByteToWideChar(CP_ACP, 0, (LPCCH)m->FullPathName, (int)len, NULL, 0) : 0;
        wchar_t *wide;
        if (wn <= 0) {
            c->bad_modules++;
            continue;
        }
        wide = (wchar_t *)malloc(((size_t)wn + 1) * sizeof(wchar_t));
        if (!wide) {
            c->out_of_memory = true;
            break;
        }
        MultiByteToWideChar(CP_ACP, 0, (LPCCH)m->FullPathName, (int)len, wide, wn);
        wide[wn] = 0;
        dm->path = drv_normalize(c, wide, (size_t)wn);
        free(wide);
        if (!dm->path || !drv_make_key(dm->path, &dm->key, &dm->key_size)) {
            free(dm->path);
            dm->path = NULL;
            c->bad_modules++;
            continue;
        }
        dm->base = (uint64_t)(uintptr_t)m->ImageBase;
        dm->size = m->ImageSize;
        dm->load_order = m->LoadOrderIndex;
        dm->record = DRV_NONE;
        c->module_count++;
    }
    free(buf);
    c->got_modules = true;
}

/* ------------------------------------------------------- driver services */

static wchar_t *drv_registry_image_path(const wchar_t *service)
{
    static const wchar_t prefix[] = L"SYSTEM\\CurrentControlSet\\Services\\";
    wchar_t *key = drv_wcat(prefix, XXSNAP_COUNTOF(prefix) - 1, service, wcslen(service)), *buf = NULL;
    DWORD size = 1024;
    int tries;
    if (!key) return NULL;
    for (tries = 0; tries < 4; ++tries) {
        LSTATUS r;
        DWORD got = size;
        buf = (wchar_t *)malloc(size + sizeof(wchar_t));
        if (!buf) break;
        r = RegGetValueW(HKEY_LOCAL_MACHINE, key, L"ImagePath", RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, NULL, buf, &got);
        if (r == ERROR_SUCCESS) break;
        free(buf);
        buf = NULL;
        if (r != ERROR_MORE_DATA || got <= size || got > 65536) break;
        size = got;
    }
    free(key);
    return buf;
}

static wchar_t *drv_join_multi_sz(const wchar_t *list)
{
    xxsnap_sb out;
    const wchar_t *p = list;
    size_t items = 0;
    wchar_t *w;
    char *u8;
    if (!list || !*list) return NULL;
    xxsnap_sb_init(&out);
    while (*p && items < 4096) {
        size_t n = wcslen(p);
        if (items++) xxsnap_sb_puts(&out, ", ");
        xxsnap_win_wtf8(&out, p, n);
        p += n + 1;
    }
    u8 = xxsnap_sb_take(&out);
    if (!u8) return NULL;
    w = xxsnap_win_wide(u8);
    free(u8);
    return w;
}

/* Reads the configuration; on failure records the error and falls back to
 * the registry ImagePath. Returns the raw image path (caller frees). */
static wchar_t *drv_query_config(SC_HANDLE scm, drv_service *s)
{
    SC_HANDLE h = OpenServiceW(scm, s->name, SERVICE_QUERY_CONFIG);
    QUERY_SERVICE_CONFIGW *q = NULL;
    DWORD size = 4096, need = 0, e = 0;
    wchar_t *raw = NULL;
    int tries;
    char err[256];
    if (h) {
        for (tries = 0; tries < 4; ++tries) {
            q = (QUERY_SERVICE_CONFIGW *)malloc(size);
            if (!q) {
                e = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
            if (QueryServiceConfigW(h, q, size, &need)) {
                e = 0;
                break;
            }
            e = GetLastError();
            free(q);
            q = NULL;
            if (e != ERROR_INSUFFICIENT_BUFFER || need <= size || need > 1024u * 1024u) break;
            size = need;
        }
        CloseServiceHandle(h);
    } else {
        e = GetLastError();
    }
    if (q) {
        s->have_config = true;
        s->type = q->dwServiceType;
        s->start = q->dwStartType;
        s->error_control = q->dwErrorControl;
        s->tag = q->dwTagId;
        if (q->lpLoadOrderGroup && *q->lpLoadOrderGroup) s->group = drv_wdup(q->lpLoadOrderGroup);
        s->depends = drv_join_multi_sz(q->lpDependencies);
        if (q->lpBinaryPathName && *q->lpBinaryPathName) raw = drv_wdup(q->lpBinaryPathName);
        free(q);
        return raw;
    }
    xxsnap_win_error_text(err, sizeof(err), e);
    s->config_denied = e == ERROR_ACCESS_DENIED;
    {
        xxsnap_sb t;
        xxsnap_sb_init(&t);
        xxsnap_sb_printf(&t, "QueryServiceConfigW: %s", err);
        s->config_error = xxsnap_sb_take(&t);
    }
    return drv_registry_image_path(s->name);
}

static void drv_service_free(drv_service *s)
{
    free(s->name);
    free(s->display);
    free(s->path);
    free(s->group);
    free(s->depends);
    free(s->key);
    free(s->config_error);
    memset(s, 0, sizeof(*s));
}

/* Length of a NUL-terminated string that must start and end inside the
 * buffer [base, base + size) (as services_win32.c checks SCM output). */
static bool drv_wstr_in(const void *base, size_t size, const wchar_t *s, size_t *len)
{
    uintptr_t b = (uintptr_t)base, p = (uintptr_t)s;
    size_t max, n = 0;
    *len = 0;
    if (!s || p < b || p >= b + size || (p - b) % sizeof(wchar_t)) return false;
    max = (size_t)(b + size - p) / sizeof(wchar_t);
    while (n < max && s[n]) ++n;
    if (n == max) return false;
    *len = n;
    return true;
}

static bool drv_add_service(drv_ctx *c, SC_HANDLE scm, const ENUM_SERVICE_STATUS_PROCESSW *e, const uint8_t *base, size_t size)
{
    drv_service *s;
    wchar_t *raw;
    size_t name_len = 0, display_len = 0;
    bool has_display;
    if (!drv_wstr_in(base, size, e->lpServiceName, &name_len) || !name_len) return true;
    has_display = drv_wstr_in(base, size, e->lpDisplayName, &display_len) && display_len;
    if (c->service_count == c->service_capacity) {
        size_t n = c->service_capacity ? c->service_capacity * 2 : 512;
        drv_service *p = (drv_service *)realloc(c->services, n * sizeof(drv_service));
        if (!p) return false;
        c->services = p;
        c->service_capacity = n;
    }
    s = &c->services[c->service_count];
    memset(s, 0, sizeof(*s));
    s->record = DRV_NONE;
    s->name = drv_wdup_bytes(e->lpServiceName, name_len);
    s->display = has_display ? drv_wdup_bytes(e->lpDisplayName, display_len) : NULL;
    s->type = e->ServiceStatusProcess.dwServiceType;
    s->state = e->ServiceStatusProcess.dwCurrentState;
    if (!s->name || (has_display && !s->display)) {
        drv_service_free(s);
        return false;
    }
    raw = drv_query_config(scm, s);
    if (raw) {
        s->path = drv_normalize(c, raw, wcslen(raw));
        free(raw);
    }
    if (!s->path) {
        /* Empty (or blank) ImagePath: the kernel loads \SystemRoot\System32\drivers\<name>.sys. */
        static const wchar_t def[] = L"\\SystemRoot\\System32\\drivers\\";
        wchar_t *a = drv_wcat(def, XXSNAP_COUNTOF(def) - 1, s->name, wcslen(s->name));
        raw = a ? drv_wcat(a, wcslen(a), L".sys", 4) : NULL;
        free(a);
        if (raw) s->path = drv_normalize(c, raw, wcslen(raw));
        free(raw);
    }
    if (!s->path || !drv_make_key(s->path, &s->key, &s->key_size)) {
        drv_service_free(s);
        return false;
    }
    s->rank = drv_rank(s->name, s->path);
    if (s->config_error) {
        if (!c->config_failures++) {
            char *n = xxsnap_win_wtf8_dup(s->name, wcslen(s->name));
            xxsnap_sb_printf(&c->config_first, "%s: %s", n ? n : "?", s->config_error);
            free(n);
        }
    }
    c->service_count++;
    return true;
}

static void drv_collect_services(drv_ctx *c)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    DWORD size = 64u * 1024u, needed = 0, returned = 0, resume = 0, i;
    uint8_t *buf;
    int rounds;
    char err[256];
    if (!scm) {
        xxsnap_win_error_text(err, sizeof(err), GetLastError());
        xxsnap_cap_warning(c->cap, "driver services: OpenSCManagerW: %s", err);
        return;
    }
    xxsnap_cap_status(c->cap, "driver services");
    buf = (uint8_t *)malloc(size);
    for (rounds = 0; buf && rounds < 4096; ++rounds) {
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_DRIVER, SERVICE_STATE_ALL, buf, size, &needed, &returned, &resume, NULL);
        DWORD e = ok ? 0 : GetLastError();
        const ENUM_SERVICE_STATUS_PROCESSW *list = (const ENUM_SERVICE_STATUS_PROCESSW *)buf;
        if (!ok && e != ERROR_MORE_DATA) {
            xxsnap_win_error_text(err, sizeof(err), e);
            xxsnap_cap_warning(c->cap, "driver services: EnumServicesStatusExW: %s", err);
            break;
        }
        if (returned > size / sizeof(ENUM_SERVICE_STATUS_PROCESSW)) returned = size / (DWORD)sizeof(ENUM_SERVICE_STATUS_PROCESSW);
        for (i = 0; i < returned; ++i) {
            if (xxsnap_cap_stopped(c->cap)) break;
            if (!drv_add_service(c, scm, &list[i], buf, size)) {
                c->out_of_memory = true;
                break;
            }
        }
        if (c->out_of_memory || xxsnap_cap_stopped(c->cap)) break;
        if (ok) {
            c->got_services = true;
            break;
        }
        if (returned == 0) {
            if (needed <= size || needed > 16u * 1024u * 1024u) {
                xxsnap_cap_warning(c->cap, "driver services: EnumServicesStatusExW wants %lu bytes", (unsigned long)needed);
                break;
            }
            free(buf);
            size = needed;
            buf = (uint8_t *)malloc(size);
        }
    }
    if (!buf) c->out_of_memory = true;
    free(buf);
    CloseServiceHandle(scm);
}

/* ------------------------------------------------------------ minifilters */

static bool drv_add_filter(drv_ctx *c, const uint8_t *entry, size_t avail)
{
    const drv_flt_info *e = (const drv_flt_info *)entry;
    size_t base = offsetof(drv_flt_info, Type);
    USHORT nl, no, al, ao;
    drv_filter *f;
    bool legacy;
    if (avail < base + sizeof(e->Type.LegacyFilter)) return true;
    if (e->Flags & DRV_FLT_IS_MINIFILTER) {
        if (avail < base + sizeof(e->Type.MiniFilter)) return true;
        nl = e->Type.MiniFilter.FilterNameLength;
        no = e->Type.MiniFilter.FilterNameBufferOffset;
        al = e->Type.MiniFilter.FilterAltitudeLength;
        ao = e->Type.MiniFilter.FilterAltitudeBufferOffset;
        legacy = false;
    } else if (e->Flags & DRV_FLT_IS_LEGACY) {
        nl = e->Type.LegacyFilter.FilterNameLength;
        no = e->Type.LegacyFilter.FilterNameBufferOffset;
        al = e->Type.LegacyFilter.FilterAltitudeLength;
        ao = e->Type.LegacyFilter.FilterAltitudeBufferOffset;
        legacy = true;
    } else {
        return true;
    }
    if (!nl || (size_t)no + nl > avail || (size_t)ao + al > avail) return true;
    if (c->filter_count == c->filter_capacity) {
        size_t n = c->filter_capacity ? c->filter_capacity * 2 : 32;
        drv_filter *p = (drv_filter *)realloc(c->filters, n * sizeof(drv_filter));
        if (!p) return false;
        c->filters = p;
        c->filter_capacity = n;
    }
    f = &c->filters[c->filter_count];
    memset(f, 0, sizeof(*f));
    f->name = drv_wdup_bytes(entry + no, nl / sizeof(wchar_t));
    f->altitude = al ? drv_wdup_bytes(entry + ao, al / sizeof(wchar_t)) : NULL;
    f->legacy = legacy;
    if (!legacy) {
        f->instances = e->Type.MiniFilter.NumberOfInstances;
        f->frame = e->Type.MiniFilter.FrameID;
    }
    if (!f->name || (al && !f->altitude)) {
        free(f->name);
        free(f->altitude);
        return false;
    }
    c->filter_count++;
    return true;
}

static bool drv_parse_filters(drv_ctx *c, const uint8_t *buf, DWORD size)
{
    size_t off = 0;
    int guard;
    for (guard = 0; guard < 4096 && off + offsetof(drv_flt_info, Type) <= size; ++guard) {
        const drv_flt_info *e = (const drv_flt_info *)(buf + off);
        ULONG next = e->NextEntryOffset;
        if (!drv_add_filter(c, buf + off, size - off)) return false;
        if (!next) break;
        /* forward progress inside the buffer, no wrap on 32-bit */
        if (next < offsetof(drv_flt_info, Type) || next > size - off) break;
        off += next;
    }
    return true;
}

static void drv_collect_filters(drv_ctx *c)
{
    HMODULE flt;
    drv_flt_first_fn first;
    drv_flt_next_fn next;
    drv_flt_close_fn close_find;
    HANDLE find = INVALID_HANDLE_VALUE;
    DWORD size = 64u * 1024u, returned = 0;
    uint8_t *buf;
    HRESULT hr;
    int guard;
    bool started = false;
    char err[256];

    /* Tried even when the token does not look elevated: a filtered token can
     * claim elevation and be refused, and the refusal is cheap. */
    flt = drv_load_system_dll(L"fltlib.dll");
    if (!flt) {
        xxsnap_cap_warning(c->cap, "minifilters: fltlib.dll is not available");
        return;
    }
    first = (drv_flt_first_fn)(void *)GetProcAddress(flt, "FilterFindFirst");
    next = (drv_flt_next_fn)(void *)GetProcAddress(flt, "FilterFindNext");
    close_find = (drv_flt_close_fn)(void *)GetProcAddress(flt, "FilterFindClose");
    if (!first || !next || !close_find) {
        xxsnap_cap_warning(c->cap, "minifilters: fltlib.dll lacks FilterFindFirst/FilterFindNext");
        FreeLibrary(flt);
        return;
    }
    xxsnap_cap_status(c->cap, "minifilters");
    buf = (uint8_t *)malloc(size);
    hr = buf ? S_OK : E_OUTOFMEMORY;
    for (guard = 0; buf && guard < 65536; ++guard) {
        returned = 0;
        if (!started) {
            find = INVALID_HANDLE_VALUE;
            hr = first(DRV_FLT_AGGREGATE_STANDARD, buf, size, &returned, &find);
            if (SUCCEEDED(hr)) started = true;
            else if (find != INVALID_HANDLE_VALUE && find != NULL) {
                close_find(find);
                find = INVALID_HANDLE_VALUE;
            }
        } else {
            hr = next(find, DRV_FLT_AGGREGATE_STANDARD, buf, size, &returned);
        }
        if (hr == DRV_HR_INSUFFICIENT_BUFFER && size < DRV_FLT_BUFFER_MAX) {
            uint8_t *p;
            size = returned > size && returned <= DRV_FLT_BUFFER_MAX ? returned : size * 2;
            p = (uint8_t *)realloc(buf, size);
            if (!p) {
                hr = E_OUTOFMEMORY;
                break;
            }
            buf = p;
            continue;
        }
        if (hr == DRV_HR_NO_MORE_ITEMS) {
            c->got_filters = true;
            hr = S_OK;
            break;
        }
        if (FAILED(hr)) break;
        if (!drv_parse_filters(c, buf, returned < size ? returned : size)) {
            hr = E_OUTOFMEMORY;
            break;
        }
        if (xxsnap_cap_stopped(c->cap)) break;
    }
    if (hr == E_ACCESSDENIED && !started) {
        xxsnap_cap_warning(c->cap, "minifilters: not listed (access denied: the filter manager needs an elevated administrator)");
    } else if (FAILED(hr)) {
        if (hr == E_OUTOFMEMORY) c->out_of_memory = true;
        drv_hresult_text(err, sizeof(err), hr);
        xxsnap_cap_warning(c->cap, "minifilters: %s: %s", started ? "FilterFindNext" : "FilterFindFirst", err);
    }
    if (started && find != INVALID_HANDLE_VALUE) close_find(find);
    free(buf);
    FreeLibrary(flt);
}

/* ------------------------------------------------------------------ merge */

static int drv_service_order(const void *a, const void *b)
{
    const drv_service *x = *(const drv_service *const *)a, *y = *(const drv_service *const *)b;
    int r = drv_key_cmp(x->key, x->key_size, y->key, y->key_size);
    if (r) return r;
    if (x->rank != y->rank) return x->rank - y->rank;
    r = _wcsicmp(x->name, y->name);
    return r ? r : wcscmp(x->name, y->name);
}

static size_t drv_new_record(drv_ctx *c)
{
    drv_record *r;
    if (c->record_count == c->record_capacity) {
        size_t n = c->record_capacity ? c->record_capacity * 2 : 512;
        drv_record *p = (drv_record *)realloc(c->records, n * sizeof(drv_record));
        if (!p) return DRV_NONE;
        c->records = p;
        c->record_capacity = n;
    }
    r = &c->records[c->record_count];
    memset(r, 0, sizeof(*r));
    r->module = r->service = r->filter = DRV_NONE;
    return c->record_count++;
}

static size_t drv_find_record(const drv_ctx *c, const uint8_t *key, size_t size)
{
    size_t i;
    for (i = 0; i < c->record_count; ++i)
        if (!drv_key_cmp(c->records[i].key, c->records[i].key_size, key, size)) return i;
    return DRV_NONE;
}

static void drv_note_duplicate(drv_ctx *c, const wchar_t *path)
{
    c->dup_modules++;
    drv_list_add_w(&c->dup_names, path, NULL);
}

static bool drv_merge(drv_ctx *c)
{
    size_t i, j, k, ri;
    /* services, grouped by image */
    if (c->service_count) {
        c->order = (drv_service **)malloc(c->service_count * sizeof(drv_service *));
        if (!c->order) return false;
        for (i = 0; i < c->service_count; ++i) c->order[i] = &c->services[i];
        qsort(c->order, c->service_count, sizeof(drv_service *), drv_service_order);
        for (i = 0; i < c->service_count; i = j) {
            drv_record *r;
            for (j = i + 1; j < c->service_count && !drv_key_cmp(c->order[i]->key, c->order[i]->key_size, c->order[j]->key, c->order[j]->key_size); ++j) {
            }
            ri = drv_new_record(c);
            if (ri == DRV_NONE) return false;
            r = &c->records[ri];
            r->key = c->order[i]->key;
            r->key_size = c->order[i]->key_size;
            r->path = c->order[i]->path;
            r->service = (size_t)(c->order[i] - c->services);
            r->group_start = i;
            r->group_count = j - i;
            for (k = i; k < j; ++k) {
                c->order[k]->record = ri;
                if (k > i) {
                    c->shared_services++;
                    drv_list_add_w(&c->shared_names, c->order[k]->name, drv_file_part(c->order[k]->path));
                }
            }
        }
    }
    /* modules by image path */
    for (i = 0; i < c->module_count; ++i) {
        drv_module *m = &c->modules[i];
        ri = drv_find_record(c, m->key, m->key_size);
        if (ri == DRV_NONE) continue;
        if (c->records[ri].module == DRV_NONE) {
            c->records[ri].module = i;
            m->record = ri;
        } else {
            m->duplicate = true;
            drv_note_duplicate(c, m->path);
        }
    }
    /* modules by file name == service name + ".sys" */
    for (i = 0; i < c->module_count; ++i) {
        drv_module *m = &c->modules[i];
        const wchar_t *file;
        if (m->record != DRV_NONE || m->duplicate) continue;
        file = drv_file_part(m->path);
        for (ri = 0; ri < c->record_count; ++ri) {
            drv_record *r = &c->records[ri];
            if (r->module != DRV_NONE || r->service == DRV_NONE) continue;
            if (drv_is_service_file(file, c->services[r->service].name)) {
                r->module = i;
                m->record = ri;
                break;
            }
        }
    }
    /* modules without a service */
    for (i = 0; i < c->module_count; ++i) {
        drv_module *m = &c->modules[i];
        if (m->record != DRV_NONE || m->duplicate) continue;
        if (drv_find_record(c, m->key, m->key_size) != DRV_NONE) {
            m->duplicate = true;
            drv_note_duplicate(c, m->path);
            continue;
        }
        ri = drv_new_record(c);
        if (ri == DRV_NONE) return false;
        c->records[ri].key = m->key;
        c->records[ri].key_size = m->key_size;
        c->records[ri].path = m->path;
        c->records[ri].module = i;
        m->record = ri;
    }
    /* minifilters by service name */
    for (i = 0; i < c->filter_count; ++i) {
        drv_filter *f = &c->filters[i];
        uint8_t *key = NULL;
        size_t key_size = 0;
        ri = DRV_NONE;
        for (k = 0; k < c->service_count; ++k)
            if (!_wcsicmp(c->services[k].name, f->name)) {
                ri = c->services[k].record;
                break;
            }
        if (ri != DRV_NONE && c->records[ri].filter == DRV_NONE) {
            c->records[ri].filter = i;
            continue;
        }
        if (!drv_make_key(f->name, &key, &key_size)) return false;
        if (drv_find_record(c, key, key_size) != DRV_NONE) {
            drv_note_duplicate(c, f->name);
            free(key);
            continue;
        }
        ri = drv_new_record(c);
        if (ri == DRV_NONE) {
            free(key);
            return false;
        }
        c->records[ri].key = c->records[ri].owned_key = key;
        c->records[ri].key_size = key_size;
        c->records[ri].filter = i;
    }
    return true;
}

/* ------------------------------------------------------------ file data */

static char *drv_file_version(drv_ctx *c, const wchar_t *path)
{
    DWORD handle = 0, size;
    void *data;
    VS_FIXEDFILEINFO *ffi = NULL;
    UINT len = 0;
    char text[64];
    if (!c->ver_size || !c->ver_info || !c->ver_query) return NULL;
    size = c->ver_size(path, &handle);
    if (!size || size > 16u * 1024u * 1024u) return NULL;
    data = malloc(size);
    if (!data) return NULL;
    if (!c->ver_info(path, 0, size, data) || !c->ver_query(data, L"\\", (LPVOID *)&ffi, &len) || !ffi || len < sizeof(VS_FIXEDFILEINFO) ||
        ffi->dwSignature != 0xFEEF04BDu) {
        free(data);
        return NULL;
    }
    snprintf(text, sizeof(text), "%u.%u.%u.%u", (unsigned)HIWORD(ffi->dwFileVersionMS), (unsigned)LOWORD(ffi->dwFileVersionMS), (unsigned)HIWORD(ffi->dwFileVersionLS),
             (unsigned)LOWORD(ffi->dwFileVersionLS));
    free(data);
    return xxsnap_strdup(text);
}

/* SHA-256 of the file. Returns false with *error set, or with *too_big. */
static bool drv_hash_file(drv_ctx *c, const wchar_t *path, uint8_t digest[32], DWORD *error, bool *too_big)
{
    HANDLE h;
    LARGE_INTEGER size;
    xx_sha256_context sha;
    uint64_t total = 0;
    *error = 0;
    *too_big = false;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        *error = GetLastError();
        return false;
    }
    if (!GetFileSizeEx(h, &size)) {
        *error = GetLastError();
        CloseHandle(h);
        return false;
    }
    if (size.QuadPart < 0 || (uint64_t)size.QuadPart > c->hash_limit) {
        *too_big = true;
        CloseHandle(h);
        return false;
    }
    xx_sha256_init(&sha);
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(h, c->io, DRV_IO_CHUNK, &got, NULL)) {
            *error = GetLastError();
            CloseHandle(h);
            return false;
        }
        if (!got) break;
        xx_sha256_update(&sha, c->io, got);
        total += got;
        if (total > c->hash_limit) {
            *too_big = true;
            CloseHandle(h);
            return false;
        }
        if (xxsnap_cap_stopped(c->cap)) {
            *error = ERROR_CANCELLED;
            CloseHandle(h);
            return false;
        }
    }
    CloseHandle(h);
    return xx_sha256_final(&sha, digest, 32);
}

static const char *drv_start_text(DWORD start)
{
    switch (start) {
        case SERVICE_BOOT_START: return "boot";
        case SERVICE_SYSTEM_START: return "system";
        case SERVICE_AUTO_START: return "auto";
        case SERVICE_DEMAND_START: return "demand";
        case SERVICE_DISABLED: return "disabled";
        default: return NULL;
    }
}

static const char *drv_state_text(DWORD state)
{
    switch (state) {
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "start pending";
        case SERVICE_STOP_PENDING: return "stop pending";
        case SERVICE_RUNNING: return "running";
        case SERVICE_CONTINUE_PENDING: return "continue pending";
        case SERVICE_PAUSE_PENDING: return "pause pending";
        case SERVICE_PAUSED: return "paused";
        default: return NULL;
    }
}

static const char *drv_type_text(DWORD type)
{
    if (type & SERVICE_FILE_SYSTEM_DRIVER) return "file system";
    if (type & SERVICE_KERNEL_DRIVER) return "kernel";
    if (type & SERVICE_RECOGNIZER_DRIVER) return "recognizer";
    if (type & SERVICE_ADAPTER) return "adapter";
    return NULL;
}

static const char *drv_error_control_text(DWORD e)
{
    switch (e) {
        case SERVICE_ERROR_IGNORE: return "ignore";
        case SERVICE_ERROR_NORMAL: return "normal";
        case SERVICE_ERROR_SEVERE: return "severe";
        case SERVICE_ERROR_CRITICAL: return "critical";
        default: return NULL;
    }
}

static void drv_extra_item(xxsnap_sb *x, const char *name, const char *value)
{
    if (x->size) xxsnap_sb_puts(x, "; ");
    xxsnap_sb_puts(x, name);
    if (value) {
        xxsnap_sb_putc(x, '=');
        xxsnap_sb_puts(x, value);
    }
}

static void drv_extra_item_w(xxsnap_sb *x, const char *name, const wchar_t *value)
{
    if (x->size) xxsnap_sb_puts(x, "; ");
    xxsnap_sb_printf(x, "%s=", name);
    xxsnap_win_wtf8(x, value, wcslen(value));
}

static void drv_build_extra(const drv_ctx *c, const drv_record *r, bool missing, xxsnap_sb *x)
{
    const drv_service *s = r->service != DRV_NONE ? &c->services[r->service] : NULL;
    const drv_filter *f = r->filter != DRV_NONE ? &c->filters[r->filter] : NULL;
    const drv_module *m = r->module != DRV_NONE ? &c->modules[r->module] : NULL;
    char num[32];
    size_t k;
    if (s) {
        const char *t = drv_type_text(s->type);
        if (t) drv_extra_item(x, "type", t);
        else {
            snprintf(num, sizeof(num), "0x%lX", (unsigned long)s->type);
            drv_extra_item(x, "type", num);
        }
        if (s->group) drv_extra_item_w(x, "group", s->group);
        if (s->tag) {
            snprintf(num, sizeof(num), "%lu", (unsigned long)s->tag);
            drv_extra_item(x, "tag", num);
        }
        if (s->have_config) {
            t = drv_error_control_text(s->error_control);
            if (t) drv_extra_item(x, "error_control", t);
            else {
                snprintf(num, sizeof(num), "%lu", (unsigned long)s->error_control);
                drv_extra_item(x, "error_control", num);
            }
        }
        if (s->display) drv_extra_item_w(x, "display", s->display);
    }
    if (f) {
        if (f->legacy) drv_extra_item(x, "legacy_filter", NULL);
        else {
            snprintf(num, sizeof(num), "%lu", (unsigned long)f->frame);
            drv_extra_item(x, "filter_frame", num);
        }
        if (s && _wcsicmp(f->name, s->name)) drv_extra_item_w(x, "filter_name", f->name);
    }
    if (m && r->path && drv_key_cmp(m->key, m->key_size, r->key, r->key_size)) drv_extra_item_w(x, "loaded_from", m->path);
    if (r->group_count > 1) {
        drv_extra_item(x, "also", "");
        for (k = 1; k < r->group_count; ++k) {
            const drv_service *o = c->order[r->group_start + k];
            const char *st = drv_start_text(o->start), *state = drv_state_text(o->state);
            if (k > 1) xxsnap_sb_puts(x, ", ");
            xxsnap_win_wtf8(x, o->name, wcslen(o->name));
            xxsnap_sb_printf(x, " (%s, %s)", o->have_config && st ? st : "?", state ? state : "?");
        }
    }
    if (missing) drv_extra_item(x, "file", "missing");
}

static xxsnap_status drv_emit_record(drv_ctx *c, const drv_record *r)
{
    xxsnap_value v[XXSNAP_DRV_FIELD_COUNT];
    const drv_module *m = r->module != DRV_NONE ? &c->modules[r->module] : NULL;
    const drv_service *s = r->service != DRV_NONE ? &c->services[r->service] : NULL;
    const drv_filter *f = r->filter != DRV_NONE ? &c->filters[r->filter] : NULL;
    const wchar_t *wname = r->path ? drv_file_part(r->path) : NULL;
    char *name = NULL, *path = NULL, *service = NULL, *altitude = NULL, *version = NULL, *depends = NULL;
    xxsnap_sb label, display, extra;
    uint8_t digest[32];
    bool have_digest = false, missing = false;
    int state = XXSNAP_STATE_OK;
    const char *error = NULL;
    xxsnap_status status = XXSNAP_OK;
    size_t i;

    xxsnap_sb_init(&label);
    xxsnap_sb_init(&display);
    xxsnap_sb_init(&extra);
    if (!wname || !*wname) wname = s ? s->name : f ? f->name : L"?";
    name = xxsnap_win_wtf8_dup(wname, wcslen(wname));
    if (!name || !xxsnap_escape_name(&label, name, strlen(name)) || !xxsnap_join_path(&display, "", 0, xxsnap_sb_cstr(&label))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&display))) goto done;
    xxsnap_cap_status(c->cap, xxsnap_sb_cstr(&display));

    for (i = 0; i < XXSNAP_DRV_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    if (r->path) {
        wchar_t *access = drv_access_path(c, r->path);
        const wchar_t *fp = access ? access : r->path;
        DWORD attr = GetFileAttributesW(fp);
        path = xxsnap_win_wtf8_dup(r->path, wcslen(r->path));
        xxsnap_v_str(&v[XXSNAP_DRV_PATH], path);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD e = GetLastError();
            missing = e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND;
        } else if (!(attr & (DRV_PLACEHOLDER_ATTRIBUTES | FILE_ATTRIBUTE_DIRECTORY))) {
            version = drv_file_version(c, fp);
            if (c->hash) {
                DWORD e = 0;
                bool too_big = false;
                have_digest = drv_hash_file(c, fp, digest, &e, &too_big);
                if (!have_digest && too_big) c->hash_too_big++;
                else if (!have_digest && e != ERROR_CANCELLED) {
                    char err[256];
                    xxsnap_win_error_text(err, sizeof(err), e);
                    if (!c->hash_failures++) xxsnap_sb_printf(&c->hash_first, "%s: %s", path ? path : "?", err);
                }
            }
        }
        free(access);
    }
    /* "not loaded" only when the module list was read */
    if (m || c->modules) xxsnap_v_int(&v[XXSNAP_DRV_LOADED], m ? 1 : 0);
    if (m) {
        xxsnap_v_int(&v[XXSNAP_DRV_SIZE], (int64_t)m->size);
        xxsnap_v_int(&v[XXSNAP_DRV_LOAD_ORDER], (int64_t)m->load_order);
        if (m->base) xxsnap_v_int(&v[XXSNAP_DRV_BASE], (int64_t)m->base);
    }
    if (s) {
        service = xxsnap_win_wtf8_dup(s->name, wcslen(s->name));
        xxsnap_v_str(&v[XXSNAP_DRV_SERVICE], service);
        if (s->have_config) xxsnap_v_str(&v[XXSNAP_DRV_START_TYPE], drv_start_text(s->start));
        xxsnap_v_str(&v[XXSNAP_DRV_STATE], drv_state_text(s->state));
        if (s->depends) {
            depends = xxsnap_win_wtf8_dup(s->depends, wcslen(s->depends));
            xxsnap_v_str(&v[XXSNAP_DRV_DEPENDS], depends);
        }
        if (s->config_error) {
            state = s->config_denied ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
            error = s->config_error;
        }
    }
    if (f) {
        if (f->altitude) {
            altitude = xxsnap_win_wtf8_dup(f->altitude, wcslen(f->altitude));
            xxsnap_v_str(&v[XXSNAP_DRV_ALTITUDE], altitude);
        }
        if (!f->legacy) xxsnap_v_int(&v[XXSNAP_DRV_INSTANCES], (int64_t)f->instances);
    }
    xxsnap_v_str(&v[XXSNAP_DRV_VERSION], version);
    if (have_digest) xxsnap_v_blob(&v[XXSNAP_DRV_SHA256], digest, sizeof(digest));
    drv_build_extra(c, r, missing, &extra);
    if (extra.failed) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (extra.size) xxsnap_v_text(&v[XXSNAP_DRV_EXTRA], extra.data, extra.size);
    if (!xxsnap_cap_emit(c->cap, 0, r->key, r->key_size, name, strlen(name), XXSNAP_KIND_DRIVER, state, error, v)) status = XXSNAP_DATABASE_ERROR;

done:
    free(name);
    free(path);
    free(service);
    free(altitude);
    free(version);
    free(depends);
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&display);
    xxsnap_sb_free(&extra);
    return status;
}

/* ------------------------------------------------------------- top level */

static void drv_free(drv_ctx *c)
{
    size_t i;
    for (i = 0; i < c->module_count; ++i) {
        free(c->modules[i].path);
        free(c->modules[i].key);
    }
    free(c->modules);
    for (i = 0; i < c->service_count; ++i) drv_service_free(&c->services[i]);
    free(c->services);
    for (i = 0; i < c->filter_count; ++i) {
        free(c->filters[i].name);
        free(c->filters[i].altitude);
    }
    free(c->filters);
    for (i = 0; i < c->record_count; ++i) free(c->records[i].owned_key);
    free(c->records);
    free(c->order);
    for (i = 0; i < 26; ++i) free(c->dev_targets[i]);
    if (c->version_dll) FreeLibrary(c->version_dll);
    free(c->io);
    xxsnap_sb_free(&c->dup_names);
    xxsnap_sb_free(&c->shared_names);
    xxsnap_sb_free(&c->config_first);
    xxsnap_sb_free(&c->hash_first);
}

bool xxsnap_drivers_available(void)
{
    return xxsnap_win_ntdll("NtQuerySystemInformation") != NULL;
}

xxsnap_status xxsnap_drivers_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    drv_ctx c;
    xxsnap_status status = XXSNAP_OK;
    xxsnap_sb roots;
    BOOL wow = FALSE;
    UINT wn;
    size_t i;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.dup_names);
    xxsnap_sb_init(&c.shared_names);
    xxsnap_sb_init(&c.config_first);
    xxsnap_sb_init(&c.hash_first);
    xxsnap_sb_init(&roots);
    wn = GetWindowsDirectoryW(c.windir, MAX_PATH);
    c.windir_length = (wn && wn < MAX_PATH) ? wn : 0;
    c.wow64 = IsWow64Process(GetCurrentProcess(), &wow) && wow;
    c.hash = o && o->hash != XXSNAP_HASH_NONE;
    c.hash_limit = DRV_HASH_LIMIT;
    if (o && o->hash == XXSNAP_HASH_MAX_SIZE && o->hash_max_size < c.hash_limit) c.hash_limit = o->hash_max_size;
    if (c.hash && !(c.io = (uint8_t *)malloc(DRV_IO_CHUNK))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    c.version_dll = drv_load_system_dll(L"version.dll");
    if (c.version_dll) {
        c.ver_size = (drv_ver_size_fn)(void *)GetProcAddress(c.version_dll, "GetFileVersionInfoSizeW");
        c.ver_info = (drv_ver_info_fn)(void *)GetProcAddress(c.version_dll, "GetFileVersionInfoW");
        c.ver_query = (drv_ver_query_fn)(void *)GetProcAddress(c.version_dll, "VerQueryValueW");
    }
    if (!c.ver_size || !c.ver_info || !c.ver_query) xxsnap_cap_warning(cap, "version.dll is not available: no file versions");

    drv_collect_modules(&c);
    if (!c.out_of_memory && !xxsnap_cap_stopped(cap)) drv_collect_services(&c);
    if (!c.out_of_memory && !xxsnap_cap_stopped(cap)) drv_collect_filters(&c);
    if (xxsnap_cap_stopped(cap)) {
        status = XXSNAP_CANCELLED;
        goto done;
    }
    if (c.out_of_memory || !drv_merge(&c)) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }

    for (i = 0; i < c.record_count && status == XXSNAP_OK; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = drv_emit_record(&c, &c.records[i]);
    }
    if (status == XXSNAP_OK && xxsnap_cap_stopped(cap)) status = XXSNAP_CANCELLED;

    if (c.bad_modules) xxsnap_cap_warning(cap, "kernel modules: %zu entries with an unusable path skipped", c.bad_modules);
    if (c.dup_modules) xxsnap_cap_warning(cap, "duplicate driver paths, one record kept: %zu (%s)", c.dup_modules, xxsnap_sb_cstr(&c.dup_names));
    if (c.shared_services)
        xxsnap_cap_warning(cap, "driver services sharing an image with another service, listed in its \"also\": %zu (%s)", c.shared_services,
                           xxsnap_sb_cstr(&c.shared_names));
    if (c.config_failures) xxsnap_cap_warning(cap, "driver services: configuration unreadable for %zu (first: %s)", c.config_failures, xxsnap_sb_cstr(&c.config_first));
    if (c.hash_failures) xxsnap_cap_warning(cap, "sha256: %zu driver files unreadable (first: %s)", c.hash_failures, xxsnap_sb_cstr(&c.hash_first));
    if (c.hash_too_big) xxsnap_cap_warning(cap, "sha256: %zu driver files over the %llu byte limit not hashed", c.hash_too_big, (unsigned long long)c.hash_limit);
    if (c.got_modules) xxsnap_sb_puts(&roots, "kernel modules");
    if (c.got_services) {
        if (roots.size) xxsnap_sb_putc(&roots, '\n');
        xxsnap_sb_puts(&roots, "driver services");
    }
    if (c.got_filters) {
        if (roots.size) xxsnap_sb_putc(&roots, '\n');
        xxsnap_sb_puts(&roots, "minifilters");
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&roots));

done:
    drv_free(&c);
    xxsnap_sb_free(&roots);
    return status;
}

#endif
