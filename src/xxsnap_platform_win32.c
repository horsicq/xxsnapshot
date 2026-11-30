/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Windows platform layer: WTF-8 conversion, sort keys, host information,
 * privileges and file helpers. */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------- conversion */

/* Strict WTF-8: shortest forms only, continuation bytes checked, at most
 * U+10FFFF; surrogate code points are allowed (they come from WTF-8 names).
 * Anything else fails, so a malformed path can never alias another path. */
wchar_t *xxsnap_win_wide(const char *utf8)
{
    const uint8_t *s = (const uint8_t *)utf8;
    size_t n, i = 0, o = 0;
    wchar_t *w;
    if (!utf8) return NULL;
    n = strlen(utf8);
    w = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    if (!w) return NULL;
    while (i < n) {
        uint32_t c = s[i];
        size_t len = 1, k;
        if (c >= 0x80) {
            if ((c & 0xE0) == 0xC0) {
                len = 2;
                c &= 0x1F;
            } else if ((c & 0xF0) == 0xE0) {
                len = 3;
                c &= 0x0F;
            } else if ((c & 0xF8) == 0xF0) {
                len = 4;
                c &= 0x07;
            } else {
                free(w);
                return NULL;
            }
            if (i + len > n) {
                free(w);
                return NULL;
            }
            for (k = 1; k < len; ++k) {
                if ((s[i + k] & 0xC0) != 0x80) {
                    free(w);
                    return NULL;
                }
                c = (c << 6) | (s[i + k] & 0x3Fu);
            }
            if ((len == 2 && c < 0x80) || (len == 3 && c < 0x800) || (len == 4 && (c < 0x10000 || c > 0x10FFFF))) {
                free(w);
                return NULL;
            }
        }
        if (c == 0) {
            free(w);
            return NULL;
        }
        if (c >= 0x10000 && c <= 0x10FFFF) {
            c -= 0x10000;
            w[o++] = (wchar_t)(0xD800 + (c >> 10));
            w[o++] = (wchar_t)(0xDC00 + (c & 0x3FF));
        } else w[o++] = (wchar_t)c;
        i += len;
    }
    w[o] = 0;
    return w;
}

bool xxsnap_win_wtf8(xxsnap_sb *out, const wchar_t *w, size_t length)
{
    size_t i;
    if (!xxsnap_sb_reserve(out, length * 3)) return false;
    for (i = 0; i < length; ++i) {
        uint32_t c = (uint16_t)w[i];
        if (c >= 0xD800 && c <= 0xDBFF && i + 1 < length && (uint16_t)w[i + 1] >= 0xDC00 && (uint16_t)w[i + 1] <= 0xDFFF) {
            c = 0x10000 + ((c - 0xD800) << 10) + ((uint16_t)w[i + 1] - 0xDC00);
            ++i;
        }
        if (!xxsnap_sb_reserve(out, 4)) return false;
        if (c < 0x80) out->data[out->size++] = (char)c;
        else if (c < 0x800) {
            out->data[out->size++] = (char)(0xC0 | (c >> 6));
            out->data[out->size++] = (char)(0x80 | (c & 0x3F));
        } else if (c < 0x10000) {
            out->data[out->size++] = (char)(0xE0 | (c >> 12));
            out->data[out->size++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out->data[out->size++] = (char)(0x80 | (c & 0x3F));
        } else {
            out->data[out->size++] = (char)(0xF0 | (c >> 18));
            out->data[out->size++] = (char)(0x80 | ((c >> 12) & 0x3F));
            out->data[out->size++] = (char)(0x80 | ((c >> 6) & 0x3F));
            out->data[out->size++] = (char)(0x80 | (c & 0x3F));
        }
    }
    out->data[out->size] = 0;
    return true;
}

char *xxsnap_win_wtf8_dup(const wchar_t *wide, size_t length)
{
    xxsnap_sb sb;
    xxsnap_sb_init(&sb);
    if (!wide) return NULL;
    if (!xxsnap_win_wtf8(&sb, wide, length)) {
        xxsnap_sb_free(&sb);
        return NULL;
    }
    return xxsnap_sb_take(&sb);
}

void *xxsnap_win_ntdll(const char *name)
{
    static HMODULE ntdll;
    if (!ntdll) ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll ? (void *)GetProcAddress(ntdll, name) : NULL;
}

typedef WCHAR(NTAPI *rtl_upcase_fn)(WCHAR);
static rtl_upcase_fn g_upcase;

/* Resolves the lazily cached ntdll pointers on the calling thread, so worker
 * threads that providers start only ever read them. */
void xxsnap_platform_init(void)
{
    if (!g_upcase) g_upcase = (rtl_upcase_fn)xxsnap_win_ntdll("RtlUpcaseUnicodeChar");
    (void)xxsnap_win_ntdll("RtlNtStatusToDosError");
}

bool xxsnap_win_key(xxsnap_sb *out, const wchar_t *wide, size_t length)
{
    rtl_upcase_fn upcase = g_upcase;
    wchar_t stack[512], *buf = stack;
    size_t i;
    bool ok;
    if (!upcase) upcase = g_upcase = (rtl_upcase_fn)xxsnap_win_ntdll("RtlUpcaseUnicodeChar");
    if (length > XXSNAP_COUNTOF(stack)) {
        buf = (wchar_t *)malloc(length * sizeof(wchar_t));
        if (!buf) return false;
    }
    for (i = 0; i < length; ++i) {
        wchar_t c = wide[i];
        if (upcase) c = upcase(c);
        else if (c >= L'a' && c <= L'z') c = (wchar_t)(c - 32);
        buf[i] = c;
    }
    xxsnap_sb_clear(out);
    ok = xxsnap_win_wtf8(out, buf, length);
    if (buf != stack) free(buf);
    return ok;
}

typedef ULONG(NTAPI *rtl_nt_to_dos_fn)(LONG);

void xxsnap_win_error_text(char *out, size_t capacity, unsigned long code)
{
    wchar_t buf[512];
    DWORD n, win32 = (DWORD)code;
    xxsnap_sb sb;
    if (!out || !capacity) return;
    if ((code & 0xC0000000u) == 0xC0000000u || (code & 0xC0000000u) == 0x80000000u) {
        rtl_nt_to_dos_fn conv = (rtl_nt_to_dos_fn)xxsnap_win_ntdll("RtlNtStatusToDosError");
        if (conv) win32 = conv((LONG)code);
    }
    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, win32, 0, buf, (DWORD)XXSNAP_COUNTOF(buf), NULL);
    while (n && (buf[n - 1] == L'\n' || buf[n - 1] == L'\r' || buf[n - 1] == L' ' || buf[n - 1] == L'.')) --n;
    xxsnap_sb_init(&sb);
    if (n) xxsnap_win_wtf8(&sb, buf, n);
    snprintf(out, capacity, "%s (0x%08lX)", sb.data ? sb.data : "error", code);
    xxsnap_sb_free(&sb);
}

char *xxsnap_win_normalize_image_path(const wchar_t *path, size_t length)
{
    wchar_t root[MAX_PATH];
    xxsnap_sb sb;
    UINT rn;
    xxsnap_sb_init(&sb);
    if (!path) return NULL;
    rn = GetWindowsDirectoryW(root, MAX_PATH);
    if (rn == 0 || rn >= MAX_PATH) {
        wcscpy(root, L"C:\\Windows");
        rn = (UINT)wcslen(root);
    }
    /* Strip a surrounding pair of quotes from service image paths. */
    if (length >= 2 && path[0] == L'"') {
        size_t end = 1;
        while (end < length && path[end] != L'"') ++end;
        path += 1;
        length = end - 1;
    }
    if (length >= 12 && !_wcsnicmp(path, L"\\SystemRoot\\", 12)) {
        xxsnap_win_wtf8(&sb, root, rn);
        xxsnap_win_wtf8(&sb, path + 11, length - 11);
    } else if (length >= 4 && (!wcsncmp(path, L"\\??\\", 4) || !wcsncmp(path, L"\\\\?\\", 4))) {
        xxsnap_win_wtf8(&sb, path + 4, length - 4);
    } else if (length >= 12 && !_wcsnicmp(path, L"\\DosDevices\\", 12)) {
        xxsnap_win_wtf8(&sb, path + 12, length - 12);
    } else if (length >= 9 && !_wcsnicmp(path, L"System32\\", 9)) {
        xxsnap_win_wtf8(&sb, root, rn);
        xxsnap_sb_putc(&sb, '\\');
        xxsnap_win_wtf8(&sb, path, length);
    } else if (length >= 9 && !_wcsnicmp(path, L"\\Windows\\", 9)) {
        xxsnap_win_wtf8(&sb, root, 2);
        xxsnap_win_wtf8(&sb, path, length);
    } else {
        xxsnap_win_wtf8(&sb, path, length);
    }
    return xxsnap_sb_take(&sb);
}

/* --------------------------------------------------------------- host */

typedef LONG(NTAPI *rtl_get_version_fn)(OSVERSIONINFOW *);

static bool enable_privilege(const wchar_t *name)
{
    HANDLE token;
    TOKEN_PRIVILEGES tp;
    bool ok;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    ok = LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid) && AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), NULL, NULL) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    return ok;
}

static void reg_string(HKEY root, const wchar_t *key, const wchar_t *name, char *out, size_t capacity)
{
    wchar_t buf[256];
    DWORD size = sizeof(buf);
    if (RegGetValueW(root, key, name, RRF_RT_REG_SZ, NULL, buf, &size) == ERROR_SUCCESS) {
        xxsnap_sb sb;
        xxsnap_sb_init(&sb);
        xxsnap_win_wtf8(&sb, buf, wcslen(buf));
        snprintf(out, capacity, "%s", sb.data ? sb.data : "");
        xxsnap_sb_free(&sb);
    }
}

void xxsnap_platform_host_info(xxsnap_host_info *info, bool enable_privileges)
{
    wchar_t buf[256];
    DWORD n = (DWORD)XXSNAP_COUNTOF(buf), ubr = 0, size = sizeof(ubr);
    OSVERSIONINFOW v;
    rtl_get_version_fn get_version = (rtl_get_version_fn)xxsnap_win_ntdll("RtlGetVersion");
    HANDLE token;
    USHORT process_machine = 0, native_machine = 0;
    char display[64] = "";
    typedef BOOL(WINAPI * wow64_2_fn)(HANDLE, USHORT *, USHORT *);
    wow64_2_fn wow64_2 = (wow64_2_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
    xxsnap_sb sb;

    memset(info, 0, sizeof(*info));
    xxsnap_sb_init(&sb);
    if (GetComputerNameExW(ComputerNameDnsHostname, buf, &n)) {
        xxsnap_win_wtf8(&sb, buf, n);
        snprintf(info->host, sizeof(info->host), "%s", sb.data);
    }
    n = (DWORD)XXSNAP_COUNTOF(buf);
    xxsnap_sb_clear(&sb);
    if (GetUserNameW(buf, &n) && n) {
        xxsnap_win_wtf8(&sb, buf, n - 1);
        snprintf(info->user, sizeof(info->user), "%s", sb.data);
    }
    xxsnap_sb_free(&sb);
    snprintf(info->os, sizeof(info->os), "Windows");
    memset(&v, 0, sizeof(v));
    v.dwOSVersionInfoSize = sizeof(v);
    if (get_version && get_version(&v) == 0) snprintf(info->os_version, sizeof(info->os_version), "%lu.%lu.%lu", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber);
    RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", RRF_RT_REG_DWORD, NULL, &ubr, &size);
    reg_string(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion", display, sizeof(display));
    snprintf(info->os_build, sizeof(info->os_build), "%lu.%lu%s%s%s", v.dwBuildNumber, ubr, display[0] ? " (" : "", display, display[0] ? ")" : "");
    if (wow64_2 && wow64_2(GetCurrentProcess(), &process_machine, &native_machine)) {
        snprintf(info->arch, sizeof(info->arch), "%s",
                 native_machine == IMAGE_FILE_MACHINE_AMD64   ? "x64"
                 : native_machine == IMAGE_FILE_MACHINE_ARM64 ? "arm64"
                 : native_machine == IMAGE_FILE_MACHINE_I386  ? "x86"
                                                              : "unknown");
    } else {
#if defined(_M_ARM64)
        snprintf(info->arch, sizeof(info->arch), "arm64");
#elif defined(_M_X64)
        snprintf(info->arch, sizeof(info->arch), "x64");
#else
        snprintf(info->arch, sizeof(info->arch), "x86");
#endif
    }
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION e;
        DWORD got = 0;
        if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &got)) info->elevated = e.TokenIsElevated != 0;
        CloseHandle(token);
    }
    if (enable_privileges) {
        bool backup = enable_privilege(L"SeBackupPrivilege");
        bool debug = enable_privilege(L"SeDebugPrivilege");
        bool security = enable_privilege(L"SeSecurityPrivilege");
        snprintf(info->privileges, sizeof(info->privileges), "%s%s%s", backup ? "SeBackupPrivilege " : "", debug ? "SeDebugPrivilege " : "",
                 security ? "SeSecurityPrivilege" : "");
    }
    info->boot_time = xxsnap_platform_now() - (int64_t)GetTickCount64() * 10000;
    info->boot_time -= info->boot_time % 10000000; /* whole seconds */
}

int64_t xxsnap_platform_now(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    return (int64_t)(((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime);
}

bool xxsnap_platform_rename_replace(const char *from, const char *to)
{
    wchar_t *a = xxsnap_win_wide(from), *b = xxsnap_win_wide(to);
    bool ok = a && b && MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
    free(a);
    free(b);
    return ok;
}

bool xxsnap_platform_remove(const char *path)
{
    wchar_t *w = xxsnap_win_wide(path);
    bool ok = w && DeleteFileW(w);
    free(w);
    return ok;
}

bool xxsnap_platform_exists(const char *path)
{
    wchar_t *w = xxsnap_win_wide(path);
    bool ok = w && GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
    free(w);
    return ok;
}

char *xxsnap_platform_temp_path(const char *suffix)
{
    static volatile LONG counter;
    wchar_t dir[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    xxsnap_sb sb;
    if (!n || n > MAX_PATH) return NULL;
    xxsnap_sb_init(&sb);
    xxsnap_win_wtf8(&sb, dir, n);
    xxsnap_sb_printf(&sb, "xxsnap-%lu-%llu-%ld%s", GetCurrentProcessId(), (unsigned long long)GetTickCount64(), InterlockedIncrement(&counter), suffix ? suffix : "");
    return xxsnap_sb_take(&sb);
}

const char *xxsnap_platform_os_name(void)
{
    return "Windows";
}

unsigned xxsnap_platform_cpu_count(void)
{
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n ? (unsigned)n : 1u;
}

FILE *xxsnap_platform_fopen(const char *path, const char *mode)
{
    wchar_t *w = xxsnap_win_wide(path), *m = xxsnap_win_wide(mode);
    FILE *f = (w && m) ? _wfopen(w, m) : NULL;
    free(w);
    free(m);
    return f;
}

char *xxsnap_spawn_capture(const char *const *argv, size_t max_bytes, unsigned timeout_ms, int *exit_code)
{
    (void)argv;
    (void)max_bytes;
    (void)timeout_ms;
    if (exit_code) *exit_code = -1;
    return NULL;
}

#endif
