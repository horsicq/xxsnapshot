/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Processes provider, Windows.
 *
 * The list comes from NtQuerySystemInformation(SystemProcessInformation):
 * pid, parent pid, image name, create time, session, thread and handle
 * counts, for every process, without opening any of them. Then, best effort
 * through a PROCESS_QUERY_LIMITED_INFORMATION handle: the Win32 image path,
 * the command line (ProcessCommandLineInformation), the token user and
 * integrity level, and the architecture. A process that cannot be opened (or
 * whose details cannot all be read) keeps the list fields and is marked
 * partial. With options->process_modules the loaded modules (Toolhelp) are
 * emitted as MODULE children; if they cannot be listed the process node is
 * DENIED with the reason (a node's state describes its children).
 *
 * Identity: key = big-endian pid, then big-endian create time (16 bytes),
 * which the compare engine relies on (PIDs are reused). */
#include "../xxsnap_internal.h"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------ native definitions */

#define XP_STATUS_INFO_LENGTH_MISMATCH ((LONG)0xC0000004L)
#define XP_STATUS_BUFFER_TOO_SMALL ((LONG)0xC0000023L)
#define XP_STATUS_BUFFER_OVERFLOW ((LONG)0x80000005L)
#define XP_STATUS_NO_MEMORY ((LONG)0xC0000017L)

#define XP_SYSTEM_PROCESS_INFORMATION 5u
#define XP_SYSTEM_PROCESS_ID_INFORMATION 88u
#define XP_PROCESS_COMMAND_LINE_INFORMATION 60u

#define XP_LIST_INITIAL (1u << 20) /* first process-list buffer */
#define XP_LIST_MAX (512u << 20)   /* never more than this */
#define XP_LIST_ATTEMPTS 8
#define XP_CMD_INITIAL 2048u
#define XP_CMD_MAX (1u << 20) /* command lines are at most 32767 characters */
#define XP_TOKEN_MAX (64u * 1024u)
#define XP_PATH_CHARS 32768u
#define XP_MODULE_ATTEMPTS 5
#define XP_MAX_PROCESSES 1000000u

typedef struct xp_ustr {
    USHORT Length; /* bytes */
    USHORT MaximumLength;
    WCHAR *Buffer;
} xp_ustr;

/* The documented prefix of SYSTEM_PROCESS_INFORMATION, up to SessionId. */
typedef struct xp_spi {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    xp_ustr ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
} xp_spi;

#ifdef _WIN64
typedef char xp_check_spi_pid[(offsetof(xp_spi, UniqueProcessId) == 0x50) ? 1 : -1];
typedef char xp_check_spi_session[(offsetof(xp_spi, SessionId) == 0x64) ? 1 : -1];
#else
typedef char xp_check_spi_pid[(offsetof(xp_spi, UniqueProcessId) == 0x44) ? 1 : -1];
typedef char xp_check_spi_session[(offsetof(xp_spi, SessionId) == 0x50) ? 1 : -1];
#endif

/* SYSTEM_PROCESS_ID_INFORMATION: the NT image path of any pid, no handle. */
typedef struct xp_spid {
    HANDLE ProcessId;
    xp_ustr ImageName;
} xp_spid;

typedef LONG(NTAPI *xp_nqsi_fn)(ULONG, PVOID, ULONG, PULONG);
typedef LONG(NTAPI *xp_nqip_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL(WINAPI *xp_wow64_2_fn)(HANDLE, USHORT *, USHORT *);

/* ---------------------------------------------------------------- context */

typedef struct xp_proc {
    uint64_t pid, ppid;
    int64_t start;
    uint32_t session, threads, handles;
    const WCHAR *image;  /* points into the list buffer */
    size_t image_length; /* characters */
} xp_proc;

typedef struct xp_user {
    void *sid;
    DWORD sid_size;
    char *name; /* NULL: could not be resolved at all */
} xp_user;

typedef struct xp_drive {
    WCHAR device[MAX_PATH];
    size_t length;
    WCHAR letter;
} xp_drive;

typedef struct xp_module {
    char *name, *key; /* one allocation: name NUL key NUL */
    size_t name_size, key_size;
} xp_module;

typedef struct xp_ctx {
    xxsnap_cap *cap;
    xp_nqsi_fn nqsi;
    xp_nqip_fn nqip;
    xp_wow64_2_fn wow64_2;
    USHORT native_machine;
    WCHAR *path_buf; /* XP_PATH_CHARS */
    uint8_t *cmd_buf;
    ULONG cmd_size;
    uint8_t *tok_buf;
    DWORD tok_size;
    xp_user *users; /* SID -> "DOMAIN\name" cache */
    size_t user_count, user_capacity;
    xp_drive drives[26]; /* NT device -> drive letter cache */
    size_t drive_count;
    bool drives_loaded;
    xp_module *modules;
    size_t module_count, module_capacity;
    xxsnap_sb image, label, scratch, key;
    bool oom;
    /* statistics for the warning */
    size_t processes, unopened, incomplete, module_denied, module_nodes, vanished;
    DWORD first_open_error, first_module_error;
} xp_ctx;

typedef struct xp_info {
    char *path, *cmdline; /* owned */
    const char *user;     /* owned by the user cache */
    const char *integrity, *arch;
    char arch_text[16];
    bool opened;
    DWORD open_error;
} xp_info;

/* --------------------------------------------------------------- helpers */

static int64_t filetime_of(const FILETIME *ft)
{
    return (int64_t)(((uint64_t)ft->dwHighDateTime << 32) | ft->dwLowDateTime);
}

/* WTF-8 copy of a counted UTF-16 string (NULL only when out of memory). */
static char *wtf8_dup(xp_ctx *c, const WCHAR *w, size_t n)
{
    char *s;
    xxsnap_sb_clear(&c->scratch);
    if (!xxsnap_win_wtf8(&c->scratch, w, n)) {
        c->oom = true;
        return NULL;
    }
    s = xxsnap_strndup(c->scratch.data ? c->scratch.data : "", c->scratch.size);
    if (!s) c->oom = true;
    return s;
}

static const char *machine_name(USHORT machine)
{
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386: return "x86";
        case IMAGE_FILE_MACHINE_AMD64: return "x64";
        case 0xAA64: return "arm64"; /* IMAGE_FILE_MACHINE_ARM64 */
        case IMAGE_FILE_MACHINE_ARMNT: return "arm";
        case IMAGE_FILE_MACHINE_IA64: return "ia64";
        default: return NULL;
    }
}

static USHORT native_machine(void)
{
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return IMAGE_FILE_MACHINE_AMD64;
        case 12: return 0xAA64; /* PROCESSOR_ARCHITECTURE_ARM64 */
        case PROCESSOR_ARCHITECTURE_ARM: return IMAGE_FILE_MACHINE_ARMNT;
        case PROCESSOR_ARCHITECTURE_IA64: return IMAGE_FILE_MACHINE_IA64;
        case PROCESSOR_ARCHITECTURE_INTEL: return IMAGE_FILE_MACHINE_I386;
        default: return 0;
    }
}

/* ------------------------------------------------------- process list */

static LONG query_process_list(xp_ctx *c, uint8_t **out, size_t *out_size)
{
    ULONG size = XP_LIST_INITIAL;
    int attempt;
    *out = NULL;
    *out_size = 0;
    for (attempt = 0; attempt < XP_LIST_ATTEMPTS; ++attempt) {
        uint8_t *buf = (uint8_t *)malloc(size);
        ULONG need = 0, next;
        LONG st;
        if (!buf) return XP_STATUS_NO_MEMORY;
        st = c->nqsi(XP_SYSTEM_PROCESS_INFORMATION, buf, size, &need);
        if (st >= 0) {
            *out = buf;
            *out_size = (need && need <= size) ? need : size;
            return st;
        }
        free(buf);
        if (st != XP_STATUS_INFO_LENGTH_MISMATCH && st != XP_STATUS_BUFFER_TOO_SMALL) return st;
        /* The list grows between the two calls: ask for a margin. */
        next = need > size ? need + need / 4 + 65536u : size * 2u;
        if (next < size || next > XP_LIST_MAX) return st;
        size = next;
    }
    return XP_STATUS_INFO_LENGTH_MISMATCH;
}

/* Walks the entries with bounds checks; every entry is copied out, so a
 * damaged offset can never make us read outside the buffer. */
static bool parse_process_list(xp_ctx *c, const uint8_t *buf, size_t size, xp_proc **out, size_t *count)
{
    xp_proc *list = NULL;
    size_t n = 0, capacity = 0, off = 0;
    uintptr_t lo = (uintptr_t)buf, hi = (uintptr_t)buf + size;
    *out = NULL;
    *count = 0;
    while (off <= size && size - off >= sizeof(xp_spi) && n < XP_MAX_PROCESSES) {
        xp_spi e;
        xp_proc *p;
        memcpy(&e, buf + off, sizeof(e));
        if (n == capacity) {
            size_t nc = capacity ? capacity * 2 : 512;
            xp_proc *np = (xp_proc *)realloc(list, nc * sizeof(xp_proc));
            if (!np) {
                free(list);
                c->oom = true;
                return false;
            }
            list = np;
            capacity = nc;
        }
        p = &list[n++];
        p->pid = (uint64_t)(uintptr_t)e.UniqueProcessId;
        p->ppid = (uint64_t)(uintptr_t)e.InheritedFromUniqueProcessId;
        p->start = (int64_t)e.CreateTime.QuadPart;
        p->session = e.SessionId;
        p->threads = e.NumberOfThreads;
        p->handles = e.HandleCount;
        p->image = NULL;
        p->image_length = 0;
        if (e.ImageName.Buffer && e.ImageName.Length) {
            uintptr_t b = (uintptr_t)e.ImageName.Buffer;
            size_t bytes = e.ImageName.Length & ~(size_t)1;
            if (b >= lo && b < hi && bytes <= hi - b && (b & 1) == 0) {
                p->image = e.ImageName.Buffer;
                p->image_length = bytes / sizeof(WCHAR);
            }
        }
        if (!e.NextEntryOffset) break;
        if (e.NextEntryOffset > size - off) break;
        off += e.NextEntryOffset;
    }
    *out = list;
    *count = n;
    return true;
}

/* ---------------------------------------------------------- image path */

static void load_drives(xp_ctx *c)
{
    DWORD mask = GetLogicalDrives();
    unsigned i;
    c->drives_loaded = true;
    for (i = 0; i < 26; ++i) {
        WCHAR name[3];
        xp_drive *d = &c->drives[c->drive_count];
        DWORD n;
        if (!(mask & (1u << i))) continue;
        name[0] = (WCHAR)(L'A' + i);
        name[1] = L':';
        name[2] = 0;
        n = QueryDosDeviceW(name, d->device, MAX_PATH);
        if (!n) continue;
        d->device[MAX_PATH - 1] = 0;
        d->length = wcslen(d->device);
        d->letter = name[0];
        if (d->length) c->drive_count++;
    }
}

/* \Device\HarddiskVolumeN\... to X:\... (or \\?\GLOBALROOT\Device\...). */
static char *nt_to_win32(xp_ctx *c, const WCHAR *path, size_t n)
{
    size_t i;
    char *s;
    if (!c->drives_loaded) load_drives(c);
    for (i = 0; i < c->drive_count; ++i) {
        const xp_drive *d = &c->drives[i];
        if (n > d->length && path[d->length] == L'\\' && !_wcsnicmp(path, d->device, d->length)) {
            xxsnap_sb_clear(&c->scratch);
            xxsnap_sb_putc(&c->scratch, (char)d->letter);
            xxsnap_sb_putc(&c->scratch, ':');
            if (!xxsnap_win_wtf8(&c->scratch, path + d->length, n - d->length)) {
                c->oom = true;
                return NULL;
            }
            s = xxsnap_strndup(c->scratch.data, c->scratch.size);
            if (!s) c->oom = true;
            return s;
        }
    }
    if (n && path[0] == L'\\') {
        xxsnap_sb_clear(&c->scratch);
        xxsnap_sb_puts(&c->scratch, "\\\\?\\GLOBALROOT");
        if (!xxsnap_win_wtf8(&c->scratch, path, n)) {
            c->oom = true;
            return NULL;
        }
        s = xxsnap_strndup(c->scratch.data, c->scratch.size);
        if (!s) c->oom = true;
        return s;
    }
    return n ? wtf8_dup(c, path, n) : NULL;
}

/* Fallback that needs no process handle (protected processes). */
static char *system_image_path(xp_ctx *c, uint64_t pid)
{
    xp_spid info;
    LONG st;
    size_t n;
    memset(&info, 0, sizeof(info));
    info.ProcessId = (HANDLE)(uintptr_t)pid;
    info.ImageName.Length = 0;
    info.ImageName.MaximumLength = (USHORT)((XP_PATH_CHARS - 1) * sizeof(WCHAR));
    info.ImageName.Buffer = c->path_buf;
    st = c->nqsi(XP_SYSTEM_PROCESS_ID_INFORMATION, &info, (ULONG)sizeof(info), NULL);
    if (st < 0 || info.ImageName.Buffer != c->path_buf) return NULL;
    n = info.ImageName.Length / sizeof(WCHAR);
    if (!n || n >= XP_PATH_CHARS) return NULL;
    return nt_to_win32(c, c->path_buf, n);
}

static char *query_path(xp_ctx *c, HANDLE h)
{
    DWORD n = XP_PATH_CHARS - 1;
    if (!QueryFullProcessImageNameW(h, 0, c->path_buf, &n) || !n || n >= XP_PATH_CHARS) return NULL;
    return wtf8_dup(c, c->path_buf, n);
}

/* ---------------------------------------------------------- command line */

static char *query_cmdline(xp_ctx *c, HANDLE h)
{
    int attempt;
    if (!c->nqip) return NULL;
    for (attempt = 0; attempt < 6; ++attempt) {
        ULONG ret = 0, next;
        LONG st;
        if (!c->cmd_buf) {
            c->cmd_buf = (uint8_t *)malloc(XP_CMD_INITIAL);
            if (!c->cmd_buf) {
                c->oom = true;
                return NULL;
            }
            c->cmd_size = XP_CMD_INITIAL;
        }
        st = c->nqip(h, XP_PROCESS_COMMAND_LINE_INFORMATION, c->cmd_buf, c->cmd_size, &ret);
        if (st >= 0) {
            xp_ustr us;
            uintptr_t lo = (uintptr_t)c->cmd_buf, hi = lo + c->cmd_size, b;
            size_t bytes;
            if (c->cmd_size < sizeof(us)) return NULL;
            memcpy(&us, c->cmd_buf, sizeof(us));
            bytes = us.Length & ~(size_t)1;
            if (!us.Buffer || !bytes) {
                char *s = xxsnap_strdup("");
                if (!s) c->oom = true;
                return s;
            }
            b = (uintptr_t)us.Buffer;
            if (b < lo || b >= hi || bytes > hi - b || (b & 1)) return NULL;
            return wtf8_dup(c, us.Buffer, bytes / sizeof(WCHAR));
        }
        if (st != XP_STATUS_INFO_LENGTH_MISMATCH && st != XP_STATUS_BUFFER_TOO_SMALL && st != XP_STATUS_BUFFER_OVERFLOW) return NULL;
        if (ret > XP_CMD_MAX) return NULL; /* checked before adding: no wrap */
        next = ret > c->cmd_size ? ret + 64u : c->cmd_size * 2u;
        if (next <= c->cmd_size || next > XP_CMD_MAX) return NULL;
        {
            uint8_t *nb = (uint8_t *)realloc(c->cmd_buf, next);
            if (!nb) {
                c->oom = true;
                return NULL;
            }
            c->cmd_buf = nb;
            c->cmd_size = next;
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ token */

static bool token_info(xp_ctx *c, HANDLE token, TOKEN_INFORMATION_CLASS cls)
{
    int attempt;
    for (attempt = 0; attempt < 3; ++attempt) {
        DWORD need = 0;
        if (!c->tok_buf) {
            c->tok_buf = (uint8_t *)malloc(512);
            if (!c->tok_buf) {
                c->oom = true;
                return false;
            }
            c->tok_size = 512;
        }
        if (GetTokenInformation(token, cls, c->tok_buf, c->tok_size, &need)) return true;
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || need <= c->tok_size || need > XP_TOKEN_MAX) return false;
        {
            uint8_t *nb = (uint8_t *)realloc(c->tok_buf, need);
            if (!nb) {
                c->oom = true;
                return false;
            }
            c->tok_buf = nb;
            c->tok_size = need;
        }
    }
    return false;
}

/* "DOMAIN\name", or the S-1-... string when the SID has no account name. */
static char *resolve_sid(xp_ctx *c, PSID sid)
{
    WCHAR name_stack[256], domain_stack[256];
    WCHAR *name = name_stack, *domain = domain_stack;
    DWORD nn = 256, dn = 256;
    SID_NAME_USE use;
    BOOL ok = LookupAccountSidW(NULL, sid, name, &nn, domain, &dn, &use);
    char *result = NULL;
    if (!ok && GetLastError() == ERROR_INSUFFICIENT_BUFFER && nn < 65536 && dn < 65536) {
        name = (WCHAR *)malloc(((size_t)nn + 1) * sizeof(WCHAR));
        domain = (WCHAR *)malloc(((size_t)dn + 1) * sizeof(WCHAR));
        if (name && domain) ok = LookupAccountSidW(NULL, sid, name, &nn, domain, &dn, &use);
    }
    if (ok && name && domain) {
        xxsnap_sb_clear(&c->scratch);
        if (domain[0]) {
            xxsnap_win_wtf8(&c->scratch, domain, wcslen(domain));
            xxsnap_sb_putc(&c->scratch, '\\');
        }
        xxsnap_win_wtf8(&c->scratch, name, wcslen(name));
        if (c->scratch.failed) c->oom = true;
        else {
            result = xxsnap_strndup(c->scratch.data ? c->scratch.data : "", c->scratch.size);
            if (!result) c->oom = true;
        }
    } else {
        WCHAR *text = NULL;
        if (ConvertSidToStringSidW(sid, &text) && text) {
            result = wtf8_dup(c, text, wcslen(text));
            LocalFree(text);
        }
    }
    if (name != name_stack) free(name);
    if (domain != domain_stack) free(domain);
    return result;
}

static const char *cached_user(xp_ctx *c, PSID sid)
{
    DWORD size;
    size_t i;
    xp_user *u;
    if (!sid || !IsValidSid(sid)) return NULL;
    size = GetLengthSid(sid);
    for (i = 0; i < c->user_count; ++i)
        if (c->users[i].sid_size == size && !memcmp(c->users[i].sid, sid, size)) return c->users[i].name;
    if (c->user_count == c->user_capacity) {
        size_t nc = c->user_capacity ? c->user_capacity * 2 : 16;
        xp_user *nu = (xp_user *)realloc(c->users, nc * sizeof(xp_user));
        if (!nu) {
            c->oom = true;
            return NULL;
        }
        c->users = nu;
        c->user_capacity = nc;
    }
    u = &c->users[c->user_count];
    u->sid = malloc(size);
    if (!u->sid) {
        c->oom = true;
        return NULL;
    }
    memcpy(u->sid, sid, size);
    u->sid_size = size;
    u->name = resolve_sid(c, sid);
    c->user_count++;
    return u->name;
}

static const char *integrity_name(DWORD rid)
{
    if (rid < SECURITY_MANDATORY_LOW_RID) return "untrusted";
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) return "low";
    if (rid < 0x2100) return "medium"; /* SECURITY_MANDATORY_MEDIUM_PLUS_RID */
    if (rid < SECURITY_MANDATORY_HIGH_RID) return "medium+";
    if (rid < SECURITY_MANDATORY_SYSTEM_RID) return "high";
    if (rid < SECURITY_MANDATORY_PROTECTED_PROCESS_RID) return "system";
    return "protected";
}

static void query_token(xp_ctx *c, HANDLE h, xp_info *info)
{
    HANDLE token = NULL;
    if (!OpenProcessToken(h, TOKEN_QUERY, &token)) return;
    if (token_info(c, token, TokenUser)) {
        const TOKEN_USER *tu = (const TOKEN_USER *)c->tok_buf;
        info->user = cached_user(c, tu->User.Sid);
    }
    if (token_info(c, token, TokenIntegrityLevel)) {
        const TOKEN_MANDATORY_LABEL *ml = (const TOKEN_MANDATORY_LABEL *)c->tok_buf;
        PSID sid = ml->Label.Sid;
        if (sid && IsValidSid(sid)) {
            UCHAR n = *GetSidSubAuthorityCount(sid);
            if (n) info->integrity = integrity_name(*GetSidSubAuthority(sid, (DWORD)n - 1u));
        }
    }
    CloseHandle(token);
}

static void query_arch(xp_ctx *c, HANDLE h, xp_info *info)
{
    USHORT process_machine = 0, native = 0, machine;
    const char *name;
    if (c->wow64_2 && c->wow64_2(h, &process_machine, &native)) {
        machine = process_machine != IMAGE_FILE_MACHINE_UNKNOWN ? process_machine : native;
    } else {
        BOOL wow = FALSE;
        if (!IsWow64Process(h, &wow)) return;
        machine = wow ? IMAGE_FILE_MACHINE_I386 : c->native_machine;
    }
    name = machine_name(machine);
    if (name) info->arch = name;
    else if (machine) {
        snprintf(info->arch_text, sizeof(info->arch_text), "0x%04X", (unsigned)machine);
        info->arch = info->arch_text;
    }
}

/* The pid may have been reused since the list was taken: the handle must
 * belong to the process with the listed create time. */
static bool same_process(HANDLE h, int64_t start)
{
    FILETIME ct, et, kt, ut;
    if (!GetProcessTimes(h, &ct, &et, &kt, &ut)) return true; /* cannot tell; keep it */
    return filetime_of(&ct) == start;
}

/* ---------------------------------------------------------------- modules */

static void modules_clear(xp_ctx *c)
{
    size_t i;
    for (i = 0; i < c->module_count; ++i) free(c->modules[i].name);
    c->module_count = 0;
}

static bool module_add(xp_ctx *c, const WCHAR *path, size_t n)
{
    xp_module *m;
    char *mem;
    xxsnap_sb_clear(&c->scratch);
    if (!xxsnap_win_wtf8(&c->scratch, path, n) || !xxsnap_win_key(&c->key, path, n)) {
        c->oom = true;
        return false;
    }
    if (c->module_count == c->module_capacity) {
        size_t nc = c->module_capacity ? c->module_capacity * 2 : 256;
        xp_module *nm = (xp_module *)realloc(c->modules, nc * sizeof(xp_module));
        if (!nm) {
            c->oom = true;
            return false;
        }
        c->modules = nm;
        c->module_capacity = nc;
    }
    mem = (char *)malloc(c->scratch.size + c->key.size + 2);
    if (!mem) {
        c->oom = true;
        return false;
    }
    m = &c->modules[c->module_count++];
    m->name = mem;
    m->name_size = c->scratch.size;
    memcpy(mem, c->scratch.data ? c->scratch.data : "", c->scratch.size);
    mem[m->name_size] = 0;
    m->key = mem + m->name_size + 1;
    m->key_size = c->key.size;
    memcpy(m->key, c->key.data ? c->key.data : "", c->key.size);
    m->key[m->key_size] = 0;
    return true;
}

static int bytes_cmp(const char *a, size_t an, const char *b, size_t bn)
{
    size_t n = an < bn ? an : bn;
    int r = n ? memcmp(a, b, n) : 0;
    if (r) return r;
    return an < bn ? -1 : an > bn;
}

static int module_cmp(const void *x, const void *y)
{
    const xp_module *a = (const xp_module *)x, *b = (const xp_module *)y;
    int r = bytes_cmp(a->key, a->key_size, b->key, b->key_size);
    return r ? r : bytes_cmp(a->name, a->name_size, b->name, b->name_size);
}

/* Lists the modules of pid (the caller holds a handle, so the pid cannot be
 * reused meanwhile). Sorted, exact duplicates removed. */
static bool list_modules(xp_ctx *c, DWORD pid, DWORD *error)
{
    HANDLE snap = INVALID_HANDLE_VALUE;
    MODULEENTRY32W me;
    int attempt;
    size_t i, o;
    modules_clear(c);
    *error = 0;
    for (attempt = 0; attempt < XP_MODULE_ATTEMPTS; ++attempt) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) break;
        *error = GetLastError();
        /* The loader of a starting (or exiting) process is in flux. */
        if (*error != ERROR_BAD_LENGTH && *error != ERROR_PARTIAL_COPY) return false;
        Sleep((DWORD)attempt);
    }
    if (snap == INVALID_HANDLE_VALUE) return false;
    *error = 0;
    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            size_t n = wcsnlen(me.szExePath, XXSNAP_COUNTOF(me.szExePath));
            if (n && !module_add(c, me.szExePath, n)) break;
            me.dwSize = sizeof(me);
        } while (Module32NextW(snap, &me));
    } else if (GetLastError() != ERROR_NO_MORE_FILES) {
        *error = GetLastError();
        CloseHandle(snap);
        modules_clear(c);
        return false;
    }
    CloseHandle(snap);
    if (c->oom) return false;
    if (c->module_count > 1) qsort(c->modules, c->module_count, sizeof(xp_module), module_cmp);
    for (i = o = 0; i < c->module_count; ++i) {
        if (o && !module_cmp(&c->modules[o - 1], &c->modules[i])) {
            free(c->modules[i].name);
            continue;
        }
        c->modules[o++] = c->modules[i];
    }
    c->module_count = o;
    return true;
}

/* ------------------------------------------------------------------ emit */

static void info_free(xp_info *info)
{
    free(info->path);
    free(info->cmdline);
    memset(info, 0, sizeof(*info));
}

static xxsnap_status capture_one(xp_ctx *c, const xp_proc *p, bool want_modules)
{
    xxsnap_value v[XXSNAP_PROC_FIELD_COUNT];
    uint8_t key[16];
    xp_info info;
    HANDLE h = NULL;
    int state = XXSNAP_STATE_OK;
    char error[256];
    bool partial, modules_ok = false;
    int64_t id;
    size_t i;

    /* Name and display label first: excludes need nothing else. */
    xxsnap_sb_clear(&c->image);
    if (p->pid == 0 && !p->image_length) xxsnap_sb_puts(&c->image, "System Idle Process");
    else if (p->image_length) xxsnap_win_wtf8(&c->image, p->image, p->image_length);
    xxsnap_sb_clear(&c->label);
    xxsnap_escape_name(&c->label, c->image.data ? c->image.data : "", c->image.size);
    xxsnap_sb_printf(&c->label, " (%llu)", (unsigned long long)p->pid);
    if (c->image.failed || c->label.failed) {
        c->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(c->cap, c->label.data)) return XXSNAP_OK;
    xxsnap_cap_status(c->cap, c->label.data);
    c->processes++;

    memset(&info, 0, sizeof(info));
    error[0] = 0;
    if (p->pid != 0) {
        h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)p->pid);
        if (!h) info.open_error = GetLastError();
        else if (!same_process(h, p->start)) {
            CloseHandle(h);
            h = NULL;
            info.open_error = ERROR_INVALID_PARAMETER;
            c->vanished++;
        }
    } else info.open_error = ERROR_INVALID_PARAMETER;
    if (h) {
        info.opened = true;
        info.path = query_path(c, h);
        info.cmdline = query_cmdline(c, h);
        query_token(c, h, &info);
        query_arch(c, h, &info);
    } else if (p->pid != 0) { /* the idle process never has a handle */
        c->unopened++;
        if (!c->first_open_error) c->first_open_error = info.open_error;
    }
    /* The pid-only fallback is not used once the pid was seen reused. */
    if (!info.path && p->pid > 4 && info.open_error != ERROR_INVALID_PARAMETER) info.path = system_image_path(c, p->pid);
    partial = !info.opened || !info.path || !info.cmdline || !info.user;
    if (partial && info.opened) c->incomplete++;

    if (want_modules && p->pid != 0) {
        DWORD merr = info.open_error;
        if (h) modules_ok = list_modules(c, (DWORD)p->pid, &merr);
        if (c->oom) {
            if (h) CloseHandle(h);
            info_free(&info);
            modules_clear(c);
            return XXSNAP_OUT_OF_MEMORY;
        }
        if (!modules_ok) {
            modules_clear(c);
            state = XXSNAP_STATE_DENIED;
            if (!merr) merr = ERROR_ACCESS_DENIED;
            xxsnap_win_error_text(error, sizeof(error), merr);
            c->module_denied++;
            if (!c->first_module_error) c->first_module_error = merr;
        }
    }
    if (h) CloseHandle(h);
    if (c->oom) {
        info_free(&info);
        modules_clear(c);
        return XXSNAP_OUT_OF_MEMORY;
    }

    for (i = 0; i < XXSNAP_PROC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_PROC_PID], (int64_t)p->pid);
    xxsnap_v_int(&v[XXSNAP_PROC_START_TIME], p->start);
    xxsnap_v_int(&v[XXSNAP_PROC_PPID], (int64_t)p->ppid);
    xxsnap_v_text(&v[XXSNAP_PROC_IMAGE], c->image.data ? c->image.data : "", c->image.size);
    xxsnap_v_str(&v[XXSNAP_PROC_PATH], info.path);
    xxsnap_v_str(&v[XXSNAP_PROC_CMDLINE], info.cmdline);
    xxsnap_v_str(&v[XXSNAP_PROC_USER], info.user);
    xxsnap_v_int(&v[XXSNAP_PROC_SESSION], (int64_t)p->session);
    xxsnap_v_str(&v[XXSNAP_PROC_INTEGRITY], info.integrity);
    xxsnap_v_str(&v[XXSNAP_PROC_ARCH], info.arch);
    xxsnap_v_int(&v[XXSNAP_PROC_THREADS], (int64_t)p->threads);
    xxsnap_v_int(&v[XXSNAP_PROC_HANDLES], (int64_t)p->handles);
    xxsnap_v_int(&v[XXSNAP_PROC_PARTIAL], partial ? 1 : 0);
    xxsnap_put_be64(key, p->pid);
    xxsnap_put_be64(key + 8, (uint64_t)p->start);
    id = xxsnap_cap_emit(c->cap, 0, key, sizeof(key), c->image.data ? c->image.data : "", c->image.size, XXSNAP_KIND_PROCESS, state,
                         state != XXSNAP_STATE_OK ? error : NULL, v);
    info_free(&info);
    if (!id) {
        modules_clear(c);
        return XXSNAP_DATABASE_ERROR;
    }

    if (modules_ok && c->module_count) {
        /* Module display path: "image (pid) > module path", as the compare
         * engine joins children of a flat provider. */
        xxsnap_sb esc;
        char *plabel;
        xxsnap_status result = XXSNAP_OK;
        xxsnap_sb_clear(&c->label);
        xxsnap_escape_name(&c->label, c->image.data ? c->image.data : "", c->image.size);
        xxsnap_sb_printf(&c->label, " (%llu)", (unsigned long long)p->pid);
        plabel = c->label.failed ? NULL : xxsnap_strdup(c->label.data);
        xxsnap_sb_init(&esc);
        if (!plabel) c->oom = true;
        for (i = 0; plabel && i < c->module_count; ++i) {
            const xp_module *m = &c->modules[i];
            if (xxsnap_cap_stopped(c->cap)) {
                result = XXSNAP_CANCELLED;
                break;
            }
            xxsnap_sb_clear(&esc);
            if (!xxsnap_escape_name(&esc, m->name, m->name_size) || !xxsnap_join_path(&c->label, plabel, 0, esc.data)) {
                c->oom = true;
                break;
            }
            if (xxsnap_cap_excluded(c->cap, c->label.data)) continue;
            if (!xxsnap_cap_emit(c->cap, id, m->key, m->key_size, m->name, m->name_size, XXSNAP_KIND_MODULE, XXSNAP_STATE_OK, NULL, NULL)) {
                result = XXSNAP_DATABASE_ERROR;
                break;
            }
            c->module_nodes++;
        }
        free(plabel);
        xxsnap_sb_free(&esc);
        if (result != XXSNAP_OK) {
            modules_clear(c);
            return result;
        }
    }
    modules_clear(c);
    return c->oom ? XXSNAP_OUT_OF_MEMORY : XXSNAP_OK;
}

/* ------------------------------------------------------------ entry points */

bool xxsnap_processes_available(void)
{
    return xxsnap_win_ntdll("NtQuerySystemInformation") != NULL;
}

static void ctx_free(xp_ctx *c)
{
    size_t i;
    modules_clear(c);
    free(c->modules);
    for (i = 0; i < c->user_count; ++i) {
        free(c->users[i].sid);
        free(c->users[i].name);
    }
    free(c->users);
    free(c->path_buf);
    free(c->cmd_buf);
    free(c->tok_buf);
    xxsnap_sb_free(&c->image);
    xxsnap_sb_free(&c->label);
    xxsnap_sb_free(&c->scratch);
    xxsnap_sb_free(&c->key);
}

xxsnap_status xxsnap_processes_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *opt = xxsnap_cap_options(cap);
    bool want_modules = opt && opt->process_modules;
    xp_ctx c;
    uint8_t *buf = NULL;
    size_t size = 0, count = 0, i;
    xp_proc *list = NULL;
    xxsnap_status status = XXSNAP_OK;
    LONG st;
    char text[256];

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.image);
    xxsnap_sb_init(&c.label);
    xxsnap_sb_init(&c.scratch);
    xxsnap_sb_init(&c.key);
    c.nqsi = (xp_nqsi_fn)xxsnap_win_ntdll("NtQuerySystemInformation");
    c.nqip = (xp_nqip_fn)xxsnap_win_ntdll("NtQueryInformationProcess");
    c.wow64_2 = (xp_wow64_2_fn)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2");
    c.native_machine = native_machine();
    xxsnap_cap_set_roots(cap, want_modules ? "all processes, with modules" : "all processes");
    if (!c.nqsi) {
        xxsnap_cap_warning(cap, "NtQuerySystemInformation is not available");
        ctx_free(&c);
        return XXSNAP_UNSUPPORTED;
    }
    c.path_buf = (WCHAR *)malloc(XP_PATH_CHARS * sizeof(WCHAR));
    if (!c.path_buf) {
        ctx_free(&c);
        return XXSNAP_OUT_OF_MEMORY;
    }

    xxsnap_cap_status(cap, "process list");
    st = query_process_list(&c, &buf, &size);
    if (st < 0 || !buf) {
        xxsnap_win_error_text(text, sizeof(text), (unsigned long)st);
        xxsnap_cap_warning(cap, "process list: %s", text);
        ctx_free(&c);
        return st == XP_STATUS_NO_MEMORY ? XXSNAP_OUT_OF_MEMORY : XXSNAP_ACCESS_DENIED;
    }
    if (!parse_process_list(&c, buf, size, &list, &count)) status = XXSNAP_OUT_OF_MEMORY;

    for (i = 0; status == XXSNAP_OK && i < count; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = capture_one(&c, &list[i], want_modules);
    }

    if (status == XXSNAP_OK || status == XXSNAP_OUT_OF_MEMORY) {
        if (c.unopened) {
            xxsnap_win_error_text(text, sizeof(text), c.first_open_error);
            xxsnap_cap_warning(cap, "%zu of %zu processes could not be opened (list fields only, partial): %s", c.unopened, c.processes, text);
        }
        if (c.incomplete) xxsnap_cap_warning(cap, "%zu processes were opened but some details could not be read (partial)", c.incomplete);
        if (c.vanished) xxsnap_cap_warning(cap, "%zu processes exited during the capture", c.vanished);
        if (want_modules && c.module_denied) {
            xxsnap_win_error_text(text, sizeof(text), c.first_module_error);
            xxsnap_cap_warning(cap, "modules of %zu processes could not be listed (state denied): %s", c.module_denied, text);
        }
        if (status == XXSNAP_OUT_OF_MEMORY) xxsnap_cap_warning(cap, "out of memory; the process list is incomplete");
    }
    free(list);
    free(buf);
    ctx_free(&c);
    return status;
}

#endif
