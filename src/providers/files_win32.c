/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Files provider, Windows.
 *
 * Directories are listed with FindFirstFileExW(FindExInfoBasic,
 * FIND_FIRST_EX_LARGE_FETCH) on \\?\ paths by worker threads. The calling
 * thread emits the finished listings (emit is single-threaded) and schedules
 * their subdirectories, so a parent is always emitted before its children.
 * Workers also hash file contents and collect the "deep" details, which need
 * one open per file. Finished listings wait in a bounded queue; pending
 * directories form a LIFO stack, which keeps the walk close to depth first
 * and the number of pending directories small.
 *
 * Reparse points: name surrogates (symbolic links, junctions and mount points,
 * other surrogates) are recorded and never followed. Other reparse points
 * (cloud files, dedup, WOF, ...) are walked like ordinary files and folders
 * with their tag recorded: ownCloud and OneDrive mark synced folders that way.
 * A folder with FILE_ATTRIBUTE_RECALL_ON_OPEN is not entered (listing it makes
 * the sync client download it) unless options->hydrate, and file contents are
 * never read when reading them would download them. */
#include "../xxsnap_internal.h"

#if defined(_WIN32)

#include <windows.h>
#include <winioctl.h>
#include <sddl.h>

#include <xxfclib/algo/sha/xx_sha.h>

#include <stdlib.h>
#include <string.h>

#ifndef FILE_ATTRIBUTE_RECALL_ON_OPEN
#define FILE_ATTRIBUTE_RECALL_ON_OPEN 0x00040000
#endif
#ifndef FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
#define FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS 0x00400000
#endif

#define FW_TAG_MOUNT_POINT 0xA0000003u
#define FW_TAG_SYMLINK 0xA000000Cu
#define FW_TAG_NAME_SURROGATE 0x20000000u
#define FW_CLOUD_DATA (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_OFFLINE)

#define FW_SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define FW_PATH_MAX 32767u /* longest \\?\ path in UTF-16 units */
#define FW_HASH_BUFFER (1024u * 1024u)
#define FW_AUX_MAX (4u * 1024u * 1024u) /* bound for security descriptors and stream lists */
#define FW_REPARSE_MAX (16u * 1024u)    /* MAXIMUM_REPARSE_DATA_BUFFER_SIZE */
#define FW_STATUS_EVERY 1000u
#define FW_STOP_EVERY 256u
#define FW_DONE_MAX_ENTRIES 262144u
#define FW_MAX_THREADS 64u
#define FW_NONE UINT32_MAX

static const char g_not_entered_cloud[] = "not entered: cloud folder that downloads on open (use --hydrate)";
static const char g_not_entered_depth[] = "not entered: deeper than 4096 levels";
static const char g_out_of_memory[] = "out of memory while listing";

/* --------------------------------------------------------------- types */

/* One directory entry as collected by a worker. Strings live in the arena of
 * the listing (offsets, FW_NONE = absent). */
typedef struct fw_entry {
    uint32_t name, key, display, wname, target, owner, streams;
    uint32_t name_len, key_len, display_len, wname_len, target_len, owner_len, streams_len;
    uint32_t attributes, reparse_tag;
    int64_t size, created, modified, accessed, changed, inode, device, links;
    uint8_t kind, state, walk, has_hash, has_ids, has_changed, has_security, has_deep;
    const char *error; /* static text */
    uint8_t sha256[32], security[32];
} fw_entry;

/* A directory: first a pending job (path, node), then its listing. */
typedef struct fw_dir {
    struct fw_dir *next;
    int64_t node;
    uint32_t depth, path_len;
    wchar_t *path; /* \\?\ path, NUL-terminated */
    char *display; /* display path (excludes, status, warnings) */
    size_t display_len;
    fw_entry *entries;
    size_t count, capacity;
    xxsnap_sb arena;
    int state;
    char error[256];
} fw_dir;

/* A counted problem with the first path it happened to. */
typedef struct fw_count {
    uint64_t n;
    char *first;
} fw_count;

typedef struct fw_owner {
    uint8_t *sid;
    DWORD sid_len;
    char *text;
} fw_owner;

struct fw_ctx;

typedef struct fw_worker {
    struct fw_ctx *ctx;
    HANDLE thread;
    wchar_t *path;   /* FW_PATH_MAX + 2 scratch */
    uint8_t *buffer; /* hash reads */
    uint8_t *aux;    /* reparse data, descriptors, stream lists */
    size_t aux_size;
    xxsnap_sb tmp;
    fw_count unhashed, cloud_unhashed, no_deep;
    bool on_main; /* runs on the calling thread: may poll the capture */
} fw_worker;

typedef struct fw_ctx {
    xxsnap_cap *cap;
    bool hash, deep, hydrate, need_display;
    uint64_t hash_max;
    SRWLOCK lock;
    CONDITION_VARIABLE cv_jobs, cv_done, cv_space;
    fw_dir *jobs; /* LIFO */
    fw_dir *done_head, *done_tail;
    size_t done_count, done_entries, done_max;
    unsigned busy;
    bool quit;
    volatile LONG stop;
    SRWLOCK owner_lock;
    fw_owner *owners;
    size_t owner_count, owner_capacity;
    fw_count denied, errors, cloud_dirs, too_deep;
    uint64_t emitted, next_status;
} fw_ctx;

/* Reparse data as returned by FSCTL_GET_REPARSE_POINT (REPARSE_DATA_BUFFER is
 * a DDK type). */
typedef struct fw_reparse_head {
    ULONG tag;
    USHORT data_length;
    USHORT reserved;
    USHORT sub_offset, sub_length, print_offset, print_length;
} fw_reparse_head;

/* ------------------------------------------------------------- helpers */

static bool fw_stopped(fw_ctx *c)
{
    return InterlockedCompareExchange(&c->stop, 0, 0) != 0;
}

/* Stop check inside long loops. Only the calling thread may ask the capture
 * itself; workers see the flag the calling thread sets. */
static bool worker_stopped(fw_worker *w)
{
    if (w->on_main && xxsnap_cap_stopped(w->ctx->cap)) InterlockedExchange(&w->ctx->stop, 1);
    return fw_stopped(w->ctx);
}

static int64_t ft64(FILETIME t)
{
    return (int64_t)(((uint64_t)t.dwHighDateTime << 32) | t.dwLowDateTime);
}

/* Display path of a child: parent display + '\' + escaped name. */
static bool child_display(xxsnap_sb *out, const char *parent, size_t parent_len, const char *name, size_t name_len)
{
    xxsnap_sb_clear(out);
    if (!xxsnap_sb_append(out, parent, parent_len)) return false;
    if ((!parent_len || parent[parent_len - 1] != '\\') && !xxsnap_sb_putc(out, '\\')) return false;
    return xxsnap_escape_name(out, name, name_len);
}

static void count_add(fw_count *c, const char *path, size_t len)
{
    if (!c->n++ && path) c->first = xxsnap_strndup(path, len);
}

/* Counts a problem of a child entry; its path is built only the first time.
 * parent NULL: name is a root. */
static void count_add_child(fw_count *c, const char *parent, size_t parent_len, const char *name, size_t name_len)
{
    xxsnap_sb sb;
    if (c->n++) return;
    xxsnap_sb_init(&sb);
    if (parent ? child_display(&sb, parent, parent_len, name, name_len) : xxsnap_escape_name(&sb, name, name_len)) c->first = xxsnap_sb_take(&sb);
    else xxsnap_sb_free(&sb);
}

static void count_merge(fw_count *into, fw_count *from)
{
    if (!from->n) return;
    if (!into->n) {
        into->first = from->first;
        from->first = NULL;
    }
    into->n += from->n;
}

static void count_free(fw_count *c)
{
    free(c->first);
    memset(c, 0, sizeof(*c));
}

static void count_warn(xxsnap_cap *cap, const fw_count *c, const char *what)
{
    if (!c->n) return;
    if (c->first) xxsnap_cap_warning(cap, "%llu %s (first: %s)", (unsigned long long)c->n, what, c->first);
    else xxsnap_cap_warning(cap, "%llu %s", (unsigned long long)c->n, what);
}

/* Appends a counted string and a terminating NUL (so arena strings can also
 * be used as C strings). */
static bool arena_put(xxsnap_sb *a, const void *data, size_t size, uint32_t *off, uint32_t *len)
{
    if (a->size + size + 2 >= FW_NONE) {
        a->failed = true;
        return false;
    }
    *off = (uint32_t)a->size;
    if (!xxsnap_sb_append(a, data, size) || !xxsnap_sb_putc(a, 0)) return false;
    *len = (uint32_t)size;
    return true;
}

static const char *arena_at(const fw_dir *d, uint32_t off)
{
    return d->arena.data ? d->arena.data + off : "";
}

static bool ensure_aux(fw_worker *w, size_t size)
{
    uint8_t *p;
    if (w->aux_size >= size) return true;
    if (size > FW_AUX_MAX) return false;
    p = (uint8_t *)realloc(w->aux, size);
    if (!p) return false;
    w->aux = p;
    w->aux_size = size;
    return true;
}

static void dir_free(fw_dir *d)
{
    if (!d) return;
    free(d->path);
    free(d->display);
    free(d->entries);
    xxsnap_sb_free(&d->arena);
    free(d);
}

static void dir_error(fw_dir *d, int state, DWORD code)
{
    d->state = state;
    xxsnap_win_error_text(d->error, sizeof(d->error), code);
}

/* New pending directory: parent path + '\' + name. */
static fw_dir *dir_new(const wchar_t *parent, size_t parent_len, const wchar_t *name, size_t name_len, const char *display, size_t display_len, int64_t node,
                       uint32_t depth)
{
    fw_dir *d = (fw_dir *)calloc(1, sizeof(*d));
    size_t n;
    bool sep;
    if (!d) return NULL;
    sep = name_len && parent_len && parent[parent_len - 1] != L'\\';
    n = parent_len + (sep ? 1 : 0) + name_len;
    d->path = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
    d->display = xxsnap_strndup(display, display_len);
    if (!d->path || !d->display) {
        dir_free(d);
        return NULL;
    }
    memcpy(d->path, parent, parent_len * sizeof(wchar_t));
    if (sep) d->path[parent_len] = L'\\';
    if (name_len) memcpy(d->path + parent_len + (sep ? 1 : 0), name, name_len * sizeof(wchar_t));
    d->path[n] = 0;
    d->path_len = (uint32_t)n;
    d->display_len = display_len;
    d->node = node;
    d->depth = depth;
    return d;
}

/* ----------------------------------------------------------- owner cache */

static bool owner_text(fw_ctx *c, PSID sid, xxsnap_sb *out)
{
    DWORD len = GetLengthSid(sid);
    size_t i;
    wchar_t name[256], domain[256];
    DWORD nn = (DWORD)XXSNAP_COUNTOF(name), dn = (DWORD)XXSNAP_COUNTOF(domain);
    SID_NAME_USE use;
    xxsnap_sb text;
    char *copy;
    uint8_t *sid_copy;
    bool found = false;

    if (!IsValidSid(sid)) return false;
    AcquireSRWLockShared(&c->owner_lock);
    for (i = 0; i < c->owner_count; ++i) {
        if (c->owners[i].sid_len == len && !memcmp(c->owners[i].sid, sid, len)) {
            found = xxsnap_sb_puts(out, c->owners[i].text);
            break;
        }
    }
    ReleaseSRWLockShared(&c->owner_lock);
    if (found) return true;

    /* Not cached: look it up outside the lock (LSA lookups can be slow). */
    xxsnap_sb_init(&text);
    if (LookupAccountSidW(NULL, sid, name, &nn, domain, &dn, &use)) {
        if (dn) {
            xxsnap_win_wtf8(&text, domain, wcslen(domain));
            xxsnap_sb_putc(&text, '\\');
        }
        xxsnap_win_wtf8(&text, name, wcslen(name));
    } else {
        wchar_t *s = NULL;
        if (ConvertSidToStringSidW(sid, &s)) {
            xxsnap_win_wtf8(&text, s, wcslen(s));
            LocalFree(s);
        }
    }
    if (text.failed || !text.size) {
        xxsnap_sb_free(&text);
        return false;
    }
    found = xxsnap_sb_append(out, text.data, text.size);
    copy = xxsnap_sb_take(&text);
    sid_copy = (uint8_t *)malloc(len);
    if (!copy || !sid_copy) {
        free(copy);
        free(sid_copy);
        return found;
    }
    memcpy(sid_copy, sid, len);
    AcquireSRWLockExclusive(&c->owner_lock);
    if (c->owner_count == c->owner_capacity) {
        size_t nc = c->owner_capacity ? c->owner_capacity * 2 : 16;
        fw_owner *p = (fw_owner *)realloc(c->owners, nc * sizeof(*p));
        if (p) {
            c->owners = p;
            c->owner_capacity = nc;
        }
    }
    if (c->owner_count < c->owner_capacity) {
        c->owners[c->owner_count].sid = sid_copy;
        c->owners[c->owner_count].sid_len = len;
        c->owners[c->owner_count].text = copy;
        c->owner_count++;
        sid_copy = NULL;
        copy = NULL;
    }
    ReleaseSRWLockExclusive(&c->owner_lock);
    free(copy);
    free(sid_copy);
    return found;
}

/* ------------------------------------------------------- per-file details */

/* 1 = hashed, 0 = read failed, -1 = cancelled. */
static int hash_handle(fw_worker *w, HANDLE h, uint8_t *digest)
{
    xx_sha256_context sha;
    DWORD got;
    if (!w->buffer) {
        w->buffer = (uint8_t *)malloc(FW_HASH_BUFFER);
        if (!w->buffer) return 0;
    }
    if (!xx_sha256_init(&sha)) return 0;
    for (;;) {
        if (worker_stopped(w)) return -1;
        if (!ReadFile(h, w->buffer, FW_HASH_BUFFER, &got, NULL)) return 0;
        if (!got) break;
        xx_sha256_update(&sha, w->buffer, got);
    }
    return xx_sha256_final(&sha, digest, 32) ? 1 : 0;
}

/* Symbolic link or junction target: the print name, else the substitute name. */
static void read_target(fw_worker *w, HANDLE h, fw_dir *d, fw_entry *e)
{
    DWORD got = 0;
    const fw_reparse_head *r;
    size_t base, off, len;
    if (!ensure_aux(w, FW_REPARSE_MAX)) return;
    if (!DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, w->aux, FW_REPARSE_MAX, &got, NULL)) return;
    if (got < sizeof(fw_reparse_head)) return;
    r = (const fw_reparse_head *)w->aux;
    if (r->tag == FW_TAG_SYMLINK) base = sizeof(fw_reparse_head) + sizeof(ULONG); /* Flags */
    else if (r->tag == FW_TAG_MOUNT_POINT) base = sizeof(fw_reparse_head);
    else return;
    if (r->print_length) {
        off = r->print_offset;
        len = r->print_length;
    } else {
        off = r->sub_offset;
        len = r->sub_length;
    }
    if ((len & 1) || (off & 1) || base + off + len > got) return;
    xxsnap_sb_clear(&w->tmp);
    if (!xxsnap_win_wtf8(&w->tmp, (const wchar_t *)(w->aux + base + off), len / sizeof(wchar_t))) return;
    arena_put(&d->arena, w->tmp.data, w->tmp.size, &e->target, &e->target_len);
}

/* "name:size;..." of the named data streams (the unnamed one is skipped). */
static bool read_streams(fw_worker *w, HANDLE h, const wchar_t *path, xxsnap_sb *out)
{
    size_t size = 4096;
    bool ok = false;
    for (;;) {
        if (!ensure_aux(w, size)) break;
        /* An empty answer may leave the buffer untouched: start from a zero entry. */
        memset(w->aux, 0, sizeof(FILE_STREAM_INFO));
        if (GetFileInformationByHandleEx(h, FileStreamInfo, w->aux, (DWORD)size)) {
            ok = true;
            break;
        }
        if (GetLastError() == ERROR_HANDLE_EOF) return true; /* no streams at all (directories) */
        if (GetLastError() != ERROR_MORE_DATA && GetLastError() != ERROR_INSUFFICIENT_BUFFER) break;
        if (size >= FW_AUX_MAX) break;
        size *= 2;
    }
    if (ok) {
        size_t pos = 0;
        bool first = true;
        for (;;) {
            const FILE_STREAM_INFO *s = (const FILE_STREAM_INFO *)(w->aux + pos);
            size_t name_off = pos + offsetof(FILE_STREAM_INFO, StreamName), n;
            const wchar_t *name;
            if (name_off > size || s->StreamNameLength > size - name_off) break;
            name = s->StreamName;
            n = s->StreamNameLength / sizeof(wchar_t);
            if (n && name[0] == L':') {
                ++name;
                --n;
            }
            if (n >= 6 && !memcmp(name + n - 6, L":$DATA", 6 * sizeof(wchar_t))) n -= 6;
            if (n) {
                if (!first) xxsnap_sb_putc(out, ';');
                xxsnap_win_wtf8(out, name, n);
                xxsnap_sb_printf(out, ":%lld", (long long)s->StreamSize.QuadPart);
                first = false;
            }
            if (!s->NextEntryOffset) break;
            pos += s->NextEntryOffset;
            if (pos + sizeof(FILE_STREAM_INFO) > size) break;
        }
        return !out->failed;
    }
    /* Fallback by path. */
    {
        WIN32_FIND_STREAM_DATA sd;
        HANDLE f = FindFirstStreamW(path, FindStreamInfoStandard, &sd, 0);
        bool first = true;
        if (f == INVALID_HANDLE_VALUE) return GetLastError() == ERROR_HANDLE_EOF;
        do {
            const wchar_t *name = sd.cStreamName;
            size_t n = wcsnlen(sd.cStreamName, XXSNAP_COUNTOF(sd.cStreamName));
            if (n && name[0] == L':') {
                ++name;
                --n;
            }
            if (n >= 6 && !memcmp(name + n - 6, L":$DATA", 6 * sizeof(wchar_t))) n -= 6;
            if (!n) continue;
            if (!first) xxsnap_sb_putc(out, ';');
            xxsnap_win_wtf8(out, name, n);
            xxsnap_sb_printf(out, ":%lld", (long long)sd.StreamSize.QuadPart);
            first = false;
        } while (FindNextStreamW(f, &sd));
        FindClose(f);
        return !out->failed;
    }
}

static void deep_info(fw_worker *w, HANDLE h, const wchar_t *path, fw_dir *d, fw_entry *e)
{
    BY_HANDLE_FILE_INFORMATION bh;
    FILE_ID_INFO fid;
    FILE_BASIC_INFO fb;
    SECURITY_INFORMATION si = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    DWORD need = 0;
    size_t size = 1024;
    bool have_sd = false;

    e->has_deep = 1;
    if (GetFileInformationByHandle(h, &bh)) {
        e->links = bh.nNumberOfLinks;
        e->device = bh.dwVolumeSerialNumber;
        e->inode = (int64_t)(((uint64_t)bh.nFileIndexHigh << 32) | bh.nFileIndexLow);
        e->has_ids = 1;
    }
    if (GetFileInformationByHandleEx(h, FileIdInfo, &fid, sizeof(fid))) {
        uint64_t low;
        memcpy(&low, fid.FileId.Identifier, sizeof(low));
        e->inode = (int64_t)low;
        if (!e->has_ids) {
            e->device = (int64_t)fid.VolumeSerialNumber;
            e->links = 0;
        }
        e->has_ids = 1;
    }
    if (GetFileInformationByHandleEx(h, FileBasicInfo, &fb, sizeof(fb))) {
        e->changed = fb.ChangeTime.QuadPart;
        e->has_changed = 1;
    }
    for (;;) {
        if (!ensure_aux(w, size)) break;
        if (GetKernelObjectSecurity(h, si, (PSECURITY_DESCRIPTOR)w->aux, (DWORD)size, &need)) {
            have_sd = true;
            break;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || need <= size || need > FW_AUX_MAX) break;
        size = need;
    }
    if (have_sd) {
        PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)w->aux;
        PSID owner = NULL;
        BOOL defaulted = FALSE;
        DWORD len = GetSecurityDescriptorLength(sd);
        if (len && len <= size && xx_sha256_memory(sd, len, e->security)) e->has_security = 1;
        if (GetSecurityDescriptorOwner(sd, &owner, &defaulted) && owner) {
            xxsnap_sb_clear(&w->tmp);
            if (owner_text(w->ctx, owner, &w->tmp) && !w->tmp.failed) arena_put(&d->arena, w->tmp.data, w->tmp.size, &e->owner, &e->owner_len);
        }
    }
    xxsnap_sb_clear(&w->tmp);
    if (read_streams(w, h, path, &w->tmp) && !w->tmp.failed) arena_put(&d->arena, xxsnap_sb_cstr(&w->tmp), w->tmp.size, &e->streams, &e->streams_len);
}

/* Hash, link target and deep details of one entry; path is its \\?\ path.
 * d->display is the parent's display path (NULL for a root). */
static void entry_details(fw_worker *w, const wchar_t *path, fw_dir *d, fw_entry *e)
{
    fw_ctx *c = w->ctx;
    HANDLE h = INVALID_HANDLE_VALUE;
    bool surrogate = (e->attributes & FILE_ATTRIBUTE_REPARSE_POINT) && (e->reparse_tag & FW_TAG_NAME_SURROGATE);
    bool link = surrogate && (e->reparse_tag == FW_TAG_SYMLINK || e->reparse_tag == FW_TAG_MOUNT_POINT);
    bool hash_size = c->hash && e->kind == XXSNAP_KIND_FILE && (uint64_t)e->size <= c->hash_max;
    bool want_hash = hash_size && !(e->attributes & FW_CLOUD_DATA);
    bool want_deep = c->deep && (c->hydrate || !(e->attributes & FILE_ATTRIBUTE_RECALL_ON_OPEN));
#define FW_PROBLEM(counter) count_add_child(counter, d->display, d->display_len, arena_at(d, e->name), e->name_len)

    if (hash_size && !want_hash) FW_PROBLEM(&w->cloud_unhashed);
    if (want_hash) {
        DWORD access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        h = CreateFileW(path, access | (want_deep ? READ_CONTROL : 0), FW_SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (h == INVALID_HANDLE_VALUE && want_deep && GetLastError() == ERROR_ACCESS_DENIED)
            h = CreateFileW(path, access, FW_SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            int r = hash_handle(w, h, e->sha256);
            if (r > 0) e->has_hash = 1;
            else if (r == 0) FW_PROBLEM(&w->unhashed);
            if (r < 0) {
                CloseHandle(h);
                return;
            }
        } else FW_PROBLEM(&w->unhashed);
    }
    if (want_deep || link) {
        if (h == INVALID_HANDLE_VALUE) {
            DWORD flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
            h = CreateFileW(path, want_deep ? READ_CONTROL | FILE_READ_ATTRIBUTES : 0, FW_SHARE_ALL, NULL, OPEN_EXISTING, flags, NULL);
            if (h == INVALID_HANDLE_VALUE && want_deep) h = CreateFileW(path, FILE_READ_ATTRIBUTES, FW_SHARE_ALL, NULL, OPEN_EXISTING, flags, NULL);
        }
        if (h != INVALID_HANDLE_VALUE) {
            if (link) read_target(w, h, d, e);
            if (want_deep) deep_info(w, h, path, d, e);
        } else if (want_deep) FW_PROBLEM(&w->no_deep);
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
#undef FW_PROBLEM
}

/* ------------------------------------------------------------ listing */

static int entry_kind(DWORD attributes, DWORD tag)
{
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) && (tag & FW_TAG_NAME_SURROGATE)) {
        if (tag == FW_TAG_SYMLINK) return XXSNAP_KIND_SYMLINK;
        if (tag == FW_TAG_MOUNT_POINT) return XXSNAP_KIND_JUNCTION;
        return XXSNAP_KIND_REPARSE;
    }
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) ? XXSNAP_KIND_DIR : XXSNAP_KIND_FILE;
}

static bool add_entry(fw_worker *w, fw_dir *d, const WIN32_FIND_DATAW *fd, size_t base_len)
{
    fw_ctx *c = w->ctx;
    fw_entry *e;
    size_t n = wcsnlen(fd->cFileName, XXSNAP_COUNTOF(fd->cFileName));
    if (d->count == d->capacity) {
        size_t nc = d->capacity ? d->capacity * 2 : 64;
        fw_entry *p = (fw_entry *)realloc(d->entries, nc * sizeof(*p));
        if (!p) return false;
        d->entries = p;
        d->capacity = nc;
    }
    e = &d->entries[d->count];
    memset(e, 0, sizeof(*e));
    e->name = e->key = e->display = e->wname = e->target = e->owner = e->streams = FW_NONE;
    e->attributes = fd->dwFileAttributes;
    e->reparse_tag = (fd->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ? fd->dwReserved0 : 0;
    e->kind = (uint8_t)entry_kind(e->attributes, e->reparse_tag);
    e->size = (int64_t)(((uint64_t)fd->nFileSizeHigh << 32) | fd->nFileSizeLow);
    e->created = ft64(fd->ftCreationTime);
    e->modified = ft64(fd->ftLastWriteTime);
    e->accessed = ft64(fd->ftLastAccessTime);

    /* name and key */
    xxsnap_sb_clear(&w->tmp);
    if (!xxsnap_win_wtf8(&w->tmp, fd->cFileName, n) || !arena_put(&d->arena, w->tmp.data, w->tmp.size, &e->name, &e->name_len)) return false;
    if (!xxsnap_win_key(&w->tmp, fd->cFileName, n) || !arena_put(&d->arena, w->tmp.data, w->tmp.size, &e->key, &e->key_len)) return false;
    if (c->need_display || e->kind == XXSNAP_KIND_DIR) {
        if (!child_display(&w->tmp, d->display, d->display_len, arena_at(d, e->name), e->name_len) ||
            !arena_put(&d->arena, w->tmp.data, w->tmp.size, &e->display, &e->display_len))
            return false;
    }
    if (e->kind == XXSNAP_KIND_DIR) {
        if ((d->arena.size & 1) && !xxsnap_sb_putc(&d->arena, 0)) return false; /* align the UTF-16 copy */
        if (!arena_put(&d->arena, fd->cFileName, n * sizeof(wchar_t), &e->wname, &e->wname_len)) return false;
        e->wname_len = (uint32_t)n;
        e->walk = 1;
        if ((e->attributes & FILE_ATTRIBUTE_RECALL_ON_OPEN) && !c->hydrate) {
            e->walk = 0;
            e->state = XXSNAP_STATE_ERROR;
            e->error = g_not_entered_cloud;
        }
    }
    d->count++;
    /* hash / target / deep need the full path */
    if ((c->hash && e->kind == XXSNAP_KIND_FILE) || c->deep || e->kind == XXSNAP_KIND_SYMLINK || e->kind == XXSNAP_KIND_JUNCTION) {
        if (base_len + n < FW_PATH_MAX) {
            memcpy(w->path + base_len, fd->cFileName, n * sizeof(wchar_t));
            w->path[base_len + n] = 0;
            entry_details(w, w->path, d, e);
        }
    }
    return true;
}

/* Lists d (a pending directory) into its entries; never fails the capture. */
static void list_directory(fw_worker *w, fw_dir *d)
{
    WIN32_FIND_DATAW fd;
    HANDLE h;
    size_t base = d->path_len;
    DWORD err;
    if (base + 2 >= FW_PATH_MAX) {
        dir_error(d, XXSNAP_STATE_ERROR, ERROR_FILENAME_EXCED_RANGE);
        return;
    }
    memcpy(w->path, d->path, base * sizeof(wchar_t));
    if (!base || w->path[base - 1] != L'\\') w->path[base++] = L'\\';
    w->path[base] = L'*';
    w->path[base + 1] = 0;
    h = FindFirstFileExW(w->path, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES) return; /* empty (a volume root) */
        dir_error(d, err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR, err);
        return;
    }
    for (;;) {
        bool dots = fd.cFileName[0] == L'.' && (fd.cFileName[1] == 0 || (fd.cFileName[1] == L'.' && fd.cFileName[2] == 0));
        if ((d->count % FW_STOP_EVERY) == FW_STOP_EVERY - 1 ? worker_stopped(w) : fw_stopped(w->ctx)) break;
        if (!dots && !add_entry(w, d, &fd, base)) {
            d->state = XXSNAP_STATE_ERROR;
            snprintf(d->error, sizeof(d->error), "%s", g_out_of_memory);
            break;
        }
        if (!FindNextFileW(h, &fd)) {
            err = GetLastError();
            if (err != ERROR_NO_MORE_FILES) dir_error(d, XXSNAP_STATE_ERROR, err);
            break;
        }
    }
    FindClose(h);
}

/* ------------------------------------------------------------ workers */

static bool worker_init(fw_worker *w, fw_ctx *c)
{
    memset(w, 0, sizeof(*w));
    w->ctx = c;
    xxsnap_sb_init(&w->tmp);
    w->path = (wchar_t *)malloc((FW_PATH_MAX + 2) * sizeof(wchar_t));
    return w->path != NULL;
}

static void worker_free(fw_worker *w)
{
    free(w->path);
    free(w->buffer);
    free(w->aux);
    xxsnap_sb_free(&w->tmp);
    count_free(&w->unhashed);
    count_free(&w->cloud_unhashed);
    count_free(&w->no_deep);
}

static DWORD WINAPI worker_main(LPVOID param)
{
    fw_worker *w = (fw_worker *)param;
    fw_ctx *c = w->ctx;
    for (;;) {
        fw_dir *d;
        AcquireSRWLockExclusive(&c->lock);
        while (!c->jobs && !c->quit && !fw_stopped(c)) SleepConditionVariableSRW(&c->cv_jobs, &c->lock, INFINITE, 0);
        if (!c->jobs || fw_stopped(c)) {
            ReleaseSRWLockExclusive(&c->lock);
            break;
        }
        d = c->jobs;
        c->jobs = d->next;
        d->next = NULL;
        c->busy++;
        ReleaseSRWLockExclusive(&c->lock);

        list_directory(w, d);

        AcquireSRWLockExclusive(&c->lock);
        while (!fw_stopped(c) && c->done_count > 0 && (c->done_count >= c->done_max || c->done_entries >= FW_DONE_MAX_ENTRIES))
            SleepConditionVariableSRW(&c->cv_space, &c->lock, INFINITE, 0);
        if (c->done_tail) c->done_tail->next = d;
        else c->done_head = d;
        c->done_tail = d;
        c->done_count++;
        c->done_entries += d->count;
        c->busy--;
        WakeConditionVariable(&c->cv_done);
        ReleaseSRWLockExclusive(&c->lock);
    }
    return 0;
}

static void push_jobs(fw_ctx *c, fw_dir **head, fw_dir **tail, bool threaded)
{
    if (!*head) return;
    if (threaded) AcquireSRWLockExclusive(&c->lock);
    (*tail)->next = c->jobs;
    c->jobs = *head;
    if (threaded) {
        WakeAllConditionVariable(&c->cv_jobs);
        ReleaseSRWLockExclusive(&c->lock);
    }
    *head = *tail = NULL;
}

/* ---------------------------------------------------------------- emit */

static void entry_values(const fw_dir *d, const fw_entry *e, xxsnap_value *v)
{
    size_t i;
    for (i = 0; i < XXSNAP_FILE_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_FILE_ATTRIBUTES], e->attributes);
    xxsnap_v_int(&v[XXSNAP_FILE_SIZE], e->size);
    xxsnap_v_int(&v[XXSNAP_FILE_CREATED], e->created);
    xxsnap_v_int(&v[XXSNAP_FILE_MODIFIED], e->modified);
    xxsnap_v_int(&v[XXSNAP_FILE_ACCESSED], e->accessed);
    if (e->attributes & FILE_ATTRIBUTE_REPARSE_POINT) xxsnap_v_int(&v[XXSNAP_FILE_REPARSE_TAG], e->reparse_tag);
    if (e->target != FW_NONE) xxsnap_v_text(&v[XXSNAP_FILE_TARGET], arena_at(d, e->target), e->target_len);
    if (e->has_hash) xxsnap_v_blob(&v[XXSNAP_FILE_SHA256], e->sha256, 32);
    if (e->has_changed) xxsnap_v_int(&v[XXSNAP_FILE_CHANGED], e->changed);
    if (e->has_ids) {
        xxsnap_v_int(&v[XXSNAP_FILE_INODE], e->inode);
        xxsnap_v_int(&v[XXSNAP_FILE_DEVICE], e->device);
        xxsnap_v_int(&v[XXSNAP_FILE_LINKS], e->links);
    }
    if (e->owner != FW_NONE) xxsnap_v_text(&v[XXSNAP_FILE_OWNER], arena_at(d, e->owner), e->owner_len);
    if (e->has_security) xxsnap_v_blob(&v[XXSNAP_FILE_SECURITY], e->security, 32);
    if (e->streams != FW_NONE) xxsnap_v_text(&v[XXSNAP_FILE_STREAMS], arena_at(d, e->streams), e->streams_len);
}

static void maybe_status(fw_ctx *c, const char *display)
{
    if (c->emitted >= c->next_status) {
        c->next_status = c->emitted + FW_STATUS_EVERY;
        xxsnap_cap_status(c->cap, display);
    }
}

/* Emits a finished listing and schedules its subdirectories. */
static xxsnap_status emit_dir(fw_ctx *c, fw_dir *d, bool threaded)
{
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    fw_dir *head = NULL, *tail = NULL;
    size_t i, batch = 0;
    xxsnap_sb tmp;
    xxsnap_status st = XXSNAP_OK;

    xxsnap_sb_init(&tmp);
    if (d->state != XXSNAP_STATE_OK) {
        if (!xxsnap_cap_set_state(c->cap, d->node, d->state, d->error)) {
            st = XXSNAP_DATABASE_ERROR;
            goto done;
        }
        count_add(d->state == XXSNAP_STATE_DENIED ? &c->denied : &c->errors, d->display, d->display_len);
    }
    maybe_status(c, d->display);
    for (i = 0; i < d->count; ++i) {
        const fw_entry *e = &d->entries[i];
        const char *name = arena_at(d, e->name);
        int64_t id;
        if ((i % FW_STOP_EVERY) == FW_STOP_EVERY - 1 && xxsnap_cap_stopped(c->cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        if (c->need_display) {
            const char *dpath;
            if (e->display != FW_NONE) dpath = arena_at(d, e->display);
            else {
                if (!child_display(&tmp, d->display, d->display_len, name, e->name_len)) {
                    st = XXSNAP_OUT_OF_MEMORY;
                    break;
                }
                dpath = tmp.data;
            }
            if (xxsnap_cap_excluded(c->cap, dpath)) continue;
        }
        entry_values(d, e, v);
        id = xxsnap_cap_emit(c->cap, d->node, arena_at(d, e->key), e->key_len, name, e->name_len, e->kind, e->state, e->error, v);
        if (!id) {
            st = XXSNAP_DATABASE_ERROR;
            break;
        }
        c->emitted++;
        if (e->kind == XXSNAP_KIND_DIR && e->error == g_not_entered_cloud) count_add(&c->cloud_dirs, arena_at(d, e->display), e->display_len);
        if (e->kind == XXSNAP_KIND_DIR && e->walk) {
            fw_dir *child;
            if (d->depth + 1 >= XXSNAP_MAX_DEPTH) {
                if (!xxsnap_cap_set_state(c->cap, id, XXSNAP_STATE_ERROR, g_not_entered_depth)) {
                    st = XXSNAP_DATABASE_ERROR;
                    break;
                }
                count_add(&c->too_deep, arena_at(d, e->display), e->display_len);
                continue;
            }
            child = dir_new(d->path, d->path_len, (const wchar_t *)(const void *)arena_at(d, e->wname), e->wname_len, arena_at(d, e->display), e->display_len, id,
                            d->depth + 1);
            if (!child) {
                if (!xxsnap_cap_set_state(c->cap, id, XXSNAP_STATE_ERROR, g_out_of_memory)) {
                    st = XXSNAP_DATABASE_ERROR;
                    break;
                }
                count_add(&c->errors, arena_at(d, e->display), e->display_len);
                continue;
            }
            if (tail) tail->next = child;
            else head = child;
            tail = child;
            if (++batch >= 64) {
                push_jobs(c, &head, &tail, threaded);
                batch = 0;
            }
        }
    }
done:
    if (st == XXSNAP_OK) push_jobs(c, &head, &tail, threaded);
    while (head) {
        fw_dir *n = head->next;
        dir_free(head);
        head = n;
    }
    xxsnap_sb_free(&tmp);
    return st;
}

/* --------------------------------------------------------------- roots */

typedef struct fw_root {
    wchar_t *path;    /* \\?\ form */
    wchar_t *display; /* normalized path as shown */
} fw_root;

/* Normalizes a root: absolute, '\' separators, no trailing '\' except for a
 * drive root, upper-case drive letter. */
static bool normalize_root(const char *utf8, fw_root *out)
{
    wchar_t *in = xxsnap_win_wide(utf8), *full = NULL;
    size_t n;
    bool ok = false;
    out->path = out->display = NULL;
    if (!in || !*in) goto done;
    for (n = 0; in[n]; ++n)
        if (in[n] == L'/') in[n] = L'\\';
    if (!wcsncmp(in, L"\\\\?\\", 4) || !wcsncmp(in, L"\\\\.\\", 4)) {
        /* Already a device path: keep it, display it without the prefix. */
        n = wcslen(in);
        while (n > 7 && in[n - 1] == L'\\') in[--n] = 0;
        out->path = _wcsdup(in);
        if (!_wcsnicmp(in + 4, L"UNC\\", 4)) {
            full = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
            if (full) {
                full[0] = L'\\';
                wcscpy(full + 1, in + 7);
            }
            out->display = full;
            full = NULL;
        } else out->display = _wcsdup(in + 4);
        ok = out->path && out->display;
        goto done;
    }
    if (((in[0] >= L'a' && in[0] <= L'z') || (in[0] >= L'A' && in[0] <= L'Z')) && in[1] == L':' && !in[2]) {
        wchar_t drive[4] = {in[0], L':', L'\\', 0};
        free(in);
        in = _wcsdup(drive);
        if (!in) goto done;
    }
    {
        DWORD need = GetFullPathNameW(in, 0, NULL, NULL), got;
        if (!need || need > FW_PATH_MAX) goto done;
        full = (wchar_t *)malloc((need + 1) * sizeof(wchar_t));
        if (!full) goto done;
        got = GetFullPathNameW(in, need + 1, full, NULL);
        if (!got || got > need) goto done;
    }
    n = wcslen(full);
    if (n >= 2 && full[1] == L':' && full[0] >= L'a' && full[0] <= L'z') full[0] = (wchar_t)(full[0] - 32);
    while (n > 0 && full[n - 1] == L'\\' && !(n == 3 && full[1] == L':')) {
        if (n >= 2 && full[0] == L'\\' && full[1] == L'\\' && n <= 3) break;
        full[--n] = 0;
    }
    if (!n) goto done;
    out->path = (wchar_t *)malloc((n + 9) * sizeof(wchar_t));
    if (!out->path) goto done;
    if (n >= 2 && full[0] == L'\\' && full[1] == L'\\') {
        wcscpy(out->path, L"\\\\?\\UNC\\");
        wcscat(out->path, full + 2);
    } else {
        wcscpy(out->path, L"\\\\?\\");
        wcscat(out->path, full);
    }
    out->display = full;
    full = NULL;
    ok = true;
done:
    free(in);
    free(full);
    if (!ok) {
        free(out->path);
        free(out->display);
        out->path = out->display = NULL;
    }
    return ok;
}

static void roots_free(fw_root *r, size_t n)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        free(r[i].path);
        free(r[i].display);
    }
    free(r);
}

static bool root_add(fw_root **list, size_t *count, const char *utf8, xxsnap_cap *cap)
{
    fw_root r, *p;
    size_t i;
    if (!normalize_root(utf8, &r)) {
        xxsnap_cap_warning(cap, "bad file root skipped: %s", utf8);
        return true;
    }
    for (i = 0; i < *count; ++i)
        if (!_wcsicmp((*list)[i].display, r.display)) {
            free(r.path);
            free(r.display);
            return true;
        }
    p = (fw_root *)realloc(*list, (*count + 1) * sizeof(*p));
    if (!p) {
        free(r.path);
        free(r.display);
        return false;
    }
    *list = p;
    p[(*count)++] = r;
    return true;
}

static bool collect_roots(xxsnap_cap *cap, const xxsnap_capture_options *o, fw_root **list, size_t *count)
{
    size_t i;
    *list = NULL;
    *count = 0;
    if (o->file_roots && o->file_root_count) {
        for (i = 0; i < o->file_root_count; ++i)
            if (o->file_roots[i] && !root_add(list, count, o->file_roots[i], cap)) return false;
        return true;
    }
    if (o->all_fixed_volumes) {
        DWORD mask = GetLogicalDrives();
        for (i = 0; i < 26; ++i) {
            wchar_t drive[4] = {(wchar_t)(L'A' + i), L':', L'\\', 0};
            char utf8[4] = {(char)('A' + i), ':', '\\', 0};
            if (!(mask & (1u << i)) || GetDriveTypeW(drive) != DRIVE_FIXED) continue;
            if (!root_add(list, count, utf8, cap)) return false;
        }
        if (*count) return true;
    }
    {
        wchar_t sys[MAX_PATH];
        char utf8[4] = "C:\\";
        DWORD n = GetEnvironmentVariableW(L"SystemDrive", sys, MAX_PATH);
        if (!(n == 2 && sys[1] == L':')) n = GetWindowsDirectoryW(sys, MAX_PATH);
        if (n >= 2 && n < MAX_PATH && sys[1] == L':' && sys[0] < 0x80) utf8[0] = (char)sys[0];
        return root_add(list, count, utf8, cap);
    }
}

/* Attributes, times, size and reparse tag of a root (FindFirstFile does not
 * work on a volume root). Returns 0 or the error code. */
static DWORD stat_root(const wchar_t *path, fw_entry *e)
{
    HANDLE h = CreateFileW(path, FILE_READ_ATTRIBUTES, FW_SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        FILE_BASIC_INFO b;
        FILE_STANDARD_INFO s;
        FILE_ATTRIBUTE_TAG_INFO t;
        bool ok = GetFileInformationByHandleEx(h, FileBasicInfo, &b, sizeof(b)) != 0;
        if (ok) {
            e->attributes = b.FileAttributes;
            e->created = b.CreationTime.QuadPart;
            e->modified = b.LastWriteTime.QuadPart;
            e->accessed = b.LastAccessTime.QuadPart;
            if (!(e->attributes & FILE_ATTRIBUTE_DIRECTORY) && GetFileInformationByHandleEx(h, FileStandardInfo, &s, sizeof(s))) e->size = s.EndOfFile.QuadPart;
            if ((e->attributes & FILE_ATTRIBUTE_REPARSE_POINT) && GetFileInformationByHandleEx(h, FileAttributeTagInfo, &t, sizeof(t))) e->reparse_tag = t.ReparseTag;
        }
        CloseHandle(h);
        if (ok) return 0;
    }
    {
        WIN32_FILE_ATTRIBUTE_DATA a;
        if (!GetFileAttributesExW(path, GetFileExInfoStandard, &a)) return GetLastError();
        e->attributes = a.dwFileAttributes;
        e->created = ft64(a.ftCreationTime);
        e->modified = ft64(a.ftLastWriteTime);
        e->accessed = ft64(a.ftLastAccessTime);
        if (!(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) e->size = (int64_t)(((uint64_t)a.nFileSizeHigh << 32) | a.nFileSizeLow);
        return 0;
    }
}

/* Emits one root and returns its pending directory (NULL when the root is not
 * walked). *st gets a database error. */
static fw_dir *emit_root(fw_ctx *c, fw_worker *w, const fw_root *r, xxsnap_status *st)
{
    fw_dir holder;
    fw_entry *e;
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    xxsnap_sb name, key;
    DWORD err;
    int64_t id;
    fw_dir *job = NULL;
    char error[256];

    memset(&holder, 0, sizeof(holder));
    xxsnap_sb_init(&holder.arena);
    xxsnap_sb_init(&name);
    xxsnap_sb_init(&key);
    *st = XXSNAP_OK;
    holder.entries = (fw_entry *)calloc(1, sizeof(fw_entry));
    if (!holder.entries || !xxsnap_win_wtf8(&name, r->display, wcslen(r->display)) || !xxsnap_win_key(&key, r->display, wcslen(r->display))) {
        *st = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    e = holder.entries;
    e->name = e->key = e->display = e->wname = e->target = e->owner = e->streams = FW_NONE;
    if (!arena_put(&holder.arena, name.data, name.size, &e->name, &e->name_len)) {
        *st = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    err = stat_root(r->path, e);
    if (err) {
        int state = err == ERROR_ACCESS_DENIED ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
        xxsnap_win_error_text(error, sizeof(error), err);
        id = xxsnap_cap_emit(c->cap, 0, key.data, key.size, name.data, name.size, XXSNAP_KIND_DIR, state, error, NULL);
        if (!id) *st = XXSNAP_DATABASE_ERROR;
        else count_add(state == XXSNAP_STATE_DENIED ? &c->denied : &c->errors, name.data, name.size);
        goto done;
    }
    /* A root is walked even when it is a link: the caller asked for that path. */
    e->kind = (e->attributes & FILE_ATTRIBUTE_DIRECTORY) ? XXSNAP_KIND_DIR : XXSNAP_KIND_FILE;
    if (e->kind == XXSNAP_KIND_DIR) {
        e->walk = 1;
        if ((e->attributes & FILE_ATTRIBUTE_RECALL_ON_OPEN) && !c->hydrate) {
            e->walk = 0;
            e->state = XXSNAP_STATE_ERROR;
            e->error = g_not_entered_cloud;
            count_add(&c->cloud_dirs, name.data, name.size);
        }
    }
    entry_details(w, r->path, &holder, e);
    entry_values(&holder, e, v);
    id = xxsnap_cap_emit(c->cap, 0, key.data, key.size, name.data, name.size, e->kind, e->state, e->error, v);
    if (!id) {
        *st = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    c->emitted++;
    if (e->walk) {
        xxsnap_sb disp;
        xxsnap_sb_init(&disp);
        if (xxsnap_escape_name(&disp, name.data, name.size)) job = dir_new(r->path, wcslen(r->path), NULL, 0, xxsnap_sb_cstr(&disp), disp.size, id, 1);
        xxsnap_sb_free(&disp);
        if (!job) *st = XXSNAP_OUT_OF_MEMORY;
    }
done:
    free(holder.entries);
    xxsnap_sb_free(&holder.arena);
    xxsnap_sb_free(&name);
    xxsnap_sb_free(&key);
    return job;
}

/* ------------------------------------------------------------ provider */

bool xxsnap_files_available(void)
{
    return true;
}

xxsnap_status xxsnap_files_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    fw_ctx c;
    fw_worker main_w, *workers = NULL;
    fw_root *roots = NULL;
    size_t root_count = 0, i;
    unsigned threads, started = 0;
    xxsnap_status st = XXSNAP_OK;
    xxsnap_sb list;
    bool threaded;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    c.hash = o->hash == XXSNAP_HASH_FULL || o->hash == XXSNAP_HASH_MAX_SIZE;
    c.hash_max = o->hash == XXSNAP_HASH_MAX_SIZE ? o->hash_max_size : UINT64_MAX;
    c.deep = o->deep;
    c.hydrate = o->hydrate;
    c.need_display = o->excludes && o->exclude_count;
    InitializeSRWLock(&c.lock);
    InitializeSRWLock(&c.owner_lock);
    InitializeConditionVariable(&c.cv_jobs);
    InitializeConditionVariable(&c.cv_done);
    InitializeConditionVariable(&c.cv_space);

    threads = o->threads;
    if (!threads) {
        threads = xxsnap_platform_cpu_count();
        if (threads > 8) threads = 8;
    }
    if (threads > FW_MAX_THREADS) threads = FW_MAX_THREADS;
    threaded = threads > 1;
    c.done_max = (size_t)threads * 4 + 16;

    xxsnap_sb_init(&list);
    if (!worker_init(&main_w, &c)) {
        worker_free(&main_w);
        return XXSNAP_OUT_OF_MEMORY;
    }
    main_w.on_main = true;
    {
        /* Initializes the static helpers of the key function on this thread. */
        xxsnap_sb k;
        xxsnap_sb_init(&k);
        xxsnap_win_key(&k, L"a", 1);
        xxsnap_sb_free(&k);
    }
    if (!collect_roots(cap, o, &roots, &root_count)) {
        st = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    for (i = 0; i < root_count; ++i) {
        if (i) xxsnap_sb_putc(&list, '\n');
        xxsnap_win_wtf8(&list, roots[i].display, wcslen(roots[i].display));
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&list));

    for (i = 0; i < root_count && st == XXSNAP_OK; ++i) {
        fw_dir *job = emit_root(&c, &main_w, &roots[i], &st);
        if (job) {
            job->next = c.jobs;
            c.jobs = job;
        }
    }
    if (st != XXSNAP_OK) goto done;

    if (threaded) {
        workers = (fw_worker *)calloc(threads, sizeof(*workers));
        if (!workers) {
            st = XXSNAP_OUT_OF_MEMORY;
            goto done;
        }
        for (started = 0; started < threads; ++started) {
            if (!worker_init(&workers[started], &c)) {
                worker_free(&workers[started]);
                break;
            }
            workers[started].thread = CreateThread(NULL, 256 * 1024, worker_main, &workers[started], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            if (!workers[started].thread) {
                worker_free(&workers[started]);
                break;
            }
        }
        if (!started) threaded = false;
    }

    if (!threaded) {
        while (c.jobs) {
            fw_dir *d = c.jobs;
            c.jobs = d->next;
            d->next = NULL;
            if (xxsnap_cap_stopped(cap)) {
                dir_free(d);
                st = XXSNAP_CANCELLED;
                break;
            }
            list_directory(&main_w, d);
            st = emit_dir(&c, d, false);
            dir_free(d);
            if (st != XXSNAP_OK) break;
        }
    } else {
        for (;;) {
            fw_dir *d;
            AcquireSRWLockExclusive(&c.lock);
            while (!c.done_head && (c.jobs || c.busy)) {
                SleepConditionVariableSRW(&c.cv_done, &c.lock, 100, 0);
                if (!c.done_head) {
                    ReleaseSRWLockExclusive(&c.lock);
                    if (xxsnap_cap_stopped(cap)) {
                        st = XXSNAP_CANCELLED;
                        AcquireSRWLockExclusive(&c.lock);
                        break;
                    }
                    AcquireSRWLockExclusive(&c.lock);
                }
            }
            if (st != XXSNAP_OK || !c.done_head) {
                ReleaseSRWLockExclusive(&c.lock);
                break;
            }
            d = c.done_head;
            c.done_head = d->next;
            if (!c.done_head) c.done_tail = NULL;
            c.done_count--;
            c.done_entries -= d->count;
            WakeAllConditionVariable(&c.cv_space);
            ReleaseSRWLockExclusive(&c.lock);
            d->next = NULL;
            st = emit_dir(&c, d, true);
            dir_free(d);
            if (st == XXSNAP_OK && xxsnap_cap_stopped(cap)) st = XXSNAP_CANCELLED;
            if (st != XXSNAP_OK) break;
        }
    }

done:
    /* Stop and join the workers, free what is left. */
    if (workers) {
        AcquireSRWLockExclusive(&c.lock);
        c.quit = true;
        if (st != XXSNAP_OK) InterlockedExchange(&c.stop, 1);
        WakeAllConditionVariable(&c.cv_jobs);
        WakeAllConditionVariable(&c.cv_space);
        ReleaseSRWLockExclusive(&c.lock);
        for (i = 0; i < started; ++i) {
            WaitForSingleObject(workers[i].thread, INFINITE);
            CloseHandle(workers[i].thread);
        }
    }
    while (c.jobs) {
        fw_dir *n = c.jobs->next;
        dir_free(c.jobs);
        c.jobs = n;
    }
    while (c.done_head) {
        fw_dir *n = c.done_head->next;
        dir_free(c.done_head);
        c.done_head = n;
    }
    for (i = 0; i < started; ++i) {
        count_merge(&main_w.unhashed, &workers[i].unhashed);
        count_merge(&main_w.cloud_unhashed, &workers[i].cloud_unhashed);
        count_merge(&main_w.no_deep, &workers[i].no_deep);
        worker_free(&workers[i]);
    }
    free(workers);
    if (st == XXSNAP_OK) {
        count_warn(cap, &c.denied, "folders could not be listed (access denied)");
        count_warn(cap, &c.errors, "folders could not be listed completely (errors)");
        count_warn(cap, &c.cloud_dirs, "cloud folders not entered (they download on open; use --hydrate)");
        count_warn(cap, &c.too_deep, "folders deeper than 4096 levels not entered");
        count_warn(cap, &main_w.unhashed, "files not hashed: open or read failed (locked or denied)");
        count_warn(cap, &main_w.cloud_unhashed, "files not hashed: cloud placeholders or offline files (reading would download them)");
        count_warn(cap, &main_w.no_deep, "entries without deep details: open failed");
    }
    count_free(&c.denied);
    count_free(&c.errors);
    count_free(&c.cloud_dirs);
    count_free(&c.too_deep);
    for (i = 0; i < c.owner_count; ++i) {
        free(c.owners[i].sid);
        free(c.owners[i].text);
    }
    free(c.owners);
    worker_free(&main_w);
    roots_free(roots, root_count);
    xxsnap_sb_free(&list);
    if (st == XXSNAP_OUT_OF_MEMORY) xxsnap_cap_warning(cap, "out of memory");
    if (st == XXSNAP_OK && xxsnap_cap_stopped(cap)) st = XXSNAP_CANCELLED;
    return st;
}

#endif
