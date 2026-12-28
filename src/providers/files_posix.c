/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Files provider, Linux and macOS.
 *
 * A depth-first walk with openat + fdopendir + readdir; every entry is
 * examined with fstatat(AT_SYMLINK_NOFOLLOW) (Linux: statx for the birth
 * time when the C library has it) relative to its open parent, so path
 * length is never a limit for the walk itself. Symbolic links are recorded
 * with their target (readlinkat) and never followed. Keys are the raw name
 * bytes (case-sensitive), names are stored as raw bytes.
 *
 * Roots: options->file_roots, else the system root.
 *  - Linux: "/" on one file system. Whenever a root is "/", /proc, /sys, /dev
 *    and /run are recorded but not entered (also with one_filesystem off:
 *    reading /proc files can block or be huge).
 *  - macOS: "/" (the sealed system volume) and "/System/Volumes/Data" (the
 *    data volume) as two roots. Firmlinks (/Users, /Applications, /Library,
 *    /private, ... listed in /usr/share/firmlinks) make data-volume folders
 *    appear inside "/". They sit on the data volume's device, so while "/" is
 *    walked every folder on the data volume's device is recorded but not
 *    entered (state error, "walked under /System/Volumes/Data"): the data
 *    volume is captured exactly once, under its own root, whatever
 *    one_filesystem says. Dataless (iCloud placeholder) folders are not
 *    entered and dataless files never read unless options->hydrate.
 *  - one_filesystem (default true): a folder on another device than its root
 *    is recorded and not entered.
 *
 * Fields: mode, uid, gid, size, modified, accessed, changed, created (macOS
 * st_birthtimespec, Linux statx btime), inode, device, links, flags (macOS
 * st_flags), target; sha256 with options->hash; deep mode: xattrs as sorted
 * "name=sha256-of-value;..." (Linux: includes security.capability).
 *
 * The walk is single-threaded (options->threads is ignored here).
 *
 * Tested on Linux (2026-11-21, WSL Ubuntu 26.04, ext4): tests/live_files_posix.c
 * and `find / -xdev` (same 522,254 entries). Not compiled or run on macOS.
 * Still unverified: the statx fallback, the macOS firmlink/data-volume
 * handling and dataless flags, macOS xattrs, behaviour at EMFILE (one descriptor
 * is held per directory level of the current path; deeper trees than the
 * descriptor limit get error nodes), and xattrs of entries whose path is
 * longer than PATH_MAX (they are left unknown). */
#include "../xxsnap_internal.h"

#ifndef _WIN32

#if defined(__linux__) || defined(__APPLE__)

#include <xxfclib/algo/sha/xx_sha.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/sysmacros.h>
#endif

#define FP_HASH_BUFFER (1024u * 1024u)
#define FP_XATTR_VALUE_MAX (16u * 1024u * 1024u)
#define FP_XATTR_LIST_MAX (1024u * 1024u)
#define FP_LINK_MAX (64u * 1024u)
#define FP_STATUS_EVERY 1000u
#define FP_STOP_EVERY 256u

#if defined(__APPLE__)
#define FP_MTIME(st) ((st).st_mtimespec)
#define FP_ATIME(st) ((st).st_atimespec)
#define FP_CTIME(st) ((st).st_ctimespec)
#else
#define FP_MTIME(st) ((st).st_mtim)
#define FP_ATIME(st) ((st).st_atim)
#define FP_CTIME(st) ((st).st_ctim)
#endif

static const char g_not_entered_fs[] = "not entered: another file system (one_filesystem)";
static const char g_not_entered_virtual[] = "not entered: virtual file system";
static const char g_not_entered_data[] = "not entered: on the data volume (walked under /System/Volumes/Data)";
static const char g_not_entered_dataless[] = "not entered: dataless cloud folder that downloads on open (use --hydrate)";
static const char g_not_entered_depth[] = "not entered: deeper than 4096 levels";

/* ----------------------------------------------------------------- types */

typedef struct fp_stat {
    uint32_t mode;
    int64_t uid, gid, size, inode, device, links, flags;
    int64_t mtime, atime, ctime, btime;
    bool has_btime, has_flags;
} fp_stat;

typedef struct fp_count {
    uint64_t n;
    char *first;
} fp_count;

typedef struct fp_sub {
    char *name;
    size_t len;
    int64_t node;
} fp_sub;

typedef struct fp_frame {
    DIR *dir;
    int64_t node;
    char *raw, *display; /* raw path bytes, display path */
    size_t raw_len, display_len;
    fp_sub *subs;
    size_t sub_count, sub_capacity, sub_index;
    uint32_t depth;
    bool listed;
} fp_frame;

typedef struct fp_ctx {
    xxsnap_cap *cap;
    bool hash, deep, hydrate, one_fs, need_display;
    uint64_t hash_max;
    bool linux_default;       /* Linux root "/": skip the virtual file systems */
    bool mac_default;         /* default macOS roots */
    bool walking_system_root; /* macOS: the current root is "/" */
    bool have_output_id;
    int64_t output_dev, output_inode; /* Active writer, excluded by identity. */
    int64_t data_dev;         /* macOS data volume device, -1 = none */
    int64_t root_dev;
    uint8_t *buffer;
    xxsnap_sb tmp, tmp2;
    fp_count denied, errors, unhashed, cloud_unhashed, cloud_dirs, no_xattrs, too_deep;
    uint64_t emitted, next_status;
} fp_ctx;

/* --------------------------------------------------------------- helpers */

static void fp_error(char *out, size_t capacity, int e)
{
    snprintf(out, capacity, "%s (errno %d)", strerror(e), e);
}

static void count_add(fp_count *c, const char *path)
{
    if (!c->n++ && path) c->first = xxsnap_strdup(path);
}

static void count_free(fp_count *c)
{
    free(c->first);
    memset(c, 0, sizeof(*c));
}

static void count_warn(xxsnap_cap *cap, const fp_count *c, const char *what)
{
    if (!c->n) return;
    if (c->first) xxsnap_cap_warning(cap, "%llu %s (first: %s)", (unsigned long long)c->n, what, c->first);
    else xxsnap_cap_warning(cap, "%llu %s", (unsigned long long)c->n, what);
}

static int state_of(int e)
{
    return (e == EACCES || e == EPERM) ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
}

static bool is_output(const fp_ctx *c, const fp_stat *s)
{
    return c->have_output_id && s->device == c->output_dev && s->inode == c->output_inode;
}

static bool join_raw(xxsnap_sb *out, const char *parent, size_t parent_len, const char *name, size_t name_len)
{
    xxsnap_sb_clear(out);
    if (!xxsnap_sb_append(out, parent, parent_len)) return false;
    if ((!parent_len || parent[parent_len - 1] != '/') && !xxsnap_sb_putc(out, '/')) return false;
    return xxsnap_sb_append(out, name, name_len);
}

static bool join_display(xxsnap_sb *out, const char *parent, size_t parent_len, const char *name, size_t name_len)
{
    xxsnap_sb_clear(out);
    if (!xxsnap_sb_append(out, parent, parent_len)) return false;
    if ((!parent_len || parent[parent_len - 1] != '/') && !xxsnap_sb_putc(out, '/')) return false;
    return xxsnap_escape_posix_name(out, name, name_len);
}

static int kind_of(uint32_t mode)
{
    if (S_ISDIR(mode)) return XXSNAP_KIND_DIR;
    if (S_ISLNK(mode)) return XXSNAP_KIND_SYMLINK;
    if (S_ISCHR(mode) || S_ISBLK(mode)) return XXSNAP_KIND_DEVICE;
    if (S_ISFIFO(mode)) return XXSNAP_KIND_FIFO;
    if (S_ISSOCK(mode)) return XXSNAP_KIND_SOCKET;
    return XXSNAP_KIND_FILE;
}

/* lstat (follow = false) or stat relative to dirfd. Returns 0 or errno. */
static int fp_stat_at(int dirfd, const char *name, bool follow, fp_stat *out)
{
    struct stat st;
    int flags = follow ? 0 : AT_SYMLINK_NOFOLLOW;
    memset(out, 0, sizeof(*out));
#if defined(__linux__) && defined(STATX_BTIME) && defined(STATX_BASIC_STATS)
    {
        static int no_statx; /* cache: the kernel has no statx */
        struct statx sx;
        if (!no_statx) {
            int sflags = flags;
#ifdef AT_NO_AUTOMOUNT
            sflags |= AT_NO_AUTOMOUNT;
#endif
            if (statx(dirfd, name, sflags, STATX_BASIC_STATS | STATX_BTIME, &sx) == 0) {
                out->mode = sx.stx_mode;
                out->uid = sx.stx_uid;
                out->gid = sx.stx_gid;
                out->size = (int64_t)sx.stx_size;
                out->inode = (int64_t)sx.stx_ino;
                out->device = (int64_t)makedev(sx.stx_dev_major, sx.stx_dev_minor);
                out->links = (int64_t)sx.stx_nlink;
                out->mtime = xxsnap_unix_to_filetime(sx.stx_mtime.tv_sec, sx.stx_mtime.tv_nsec);
                out->atime = xxsnap_unix_to_filetime(sx.stx_atime.tv_sec, sx.stx_atime.tv_nsec);
                out->ctime = xxsnap_unix_to_filetime(sx.stx_ctime.tv_sec, sx.stx_ctime.tv_nsec);
                if (sx.stx_mask & STATX_BTIME) {
                    out->btime = xxsnap_unix_to_filetime(sx.stx_btime.tv_sec, sx.stx_btime.tv_nsec);
                    out->has_btime = true;
                }
                return 0;
            }
            if (errno != ENOSYS) return errno;
            no_statx = 1;
        }
    }
#endif
#if defined(__linux__) && defined(AT_NO_AUTOMOUNT)
    flags |= AT_NO_AUTOMOUNT;
#endif
    if (fstatat(dirfd, name, &st, flags) != 0) return errno;
    out->mode = (uint32_t)st.st_mode;
    out->uid = (int64_t)st.st_uid;
    out->gid = (int64_t)st.st_gid;
    out->size = (int64_t)st.st_size;
    out->inode = (int64_t)st.st_ino;
    out->device = (int64_t)st.st_dev;
    out->links = (int64_t)st.st_nlink;
    out->mtime = xxsnap_unix_to_filetime((int64_t)FP_MTIME(st).tv_sec, (int64_t)FP_MTIME(st).tv_nsec);
    out->atime = xxsnap_unix_to_filetime((int64_t)FP_ATIME(st).tv_sec, (int64_t)FP_ATIME(st).tv_nsec);
    out->ctime = xxsnap_unix_to_filetime((int64_t)FP_CTIME(st).tv_sec, (int64_t)FP_CTIME(st).tv_nsec);
#if defined(__APPLE__)
    out->btime = xxsnap_unix_to_filetime((int64_t)st.st_birthtimespec.tv_sec, (int64_t)st.st_birthtimespec.tv_nsec);
    out->has_btime = true;
    out->flags = (int64_t)st.st_flags;
    out->has_flags = true;
#endif
    return 0;
}

static bool is_dataless(const fp_stat *s)
{
#if defined(__APPLE__) && defined(SF_DATALESS)
    return s->has_flags && (s->flags & SF_DATALESS) != 0;
#else
    (void)s;
    return false;
#endif
}

/* ------------------------------------------------------- content and xattrs */

/* 1 = hashed, 0 = failed, -1 = cancelled. */
static int hash_at(fp_ctx *c, int dirfd, const char *name, const fp_stat *expect, uint8_t *digest)
{
    xx_sha256_context sha;
    struct stat st;
    int fd, flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY, r = 1;
#if defined(__linux__) && defined(O_NOATIME)
    fd = openat(dirfd, name, flags | O_NOATIME);
    if (fd < 0 && errno == EPERM) fd = openat(dirfd, name, flags);
#else
    fd = openat(dirfd, name, flags);
#endif
    if (fd < 0) return 0;
    /* The entry may have been replaced since it was examined. */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || (int64_t)st.st_ino != expect->inode) {
        close(fd);
        return 0;
    }
    if (!c->buffer) {
        c->buffer = (uint8_t *)malloc(FP_HASH_BUFFER);
        if (!c->buffer) {
            close(fd);
            return 0;
        }
    }
    if (!xx_sha256_init(&sha)) {
        close(fd);
        return 0;
    }
    for (;;) {
        ssize_t got;
        if (xxsnap_cap_stopped(c->cap)) {
            r = -1;
            break;
        }
        got = read(fd, c->buffer, FP_HASH_BUFFER);
        if (got < 0) {
            if (errno == EINTR) continue;
            r = 0;
            break;
        }
        if (got == 0) break;
        xx_sha256_update(&sha, c->buffer, (size_t)got);
    }
    close(fd);
    if (r == 1 && !xx_sha256_final(&sha, digest, 32)) r = 0;
    return r;
}

static ssize_t fp_listxattr(const char *path, char *buf, size_t size)
{
#if defined(__APPLE__)
    return listxattr(path, buf, size, XATTR_NOFOLLOW);
#else
    return llistxattr(path, buf, size);
#endif
}

static ssize_t fp_getxattr(const char *path, const char *name, void *buf, size_t size)
{
#if defined(__APPLE__)
    return getxattr(path, name, buf, size, 0, XATTR_NOFOLLOW);
#else
    return lgetxattr(path, name, buf, size);
#endif
}

static int cmp_cstr(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* "name=sha256;..." of every extended attribute, sorted by name. */
static bool xattrs_text(const char *path, xxsnap_sb *out)
{
    char *names = NULL, **list = NULL;
    uint8_t *value = NULL;
    ssize_t n = -1;
    size_t count = 0, i, pos, tries;
    bool ok = false;
    xxsnap_sb_clear(out);
    for (tries = 0; tries < 4; ++tries) {
        ssize_t need = fp_listxattr(path, NULL, 0);
        char *p;
        if (need < 0) {
            if (errno == ENOTSUP
#ifdef ENOATTR
                || errno == ENOATTR
#endif
            ) {
                ok = xxsnap_sb_reserve(out, 0);
                goto done;
            }
            goto done;
        }
        if (need == 0) {
            ok = xxsnap_sb_reserve(out, 0);
            goto done;
        }
        if ((size_t)need > FP_XATTR_LIST_MAX) goto done;
        p = (char *)realloc(names, (size_t)need + 1);
        if (!p) goto done;
        names = p;
        n = fp_listxattr(path, names, (size_t)need);
        if (n >= 0) break;
        if (errno != ERANGE) goto done;
    }
    if (n < 0) goto done;
    names[n] = 0;
    for (pos = 0; pos < (size_t)n; pos += strlen(names + pos) + 1) count++;
    list = (char **)calloc(count ? count : 1, sizeof(char *));
    if (!list) goto done;
    count = 0;
    for (pos = 0; pos < (size_t)n; pos += strlen(names + pos) + 1)
        if (names[pos]) list[count++] = names + pos;
    qsort(list, count, sizeof(char *), cmp_cstr);
    for (i = 0; i < count; ++i) {
        ssize_t vs = fp_getxattr(path, list[i], NULL, 0);
        uint8_t digest[32];
        if (i) xxsnap_sb_putc(out, ';');
        xxsnap_escape_name(out, list[i], strlen(list[i]));
        xxsnap_sb_putc(out, '=');
        if (vs < 0) {
            xxsnap_sb_puts(out, "?");
            continue;
        }
        if ((size_t)vs > FP_XATTR_VALUE_MAX) {
            xxsnap_sb_printf(out, "(%lld bytes)", (long long)vs);
            continue;
        }
        if (vs > 0) {
            size_t room = (size_t)vs;
            uint8_t *p = (uint8_t *)realloc(value, room + 1);
            if (!p) goto done;
            value = p;
            /* A value that grew since the size query fails with ERANGE; never trust a larger result. */
            vs = fp_getxattr(path, list[i], value, room);
            if (vs > (ssize_t)room) vs = -1;
        }
        /* An empty value is not read again: getxattr with size 0 only reports the current size. */
        if (vs < 0 || !xx_sha256_memory(vs ? value : (const uint8_t *)"", (size_t)vs, digest)) {
            xxsnap_sb_puts(out, "?");
            continue;
        }
        xxsnap_hex(out, digest, 32);
    }
    ok = !out->failed;
done:
    free(names);
    free(list);
    free(value);
    return ok;
}

/* Symbolic link target (escaped for display: it may be any bytes). */
static bool read_target(int dirfd, const char *name, xxsnap_sb *out)
{
    size_t size = 256;
    char *buf = NULL;
    bool ok = false;
    xxsnap_sb_clear(out);
    for (;;) {
        char *p = (char *)realloc(buf, size);
        ssize_t n;
        if (!p) break;
        buf = p;
        n = readlinkat(dirfd, name, buf, size);
        if (n < 0) break;
        if ((size_t)n < size) {
            ok = xxsnap_escape_name(out, buf, (size_t)n);
            break;
        }
        if (size >= FP_LINK_MAX) break;
        size *= 4;
    }
    free(buf);
    return ok;
}

/* ------------------------------------------------------------------ emit */

static void stat_values(const fp_stat *s, xxsnap_value *v)
{
    size_t i;
    for (i = 0; i < XXSNAP_FILE_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_FILE_SIZE], s->size);
    if (s->has_btime) xxsnap_v_int(&v[XXSNAP_FILE_CREATED], s->btime);
    xxsnap_v_int(&v[XXSNAP_FILE_MODIFIED], s->mtime);
    xxsnap_v_int(&v[XXSNAP_FILE_ACCESSED], s->atime);
    xxsnap_v_int(&v[XXSNAP_FILE_CHANGED], s->ctime);
    xxsnap_v_int(&v[XXSNAP_FILE_MODE], s->mode);
    xxsnap_v_int(&v[XXSNAP_FILE_UID], s->uid);
    xxsnap_v_int(&v[XXSNAP_FILE_GID], s->gid);
    xxsnap_v_int(&v[XXSNAP_FILE_INODE], s->inode);
    xxsnap_v_int(&v[XXSNAP_FILE_DEVICE], s->device);
    xxsnap_v_int(&v[XXSNAP_FILE_LINKS], s->links);
    if (s->has_flags) xxsnap_v_int(&v[XXSNAP_FILE_FLAGS], s->flags);
}

/* Why a directory is not entered (NULL = it is walked). */
static const char *skip_reason(fp_ctx *c, const fp_frame *parent, const char *name, const fp_stat *s)
{
    if (c->linux_default && parent && parent->depth == 0 && (!strcmp(name, "proc") || !strcmp(name, "sys") || !strcmp(name, "dev") || !strcmp(name, "run")))
        return g_not_entered_virtual;
    if (c->mac_default && c->walking_system_root && c->data_dev >= 0 && s->device == c->data_dev) return g_not_entered_data;
    if (c->one_fs && s->device != c->root_dev) return g_not_entered_fs;
    if (is_dataless(s) && !c->hydrate) return g_not_entered_dataless;
    return NULL;
}

static bool frame_add_sub(fp_frame *f, const char *name, size_t len, int64_t node)
{
    if (f->sub_count == f->sub_capacity) {
        size_t nc = f->sub_capacity ? f->sub_capacity * 2 : 16;
        fp_sub *p = (fp_sub *)realloc(f->subs, nc * sizeof(*p));
        if (!p) return false;
        f->subs = p;
        f->sub_capacity = nc;
    }
    f->subs[f->sub_count].name = xxsnap_strndup(name, len);
    if (!f->subs[f->sub_count].name) return false;
    f->subs[f->sub_count].len = len;
    f->subs[f->sub_count].node = node;
    f->sub_count++;
    return true;
}

static void frame_free(fp_frame *f)
{
    size_t i;
    if (f->dir) closedir(f->dir);
    for (i = 0; i < f->sub_count; ++i) free(f->subs[i].name);
    free(f->subs);
    free(f->raw);
    free(f->display);
    memset(f, 0, sizeof(*f));
}

/* Emits one entry of f. */
static xxsnap_status emit_entry(fp_ctx *c, fp_frame *f, const char *name, size_t len, unsigned char d_type)
{
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    fp_stat s;
    xxsnap_sb target, xattrs, display;
    uint8_t digest[32];
    const char *error = NULL;
    char error_buf[256];
    int kind, state = XXSNAP_STATE_OK, e, dfd = dirfd(f->dir);
    int64_t id;
    bool walk = false;
    xxsnap_status st = XXSNAP_OK;

    xxsnap_sb_init(&target);
    xxsnap_sb_init(&xattrs);
    xxsnap_sb_init(&display);
    if (c->need_display) {
        if (!join_display(&display, f->display, f->display_len, name, len)) {
            st = XXSNAP_OUT_OF_MEMORY;
            goto done;
        }
        if (xxsnap_cap_excluded(c->cap, display.data)) goto done;
    }
    e = fp_stat_at(dfd, name, false, &s);
    if (e) {
        /* vanished or unreadable: record it with what readdir said */
        kind = d_type == DT_DIR ? XXSNAP_KIND_DIR : d_type == DT_LNK ? XXSNAP_KIND_SYMLINK : XXSNAP_KIND_FILE;
        fp_error(error_buf, sizeof(error_buf), e);
        id = xxsnap_cap_emit(c->cap, f->node, name, len, name, len, kind, state_of(e), error_buf, NULL);
        if (!id) st = XXSNAP_DATABASE_ERROR;
        else c->emitted++;
        goto done;
    }
    if (is_output(c, &s)) goto done;
    kind = kind_of(s.mode);
    stat_values(&s, v);
    if (kind == XXSNAP_KIND_SYMLINK && read_target(dfd, name, &target)) xxsnap_v_text(&v[XXSNAP_FILE_TARGET], xxsnap_sb_cstr(&target), target.size);
    if (kind == XXSNAP_KIND_FILE && S_ISREG(s.mode) && c->hash && (uint64_t)s.size <= c->hash_max) {
        if (is_dataless(&s) && !c->hydrate) {
            if (!display.size) join_display(&display, f->display, f->display_len, name, len);
            count_add(&c->cloud_unhashed, xxsnap_sb_cstr(&display));
        } else {
            int r = hash_at(c, dfd, name, &s, digest);
            if (r > 0) xxsnap_v_blob(&v[XXSNAP_FILE_SHA256], digest, 32);
            else if (r < 0) {
                st = XXSNAP_CANCELLED;
                goto done;
            } else {
                if (!display.size) join_display(&display, f->display, f->display_len, name, len);
                count_add(&c->unhashed, xxsnap_sb_cstr(&display));
            }
        }
    }
    if (c->deep) {
        if (join_raw(&c->tmp2, f->raw, f->raw_len, name, len) && xattrs_text(c->tmp2.data, &xattrs))
            xxsnap_v_text(&v[XXSNAP_FILE_XATTRS], xxsnap_sb_cstr(&xattrs), xattrs.size);
        else {
            if (!display.size) join_display(&display, f->display, f->display_len, name, len);
            count_add(&c->no_xattrs, xxsnap_sb_cstr(&display));
        }
    }
    if (kind == XXSNAP_KIND_DIR) {
        error = skip_reason(c, f, name, &s);
        if (error) {
            state = XXSNAP_STATE_ERROR;
            if (error == g_not_entered_dataless) {
                if (!display.size) join_display(&display, f->display, f->display_len, name, len);
                count_add(&c->cloud_dirs, xxsnap_sb_cstr(&display));
            }
        } else if (f->depth + 1 >= XXSNAP_MAX_DEPTH) {
            error = g_not_entered_depth;
            state = XXSNAP_STATE_ERROR;
            count_add(&c->too_deep, f->display);
        } else walk = true;
    }
    id = xxsnap_cap_emit(c->cap, f->node, name, len, name, len, kind, state, error, v);
    if (!id) {
        st = XXSNAP_DATABASE_ERROR;
        goto done;
    }
    c->emitted++;
    if (walk && !frame_add_sub(f, name, len, id)) {
        if (!xxsnap_cap_set_state(c->cap, id, XXSNAP_STATE_ERROR, "out of memory")) st = XXSNAP_DATABASE_ERROR;
    }
done:
    xxsnap_sb_free(&target);
    xxsnap_sb_free(&xattrs);
    xxsnap_sb_free(&display);
    return st;
}

/* Reads every entry of f and emits them. */
static xxsnap_status list_frame(fp_ctx *c, fp_frame *f)
{
    xxsnap_sb names;
    unsigned char *types = NULL;
    size_t count = 0, cap = 0, pos, i;
    xxsnap_status st = XXSNAP_OK;
    xxsnap_sb_init(&names);
    if (c->emitted >= c->next_status) {
        c->next_status = c->emitted + FP_STATUS_EVERY;
        xxsnap_cap_status(c->cap, f->display);
    }
    for (;;) {
        struct dirent *de;
        size_t n;
        errno = 0;
        de = readdir(f->dir);
        if (!de) {
            if (errno) {
                char text[256];
                fp_error(text, sizeof(text), errno);
                if (!xxsnap_cap_set_state(c->cap, f->node, XXSNAP_STATE_ERROR, text)) st = XXSNAP_DATABASE_ERROR;
                count_add(&c->errors, f->display);
            }
            break;
        }
        if (de->d_name[0] == '.' && (!de->d_name[1] || (de->d_name[1] == '.' && !de->d_name[2]))) continue;
        n = strlen(de->d_name);
        if (count == cap) {
            size_t nc = cap ? cap * 2 : 64;
            unsigned char *p = (unsigned char *)realloc(types, nc);
            if (!p) {
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            types = p;
            cap = nc;
        }
        if (!xxsnap_sb_append(&names, de->d_name, n + 1)) {
            st = XXSNAP_OUT_OF_MEMORY;
            break;
        }
#if defined(_DIRENT_HAVE_D_TYPE) || defined(DT_DIR)
        types[count++] = de->d_type;
#else
        types[count++] = 0;
#endif
    }
    for (i = 0, pos = 0; st == XXSNAP_OK && i < count; ++i) {
        const char *name = names.data + pos;
        size_t n = strlen(name);
        pos += n + 1;
        if ((i % FP_STOP_EVERY) == FP_STOP_EVERY - 1 && xxsnap_cap_stopped(c->cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        st = emit_entry(c, f, name, n, types[i]);
    }
    free(types);
    xxsnap_sb_free(&names);
    return st;
}

/* Walks one root depth first with an explicit stack of open directories. */
static xxsnap_status walk(fp_ctx *c, const char *root)
{
    fp_frame *stack = NULL;
    size_t depth = 0, capacity = 0;
    xxsnap_value v[XXSNAP_FILE_FIELD_COUNT];
    fp_stat s;
    char error[256];
    int e, fd, kind;
    int64_t id;
    xxsnap_status st = XXSNAP_OK;
    size_t root_len = strlen(root);

    if (c->need_display) {
        xxsnap_sb_clear(&c->tmp);
        if (!xxsnap_escape_posix_name(&c->tmp, root, root_len)) return XXSNAP_OUT_OF_MEMORY;
        if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&c->tmp))) return XXSNAP_OK;
    }
    e = fp_stat_at(AT_FDCWD, root, true, &s);
    if (e) {
        fp_error(error, sizeof(error), e);
        id = xxsnap_cap_emit(c->cap, 0, root, root_len, root, root_len, XXSNAP_KIND_DIR, state_of(e), error, NULL);
        if (!id) return XXSNAP_DATABASE_ERROR;
        count_add(state_of(e) == XXSNAP_STATE_DENIED ? &c->denied : &c->errors, root);
        return XXSNAP_OK;
    }
    if (is_output(c, &s)) return XXSNAP_OK;
    c->root_dev = s.device;
    kind = S_ISDIR(s.mode) ? XXSNAP_KIND_DIR : kind_of(s.mode);
    stat_values(&s, v);
    if (kind == XXSNAP_KIND_FILE && S_ISREG(s.mode) && c->hash && (uint64_t)s.size <= c->hash_max && !is_dataless(&s)) {
        uint8_t digest[32];
        if (hash_at(c, AT_FDCWD, root, &s, digest) > 0) xxsnap_v_blob(&v[XXSNAP_FILE_SHA256], digest, 32);
        else count_add(&c->unhashed, root);
        id = xxsnap_cap_emit(c->cap, 0, root, root_len, root, root_len, kind, XXSNAP_STATE_OK, NULL, v);
        return id ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
    }
    if (kind != XXSNAP_KIND_DIR) {
        id = xxsnap_cap_emit(c->cap, 0, root, root_len, root, root_len, kind, XXSNAP_STATE_OK, NULL, v);
        return id ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
    }
    if (is_dataless(&s) && !c->hydrate) {
        id = xxsnap_cap_emit(c->cap, 0, root, root_len, root, root_len, kind, XXSNAP_STATE_ERROR, g_not_entered_dataless, v);
        return id ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
    }
    id = xxsnap_cap_emit(c->cap, 0, root, root_len, root, root_len, kind, XXSNAP_STATE_OK, NULL, v);
    if (!id) return XXSNAP_DATABASE_ERROR;
    c->emitted++;
    fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    stack = (fp_frame *)calloc(16, sizeof(fp_frame));
    if (!stack) {
        if (fd >= 0) close(fd);
        return XXSNAP_OUT_OF_MEMORY;
    }
    capacity = 16;
    if (fd >= 0) stack[0].dir = fdopendir(fd);
    if (!stack[0].dir) {
        e = errno;
        if (fd >= 0) close(fd);
        fp_error(error, sizeof(error), e);
        free(stack);
        count_add(state_of(e) == XXSNAP_STATE_DENIED ? &c->denied : &c->errors, root);
        return xxsnap_cap_set_state(c->cap, id, state_of(e), error) ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
    }
    stack[0].node = id;
    stack[0].raw = xxsnap_strndup(root, root_len);
    stack[0].raw_len = root_len;
    {
        xxsnap_sb d;
        xxsnap_sb_init(&d);
        xxsnap_escape_posix_name(&d, root, root_len);
        stack[0].display_len = d.size;
        stack[0].display = xxsnap_sb_take(&d);
    }
    if (!stack[0].raw || !stack[0].display) {
        frame_free(&stack[0]);
        free(stack);
        return XXSNAP_OUT_OF_MEMORY;
    }
    depth = 1;

    while (depth && st == XXSNAP_OK) {
        fp_frame *f = &stack[depth - 1];
        if (!f->listed) {
            f->listed = true;
            st = list_frame(c, f);
            continue;
        }
        if (f->sub_index < f->sub_count) {
            fp_sub *sub = &f->subs[f->sub_index++];
            fp_frame *nf;
            DIR *dir = NULL;
            int cfd = openat(dirfd(f->dir), sub->name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (cfd >= 0) dir = fdopendir(cfd);
            if (!dir) {
                xxsnap_sb d;
                e = errno;
                if (cfd >= 0) close(cfd);
                fp_error(error, sizeof(error), e);
                if (!xxsnap_cap_set_state(c->cap, sub->node, state_of(e), error)) {
                    st = XXSNAP_DATABASE_ERROR;
                    break;
                }
                xxsnap_sb_init(&d);
                join_display(&d, f->display, f->display_len, sub->name, sub->len);
                count_add(state_of(e) == XXSNAP_STATE_DENIED ? &c->denied : &c->errors, xxsnap_sb_cstr(&d));
                xxsnap_sb_free(&d);
                continue;
            }
            if (depth == capacity) {
                fp_frame *p = (fp_frame *)realloc(stack, capacity * 2 * sizeof(*p));
                if (!p) {
                    closedir(dir);
                    st = XXSNAP_OUT_OF_MEMORY;
                    break;
                }
                stack = p;
                memset(stack + capacity, 0, capacity * sizeof(*p));
                capacity *= 2;
                f = &stack[depth - 1];
                sub = &f->subs[f->sub_index - 1];
            }
            nf = &stack[depth];
            memset(nf, 0, sizeof(*nf));
            nf->dir = dir;
            nf->node = sub->node;
            nf->depth = f->depth + 1;
            if (!join_raw(&c->tmp, f->raw, f->raw_len, sub->name, sub->len)) {
                closedir(dir);
                nf->dir = NULL;
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            nf->raw_len = c->tmp.size;
            nf->raw = xxsnap_sb_take(&c->tmp);
            if (!join_display(&c->tmp, f->display, f->display_len, sub->name, sub->len)) {
                frame_free(nf);
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            nf->display_len = c->tmp.size;
            nf->display = xxsnap_sb_take(&c->tmp);
            if (!nf->raw || !nf->display) {
                frame_free(nf);
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            depth++;
            continue;
        }
        frame_free(f);
        depth--;
    }
    while (depth) frame_free(&stack[--depth]);
    free(stack);
    return st;
}

/* Absolute, without redundant separators or '.' components. Keep '..'
 * components: cancelling them could change resolution through a symlink.
 * A failing final '.' keeps its directory requirement for the walk to report.
 * No trailing '/' except for "/". Caller frees. */
static char *normalize_root(const char *root)
{
    xxsnap_sb sb;
    size_t n, read, written, prefix, tail;
    bool keep_final_dot = false;
    xxsnap_sb_init(&sb);
    if (!root || !*root) return NULL;
    if (root[0] != '/') {
        size_t size = 256;
        char *cwd = NULL;
        for (;;) {
            char *p = (char *)realloc(cwd, size);
            if (!p) {
                free(cwd);
                return NULL;
            }
            cwd = p;
            if (getcwd(cwd, size)) break;
            if (errno != ERANGE || size >= 65536) {
                free(cwd);
                return NULL;
            }
            size *= 2;
        }
        xxsnap_sb_puts(&sb, cwd);
        free(cwd);
        if (!sb.size || sb.data[sb.size - 1] != '/') xxsnap_sb_putc(&sb, '/');
    }
    xxsnap_sb_puts(&sb, root);
    if (sb.failed) {
        xxsnap_sb_free(&sb);
        return NULL;
    }
    n = sb.size;
    tail = n;
    while (tail > 1 && sb.data[tail - 1] == '/') --tail;
    if (tail > 1 && sb.data[tail - 1] == '.' && sb.data[tail - 2] == '/') {
        fp_stat s;
        /* file/. must remain an ENOTDIR root, rather than become a file root. */
        keep_final_dot = fp_stat_at(AT_FDCWD, sb.data, true, &s) != 0 || !S_ISDIR(s.mode);
    }
    read = 0;
    while (read < n && sb.data[read] == '/') ++read;
    /* POSIX permits exactly two leading slashes to have special meaning. */
    prefix = read == 2 && read < n ? 2 : 1;
    written = prefix;
    while (read < n) {
        size_t start = read, length;
        while (read < n && sb.data[read] != '/') ++read;
        length = read - start;
        while (read < n && sb.data[read] == '/') ++read;
        if (length == 1 && sb.data[start] == '.' && !(keep_final_dot && read == n)) continue;
        if (written > prefix) sb.data[written++] = '/';
        memmove(sb.data + written, sb.data + start, length);
        written += length;
    }
    if (written == prefix) written = 1;
    sb.data[written] = 0;
    sb.size = written;
    return xxsnap_sb_take(&sb);
}

/* ------------------------------------------------------------ provider */

bool xxsnap_files_available(void)
{
    return true;
}

xxsnap_status xxsnap_files_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    fp_ctx c;
    char **roots = NULL;
    size_t count = 0, i, j;
    xxsnap_sb list;
    xxsnap_status st = XXSNAP_OK;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    c.hash = o->hash == XXSNAP_HASH_FULL || o->hash == XXSNAP_HASH_MAX_SIZE;
    c.hash_max = o->hash == XXSNAP_HASH_MAX_SIZE ? o->hash_max_size : UINT64_MAX;
    c.deep = o->deep;
    c.hydrate = o->hydrate;
    c.one_fs = o->one_filesystem;
    c.need_display = o->excludes && o->exclude_count;
    c.data_dev = -1;
    xxsnap_sb_init(&c.tmp);
    xxsnap_sb_init(&c.tmp2);
    xxsnap_sb_init(&list);
    {
        const char *output = xxsnap_cap_output_path(cap);
        fp_stat s;
        if (output && !fp_stat_at(AT_FDCWD, output, true, &s)) {
            c.have_output_id = true;
            c.output_dev = s.device;
            c.output_inode = s.inode;
        }
    }

    roots = (char **)calloc((o->file_roots && o->file_root_count ? o->file_root_count : 0) + 2, sizeof(char *));
    if (!roots) return XXSNAP_OUT_OF_MEMORY;
    if (o->file_roots && o->file_root_count) {
        for (i = 0; i < o->file_root_count; ++i) {
            char *r = o->file_roots[i] ? normalize_root(o->file_roots[i]) : NULL;
            bool dup = false;
            if (!r) {
                if (o->file_roots[i]) xxsnap_cap_warning(cap, "bad file root skipped: %s", o->file_roots[i]);
                continue;
            }
            for (j = 0; j < count; ++j)
                if (!strcmp(roots[j], r)) dup = true;
            if (dup) free(r);
            else roots[count++] = r;
        }
    } else {
        roots[count++] = xxsnap_strdup("/");
#if defined(__APPLE__)
        {
            fp_stat sys, data;
            c.mac_default = true;
            if (!fp_stat_at(AT_FDCWD, "/", true, &sys) && !fp_stat_at(AT_FDCWD, "/System/Volumes/Data", true, &data) && S_ISDIR(data.mode) && data.device != sys.device) {
                c.data_dev = data.device;
                roots[count++] = xxsnap_strdup("/System/Volumes/Data");
            }
        }
#endif
    }
    for (i = 0; i < count; ++i) {
        if (!roots[i]) {
            st = XXSNAP_OUT_OF_MEMORY;
            break;
        }
        if (i) xxsnap_sb_putc(&list, '\n');
        xxsnap_escape_posix_name(&list, roots[i], strlen(roots[i]));
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&list));
    for (i = 0; st == XXSNAP_OK && i < count; ++i) {
        c.walking_system_root = c.mac_default && !strcmp(roots[i], "/");
#if defined(__linux__)
        c.linux_default = !strcmp(roots[i], "/");
#endif
        st = walk(&c, roots[i]);
        if (st == XXSNAP_OK && xxsnap_cap_stopped(cap)) st = XXSNAP_CANCELLED;
    }
    if (st == XXSNAP_OK) {
        count_warn(cap, &c.denied, "folders could not be listed (access denied)");
        count_warn(cap, &c.errors, "folders could not be listed completely (errors)");
        count_warn(cap, &c.cloud_dirs, "dataless cloud folders not entered (use --hydrate)");
        count_warn(cap, &c.too_deep, "folders deeper than 4096 levels not entered");
        count_warn(cap, &c.unhashed, "files not hashed: open or read failed");
        count_warn(cap, &c.cloud_unhashed, "files not hashed: dataless cloud files (reading would download them)");
        count_warn(cap, &c.no_xattrs, "entries without extended attributes: listing failed");
    }
    if (st == XXSNAP_OUT_OF_MEMORY) xxsnap_cap_warning(cap, "out of memory");
    for (i = 0; i < count; ++i) free(roots[i]);
    free(roots);
    count_free(&c.denied);
    count_free(&c.errors);
    count_free(&c.unhashed);
    count_free(&c.cloud_unhashed);
    count_free(&c.cloud_dirs);
    count_free(&c.no_xattrs);
    count_free(&c.too_deep);
    free(c.buffer);
    xxsnap_sb_free(&c.tmp);
    xxsnap_sb_free(&c.tmp2);
    xxsnap_sb_free(&list);
    return st;
}

#else /* another POSIX system */

bool xxsnap_files_available(void)
{
    return false;
}
xxsnap_status xxsnap_files_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}

#endif
#endif
