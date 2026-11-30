/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Processes provider, Linux (/proc).
 *
 * Every numeric entry of /proc is a process (thread-group leader; other
 * threads are not listed by readdir). Each process is read through one
 * directory fd of /proc/<pid>, so a pid that is reused meanwhile cannot mix
 * two processes (reads through the old fd fail once that process is gone):
 *   stat     comm (between the first '(' and the LAST ')': comm may contain
 *            spaces and ')'), ppid = field 4, session = field 6, threads =
 *            field 20, start time = field 22 (clock ticks since boot)
 *   exe      readlink: path
 *   cmdline  NUL-separated arguments, joined with spaces
 *   status   Uid (real) -> user name (getpwuid_r, cached), Threads
 *   maps     with process_modules: the unique file-backed paths (inode != 0)
 * start_time = btime (/proc/stat) + ticks / sysconf(_SC_CLK_TCK), as FILETIME.
 * Key = big-endian pid, big-endian start_time (same layout as Windows).
 *
 * Tested on Linux (2026-11-21, WSL Ubuntu 26.04): tests/live_processes_posix.c
 * (child add/remove/restart, mapped-file module, exclude, ps oracle).
 * Not verified: hidepid mounts, kernels whose
 * btime moves by a second after a clock step (every process would look
 * restarted), very large maps files (bounded at 64 MB), user names from
 * network NSS sources. */
#include "../xxsnap_internal.h"

#if defined(__linux__)

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define LP_STAT_MAX (64u * 1024u)
#define LP_PROC_STAT_MAX (16u * 1024u * 1024u)
#define LP_STATUS_MAX (256u * 1024u)
#define LP_CMDLINE_MAX (4u * 1024u * 1024u)
#define LP_MAPS_MAX (64u * 1024u * 1024u)
#define LP_LINK_MAX (64u * 1024u)
#define LP_MAX_PIDS (4u * 1024u * 1024u)
#define LP_PW_MAX (1u << 20)

typedef struct lp_user {
    uid_t uid;
    char *name;
} lp_user;

typedef struct lp_module {
    char *name;
    size_t size;
} lp_module;

typedef struct lp_ctx {
    xxsnap_cap *cap;
    int64_t btime;
    long hz;
    lp_user *users;
    size_t user_count, user_capacity;
    lp_module *modules;
    size_t module_count, module_capacity;
    xxsnap_sb label;
    bool oom;
    size_t processes, partial, vanished, module_denied;
    int first_module_error;
} lp_ctx;

typedef struct lp_stat {
    const char *comm;
    size_t comm_size;
    int64_t ppid, session, threads;
    uint64_t start_ticks;
} lp_stat;

/* ------------------------------------------------------------- reading */

/* Reads a whole /proc file through dir (AT_FDCWD for absolute names), at
 * most max bytes, NUL-terminated. NULL with *err set on failure. */
static char *read_at(int dir, const char *name, size_t max, size_t *size, int *err)
{
    char *buf = NULL;
    size_t capacity = 0, n = 0;
    int fd;
    *size = 0;
    *err = 0;
    fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) {
        *err = errno;
        return NULL;
    }
    for (;;) {
        ssize_t r;
        if (n + 1 >= capacity) {
            size_t nc = capacity ? capacity * 2 : 4096;
            char *nb;
            if (nc > max + 1) nc = max + 1;
            if (nc <= n + 1) break; /* bound reached: truncated */
            nb = (char *)realloc(buf, nc);
            if (!nb) {
                free(buf);
                close(fd);
                *err = ENOMEM;
                return NULL;
            }
            buf = nb;
            capacity = nc;
        }
        r = read(fd, buf + n, capacity - n - 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            *err = errno;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (!buf) {
        buf = (char *)malloc(1);
        if (!buf) {
            *err = ENOMEM;
            return NULL;
        }
    }
    buf[n] = 0;
    *size = n;
    return buf;
}

static char *readlink_at(int dir, const char *name, size_t *size, int *err)
{
    size_t capacity = 256;
    *size = 0;
    *err = 0;
    for (;;) {
        char *buf = (char *)malloc(capacity);
        ssize_t r;
        if (!buf) {
            *err = ENOMEM;
            return NULL;
        }
        r = readlinkat(dir, name, buf, capacity);
        if (r < 0) {
            *err = errno;
            free(buf);
            return NULL;
        }
        if ((size_t)r < capacity) {
            buf[r] = 0;
            *size = (size_t)r;
            return buf;
        }
        free(buf);
        if (capacity >= LP_LINK_MAX) {
            *err = ENAMETOOLONG;
            return NULL;
        }
        capacity *= 2;
    }
}

static bool read_btime(int64_t *btime)
{
    size_t n = 0;
    int err = 0;
    char *s = read_at(AT_FDCWD, "/proc/stat", LP_PROC_STAT_MAX, &n, &err);
    const char *p;
    bool ok = false;
    if (!s) return false;
    for (p = s; p && *p; p = strchr(p, '\n'), p = p ? p + 1 : NULL) {
        if (!strncmp(p, "btime ", 6)) {
            *btime = strtoll(p + 6, NULL, 10);
            ok = *btime > 0;
            break;
        }
    }
    free(s);
    return ok;
}

/* Fields of /proc/<pid>/stat; s is NUL-terminated. */
static bool parse_stat(const char *s, size_t n, lp_stat *out)
{
    const char *lparen = (const char *)memchr(s, '(', n), *rparen = NULL, *p;
    size_t i;
    int field;
    memset(out, 0, sizeof(*out));
    if (!lparen) return false;
    for (i = n; i > (size_t)(lparen - s) + 1; --i)
        if (s[i - 1] == ')') {
            rparen = s + i - 1;
            break;
        }
    if (!rparen) return false;
    out->comm = lparen + 1;
    out->comm_size = (size_t)(rparen - lparen - 1);
    p = rparen + 1;
    for (field = 3; field <= 22 && *p; ++field) {
        const char *token;
        while (*p == ' ') ++p;
        if (!*p) break;
        token = p;
        while (*p && *p != ' ' && *p != '\n') ++p;
        switch (field) {
            case 4: out->ppid = strtoll(token, NULL, 10); break;
            case 6: out->session = strtoll(token, NULL, 10); break;
            case 20: out->threads = strtoll(token, NULL, 10); break;
            case 22: out->start_ticks = strtoull(token, NULL, 10); return true;
            default: break;
        }
    }
    return false;
}

/* Value after "Name:" in /proc/<pid>/status, or NULL. */
static const char *status_value(const char *s, const char *name)
{
    size_t n = strlen(name);
    const char *p = s;
    while (p && *p) {
        if (!strncmp(p, name, n)) {
            p += n;
            while (*p == ' ' || *p == '\t') ++p;
            return p;
        }
        p = strchr(p, '\n');
        if (p) ++p;
    }
    return NULL;
}

static const char *user_name(lp_ctx *c, uid_t uid)
{
    struct passwd pw, *res = NULL;
    size_t capacity = 16384, i;
    long hint = sysconf(_SC_GETPW_R_SIZE_MAX);
    char *buf = NULL, *name = NULL;
    lp_user *u;
    for (i = 0; i < c->user_count; ++i)
        if (c->users[i].uid == uid) return c->users[i].name;
    if (hint > 0 && (size_t)hint > capacity && (size_t)hint <= LP_PW_MAX) capacity = (size_t)hint;
    for (;;) {
        int r;
        free(buf);
        buf = (char *)malloc(capacity);
        if (!buf) {
            c->oom = true;
            return NULL;
        }
        res = NULL;
        r = getpwuid_r(uid, &pw, buf, capacity, &res);
        if (r == ERANGE && capacity < LP_PW_MAX) {
            capacity *= 2;
            continue;
        }
        if (r == EINTR) continue;
        break;
    }
    if (res && pw.pw_name) name = xxsnap_strdup(pw.pw_name);
    else {
        char text[32];
        snprintf(text, sizeof(text), "%lu", (unsigned long)uid);
        name = xxsnap_strdup(text);
    }
    free(buf);
    if (!name) {
        c->oom = true;
        return NULL;
    }
    if (c->user_count == c->user_capacity) {
        size_t nc = c->user_capacity ? c->user_capacity * 2 : 16;
        lp_user *nu = (lp_user *)realloc(c->users, nc * sizeof(lp_user));
        if (!nu) {
            free(name);
            c->oom = true;
            return NULL;
        }
        c->users = nu;
        c->user_capacity = nc;
    }
    u = &c->users[c->user_count++];
    u->uid = uid;
    u->name = name;
    return name;
}

/* ---------------------------------------------------------------- modules */

static void modules_clear(lp_ctx *c)
{
    size_t i;
    for (i = 0; i < c->module_count; ++i) free(c->modules[i].name);
    c->module_count = 0;
}

static int module_cmp(const void *x, const void *y)
{
    const lp_module *a = (const lp_module *)x, *b = (const lp_module *)y;
    size_t n = a->size < b->size ? a->size : b->size;
    int r = n ? memcmp(a->name, b->name, n) : 0;
    if (r) return r;
    return a->size < b->size ? -1 : a->size > b->size;
}

/* "address perms offset dev inode   path": the unique paths with inode != 0. */
static bool parse_maps(lp_ctx *c, const char *s)
{
    const char *p = s;
    size_t i, o;
    while (*p) {
        const char *line = p, *end = strchr(p, '\n'), *q = line, *path;
        unsigned long long inode;
        int field;
        if (!end) end = p + strlen(p);
        p = *end ? end + 1 : end;
        for (field = 0; field < 4 && q < end; ++field) {
            while (q < end && *q != ' ') ++q;
            while (q < end && *q == ' ') ++q;
        }
        if (q >= end) continue;
        inode = strtoull(q, NULL, 10);
        while (q < end && *q != ' ') ++q;
        while (q < end && *q == ' ') ++q;
        path = q;
        if (!inode || path >= end || *path != '/') continue;
        if (c->module_count == c->module_capacity) {
            size_t nc = c->module_capacity ? c->module_capacity * 2 : 256;
            lp_module *nm = (lp_module *)realloc(c->modules, nc * sizeof(lp_module));
            if (!nm) {
                c->oom = true;
                return false;
            }
            c->modules = nm;
            c->module_capacity = nc;
        }
        /* maps lists one file several times in a row: skip the repeat early. */
        if (c->module_count && c->modules[c->module_count - 1].size == (size_t)(end - path) && !memcmp(c->modules[c->module_count - 1].name, path, (size_t)(end - path)))
            continue;
        c->modules[c->module_count].name = xxsnap_strndup(path, (size_t)(end - path));
        if (!c->modules[c->module_count].name) {
            c->oom = true;
            return false;
        }
        c->modules[c->module_count].size = (size_t)(end - path);
        c->module_count++;
    }
    if (c->module_count > 1) qsort(c->modules, c->module_count, sizeof(lp_module), module_cmp);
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

/* ---------------------------------------------------------------- process */

static void error_text(char *out, size_t capacity, int err)
{
    snprintf(out, capacity, "%s (errno %d)", strerror(err), err);
}

static xxsnap_status capture_one(lp_ctx *c, long pid, bool want_modules)
{
    char name[32], error[256];
    int dir, err = 0;
    size_t n = 0;
    char *stat_text, *path = NULL, *cmdline = NULL, *status = NULL;
    size_t path_size = 0, cmdline_size = 0;
    lp_stat st;
    xxsnap_value v[XXSNAP_PROC_FIELD_COUNT];
    uint8_t key[16];
    const char *user = NULL, *t;
    int64_t start, threads;
    int state = XXSNAP_STATE_OK;
    bool partial = false, modules_ok = false;
    int64_t id;
    size_t i;

    snprintf(name, sizeof(name), "/proc/%ld", pid);
    dir = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return XXSNAP_OK; /* exited since readdir */
    stat_text = read_at(dir, "stat", LP_STAT_MAX, &n, &err);
    if (!stat_text || !parse_stat(stat_text, n, &st)) {
        free(stat_text);
        close(dir);
        if (err == ENOMEM) {
            c->oom = true;
            return XXSNAP_OUT_OF_MEMORY;
        }
        c->vanished++;
        return XXSNAP_OK;
    }

    xxsnap_sb_clear(&c->label);
    xxsnap_escape_name(&c->label, st.comm, st.comm_size);
    xxsnap_sb_printf(&c->label, " (%ld)", pid);
    if (c->label.failed) {
        free(stat_text);
        close(dir);
        c->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(c->cap, c->label.data)) {
        free(stat_text);
        close(dir);
        return XXSNAP_OK;
    }
    xxsnap_cap_status(c->cap, c->label.data);
    c->processes++;

    path = readlink_at(dir, "exe", &path_size, &err);
    if (!path && err != ENOENT) partial = true; /* kernel threads have no exe */
    cmdline = read_at(dir, "cmdline", LP_CMDLINE_MAX, &cmdline_size, &err);
    if (cmdline) {
        while (cmdline_size && !cmdline[cmdline_size - 1]) --cmdline_size;
        for (i = 0; i < cmdline_size; ++i)
            if (!cmdline[i]) cmdline[i] = ' ';
        cmdline[cmdline_size] = 0;
        if (!cmdline_size) {
            free(cmdline);
            cmdline = NULL;
        } /* kernel thread or zombie */
    } else partial = true;
    status = read_at(dir, "status", LP_STATUS_MAX, &n, &err);
    threads = st.threads;
    if (status) {
        t = status_value(status, "Uid:");
        if (t) user = user_name(c, (uid_t)strtoul(t, NULL, 10));
        t = status_value(status, "Threads:");
        if (t) threads = strtoll(t, NULL, 10);
    } else partial = true;
    if (!user) partial = true;

    modules_clear(c);
    if (want_modules) {
        char *maps = read_at(dir, "maps", LP_MAPS_MAX, &n, &err);
        if (maps) {
            modules_ok = parse_maps(c, maps);
            free(maps);
        }
        if (c->oom) {
            free(stat_text);
            free(path);
            free(cmdline);
            free(status);
            close(dir);
            modules_clear(c);
            return XXSNAP_OUT_OF_MEMORY;
        }
        if (!modules_ok) {
            state = XXSNAP_STATE_DENIED;
            error_text(error, sizeof(error), err ? err : EACCES);
            c->module_denied++;
            if (!c->first_module_error) c->first_module_error = err ? err : EACCES;
        }
    }
    close(dir);
    if (partial) c->partial++;

    start =
        xxsnap_unix_to_filetime(c->btime + (int64_t)(st.start_ticks / (uint64_t)c->hz), (int64_t)((st.start_ticks % (uint64_t)c->hz) * 1000000000ull / (uint64_t)c->hz));
    for (i = 0; i < XXSNAP_PROC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_PROC_PID], (int64_t)pid);
    xxsnap_v_int(&v[XXSNAP_PROC_START_TIME], start);
    xxsnap_v_int(&v[XXSNAP_PROC_PPID], st.ppid);
    xxsnap_v_text(&v[XXSNAP_PROC_IMAGE], st.comm, st.comm_size);
    if (path) xxsnap_v_text(&v[XXSNAP_PROC_PATH], path, path_size);
    if (cmdline) xxsnap_v_text(&v[XXSNAP_PROC_CMDLINE], cmdline, cmdline_size);
    xxsnap_v_str(&v[XXSNAP_PROC_USER], user);
    xxsnap_v_int(&v[XXSNAP_PROC_SESSION], st.session);
    xxsnap_v_int(&v[XXSNAP_PROC_THREADS], threads);
    xxsnap_v_int(&v[XXSNAP_PROC_PARTIAL], partial ? 1 : 0);
    xxsnap_put_be64(key, (uint64_t)pid);
    xxsnap_put_be64(key + 8, (uint64_t)start);
    id = xxsnap_cap_emit(c->cap, 0, key, sizeof(key), st.comm, st.comm_size, XXSNAP_KIND_PROCESS, state, state != XXSNAP_STATE_OK ? error : NULL, v);
    free(stat_text);
    free(path);
    free(cmdline);
    free(status);
    if (!id) {
        modules_clear(c);
        return XXSNAP_DATABASE_ERROR;
    }

    if (modules_ok && c->module_count) {
        /* c->label still holds "comm (pid)"; module display paths are
         * "comm (pid) > path", as the compare engine joins them. */
        char *plabel = xxsnap_strdup(c->label.data);
        xxsnap_sb esc;
        xxsnap_status result = XXSNAP_OK;
        xxsnap_sb_init(&esc);
        if (!plabel) c->oom = true;
        for (i = 0; plabel && i < c->module_count; ++i) {
            const lp_module *m = &c->modules[i];
            if ((i & 255) == 255 && xxsnap_cap_stopped(c->cap)) {
                result = XXSNAP_CANCELLED;
                break;
            }
            xxsnap_sb_clear(&esc);
            if (!xxsnap_escape_name(&esc, m->name, m->size) || !xxsnap_join_path(&c->label, plabel, 0, esc.data)) {
                c->oom = true;
                break;
            }
            if (xxsnap_cap_excluded(c->cap, c->label.data)) continue;
            /* POSIX names compare byte-wise: the key is the name. */
            if (!xxsnap_cap_emit(c->cap, id, m->name, m->size, m->name, m->size, XXSNAP_KIND_MODULE, XXSNAP_STATE_OK, NULL, NULL)) {
                result = XXSNAP_DATABASE_ERROR;
                break;
            }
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
    return access("/proc/self/stat", R_OK) == 0;
}

static int pid_cmp(const void *x, const void *y)
{
    long a = *(const long *)x, b = *(const long *)y;
    return a < b ? -1 : a > b;
}

xxsnap_status xxsnap_processes_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *opt = xxsnap_cap_options(cap);
    bool want_modules = opt && opt->process_modules;
    lp_ctx c;
    DIR *d;
    struct dirent *e;
    long *pids = NULL;
    size_t count = 0, capacity = 0, i;
    xxsnap_status status = XXSNAP_OK;
    char text[128];

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.label);
    xxsnap_cap_set_roots(cap, want_modules ? "/proc, with modules" : "/proc");
    c.hz = sysconf(_SC_CLK_TCK);
    if (c.hz <= 0) c.hz = 100;
    if (!read_btime(&c.btime)) {
        c.btime = 0;
        xxsnap_cap_warning(cap, "btime not found in /proc/stat; start times are relative to boot");
    }
    d = opendir("/proc");
    if (!d) {
        error_text(text, sizeof(text), errno);
        xxsnap_cap_warning(cap, "/proc: %s", text);
        xxsnap_sb_free(&c.label);
        return XXSNAP_ACCESS_DENIED;
    }
    while ((e = readdir(d)) != NULL && count < LP_MAX_PIDS) {
        const char *s = e->d_name;
        char *endp = NULL;
        long pid;
        if (*s < '1' || *s > '9') continue;
        pid = strtol(s, &endp, 10);
        if (!endp || *endp || pid <= 0) continue;
        if (count == capacity) {
            size_t nc = capacity ? capacity * 2 : 1024;
            long *np = (long *)realloc(pids, nc * sizeof(long));
            if (!np) {
                status = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            pids = np;
            capacity = nc;
        }
        pids[count++] = pid;
    }
    closedir(d);
    if (count > 1) qsort(pids, count, sizeof(long), pid_cmp);

    for (i = 0; status == XXSNAP_OK && i < count; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = capture_one(&c, pids[i], want_modules);
    }

    if (status == XXSNAP_OK || status == XXSNAP_OUT_OF_MEMORY) {
        if (c.partial) xxsnap_cap_warning(cap, "%zu of %zu processes could not be read completely (partial)", c.partial, c.processes);
        if (c.vanished) xxsnap_cap_warning(cap, "%zu processes exited during the capture", c.vanished);
        if (want_modules && c.module_denied) {
            error_text(text, sizeof(text), c.first_module_error);
            xxsnap_cap_warning(cap, "modules (maps) of %zu processes could not be read (state denied): %s", c.module_denied, text);
        }
        if (status == XXSNAP_OUT_OF_MEMORY) xxsnap_cap_warning(cap, "out of memory; the process list is incomplete");
    }
    free(pids);
    modules_clear(&c);
    free(c.modules);
    for (i = 0; i < c.user_count; ++i) free(c.users[i].name);
    free(c.users);
    xxsnap_sb_free(&c.label);
    return status;
}

#endif
