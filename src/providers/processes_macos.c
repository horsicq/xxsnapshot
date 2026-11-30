/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Processes provider, macOS (libproc + sysctl).
 *
 *   proc_listallpids                    the pid list (grown in a bounded loop)
 *   proc_pidinfo(PROC_PIDTBSDINFO)      ppid, uid, start time, name (pbi_name,
 *                                       else pbi_comm); sysctl KERN_PROC_PID
 *                                       when it is refused (partial row)
 *   proc_pidpath                        image path
 *   sysctl(KERN_PROCARGS2)              argc, exec path, argv: the command line
 *                                       (bounded parse, arguments joined with
 *                                       spaces)
 *   proc_pidinfo(PROC_PIDTASKINFO)      thread count
 * Modules need task_for_pid: unsupported (one warning when requested).
 * Key = big-endian pid, big-endian start_time (same layout as Windows).
 *
 * NEVER RUN: cross-compiled warning-free for arm64 and x86_64 macOS 13 with
 * zig cc (F:\ownCloud_build\CXSnapShot\mac_check), no Mac to run it. Not
 * verified: which calls SIP-protected and other users'
 * processes refuse without root (those rows are marked partial), the
 * KERN_PROCARGS2 layout on every macOS version. */
#include "../xxsnap_internal.h"

#if defined(__APPLE__)

#include <errno.h>
#include <libproc.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <unistd.h>

#define MP_ARGMAX_MIN 4096u
#define MP_ARGMAX_MAX (16u * 1024u * 1024u)
#define MP_MAX_ARGC 1000000
#define MP_PW_MAX (1u << 20)

typedef struct mp_user {
    uid_t uid;
    char *name;
} mp_user;

typedef struct mp_ctx {
    xxsnap_cap *cap;
    char *args;
    size_t args_size;
    mp_user *users;
    size_t user_count, user_capacity;
    xxsnap_sb label, cmd;
    bool oom;
    size_t processes, partial, vanished;
} mp_ctx;

static const char *user_name(mp_ctx *c, uid_t uid)
{
    struct passwd pw, *res = NULL;
    size_t capacity = 16384, i;
    long hint = sysconf(_SC_GETPW_R_SIZE_MAX);
    char *buf = NULL, *name = NULL;
    mp_user *u;
    for (i = 0; i < c->user_count; ++i)
        if (c->users[i].uid == uid) return c->users[i].name;
    if (hint > 0 && (size_t)hint > capacity && (size_t)hint <= MP_PW_MAX) capacity = (size_t)hint;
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
        if (r == ERANGE && capacity < MP_PW_MAX) {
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
        mp_user *nu = (mp_user *)realloc(c->users, nc * sizeof(mp_user));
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

static pid_t *list_pids(size_t *count)
{
    int n = proc_listallpids(NULL, 0);
    size_t capacity;
    int attempt;
    *count = 0;
    if (n <= 0) return NULL;
    capacity = (size_t)n + 256;
    for (attempt = 0; attempt < 8; ++attempt) {
        pid_t *buf;
        int got;
        if (capacity > (size_t)(0x7FFFFFFF / sizeof(pid_t))) return NULL;
        buf = (pid_t *)malloc(capacity * sizeof(pid_t));
        if (!buf) return NULL;
        got = proc_listallpids(buf, (int)(capacity * sizeof(pid_t)));
        if (got < 0) {
            free(buf);
            return NULL;
        }
        if ((size_t)got < capacity) { /* a full buffer may be truncated */
            *count = (size_t)got;
            return buf;
        }
        free(buf);
        capacity *= 2;
    }
    return NULL;
}

/* KERN_PROCARGS2: int argc, exec path, NUL padding, argv[0..argc-1], env. */
static bool query_args(mp_ctx *c, pid_t pid)
{
    int mib[3];
    size_t size = c->args_size, i;
    int argc;
    const char *p, *end;
    xxsnap_sb_clear(&c->cmd);
    if (!c->args) return false;
    mib[0] = CTL_KERN;
    mib[1] = KERN_PROCARGS2;
    mib[2] = (int)pid;
    if (sysctl(mib, 3, c->args, &size, NULL, 0) != 0 || size < sizeof(int) || size > c->args_size) return false;
    memcpy(&argc, c->args, sizeof(argc));
    if (argc < 0 || argc > MP_MAX_ARGC) return false;
    p = c->args + sizeof(int);
    end = c->args + size;
    while (p < end && *p) ++p;  /* exec path */
    while (p < end && !*p) ++p; /* padding */
    for (i = 0; i < (size_t)argc && p < end; ++i) {
        const char *s = p;
        while (p < end && *p) ++p;
        if (i) xxsnap_sb_putc(&c->cmd, ' ');
        xxsnap_sb_append(&c->cmd, s, (size_t)(p - s));
        if (p < end) ++p;
    }
    if (c->cmd.failed) {
        c->oom = true;
        return false;
    }
    return true;
}

static xxsnap_status capture_one(mp_ctx *c, pid_t pid)
{
    struct proc_bsdinfo bi;
    struct proc_taskinfo ti;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    char comm[2 * MAXCOMLEN + 1];
    xxsnap_value v[XXSNAP_PROC_FIELD_COUNT];
    uint8_t key[16];
    int64_t ppid, start, threads = -1;
    uid_t uid;
    size_t comm_size;
    int path_size;
    bool partial = false, have_args;
    const char *user;
    size_t i;

    memset(&bi, 0, sizeof(bi));
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, (int)sizeof(bi)) == (int)sizeof(bi)) {
        const char *src = bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm;
        size_t max = bi.pbi_name[0] ? sizeof(bi.pbi_name) : sizeof(bi.pbi_comm);
        comm_size = strnlen(src, max);
        if (comm_size >= sizeof(comm)) comm_size = sizeof(comm) - 1;
        memcpy(comm, src, comm_size);
        ppid = (int64_t)bi.pbi_ppid;
        uid = bi.pbi_uid;
        start = xxsnap_unix_to_filetime((int64_t)bi.pbi_start_tvsec, (int64_t)bi.pbi_start_tvusec * 1000);
    } else {
        struct kinfo_proc kp;
        size_t len = sizeof(kp);
        int mib[4];
        mib[0] = CTL_KERN;
        mib[1] = KERN_PROC;
        mib[2] = KERN_PROC_PID;
        mib[3] = (int)pid;
        memset(&kp, 0, sizeof(kp));
        if (sysctl(mib, 4, &kp, &len, NULL, 0) != 0 || len != sizeof(kp)) {
            c->vanished++;
            return XXSNAP_OK;
        }
        comm_size = strnlen(kp.kp_proc.p_comm, sizeof(kp.kp_proc.p_comm));
        if (comm_size >= sizeof(comm)) comm_size = sizeof(comm) - 1;
        memcpy(comm, kp.kp_proc.p_comm, comm_size);
        ppid = (int64_t)kp.kp_eproc.e_ppid;
        uid = kp.kp_eproc.e_ucred.cr_uid;
        start = xxsnap_unix_to_filetime((int64_t)kp.kp_proc.p_starttime.tv_sec, (int64_t)kp.kp_proc.p_starttime.tv_usec * 1000);
        partial = true;
    }
    comm[comm_size] = 0;

    xxsnap_sb_clear(&c->label);
    xxsnap_escape_name(&c->label, comm, comm_size);
    xxsnap_sb_printf(&c->label, " (%ld)", (long)pid);
    if (c->label.failed) {
        c->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(c->cap, c->label.data)) return XXSNAP_OK;
    xxsnap_cap_status(c->cap, c->label.data);
    c->processes++;

    path_size = proc_pidpath(pid, path, (uint32_t)sizeof(path));
    if (path_size <= 0 || (size_t)path_size >= sizeof(path)) {
        path_size = 0;
        partial = true;
    }
    have_args = query_args(c, pid);
    if (c->oom) return XXSNAP_OUT_OF_MEMORY;
    if (!have_args) partial = true;
    memset(&ti, 0, sizeof(ti));
    if (proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti)) == (int)sizeof(ti)) threads = ti.pti_threadnum;
    user = user_name(c, uid);
    if (c->oom) return XXSNAP_OUT_OF_MEMORY;
    if (partial) c->partial++;

    for (i = 0; i < XXSNAP_PROC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_v_int(&v[XXSNAP_PROC_PID], (int64_t)pid);
    xxsnap_v_int(&v[XXSNAP_PROC_START_TIME], start);
    xxsnap_v_int(&v[XXSNAP_PROC_PPID], ppid);
    xxsnap_v_text(&v[XXSNAP_PROC_IMAGE], comm, comm_size);
    if (path_size > 0) xxsnap_v_text(&v[XXSNAP_PROC_PATH], path, (size_t)path_size);
    if (have_args) xxsnap_v_text(&v[XXSNAP_PROC_CMDLINE], c->cmd.data ? c->cmd.data : "", c->cmd.size);
    xxsnap_v_str(&v[XXSNAP_PROC_USER], user);
    if (threads >= 0) xxsnap_v_int(&v[XXSNAP_PROC_THREADS], threads);
    xxsnap_v_int(&v[XXSNAP_PROC_PARTIAL], partial ? 1 : 0);
    xxsnap_put_be64(key, (uint64_t)pid);
    xxsnap_put_be64(key + 8, (uint64_t)start);
    if (!xxsnap_cap_emit(c->cap, 0, key, sizeof(key), comm, comm_size, XXSNAP_KIND_PROCESS, XXSNAP_STATE_OK, NULL, v)) return XXSNAP_DATABASE_ERROR;
    return XXSNAP_OK;
}

static int pid_cmp(const void *x, const void *y)
{
    pid_t a = *(const pid_t *)x, b = *(const pid_t *)y;
    return a < b ? -1 : a > b;
}

bool xxsnap_processes_available(void)
{
    return proc_listallpids(NULL, 0) > 0;
}

xxsnap_status xxsnap_processes_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *opt = xxsnap_cap_options(cap);
    mp_ctx c;
    pid_t *pids;
    size_t count = 0, i;
    xxsnap_status status = XXSNAP_OK;
    int argmax = 0, mib[2];
    size_t len = sizeof(argmax);

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.label);
    xxsnap_sb_init(&c.cmd);
    xxsnap_cap_set_roots(cap, "all processes");
    if (opt && opt->process_modules) xxsnap_cap_warning(cap, "process modules are not supported on macOS (they need task_for_pid)");
    mib[0] = CTL_KERN;
    mib[1] = KERN_ARGMAX;
    if (sysctl(mib, 2, &argmax, &len, NULL, 0) != 0 || argmax <= 0) argmax = 1024 * 1024;
    c.args_size = (size_t)argmax;
    if (c.args_size < MP_ARGMAX_MIN) c.args_size = MP_ARGMAX_MIN;
    if (c.args_size > MP_ARGMAX_MAX) c.args_size = MP_ARGMAX_MAX;
    c.args = (char *)malloc(c.args_size);
    if (!c.args) xxsnap_cap_warning(cap, "out of memory for the argument buffer; command lines are not recorded");

    pids = list_pids(&count);
    if (!pids) {
        xxsnap_cap_warning(cap, "proc_listallpids failed: %s", strerror(errno));
        free(c.args);
        xxsnap_sb_free(&c.label);
        xxsnap_sb_free(&c.cmd);
        return XXSNAP_ACCESS_DENIED;
    }
    if (count > 1) qsort(pids, count, sizeof(pid_t), pid_cmp);
    for (i = 0; status == XXSNAP_OK && i < count; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        if (pids[i] < 0) continue;
        status = capture_one(&c, pids[i]);
    }
    if (status == XXSNAP_OK || status == XXSNAP_OUT_OF_MEMORY) {
        if (c.partial) xxsnap_cap_warning(cap, "%zu of %zu processes could not be read completely (partial; root sees more)", c.partial, c.processes);
        if (c.vanished) xxsnap_cap_warning(cap, "%zu processes exited during the capture", c.vanished);
        if (status == XXSNAP_OUT_OF_MEMORY) xxsnap_cap_warning(cap, "out of memory; the process list is incomplete");
    }
    free(pids);
    free(c.args);
    for (i = 0; i < c.user_count; ++i) free(c.users[i].name);
    free(c.users);
    xxsnap_sb_free(&c.label);
    xxsnap_sb_free(&c.cmd);
    return status;
}

#endif
