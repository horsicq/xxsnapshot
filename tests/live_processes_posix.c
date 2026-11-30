/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the processes provider (Linux).
 *
 * 1. A child (this exe with "--child-sleep <unique> two words") is started
 *    between snapshots A and B and killed before C: A->B must show exactly
 *    one added process with the child's pid, parent, path, command line,
 *    user, image and start time; B->C must show it removed.
 * 2. Restart: the child is started again (new pid, same command line). By
 *    pid the old one is removed and the new one added; with process_match
 *    image the pair matches and neither is reported.
 * 3. Modules: a file of the work directory is mapped between two captures
 *    with process_modules on; the diff shows it added under this process.
 * 4. An exclude removes this process from a capture.
 * 5. Oracle: `ps` right before and after a capture; every process present in
 *    both runs must be captured with the same parent, image and arguments,
 *    and every captured process must be in one of the two runs.
 *
 * Files are created in $TMPDIR/xxsnap_live_proc_<pid> and removed at the end;
 * a child left by a crashed run exits by itself after 60 seconds. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"

#if !defined(__linux__)
int main(void)
{
    SKIP_TEST("the POSIX live processes test runs on Linux only");
}
#else

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define CHILD_ARG "--child-sleep"
#define S(x) ((x) ? (x) : "")

static char g_dir[1024], g_exe[PATH_MAX], g_comm[64], g_user[256], g_unique[64];
static bool g_keep;

/* ---------------------------------------------------------------- helpers */

static bool read_small(const char *path, char *out, size_t size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n;
    if (fd < 0) return false;
    n = read(fd, out, size - 1);
    close(fd);
    if (n < 0) return false;
    out[n] = 0;
    while (n > 0 && (out[n - 1] == '\n')) out[--n] = 0;
    return true;
}

static double wall_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* "YYYY-MM-DD HH:MM:SS[.fffffff]Z" -> seconds since 1970 (UTC). */
static double parse_time(const char *text)
{
    int y, mo, d, h, mi, s;
    long frac = 0;
    char fs[16] = "";
    struct tm tm;
    time_t t;
    double r;
    if (!text || sscanf(text, "%d-%d-%d %d:%d:%d%15[.0-9]", &y, &mo, &d, &h, &mi, &s, fs) < 6) return -1;
    memset(&tm, 0, sizeof(tm));
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_sec = s;
    /* days from civil (no timegm in strict POSIX) */
    {
        int yy = y - (mo <= 2);
        long era = (yy >= 0 ? yy : yy - 399) / 400;
        long yoe = yy - era * 400;
        long doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1;
        long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        long days = era * 146097 + doe - 719468;
        t = (time_t)(days * 86400L + h * 3600L + mi * 60L + s);
    }
    r = (double)t;
    if (fs[0] == '.') {
        frac = atol(fs + 1);
        r += (double)frac / 1e7;
    }
    return r;
}

static pid_t spawn_child(void)
{
    pid_t pid;
    char *args[6];
    args[0] = g_exe;
    args[1] = (char *)CHILD_ARG;
    args[2] = g_unique;
    args[3] = (char *)"two";
    args[4] = (char *)"words";
    args[5] = NULL;
    if (posix_spawn(&pid, g_exe, NULL, NULL, args, environ) != 0) { CHECK_MSG(false, "spawn child"); return 0; }
    /* wait until the child runs our image (exec done, cmdline readable) */
    {
        char p[64], buf[4096];
        int i;
        snprintf(p, sizeof(p), "/proc/%ld/cmdline", (long)pid);
        for (i = 0; i < 200; ++i) {
            struct timespec ts = { 0, 10000000L };
            if (read_small(p, buf, sizeof(buf)) && !strcmp(buf, g_exe)) break;   /* first NUL-separated arg */
            nanosleep(&ts, NULL);
        }
    }
    return pid;
}

static void kill_child(pid_t pid)
{
    int status;
    if (pid <= 0) return;
    kill(pid, SIGKILL);
    waitpid(pid, &status, 0);
}

static bool capture(const char *path, bool modules, const char *exclude)
{
    xxsnap_capture_options o;
    const char *ex[1];
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_PROCESSES;
    o.process_modules = modules;
    if (exclude) { ex[0] = exclude; o.excludes = ex; o.exclude_count = 1; }
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

static xxsnap_diff *compare(const char *a, const char *b, xxsnap_process_match match)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    xxsnap_status st;
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_PROCESSES;
    co.process_match = match;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK && d, "compare: %s %s", xxsnap_status_string(st), error);
    return st == XXSNAP_OK ? d : NULL;
}

/* Fields of one node, formatted. */
static char *field_of(const xxsnap_snapshot *s, int64_t id, const char *name)
{
    xxsnap_field_list f;
    char *out = NULL;
    size_t i;
    if (xxsnap_node_fields(s, id, &f) != XXSNAP_OK) return NULL;
    for (i = 0; i < f.count; ++i)
        if (!strcmp(f.items[i].name, name) && f.items[i].value) { out = xxsnap_strdup(f.items[i].value); break; }
    xxsnap_field_list_free(&f);
    return out;
}

/* Top-level process node of pid (0 = none). */
static int64_t find_pid(const xxsnap_snapshot *s, long pid)
{
    xxsnap_node_list l;
    char label_tail[32];
    size_t i, tail;
    int64_t id = 0;
    snprintf(label_tail, sizeof(label_tail), " (%ld)", pid);
    tail = strlen(label_tail);
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &l) != XXSNAP_OK) return 0;
    for (i = 0; i < l.count && !id; ++i) {
        size_t n = strlen(l.items[i].name);
        if (n >= tail && !strcmp(l.items[i].name + n - tail, label_tail)) {
            char *v = field_of(s, l.items[i].id, "pid");
            if (v && atol(v) == pid) id = l.items[i].id;
            free(v);
        }
    }
    xxsnap_node_list_free(&l);
    return id;
}

/* Process changes of one kind whose summary holds needle (the child's unique
 * argument is in its command line, which is part of the summary). */
static size_t count_with(const xxsnap_diff *d, int change, const char *needle, xxsnap_change *first)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    size_t i, n = 0;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_PROCESSES;
    f.flat = true;
    f.changes = 1u << change;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) return 0;
    for (i = 0; i < list.count; ++i) {
        const xxsnap_change *c = &list.items[i];
        if (c->kind != XXSNAP_KIND_PROCESS || !c->summary || !strstr(c->summary, needle)) continue;
        if (!n && first) {
            *first = *c;
            first->name = xxsnap_strdup(c->name);
            first->path = xxsnap_strdup(c->path);
            first->summary = xxsnap_strdup(c->summary);
        }
        ++n;
    }
    xxsnap_change_list_free(&list);
    return n;
}

/* ------------------------------------------------------------- the checks */

static void check_self(const char *path)
{
    xxsnap_snapshot *s = NULL;
    char error[256], want[64];
    int64_t id;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); return; }
    CHECK(!strcmp(S(xxsnap_provider_status(s, XXSNAP_PROVIDER_PROCESSES)), "ok"));
    id = find_pid(s, (long)getpid());
    CHECK_MSG(id != 0, "own process %ld not captured", (long)getpid());
    if (id) {
        char *v;
        snprintf(want, sizeof(want), "%ld", (long)getppid());
        v = field_of(s, id, "ppid");
        CHECK_MSG(v && !strcmp(v, want), "own ppid %s, expected %s", S(v), want);
        free(v);
        v = field_of(s, id, "image");
        CHECK_MSG(v && !strcmp(v, g_comm), "own image %s, expected %s", S(v), g_comm);
        free(v);
        v = field_of(s, id, "path");
        CHECK_MSG(v && !strcmp(v, g_exe), "own path %s, expected %s", S(v), g_exe);
        free(v);
        v = field_of(s, id, "user");
        CHECK_MSG(v && !strcmp(v, g_user), "own user %s, expected %s", S(v), g_user);
        free(v);
        v = field_of(s, id, "threads");
        CHECK_MSG(v && atol(v) >= 1, "own threads %s", S(v));
        free(v);
    }
    id = find_pid(s, 1);
    CHECK_MSG(id != 0, "pid 1 not captured");
    xxsnap_close(s);
}

/* The child as recorded in a snapshot. */
static void check_child_node(const char *path, pid_t child, double spawned)
{
    xxsnap_snapshot *s = NULL;
    char error[256], want[2048];
    int64_t id;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); return; }
    id = find_pid(s, (long)child);
    CHECK_MSG(id != 0, "child %ld not captured", (long)child);
    if (id) {
        char *v;
        double t;
        snprintf(want, sizeof(want), "%ld", (long)getpid());
        v = field_of(s, id, "ppid");
        CHECK_MSG(v && !strcmp(v, want), "child ppid %s, expected %s", S(v), want);
        free(v);
        v = field_of(s, id, "path");
        CHECK_MSG(v && !strcmp(v, g_exe), "child path %s", S(v));
        free(v);
        snprintf(want, sizeof(want), "%s %s %s two words", g_exe, CHILD_ARG, g_unique);
        v = field_of(s, id, "cmdline");
        CHECK_MSG(v && !strcmp(v, want), "child cmdline '%s', expected '%s'", S(v), want);
        free(v);
        v = field_of(s, id, "image");
        CHECK_MSG(v && !strcmp(v, g_comm), "child image %s", S(v));
        free(v);
        v = field_of(s, id, "user");
        CHECK_MSG(v && !strcmp(v, g_user), "child user %s", S(v));
        free(v);
        v = field_of(s, id, "start_time");
        t = parse_time(v);
        /* /proc start times are clock ticks after a boot time in whole seconds */
        CHECK_MSG(t > 0 && t > spawned - 2.0 && t < spawned + 2.0, "child start %s (%.3f), spawned at %.3f", S(v), t, spawned);
        free(v);
    }
    xxsnap_close(s);
}

static void check_added_removed(const char *a, const char *b, const char *c, pid_t child)
{
    xxsnap_diff *d;
    xxsnap_change ch;
    char label[128];
    snprintf(label, sizeof(label), "%s (%ld)", g_comm, (long)child);
    memset(&ch, 0, sizeof(ch));
    if ((d = compare(a, b, XXSNAP_PROCESS_MATCH_PID)) != NULL) {
        size_t n = count_with(d, XXSNAP_CHANGE_ADDED, g_unique, &ch);
        CHECK_MSG(n == 1, "A->B: %zu added children", n);
        if (n) {
            CHECK_MSG(!strcmp(ch.path, label), "added path %s, expected %s", ch.path, label);
            test_change_free(&ch);
        }
        CHECK(count_with(d, XXSNAP_CHANGE_REMOVED, g_unique, NULL) == 0);
        if (n != 1) test_dump(d);
        xxsnap_diff_close(d);
    }
    if ((d = compare(b, c, XXSNAP_PROCESS_MATCH_PID)) != NULL) {
        size_t n = count_with(d, XXSNAP_CHANGE_REMOVED, g_unique, &ch);
        CHECK_MSG(n == 1, "B->C: %zu removed children", n);
        if (n) {
            CHECK_MSG(!strcmp(ch.path, label), "removed path %s, expected %s", ch.path, label);
            test_change_free(&ch);
        }
        CHECK(count_with(d, XXSNAP_CHANGE_ADDED, g_unique, NULL) == 0);
        /* this process itself is unchanged apart from volatile fields */
        {
            char self[128];
            xxsnap_change me;
            memset(&me, 0, sizeof(me));
            snprintf(self, sizeof(self), "%s (%ld)", g_comm, (long)getpid());
            CHECK_MSG(!test_find_change(d, XXSNAP_PROVIDER_PROCESSES, self, &me), "own process reported changed");
            if (me.path) test_change_free(&me);
        }
        if (n != 1) test_dump(d);
        xxsnap_diff_close(d);
    }
}

/* B (first child) vs R (first child gone, second child with the same command line). */
static void check_restart(const char *b, const char *r, pid_t first, pid_t second)
{
    xxsnap_diff *d;
    if ((d = compare(b, r, XXSNAP_PROCESS_MATCH_PID)) != NULL) {
        size_t added = count_with(d, XXSNAP_CHANGE_ADDED, g_unique, NULL);
        size_t removed = count_with(d, XXSNAP_CHANGE_REMOVED, g_unique, NULL);
        CHECK_MSG(added == 1 && removed == 1, "restart by pid: +%zu -%zu (pids %ld -> %ld)", added, removed, (long)first,
                  (long)second);
        xxsnap_diff_close(d);
    }
    if ((d = compare(b, r, XXSNAP_PROCESS_MATCH_IMAGE)) != NULL) {
        size_t added = count_with(d, XXSNAP_CHANGE_ADDED, g_unique, NULL);
        size_t removed = count_with(d, XXSNAP_CHANGE_REMOVED, g_unique, NULL);
        CHECK_MSG(added == 0 && removed == 0, "restart by image: +%zu -%zu", added, removed);
        if (added || removed) test_dump(d);
        xxsnap_diff_close(d);
    }
}

static void check_modules(const char *m1, const char *m2, const char *mapped)
{
    xxsnap_diff *d;
    char path[2400];
    xxsnap_change ch;
    snprintf(path, sizeof(path), "%s (%ld) > %s", g_comm, (long)getpid(), mapped);
    {
        xxsnap_snapshot *s = NULL;
        char error[256];
        if (xxsnap_open(m1, &s, error, sizeof(error)) == XXSNAP_OK) {
            int64_t id = find_pid(s, (long)getpid());
            xxsnap_node_list l;
            size_t i;
            bool has_exe = false;
            if (id && xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, id, 0, 0, &l) == XXSNAP_OK) {
                for (i = 0; i < l.count; ++i) {
                    CHECK(l.items[i].kind == XXSNAP_KIND_MODULE);
                    if (!strcmp(l.items[i].name, g_exe)) has_exe = true;
                    CHECK_MSG(strcmp(l.items[i].name, mapped), "mapped file listed before mapping");
                }
                CHECK_MSG(l.count >= 2, "own modules: %zu", l.count);
                xxsnap_node_list_free(&l);
            }
            CHECK_MSG(has_exe, "own exe not among the modules");
            xxsnap_close(s);
        }
    }
    if ((d = compare(m1, m2, XXSNAP_PROCESS_MATCH_PID)) != NULL) {
        bool found = test_find_change(d, XXSNAP_PROVIDER_PROCESSES, path, &ch);
        CHECK_MSG(found, "mapped module %s not in the diff", path);
        if (found) {
            CHECK_MSG(ch.change == XXSNAP_CHANGE_ADDED && ch.kind == XXSNAP_KIND_MODULE, "module change %s kind %s",
                      xxsnap_change_name(ch.change), xxsnap_kind_name(ch.kind));
            test_change_free(&ch);
        } else test_dump(d);
        xxsnap_diff_close(d);
    }
}

static void check_exclude(const char *path)
{
    xxsnap_snapshot *s = NULL;
    char error[256];
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s", path); return; }
    CHECK_MSG(find_pid(s, (long)getpid()) == 0, "excluded process captured");
    CHECK_MSG(find_pid(s, 1) != 0, "exclude removed pid 1 too");
    xxsnap_close(s);
}

/* ------------------------------------------------------------------ ps oracle */

typedef struct ps_row {
    long pid, ppid;
    char comm[64];
    char *args;
} ps_row;

typedef struct ps_list {
    ps_row *rows;
    size_t count;
} ps_list;

static void ps_free(ps_list *l)
{
    size_t i;
    for (i = 0; i < l->count; ++i) free(l->rows[i].args);
    free(l->rows);
    memset(l, 0, sizeof(*l));
}

/* `ps -e -o pid=,ppid=,comm=,args=`: comm has no spaces only up to 15
 * characters, so read it with a fixed width column (ucomm is ps's 15+ wide). */
static bool ps_read(ps_list *out)
{
    FILE *p = popen("ps -e -ww -o pid=,ppid=,comm:32=,args= 2>/dev/null", "r");
    char line[65536];
    size_t cap = 0;
    memset(out, 0, sizeof(*out));
    if (!p) return false;
    while (fgets(line, sizeof(line), p)) {
        ps_row r;
        char *q = line, *end;
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n')) line[--n] = 0;
        memset(&r, 0, sizeof(r));
        r.pid = strtol(q, &end, 10);
        if (end == q) continue;
        q = end;
        r.ppid = strtol(q, &end, 10);
        q = end;
        while (*q == ' ') ++q;
        /* comm:32 is padded to 32 columns (comm itself may hold spaces) */
        if (strlen(q) < 33) continue;
        memcpy(r.comm, q, 32);
        r.comm[32] = 0;
        {
            size_t k = 32;
            while (k && r.comm[k - 1] == ' ') r.comm[--k] = 0;
        }
        q += 33;
        r.args = xxsnap_strdup(q);
        if (out->count == cap) {
            size_t nc = cap ? cap * 2 : 128;
            ps_row *nr = (ps_row *)realloc(out->rows, nc * sizeof(*nr));
            if (!nr) { free(r.args); break; }
            out->rows = nr;
            cap = nc;
        }
        out->rows[out->count++] = r;
    }
    pclose(p);
    return out->count > 0;
}

static const ps_row *ps_find(const ps_list *l, long pid)
{
    size_t i;
    for (i = 0; i < l->count; ++i) if (l->rows[i].pid == pid) return &l->rows[i];
    return NULL;
}

static void check_ps_oracle(const char *path)
{
    ps_list before, after;
    xxsnap_snapshot *s = NULL;
    xxsnap_node_list top;
    char error[256];
    size_t i, compared = 0, args_compared = 0;
    bool ok = ps_read(&before);
    ok = capture(path, false, NULL) && ok;
    ok = ps_read(&after) && ok;
    if (!ok) { printf("oracle: ps not available; skipped\n"); ps_free(&before); ps_free(&after); return; }
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s", path); goto out; }
    /* every stable process is captured with the same facts */
    for (i = 0; i < before.count; ++i) {
        const ps_row *b = &before.rows[i], *a = ps_find(&after, b->pid);
        int64_t id;
        char *v;
        if (!a || a->ppid != b->ppid || strcmp(a->comm, b->comm) || strcmp(S(a->args), S(b->args))) continue;
        if (strstr(S(b->args), "ps -e -ww")) continue;   /* the oracle's own shell */
        id = find_pid(s, b->pid);
        CHECK_MSG(id != 0, "oracle: pid %ld (%s) not captured", b->pid, b->comm);
        if (!id) continue;
        ++compared;
        v = field_of(s, id, "ppid");
        CHECK_MSG(v && atol(v) == b->ppid, "oracle: pid %ld ppid %s, ps %ld", b->pid, S(v), b->ppid);
        free(v);
        v = field_of(s, id, "image");
        CHECK_MSG(v && !strcmp(v, b->comm), "oracle: pid %ld image '%s', ps '%s'", b->pid, S(v), b->comm);
        free(v);
        /* ps shows "[comm]" when there is no command line (kernel threads) */
        if (b->args && b->args[0] != '[') {
            v = field_of(s, id, "cmdline");
            if (v) {
                ++args_compared;
                CHECK_MSG(!strcmp(v, b->args), "oracle: pid %ld cmdline '%s', ps '%s'", b->pid, v, b->args);
            }
            free(v);
        }
    }
    /* every captured process existed around the capture */
    if (xxsnap_children(s, XXSNAP_PROVIDER_PROCESSES, 0, 0, 0, &top) == XXSNAP_OK) {
        for (i = 0; i < top.count; ++i) {
            char *v = field_of(s, top.items[i].id, "pid");
            long pid = v ? atol(v) : -1;
            free(v);
            CHECK_MSG(ps_find(&before, pid) || ps_find(&after, pid), "oracle: captured pid %ld (%s) in neither ps run", pid,
                      top.items[i].name);
        }
        printf("oracle: ps %zu/%zu rows, captured %zu, compared %zu (%zu command lines)\n", before.count, after.count,
               top.count, compared, args_compared);
        CHECK(compared >= 2);
        xxsnap_node_list_free(&top);
    }
    xxsnap_close(s);
out:
    ps_free(&before);
    ps_free(&after);
}

/* -------------------------------------------------------------------- main */

static void cleanup(void)
{
    char p[1200];
    const char *names[] = { "a", "b", "c", "r", "m1", "m2", "x", "o" };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        snprintf(p, sizeof(p), "%s/%s.xxsnap", g_dir, names[i]);
        unlink(p);
    }
    snprintf(p, sizeof(p), "%s/mapped.bin", g_dir);
    unlink(p);
    rmdir(g_dir);
}

int main(int argc, char **argv)
{
    char a[1200], b[1200], c[1200], r[1200], m1[1200], m2[1200], x[1200], o[1200], mapped[1200], pattern[256];
    const char *tmp = getenv("TMPDIR");
    struct stat st;
    struct passwd *pw;
    pid_t child = 0, child2 = 0;
    double spawned;
    int i;
    if (argc >= 3 && !strcmp(argv[1], CHILD_ARG)) {
        struct timespec ts = { 60, 0 };
        nanosleep(&ts, NULL);
        return 0;
    }
    for (i = 1; i < argc; ++i) if (!strcmp(argv[i], "--keep")) g_keep = true;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_PROCESSES)) SKIP_TEST("processes provider not available");
    {
        ssize_t n = readlink("/proc/self/exe", g_exe, sizeof(g_exe) - 1);
        if (n <= 0) SKIP_TEST("cannot read /proc/self/exe");
        g_exe[n] = 0;
    }
    if (!read_small("/proc/self/comm", g_comm, sizeof(g_comm))) SKIP_TEST("cannot read /proc/self/comm");
    pw = getpwuid(getuid());
    snprintf(g_user, sizeof(g_user), "%s", pw ? pw->pw_name : "");
    snprintf(g_unique, sizeof(g_unique), "xxsnap-lp-%ld-%ld", (long)getpid(), (long)time(NULL));
    if (!tmp || !*tmp || stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) tmp = "/tmp";
    snprintf(g_dir, sizeof(g_dir), "%s%sxxsnap_live_proc_%ld", tmp, tmp[strlen(tmp) - 1] == '/' ? "" : "/", (long)getpid());
    if (mkdir(g_dir, 0700) != 0) SKIP_TEST("cannot create %s: %s", g_dir, strerror(errno));
    {
        char real[PATH_MAX];
        if (realpath(g_dir, real)) snprintf(g_dir, sizeof(g_dir), "%s", real);
    }
#define P(var, name) snprintf(var, sizeof(var), "%s/" name ".xxsnap", g_dir)
    P(a, "a"); P(b, "b"); P(c, "c"); P(r, "r"); P(m1, "m1"); P(m2, "m2"); P(x, "x"); P(o, "o");
#undef P
    snprintf(mapped, sizeof(mapped), "%s/mapped.bin", g_dir);
    printf("live processes: exe %s, comm %s, user %s, pid %ld, work dir %s\n", g_exe, g_comm, g_user, (long)getpid(), g_dir);

    /* 1. child added, then removed */
    if (capture(a, false, NULL)) {
        check_self(a);
        spawned = wall_now();
        child = spawn_child();
        if (child && capture(b, false, NULL)) {
            check_child_node(b, child, spawned);
            /* 2. restart with the same command line */
            kill_child(child);
            child2 = spawn_child();
            if (child2 && capture(r, false, NULL)) check_restart(b, r, child, child2);
            kill_child(child2);
            child2 = 0;
            if (capture(c, false, NULL)) check_added_removed(a, b, c, child);
            child = 0;
        }
        kill_child(child);
    }

    /* 3. a mapped file appears as a module */
    {
        int fd = open(mapped, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        void *map = MAP_FAILED;
        if (fd >= 0 && write(fd, "module bytes", 12) == 12 && capture(m1, true, NULL)) {
            map = mmap(NULL, 12, PROT_READ, MAP_PRIVATE, fd, 0);
            CHECK_MSG(map != MAP_FAILED, "mmap: %s", strerror(errno));
            if (map != MAP_FAILED && capture(m2, true, NULL)) check_modules(m1, m2, mapped);
        } else CHECK_MSG(false, "mapped file: %s", strerror(errno));
        if (map != MAP_FAILED) munmap(map, 12);
        if (fd >= 0) close(fd);
    }

    /* 4. exclude this process */
    snprintf(pattern, sizeof(pattern), "processes:%s (%ld)", g_comm, (long)getpid());
    if (capture(x, false, pattern)) check_exclude(x);

    /* 5. ps oracle */
    check_ps_oracle(o);

    if (!g_keep) {
        cleanup();
        CHECK_MSG(lstat(g_dir, &st) != 0, "cleanup left %s", g_dir);
    } else printf("kept %s\n", g_dir);
    return test_result("xxsnapshot_live_processes");
}

#endif
