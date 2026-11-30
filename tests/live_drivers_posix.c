/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the drivers provider (Linux kernel modules).
 *
 * 1. Oracle, any user: /proc/modules is read right before and after a
 *    capture with --hash full (the two reads must agree). The captured names
 *    must be exactly its modules; size, refcount, state, load order, base
 *    address, depends (the modules whose "used by" column names the module),
 *    /sys/module version and srcversion must match; path must be the file
 *    `modinfo -n` names and sha256 must equal `sha256sum` of it. `lsmod`
 *    must list the same names and sizes.
 * 2. Two captures in a row compare with no change.
 * 3. An exclude removes one module; a capture cancelled before it starts
 *    returns XXSNAP_CANCELLED and leaves no file.
 * 4. Root only (`wsl -u root`): a module that is not loaded (vcan, else dummy)
 *    is loaded with modprobe between two captures and removed with
 *    `modprobe -r` before a third: the diffs must show exactly the modules
 *    /proc/modules gained (the module and whatever it pulled in) added, then
 *    removed, and nothing else. The module is removed again at exit.
 *
 * Exit codes: 0 pass, 1 fail, 77 skip. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"

#if !defined(__linux__)
int main(void)
{
    SKIP_TEST("the POSIX live drivers test runs on Linux only");
}
#else

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#define S(x) ((x) ? (x) : "")
#define MAX_MODS 1024

/* ------------------------------------------------------- /proc/modules */

typedef struct pmod {
    char name[128], refcount[32], used_by[1024], state[32], addr[64];
    long long size;
    size_t line;
} pmod;

typedef struct pmods {
    pmod items[MAX_MODS];
    size_t count;
} pmods;

static pmods g_before, g_after, g_orig, g_loaded_set;

static bool read_proc_modules(pmods *m)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[4096];
    m->count = 0;
    if (!f) return false;
    while (fgets(line, sizeof(line), f) && m->count < MAX_MODS) {
        pmod *x = &m->items[m->count];
        memset(x, 0, sizeof(*x));
        if (sscanf(line, "%127s %lld %31s %1023s %31s %63s", x->name, &x->size, x->refcount, x->used_by, x->state, x->addr) < 2)
            continue;
        x->line = m->count++;
    }
    fclose(f);
    return true;
}

static const pmod *pmods_find(const pmods *m, const char *name)
{
    size_t i;
    for (i = 0; i < m->count; ++i)
        if (!strcmp(m->items[i].name, name)) return &m->items[i];
    return NULL;
}

static bool same_modules(const pmods *a, const pmods *b)
{
    size_t i;
    if (a->count != b->count) return false;
    for (i = 0; i < a->count; ++i)
        if (strcmp(a->items[i].name, b->items[i].name) || strcmp(a->items[i].used_by, b->items[i].used_by)) return false;
    return true;
}

static bool list_has(const char *list, const char *name)
{
    size_t n = strlen(name);
    const char *p = list;
    if (!strcmp(list, "-")) return false;
    while (p && *p) {
        const char *e = strchr(p, ',');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len == n && !memcmp(p, name, n)) return true;
        p = e ? e + 1 : NULL;
    }
    return false;
}

/* ---------------------------------------------------------------- helpers */

static char *run_argv(const char *const *argv, int *exit_code)
{
    int code = -1;
    char *out = xxsnap_spawn_capture(argv, 16u * 1024u * 1024u, 60000u, &code);
    if (exit_code) *exit_code = code;
    return out;
}

static void chomp(char *s)
{
    size_t n = s ? strlen(s) : 0;
    while (n && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ')) s[--n] = 0;
}

static char *sys_value(const char *module, const char *attr)
{
    char path[512], buf[512];
    FILE *f;
    snprintf(path, sizeof(path), "/sys/module/%s/%s", module, attr);
    if (!(f = fopen(path, "r"))) return NULL;
    if (!fgets(buf, sizeof(buf), f)) buf[0] = 0;
    fclose(f);
    chomp(buf);
    return buf[0] ? xxsnap_strdup(buf) : NULL;
}

static const char *find_tool(const char *a, const char *b)
{
    if (access(a, X_OK) == 0) return a;
    if (access(b, X_OK) == 0) return b;
    return NULL;
}

static char *modinfo_path(const char *name)
{
    const char *argv[4];
    int code = -1;
    char *out;
    argv[0] = find_tool("/usr/sbin/modinfo", "/sbin/modinfo");
    argv[1] = "-n";
    argv[2] = name;
    argv[3] = NULL;
    if (!argv[0]) return NULL;
    out = run_argv(argv, &code);
    if (code != 0) { free(out); return NULL; }
    chomp(out);
    return out;
}

static char *sha256_of(const char *path)
{
    const char *argv[3];
    int code = -1;
    char *out;
    argv[0] = "/usr/bin/sha256sum";
    argv[1] = path;
    argv[2] = NULL;
    out = run_argv(argv, &code);
    if (code != 0 || !out || strlen(out) < 64) { free(out); return NULL; }
    out[64] = 0;
    return out;
}

static bool same_file(const char *a, const char *b)
{
    char ra[PATH_MAX], rb[PATH_MAX];
    if (!a || !b) return false;
    if (!realpath(a, ra) || !realpath(b, rb)) return !strcmp(a, b);
    return !strcmp(ra, rb);
}

static bool capture_x(const char *path, xxsnap_hash_mode hash, const char *exclude, xx_pd_struct *pd, xxsnap_status want)
{
    xxsnap_capture_options o;
    const char *ex[1];
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_DRIVERS;
    o.hash = hash;
    if (exclude) { ex[0] = exclude; o.excludes = ex; o.exclude_count = 1; }
    st = xxsnap_capture(&o, path, pd, error, sizeof(error));
    CHECK_MSG(st == want, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

static bool capture(const char *path, xxsnap_hash_mode hash) { return capture_x(path, hash, NULL, NULL, XXSNAP_OK); }

/* ----------------------------------------------------- captured records */

typedef struct rec {
    char *name;
    xxsnap_field_list f;
} rec;

typedef struct recs {
    xxsnap_snapshot *s;
    rec *items;
    size_t count;
} recs;

static void recs_free(recs *r)
{
    size_t i;
    for (i = 0; i < r->count; ++i) {
        free(r->items[i].name);
        xxsnap_field_list_free(&r->items[i].f);
    }
    free(r->items);
    if (r->s) xxsnap_close(r->s);
    memset(r, 0, sizeof(*r));
}

static bool recs_load(const char *path, recs *r)
{
    xxsnap_node_list l;
    char error[256];
    size_t i;
    memset(r, 0, sizeof(*r));
    if (xxsnap_open(path, &r->s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); return false; }
    CHECK_MSG(!strcmp(S(xxsnap_provider_status(r->s, XXSNAP_PROVIDER_DRIVERS)), "ok"), "provider status %s",
              S(xxsnap_provider_status(r->s, XXSNAP_PROVIDER_DRIVERS)));
    if (xxsnap_children(r->s, XXSNAP_PROVIDER_DRIVERS, 0, 0, 0, &l) != XXSNAP_OK) { recs_free(r); return false; }
    r->items = (rec *)calloc(l.count ? l.count : 1, sizeof(rec));
    if (!r->items) { xxsnap_node_list_free(&l); recs_free(r); return false; }
    for (i = 0; i < l.count; ++i) {
        rec *it = &r->items[r->count];
        if (xxsnap_node_fields(r->s, l.items[i].id, &it->f) != XXSNAP_OK) continue;
        it->name = xxsnap_strdup(l.items[i].name);
        r->count++;
    }
    xxsnap_node_list_free(&l);
    return true;
}

static const rec *recs_find(const recs *r, const char *name)
{
    size_t i;
    for (i = 0; i < r->count; ++i)
        if (!strcmp(r->items[i].name, name)) return &r->items[i];
    return NULL;
}

static const char *fv(const rec *r, const char *field)
{
    size_t i;
    if (!r) return NULL;
    for (i = 2; i < r->f.count; ++i)   /* 0 and 1 are the generic kind and state */
        if (!strcmp(r->f.items[i].name, field)) return r->f.items[i].value;
    return NULL;
}

static void expect(const rec *x, const char *field, const char *want)
{
    const char *v = fv(x, field);
    if (!want) CHECK_MSG(v == NULL, "%s %s '%s', expected none", x->name, field, v);
    else CHECK_MSG(v && !strcmp(v, want), "%s %s '%s', expected '%s'", x->name, field, S(v), want);
}

/* ------------------------------------------------------------- the checks */

static void check_record(const rec *x, const pmods *m, bool hashed)
{
    const pmod *p = pmods_find(m, x->name);
    char want[4096], *ver, *src, *taint, *path;
    size_t i;
    CHECK_MSG(p != NULL, "%s captured, not in /proc/modules", x->name);
    if (!p) return;
    expect(x, "loaded", "yes");
    snprintf(want, sizeof(want), "%lld", p->size);
    expect(x, "size", want);
    snprintf(want, sizeof(want), "%zu", p->line);
    expect(x, "load_order", want);
    if (p->refcount[0] && strcmp(p->refcount, "-")) expect(x, "refcount", p->refcount);
    else expect(x, "refcount", NULL);
    {
        char st[32];
        for (i = 0; p->state[i] && i + 1 < sizeof(st); ++i)
            st[i] = (char)((p->state[i] >= 'A' && p->state[i] <= 'Z') ? p->state[i] - 'A' + 'a' : p->state[i]);
        st[i] = 0;
        expect(x, "state", p->state[0] ? st : NULL);
    }
    {
        unsigned long long a = p->addr[0] ? strtoull(p->addr, NULL, 16) : 0;
        if (a) { snprintf(want, sizeof(want), "0x%llX", a); expect(x, "base", want); }
        else expect(x, "base", NULL);
    }
    /* depends: modules that list this one as a user, in name order */
    {
        xxsnap_sb sb;
        const char **names = (const char **)calloc(m->count + 1, sizeof(char *));
        size_t n = 0, j;
        xxsnap_sb_init(&sb);
        for (i = 0; names && i < m->count; ++i)
            if (strcmp(m->items[i].name, x->name) && list_has(m->items[i].used_by, x->name)) names[n++] = m->items[i].name;
        for (i = 1; i < n; ++i)
            for (j = i; j > 0 && strcmp(names[j - 1], names[j]) > 0; --j) {
                const char *t = names[j];
                names[j] = names[j - 1];
                names[j - 1] = t;
            }
        for (i = 0; i < n; ++i) {
            if (i) xxsnap_sb_puts(&sb, ", ");
            xxsnap_sb_puts(&sb, names[i]);
        }
        expect(x, "depends", n ? xxsnap_sb_cstr(&sb) : NULL);
        xxsnap_sb_free(&sb);
        free(names);
    }
    ver = sys_value(x->name, "version");
    src = sys_value(x->name, "srcversion");
    taint = sys_value(x->name, "taint");
    expect(x, "version", ver);
    if (src) {
        snprintf(want, sizeof(want), "srcversion=%s", src);
        CHECK_MSG(strstr(S(fv(x, "extra")), want) != NULL, "%s extra '%s' lacks %s", x->name, S(fv(x, "extra")), want);
    }
    if (taint) {
        snprintf(want, sizeof(want), "taint=%s", taint);
        CHECK_MSG(strstr(S(fv(x, "extra")), want) != NULL, "%s extra '%s' lacks %s", x->name, S(fv(x, "extra")), want);
    }
    path = modinfo_path(x->name);
    if (path && path[0] == '/') {
        CHECK_MSG(same_file(fv(x, "path"), path), "%s path '%s', modinfo '%s'", x->name, S(fv(x, "path")), path);
        if (hashed) {
            char *sha = sha256_of(path);
            CHECK_MSG(sha && fv(x, "sha256") && !xxsnap_ascii_casecmp(sha, fv(x, "sha256")), "%s sha256 %s, sha256sum %s",
                      x->name, S(fv(x, "sha256")), S(sha));
            free(sha);
        }
    } else {
        printf("  %s: modinfo -n gave '%s'; path '%s', extra '%s'\n", x->name, S(path), S(fv(x, "path")), S(fv(x, "extra")));
    }
    if (!hashed) expect(x, "sha256", NULL);
    free(ver);
    free(src);
    free(taint);
    free(path);
}

static void check_lsmod(const recs *r)
{
    const char *argv[2];
    char *out, *line, *next;
    size_t n = 0;
    int code = -1;
    argv[0] = find_tool("/usr/sbin/lsmod", "/sbin/lsmod");
    argv[1] = NULL;
    if (!argv[0]) { printf("lsmod not found\n"); return; }
    out = run_argv(argv, &code);
    CHECK_MSG(out && code == 0, "lsmod failed (%d)", code);
    for (line = out; line && *line; line = next) {
        char name[128], size[64];
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (sscanf(line, "%127s %63s", name, size) != 2 || !strcmp(name, "Module")) continue;
        n++;
        CHECK_MSG(recs_find(r, name) && !strcmp(S(fv(recs_find(r, name), "size")), size), "lsmod %s %s, captured %s", name,
                  size, recs_find(r, name) ? S(fv(recs_find(r, name), "size")) : "(missing)");
    }
    CHECK_MSG(n == r->count, "lsmod lists %zu modules, captured %zu", n, r->count);
    printf("lsmod: %zu modules\n", n);
    free(out);
}

/* Captures with hashing until /proc/modules reads the same before and after
 * (a module loading in between would make the oracle disagree). */
static bool stable_capture(const char *path, xxsnap_hash_mode hash)
{
    int tries;
    for (tries = 0; tries < 5; ++tries) {
        if (!read_proc_modules(&g_before)) { CHECK_MSG(false, "cannot read /proc/modules"); return false; }
        if (!capture(path, hash)) return false;
        read_proc_modules(&g_after);
        if (same_modules(&g_before, &g_after)) return true;
        printf("  /proc/modules changed during the capture; again\n");
    }
    CHECK_MSG(false, "/proc/modules never stable across a capture");
    return false;
}

static void check_oracle(const char *path)
{
    recs r;
    size_t i;
    if (!stable_capture(path, XXSNAP_HASH_FULL) || !recs_load(path, &r)) return;
    printf("oracle: %zu captured, %zu in /proc/modules\n", r.count, g_before.count);
    CHECK_MSG(r.count == g_before.count, "%zu captured, /proc/modules lists %zu", r.count, g_before.count);
    for (i = 0; i < g_before.count; ++i)
        CHECK_MSG(recs_find(&r, g_before.items[i].name) != NULL, "%s not captured", g_before.items[i].name);
    for (i = 0; i < r.count; ++i) check_record(&r.items[i], &g_before, true);
    check_lsmod(&r);
    recs_free(&r);
}

static uint64_t count_changes(const char *a, const char *b, int change)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    xxsnap_summary s;
    char error[512];
    xxsnap_status st;
    uint64_t sum = 0;
    int k, pi = xxsnap_provider_index(XXSNAP_PROVIDER_DRIVERS);
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_DRIVERS;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return (uint64_t)-1;
    CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
    for (k = 1; k < 6; ++k)
        if (change < 0 || k == change) sum += s.total[pi][k];
    if (change < 0 && sum) test_dump(d);
    xxsnap_diff_close(d);
    return sum;
}

static void check_repeat(const char *a, const char *b)
{
    recs r;
    uint64_t n;
    if (!stable_capture(a, XXSNAP_HASH_NONE)) return;
    if (!capture(b, XXSNAP_HASH_NONE)) return;
    n = count_changes(a, b, -1);
    CHECK_MSG(n == 0, "two captures in a row: %llu changes", (unsigned long long)n);
    if (recs_load(a, &r)) {
        size_t i;
        for (i = 0; i < r.count; ++i) check_record(&r.items[i], &g_before, false);
        recs_free(&r);
    }
}

static void check_exclude(const char *full, const char *path)
{
    recs a, b;
    char pattern[300];
    xx_pd_struct pd = xx_pd_init();
    char partial[700];
    if (!recs_load(full, &a)) return;
    if (a.count) {
        const char *victim = a.items[a.count / 2].name;
        snprintf(pattern, sizeof(pattern), "drivers:%s", victim);
        if (capture_x(path, XXSNAP_HASH_NONE, pattern, NULL, XXSNAP_OK) && recs_load(path, &b)) {
            CHECK_MSG(!recs_find(&b, victim), "excluded %s captured", victim);
            CHECK_MSG(b.count + 1 == a.count, "%zu records with exclude, %zu without", b.count, a.count);
            printf("exclude %s: %zu -> %zu records\n", pattern, a.count, b.count);
            recs_free(&b);
            CHECK(count_changes(path, full, XXSNAP_CHANGE_ADDED) == 1);
        }
        xxsnap_platform_remove(path);
    }
    recs_free(&a);
    xx_pd_stop(&pd);
    capture_x(path, XXSNAP_HASH_NONE, NULL, &pd, XXSNAP_CANCELLED);
    snprintf(partial, sizeof(partial), "%s.partial", path);
    CHECK(!xxsnap_platform_exists(path));
    CHECK(!xxsnap_platform_exists(partial));
}

/* ------------------------------------------------- root: load a module */

static const char *g_modprobe;
static char g_loaded[64];

static int modprobe(bool remove, const char *name)
{
    const char *argv[4];
    int code = -1;
    char *out;
    argv[0] = g_modprobe;
    argv[1] = remove ? "-r" : "-q";
    argv[2] = name;
    argv[3] = NULL;
    out = run_argv(argv, &code);
    if (code != 0 && out && *out) fprintf(stderr, "modprobe %s %s: %s", remove ? "-r" : "", name, out);
    free(out);
    return code;
}

static void at_exit_cleanup(void)
{
    if (g_loaded[0]) {
        modprobe(true, g_loaded);
        g_loaded[0] = 0;
    }
}

static void on_signal(int sig)
{
    (void)sig;
    exit(1);
}

/* Added or removed records of a diff must be exactly names[0..n). */
static void expect_changes(const char *a, const char *b, int change, const char *const *names, size_t n, const char *label)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    size_t i;
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_DRIVERS;
    if (xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error)) != XXSNAP_OK) {
        CHECK_MSG(false, "compare %s: %s", label, error);
        return;
    }
    {
        xxsnap_diff_filter f;
        xxsnap_change_list list;
        size_t found = 0;
        memset(&f, 0, sizeof(f));
        f.providers = XXSNAP_PROVIDER_DRIVERS;
        f.flat = true;
        if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) == XXSNAP_OK) {
            for (i = 0; i < list.count; ++i) {
                const xxsnap_change *c = &list.items[i];
                size_t k;
                bool listed = false;
                if (c->change == XXSNAP_CHANGE_CONTEXT) continue;
                for (k = 0; k < n; ++k)
                    if (!strcmp(names[k], c->path)) listed = true;
                CHECK_MSG(listed && c->change == change, "%s: unexpected %s %s", label, xxsnap_change_name(c->change), c->path);
                if (listed && c->change == change) found++;
            }
            xxsnap_change_list_free(&list);
        }
        CHECK_MSG(found == n, "%s: %zu of %zu expected changes", label, found, n);
        printf("%s: %zu %s\n", label, found, xxsnap_change_name(change));
    }
    xxsnap_diff_close(d);
}

static int test_root(const char *base)
{
    static const char *const candidates[] = { "vcan", "dummy" };
    char pa[600], pb[600], pc[600];
    static char names_buf[64][128];
    const char *names[64];
    const char *module = NULL;
    size_t i, n = 0;
    recs r;

    if (geteuid() != 0) {
        printf("root part skipped: not root (run as root, e.g. `wsl -u root`, to load and unload a module)\n");
        return 77;
    }
    g_modprobe = find_tool("/usr/sbin/modprobe", "/sbin/modprobe");
    if (!g_modprobe) { printf("root part skipped: no modprobe\n"); return 77; }
    read_proc_modules(&g_before);
    for (i = 0; i < XXSNAP_COUNTOF(candidates) && !module; ++i) {
        char *p = modinfo_path(candidates[i]);
        if (p && p[0] == '/' && !pmods_find(&g_before, candidates[i])) module = candidates[i];
        free(p);
    }
    if (!module) { printf("root part skipped: no loadable test module (vcan, dummy) that is not loaded\n"); return 77; }
    snprintf(pa, sizeof(pa), "%s-A.xxsnap", base);
    snprintf(pb, sizeof(pb), "%s-B.xxsnap", base);
    snprintf(pc, sizeof(pc), "%s-C.xxsnap", base);
    atexit(at_exit_cleanup);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGHUP, on_signal);

    if (!stable_capture(pa, XXSNAP_HASH_FULL)) return 1;
    g_orig = g_before;
    snprintf(g_loaded, sizeof(g_loaded), "%s", module);
    CHECK_MSG(modprobe(false, module) == 0, "modprobe %s failed", module);
    if (!stable_capture(pb, XXSNAP_HASH_FULL)) return 1;
    for (i = 0; i < g_after.count && n < XXSNAP_COUNTOF(names); ++i)
        if (!pmods_find(&g_orig, g_after.items[i].name)) {
            snprintf(names_buf[n], sizeof(names_buf[n]), "%s", g_after.items[i].name);
            names[n] = names_buf[n];
            n++;
        }
    printf("modprobe %s loaded %zu modules:", module, n);
    for (i = 0; i < n; ++i) printf(" %s", names[i]);
    printf("\n");
    CHECK_MSG(n >= 1 && pmods_find(&g_after, module), "%s not in /proc/modules after modprobe", module);
    expect_changes(pa, pb, XXSNAP_CHANGE_ADDED, names, n, "load");
    if (recs_load(pb, &r)) {
        for (i = 0; i < n; ++i) {
            const rec *x = recs_find(&r, names[i]);
            CHECK_MSG(x != NULL, "%s not captured", names[i]);
            if (x) check_record(x, &g_after, true);
        }
        recs_free(&r);
    }
    g_loaded_set = g_after;
    CHECK_MSG(modprobe(true, module) == 0, "modprobe -r %s failed", module);
    g_loaded[0] = 0;
    if (!stable_capture(pc, XXSNAP_HASH_FULL)) return 1;
    {
        const char *gone[64] = { NULL };
        size_t m = 0;
        for (i = 0; i < g_loaded_set.count && m < XXSNAP_COUNTOF(gone); ++i)
            if (!pmods_find(&g_after, g_loaded_set.items[i].name)) gone[m++] = g_loaded_set.items[i].name;
        CHECK_MSG(!pmods_find(&g_after, module), "%s still loaded after modprobe -r", module);
        expect_changes(pb, pc, XXSNAP_CHANGE_REMOVED, gone, m, "unload");
        for (i = 0; i < m; ++i) {
            size_t k;
            bool ours = false;
            for (k = 0; k < n; ++k)
                if (!strcmp(names[k], gone[i])) ours = true;
            CHECK_MSG(ours, "modprobe -r removed %s, which the test did not load", gone[i]);
        }
    }
    if (same_modules(&g_after, &g_orig)) CHECK_MSG(count_changes(pa, pc, -1) == 0, "A->C shows changes");
    else printf("A->C: /proc/modules differs from A (a dependency stayed loaded); not compared\n");
    xxsnap_platform_remove(pa);
    xxsnap_platform_remove(pb);
    xxsnap_platform_remove(pc);
    return 0;
}

int main(void)
{
    char *base, a[600], b[600], c[600];
    int root;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_DRIVERS)) SKIP_TEST("no /proc/modules");
    base = xxsnap_platform_temp_path("-live-drivers");
    if (!base) return 1;
    snprintf(a, sizeof(a), "%s.xxsnap", base);
    snprintf(b, sizeof(b), "%s-2.xxsnap", base);
    snprintf(c, sizeof(c), "%s-x.xxsnap", base);
    check_oracle(a);
    check_exclude(a, c);
    check_repeat(a, b);
    xxsnap_platform_remove(a);
    xxsnap_platform_remove(b);
    root = test_root(base);
    free(base);
    if (root == 77 && !g_failures) printf("live_drivers: root part skipped\n");
    return test_result("live_drivers");
}

#endif
