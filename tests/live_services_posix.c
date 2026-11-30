/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the services provider (Linux, systemd).
 *
 * 1. plist reader self-test (shared with live_services.c).
 * 2. Oracle, any user: right after a capture, `systemctl show '*.service'`
 *    and `systemctl list-unit-files` are run. The captured names must be
 *    exactly the union of both; every loaded unit must have the state
 *    "[load, ]active (sub)", display, pid and (where list-unit-files lists
 *    it) start_type systemd reports; unit_path must be the same file as
 *    FragmentPath; account/group must equal User=/Group= for units without
 *    drop-ins; every sha256 must equal `sha256sum` of unit_path.
 * 3. An exclude removes one unit from a capture.
 * 4. Root only (`wsl -u root`): runtime units in /run/systemd/system,
 *    "xxsnap-live-<pid>.service" and the template "xxsnap-live-<pid>-t@.service",
 *    are added (A->B: two added, every field checked), started and enabled
 *    with --runtime plus one instance of the template started (B->C: state and
 *    start_type changed, the instance added with the template's file), the
 *    unit file is rewritten (C->D: display, binary, extra and sha256 changed)
 *    and all of it is stopped and removed (D->E: three removed). Units left by
 *    a crashed run (prefix "xxsnap-live-") are removed first; everything is
 *    removed again at exit. Nothing is written outside /run, which a reboot
 *    clears anyway.
 *
 * Exit codes: 0 pass, 1 fail, 77 skip. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"
#include "providers/plist.h"

#include <time.h>

#include "plist_selftest.inc"

#if !defined(__linux__)
int main(void)
{
    test_plist();
    printf("live_services: plist checks passed (%d checks); service part runs on Linux only\n", g_checks);
    return g_failures ? 1 : 77;
}
#else

#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#define S(x) ((x) ? (x) : "")
#define PREFIX "xxsnap-live-"
#define RUN_DIR "/run/systemd/system"

static const char *g_systemctl;
static char g_unit[128], g_tmpl[128], g_inst[128], g_unit_path[256], g_tmpl_path[256];
static bool g_root_active;

/* ---------------------------------------------------------------- helpers */

static char *run_argv(const char *const *argv, int *exit_code)
{
    int code = -1;
    char *out = xxsnap_spawn_capture(argv, 64u * 1024u * 1024u, 60000u, &code);
    if (exit_code) *exit_code = code;
    return out;
}

/* systemctl with up to four arguments; returns the exit code. */
static int sysctl4(const char *a, const char *b, const char *c, const char *d)
{
    const char *argv[6];
    int code = -1;
    char *out;
    argv[0] = g_systemctl;
    argv[1] = a;
    argv[2] = b;
    argv[3] = c;
    argv[4] = d;
    argv[5] = NULL;
    out = run_argv(argv, &code);
    free(out);
    return code;
}

static char *sysctl_out(const char *a, const char *b, const char *c, const char *d)
{
    const char *argv[6];
    int code = -1;
    char *out;
    argv[0] = g_systemctl;
    argv[1] = a;
    argv[2] = b;
    argv[3] = c;
    argv[4] = d;
    argv[5] = NULL;
    out = run_argv(argv, &code);
    if (code != 0) { free(out); return NULL; }
    return out;
}

static bool write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    bool ok;
    if (!f) return false;
    ok = fwrite(text, 1, strlen(text), f) == strlen(text);
    return fclose(f) == 0 && ok;
}

static bool same_file(const char *a, const char *b)
{
    char ra[PATH_MAX], rb[PATH_MAX];
    if (!a || !b) return false;
    if (!realpath(a, ra) || !realpath(b, rb)) return !strcmp(a, b);
    return !strcmp(ra, rb);
}

static bool in_search_dirs(const char *path)
{
    static const char *const dirs[] = { "/etc/systemd/system/", "/run/systemd/system/", "/usr/lib/systemd/system/",
                                        "/lib/systemd/system/" };
    size_t i;
    for (i = 0; i < XXSNAP_COUNTOF(dirs); ++i)
        if (!strncmp(path, dirs[i], strlen(dirs[i])) && !strchr(path + strlen(dirs[i]), '/')) return true;
    return false;
}

static bool capture(const char *path, const char *exclude)
{
    xxsnap_capture_options o;
    const char *ex[1];
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_SERVICES;
    if (exclude) { ex[0] = exclude; o.excludes = ex; o.exclude_count = 1; }
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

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
    CHECK_MSG(!strcmp(S(xxsnap_provider_status(r->s, XXSNAP_PROVIDER_SERVICES)), "ok"), "provider status %s",
              S(xxsnap_provider_status(r->s, XXSNAP_PROVIDER_SERVICES)));
    if (xxsnap_children(r->s, XXSNAP_PROVIDER_SERVICES, 0, 0, 0, &l) != XXSNAP_OK) { recs_free(r); return false; }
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

/* ------------------------------------------------------ systemd oracle */

typedef struct unit {
    char *id, *load, *active, *sub, *desc, *pid, *fragment, *dropins, *user, *group, *file_state;
    bool shown;
} unit;

typedef struct units {
    unit *items;
    size_t count, capacity;
} units;

static unit *units_get(units *u, const char *id)
{
    size_t i;
    unit *it;
    for (i = 0; i < u->count; ++i)
        if (!strcmp(u->items[i].id, id)) return &u->items[i];
    if (u->count == u->capacity) {
        size_t cap = u->capacity ? u->capacity * 2 : 256;
        unit *p = (unit *)realloc(u->items, cap * sizeof(unit));
        if (!p) return NULL;
        u->items = p;
        u->capacity = cap;
    }
    it = &u->items[u->count++];
    memset(it, 0, sizeof(*it));
    it->id = xxsnap_strdup(id);
    return it;
}

static void units_free(units *u)
{
    size_t i;
    for (i = 0; i < u->count; ++i) {
        unit *x = &u->items[i];
        free(x->id); free(x->load); free(x->active); free(x->sub); free(x->desc); free(x->pid);
        free(x->fragment); free(x->dropins); free(x->user); free(x->group); free(x->file_state);
    }
    free(u->items);
    memset(u, 0, sizeof(*u));
}

static bool ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && !strcmp(s + n - m, suffix);
}

/* One "systemctl show" block: Key=Value lines. */
static void show_block(units *u, char **keys, char **vals, size_t n)
{
    const char *id = NULL;
    unit *x;
    size_t i;
    for (i = 0; i < n; ++i)
        if (!strcmp(keys[i], "Id")) id = vals[i];
    if (!id || !ends_with(id, ".service") || !(x = units_get(u, id))) return;
    x->shown = true;
    for (i = 0; i < n; ++i) {
        char **slot = NULL;
        if (!strcmp(keys[i], "LoadState")) slot = &x->load;
        else if (!strcmp(keys[i], "ActiveState")) slot = &x->active;
        else if (!strcmp(keys[i], "SubState")) slot = &x->sub;
        else if (!strcmp(keys[i], "Description")) slot = &x->desc;
        else if (!strcmp(keys[i], "MainPID")) slot = &x->pid;
        else if (!strcmp(keys[i], "FragmentPath")) slot = &x->fragment;
        else if (!strcmp(keys[i], "DropInPaths")) slot = &x->dropins;
        else if (!strcmp(keys[i], "User")) slot = &x->user;
        else if (!strcmp(keys[i], "Group")) slot = &x->group;
        if (slot) { free(*slot); *slot = xxsnap_strdup(vals[i]); }
    }
}

/* Loaded units: names from list-units --all, properties from one
 * "systemctl show <names>" (a '*.service' pattern matches only some). */
static bool load_show(units *u)
{
    char *list = sysctl_out("list-units", "--type=service", "--all", "--no-legend"), *line, *next;
    const char **argv;
    char *out, *keys[16], *vals[16];
    size_t n = 0, count = 0;
    int code = -1;
    if (!list) return false;
    argv = (const char **)calloc(strlen(list) / 8 + 8, sizeof(char *));
    if (!argv) { free(list); return false; }
    argv[count++] = g_systemctl;
    argv[count++] = "show";
    argv[count++] = "--no-pager";
    argv[count++] = "--property=Id,LoadState,ActiveState,SubState,Description,MainPID,FragmentPath,DropInPaths,User,Group";
    argv[count++] = "--";
    for (line = list; line && *line; line = next) {
        char *p = line, *name;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        while (*p == ' ') ++p;
        if (!strncmp(p, "\xE2\x97\x8F", 3)) p += 3;   /* status marker of failed / not-found units */
        while (*p == ' ') ++p;
        name = p;
        while (*p && *p != ' ') ++p;
        *p = 0;
        if (ends_with(name, ".service")) argv[count++] = name;
    }
    argv[count] = NULL;
    out = run_argv(argv, &code);
    free(argv);
    if (!out || code != 0) { free(out); free(list); return false; }
    for (line = out; line; line = next) {
        char *eq;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (!*line) {
            show_block(u, keys, vals, n);
            n = 0;
            if (!next || !*next) break;
            continue;
        }
        eq = strchr(line, '=');
        if (eq && n < 16) {
            *eq = 0;
            keys[n] = line;
            vals[n] = eq + 1;
            n++;
        }
    }
    if (n) show_block(u, keys, vals, n);
    free(out);
    free(list);
    return true;
}

static bool load_unit_files(units *u)
{
    char *out = sysctl_out("list-unit-files", "--type=service", "--no-legend", "--no-pager");
    char *line, *next;
    if (!out) return false;
    for (line = out; line && *line; line = next) {
        char name[512], state[128];
        unit *x;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (sscanf(line, "%511s %127s", name, state) != 2 || !ends_with(name, ".service")) continue;
        if (!(x = units_get(u, name))) break;
        free(x->file_state);
        x->file_state = xxsnap_strdup(state);
    }
    free(out);
    return true;
}

/* sha256sum of the given paths: "hex  path" lines. */
static char *sha256sum(const char *const *paths, size_t n)
{
    const char **argv = (const char **)calloc(n + 2, sizeof(char *));
    char *out;
    size_t i;
    int code = -1;
    if (!argv) return NULL;
    argv[0] = "/usr/bin/sha256sum";
    for (i = 0; i < n; ++i) argv[i + 1] = paths[i];
    out = run_argv(argv, &code);
    free(argv);
    return out;
}

static bool sum_lookup(const char *sums, const char *path, char hex[65])
{
    const char *p = sums;
    size_t plen = strlen(path);
    while (p && *p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len == 66 + plen && p[64] == ' ' && p[65] == ' ' && !memcmp(p + 66, path, plen)) {
            memcpy(hex, p, 64);
            hex[64] = 0;
            return true;
        }
        p = e ? e + 1 : NULL;
    }
    return false;
}

static bool hex_eq(const char *a, const char *b)
{
    return a && b && strlen(a) == strlen(b) && !xxsnap_ascii_casecmp(a, b);
}

static const unit *units_find(const units *u, const char *id)
{
    size_t i;
    for (i = 0; i < u->count; ++i)
        if (!strcmp(u->items[i].id, id)) return &u->items[i];
    return NULL;
}

/* A unit whose state or pid differs between the systemctl runs before and
 * after the capture changed by itself while the test ran (snapd exits when
 * idle, timers fire); its state and pid are not compared. */
static bool unstable(const units *pre, const unit *o)
{
    const unit *p = units_find(pre, o->id);
    if (!p || p->shown != o->shown) return true;
    return strcmp(S(p->active), S(o->active)) || strcmp(S(p->sub), S(o->sub)) || strcmp(S(p->pid), S(o->pid)) ||
           strcmp(S(p->load), S(o->load));
}

static void check_oracle(const char *path, const units *pre)
{
    recs r;
    units u;
    size_t i, mismatched = 0, compared_user = 0, hashed = 0, start_checked = 0, moving = 0;
    const char **paths;
    size_t npaths = 0;
    char *sums;

    memset(&u, 0, sizeof(u));
    if (!recs_load(path, &r)) return;
    CHECK_MSG(load_show(&u), "systemctl show failed");
    CHECK_MSG(load_unit_files(&u), "systemctl list-unit-files failed");
    printf("oracle: %zu captured, %zu systemd units\n", r.count, u.count);
    for (i = 0; i < u.count; ++i)
        if (!unstable(pre, &u.items[i]) || u.items[i].file_state)
            CHECK_MSG(recs_find(&r, u.items[i].id) != NULL, "%s not captured", u.items[i].id);
    for (i = 0; i < r.count; ++i) {
        const rec *x = &r.items[i];
        unit *o = NULL;
        size_t k;
        for (k = 0; k < u.count; ++k)
            if (!strcmp(u.items[k].id, x->name)) { o = &u.items[k]; break; }
        if (!o && !units_find(pre, x->name)) printf("  %s: captured, gone from systemd before and after\n", x->name);
        else CHECK_MSG(o != NULL || units_find(pre, x->name), "%s captured but not listed by systemd", x->name);
        if (!o) continue;
        if (o->shown && unstable(pre, o)) {
            if (moving++ < 5) printf("  %s changed while the test ran; state and pid not compared\n", x->name);
        } else if (o->shown) {
            char want[512];
            bool loaded = o->load && !strcmp(o->load, "loaded");
            snprintf(want, sizeof(want), "%s%s%s (%s)", loaded ? "" : S(o->load), loaded ? "" : ", ", S(o->active), S(o->sub));
            CHECK_MSG(!strcmp(S(fv(x, "state")), want), "%s state '%s', systemd '%s'", x->name, S(fv(x, "state")), want);
            if (o->desc && *o->desc)
                CHECK_MSG(!strcmp(S(fv(x, "display")), o->desc), "%s display '%s', systemd '%s'", x->name, S(fv(x, "display")), o->desc);
            CHECK_MSG(o->pid && !strcmp(S(fv(x, "pid")), o->pid), "%s pid %s, systemd %s", x->name, S(fv(x, "pid")), S(o->pid));
            if (o->fragment && *o->fragment && in_search_dirs(o->fragment) && o->load && strcmp(o->load, "masked")) {
                bool same = same_file(fv(x, "unit_path"), o->fragment);
                CHECK_MSG(same, "%s unit_path '%s', FragmentPath '%s'", x->name, S(fv(x, "unit_path")), o->fragment);
                if (same && (!o->dropins || !*o->dropins)) {
                    CHECK_MSG(!strcmp(S(fv(x, "account")), S(o->user)), "%s account '%s', User= '%s'", x->name,
                              S(fv(x, "account")), S(o->user));
                    CHECK_MSG(!strcmp(S(fv(x, "group")), S(o->group)), "%s group '%s', Group= '%s'", x->name,
                              S(fv(x, "group")), S(o->group));
                    compared_user++;
                }
            }
        } else {
            CHECK_MSG(!strcmp(S(fv(x, "state")), "not loaded"), "%s state '%s', expected 'not loaded'", x->name, S(fv(x, "state")));
            CHECK_MSG(fv(x, "pid") == NULL, "%s pid %s for a unit that is not loaded", x->name, fv(x, "pid"));
        }
        if (o->file_state) {
            CHECK_MSG(!strcmp(S(fv(x, "start_type")), o->file_state), "%s start_type '%s', list-unit-files '%s'", x->name,
                      S(fv(x, "start_type")), o->file_state);
            start_checked++;
        }
        if (fv(x, "sha256")) CHECK_MSG(fv(x, "unit_path") != NULL, "%s: sha256 without unit_path", x->name);
        if (fv(x, "unit_path") && strcmp(S(fv(x, "unit_path")), "")) {
            struct stat st;
            if (stat(fv(x, "unit_path"), &st) == 0 && S_ISREG(st.st_mode) && st.st_size <= 1024 * 1024 && access(fv(x, "unit_path"), R_OK) == 0)
                CHECK_MSG(fv(x, "sha256") != NULL, "%s: readable unit file without sha256", x->name);
        }
    }
    /* sha256 against sha256sum */
    paths = (const char **)calloc(r.count + 1, sizeof(char *));
    for (i = 0; paths && i < r.count; ++i)
        if (fv(&r.items[i], "sha256")) paths[npaths++] = fv(&r.items[i], "unit_path");
    sums = paths && npaths ? sha256sum(paths, npaths) : NULL;
    CHECK_MSG(sums != NULL || !npaths, "sha256sum failed");
    for (i = 0; sums && i < r.count; ++i) {
        char hex[65];
        const rec *x = &r.items[i];
        if (!fv(x, "sha256")) continue;
        if (!sum_lookup(sums, fv(x, "unit_path"), hex)) { CHECK_MSG(false, "%s: sha256sum gave no line", x->name); continue; }
        if (!hex_eq(hex, fv(x, "sha256"))) mismatched++;
        CHECK_MSG(hex_eq(hex, fv(x, "sha256")), "%s sha256 %s, sha256sum %s", x->name, fv(x, "sha256"), hex);
        hashed++;
    }
    printf("oracle: %zu units changed by themselves during the capture\n", moving);
    CHECK_MSG(moving < 10, "%zu units changed during one capture", moving);
    printf("oracle: %zu sha256 compared (%zu mismatched), %zu start types, %zu User=/Group= pairs\n", hashed, mismatched,
           start_checked, compared_user);
    CHECK(hashed > 10 && start_checked > 10 && compared_user > 10);
    free(sums);
    free(paths);
    units_free(&u);
    recs_free(&r);
}

static void check_exclude(const char *full, const char *path)
{
    recs a, b;
    char pattern[600];
    const char *victim;
    if (!recs_load(full, &a)) return;
    victim = a.count ? a.items[a.count / 2].name : NULL;
    if (!victim) { recs_free(&a); return; }
    snprintf(pattern, sizeof(pattern), "services:%s", victim);
    if (capture(path, pattern) && recs_load(path, &b)) {
        CHECK_MSG(recs_find(&b, victim) == NULL, "excluded %s captured", victim);
        /* other units may come and go between the two captures */
        CHECK_MSG(b.count + 3 >= a.count && b.count <= a.count + 3, "%zu records with exclude, %zu without", b.count, a.count);
        printf("exclude %s: %zu -> %zu records\n", pattern, a.count, b.count);
        recs_free(&b);
    }
    recs_free(&a);
    xxsnap_platform_remove(path);
}

/* ------------------------------------------------------ root: own units */

static xxsnap_diff *compare(const char *a, const char *b)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512];
    xxsnap_status st;
    xxsnap_compare_options_init(&co);
    co.providers = XXSNAP_PROVIDER_SERVICES;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK && d, "compare: %s %s", xxsnap_status_string(st), error);
    return st == XXSNAP_OK ? d : NULL;
}

/* Changes of the test units (name starts with g_unit minus ".service"):
 * each must be a `change` of one of names, or a modification of
 * modified_ok (checked field by field elsewhere); every other change is
 * printed. Returns the number of `change` entries. */
static size_t own_changes_x(const xxsnap_diff *d, const char *label, int change, const char *const *names,
                            const char *modified_ok)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    char stem[128];
    size_t i, n = 0, other = 0, k;
    snprintf(stem, sizeof(stem), "%.*s", (int)(strlen(g_unit) - strlen(".service")), g_unit);
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_SERVICES;
    f.flat = true;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &list) != XXSNAP_OK) return 0;
    for (i = 0; i < list.count; ++i) {
        const xxsnap_change *c = &list.items[i];
        bool listed = false;
        if (c->change == XXSNAP_CHANGE_CONTEXT) continue;
        if (strncmp(c->path, stem, strlen(stem))) {
            if (other++ < 8) printf("  %s other change: %s %s\n", label, xxsnap_change_name(c->change), c->path);
            continue;
        }
        if (modified_ok && c->change == XXSNAP_CHANGE_MODIFIED && !strcmp(c->path, modified_ok)) continue;
        for (k = 0; names[k]; ++k)
            if (!strcmp(names[k], c->path)) listed = true;
        CHECK_MSG(listed && c->change == change, "%s: unexpected %s %s", label, xxsnap_change_name(c->change), c->path);
        if (listed && c->change == change) n++;
    }
    printf("%s: %zu test-unit changes, %zu others\n", label, n, other);
    xxsnap_change_list_free(&list);
    return n;
}

static size_t own_changes(const xxsnap_diff *d, const char *label, int change, const char *const *names)
{
    return own_changes_x(d, label, change, names, NULL);
}

/* Changed fields of one unit, as "name,name,..." in diff order. */
static char *changed_fields(const xxsnap_diff *d, const char *name, const char *field, char **before, char **after)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    xxsnap_sb sb;
    size_t i;
    xxsnap_sb_init(&sb);
    if (before) *before = NULL;
    if (after) *after = NULL;
    if (!test_find_change(d, XXSNAP_PROVIDER_SERVICES, name, &c)) return NULL;
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i) {
            if (sb.size) xxsnap_sb_puts(&sb, ",");
            xxsnap_sb_puts(&sb, fl.items[i].field);
            if (field && !strcmp(fl.items[i].field, field)) {
                if (before) *before = fl.items[i].before ? xxsnap_strdup(fl.items[i].before) : NULL;
                if (after) *after = fl.items[i].after ? xxsnap_strdup(fl.items[i].after) : NULL;
            }
        }
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return xxsnap_sb_take(&sb);
}

static void expect_field(const xxsnap_diff *d, const char *name, const char *field, const char *before, const char *after)
{
    char *b = NULL, *a = NULL, *list = changed_fields(d, name, field, &b, &a);
    CHECK_MSG(list && !strcmp(S(b), before) && !strcmp(S(a), after), "%s %s: '%s' -> '%s', expected '%s' -> '%s' (fields %s)",
              name, field, S(b), S(a), before, after, S(list));
    free(list);
    free(b);
    free(a);
}

static void stop_and_remove_all(void)
{
    DIR *d;
    struct dirent *e;
    bool any = false;
    char pattern[64];
    snprintf(pattern, sizeof(pattern), "%s*", PREFIX);
    sysctl4("stop", "--no-block", pattern, NULL);
    sysctl4("stop", pattern, NULL, NULL);
    d = opendir(RUN_DIR);
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[512];
            if (strncmp(e->d_name, PREFIX, strlen(PREFIX))) continue;
            sysctl4("disable", "--runtime", e->d_name, NULL);
            snprintf(p, sizeof(p), "%s/%s", RUN_DIR, e->d_name);
            unlink(p);
            any = true;
        }
        closedir(d);
    }
    d = opendir(RUN_DIR "/multi-user.target.wants");
    if (d) {
        while ((e = readdir(d)) != NULL) {
            char p[512];
            if (strncmp(e->d_name, PREFIX, strlen(PREFIX))) continue;
            snprintf(p, sizeof(p), "%s/multi-user.target.wants/%s", RUN_DIR, e->d_name);
            unlink(p);
            any = true;
        }
        closedir(d);
    }
    if (any) sysctl4("daemon-reload", NULL, NULL, NULL);
    sysctl4("reset-failed", pattern, NULL, NULL);
}

static void at_exit_cleanup(void)
{
    if (g_root_active) {
        g_root_active = false;
        stop_and_remove_all();
    }
}

static void on_signal(int sig)
{
    (void)sig;
    exit(1);   /* runs at_exit_cleanup */
}

static char *show_value(const char *unit_name, const char *property)
{
    char prop[64];
    char *out;
    size_t n;
    snprintf(prop, sizeof(prop), "--property=%s", property);
    out = sysctl_out("show", "--value", prop, unit_name);
    if (!out) return NULL;
    n = strlen(out);
    while (n && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = 0;
    return out;
}

static char *file_sha(const char *path)
{
    const char *p[1];
    char *sums, hex[65];
    p[0] = path;
    sums = sha256sum(p, 1);
    if (!sums || !sum_lookup(sums, path, hex)) { free(sums); return NULL; }
    free(sums);
    return xxsnap_strdup(hex);
}

static void expect_rec(const recs *r, const char *name, const char *field, const char *want)
{
    const rec *x = recs_find(r, name);
    CHECK_MSG(x != NULL, "%s not captured", name);
    if (!x) return;
    if (!want) CHECK_MSG(fv(x, field) == NULL, "%s %s '%s', expected none", name, field, S(fv(x, field)));
    else CHECK_MSG(fv(x, field) && !strcmp(fv(x, field), want), "%s %s '%s', expected '%s'", name, field, S(fv(x, field)), want);
}

static int test_root(const char *dir)
{
    char pa[600], pb[600], pc[600], pd[600], pe[600], text[2048], group[256], depends[128];
    const struct passwd *pw = getpwnam("nobody");
    const struct group *gr = pw ? getgrgid(pw->pw_gid) : NULL;
    recs r;
    xxsnap_diff *d;
    char *sha, *pid;
    const char *added[3], *none[1];

    if (geteuid() != 0) {
        printf("root part skipped: not root (run as root, e.g. `wsl -u root`, to add, change and remove test units)\n");
        return 77;
    }
    if (!pw || !gr) { printf("root part skipped: no user nobody\n"); return 77; }
    snprintf(group, sizeof(group), "%s", gr->gr_name);
    snprintf(g_unit, sizeof(g_unit), PREFIX "%ld.service", (long)getpid());
    snprintf(g_tmpl, sizeof(g_tmpl), PREFIX "%ld-t@.service", (long)getpid());
    snprintf(g_inst, sizeof(g_inst), PREFIX "%ld-t@abc.service", (long)getpid());
    snprintf(g_unit_path, sizeof(g_unit_path), RUN_DIR "/%s", g_unit);
    snprintf(g_tmpl_path, sizeof(g_tmpl_path), RUN_DIR "/%s", g_tmpl);
    snprintf(pa, sizeof(pa), "%s-A.xxsnap", dir);
    snprintf(pb, sizeof(pb), "%s-B.xxsnap", dir);
    snprintf(pc, sizeof(pc), "%s-C.xxsnap", dir);
    snprintf(pd, sizeof(pd), "%s-D.xxsnap", dir);
    snprintf(pe, sizeof(pe), "%s-E.xxsnap", dir);
    none[0] = NULL;

    stop_and_remove_all();   /* leftovers of a crashed run */
    g_root_active = true;
    atexit(at_exit_cleanup);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGHUP, on_signal);

    if (!capture(pa, NULL)) return 1;

    /* B: two unit files, loaded but not started */
    snprintf(text, sizeof(text),
             "# xxsnapshot live test unit\n"
             "[Unit]\n"
             "Description=xxsnapshot live test unit\n"
             "Wants=network.target\n"
             "; a comment\n"
             "Requires=sysinit.target\n"
             "\n"
             "[Service]\n"
             "Type=simple\n"
             "ExecStart=\n"
             "ExecStart=/bin/sleep\\\n"
             "600\n"
             "User=nobody\n"
             "Group=%s\n"
             "Restart=no\n"
             "\n"
             "[Install]\n"
             "WantedBy=multi-user.target\n",
             group);
    CHECK_MSG(write_text(g_unit_path, text), "write %s: %s", g_unit_path, strerror(errno));
    CHECK_MSG(write_text(g_tmpl_path,
                         "[Unit]\nDescription=xxsnapshot live template %i\n\n[Service]\nExecStart=/bin/sleep 601\n\n"
                         "[Install]\nWantedBy=multi-user.target\n"),
              "write %s: %s", g_tmpl_path, strerror(errno));
    CHECK(sysctl4("daemon-reload", NULL, NULL, NULL) == 0);
    if (!capture(pb, NULL) || !recs_load(pb, &r)) return 1;
    sha = file_sha(g_unit_path);
    snprintf(depends, sizeof(depends), "network.target, sysinit.target");
    expect_rec(&r, g_unit, "display", "xxsnapshot live test unit");
    /* systemd loads a unit only when something needs it: right after
     * daemon-reload it is a unit file only, with no state and no pid */
    expect_rec(&r, g_unit, "state", "not loaded");
    expect_rec(&r, g_unit, "start_type", "disabled");
    expect_rec(&r, g_unit, "pid", NULL);
    expect_rec(&r, g_unit, "binary", "/bin/sleep 600");
    expect_rec(&r, g_unit, "account", "nobody");
    expect_rec(&r, g_unit, "group", group);
    expect_rec(&r, g_unit, "depends", depends);
    expect_rec(&r, g_unit, "extra", "type=simple; restart=no; wanted_by=multi-user.target");
    expect_rec(&r, g_unit, "unit_path", g_unit_path);
    CHECK_MSG(sha && hex_eq(fv(recs_find(&r, g_unit), "sha256"), sha), "unit sha256 %s, sha256sum %s",
              S(fv(recs_find(&r, g_unit), "sha256")), S(sha));
    free(sha);
    expect_rec(&r, g_tmpl, "state", "not loaded");
    expect_rec(&r, g_tmpl, "pid", NULL);
    expect_rec(&r, g_tmpl, "display", "xxsnapshot live template %i");
    expect_rec(&r, g_tmpl, "binary", "/bin/sleep 601");
    expect_rec(&r, g_tmpl, "unit_path", g_tmpl_path);
    expect_rec(&r, g_tmpl, "extra", "wanted_by=multi-user.target");
    {
        char *st = NULL;
        /* list-unit-files decides; read what systemd says for the template */
        char *out = sysctl_out("list-unit-files", "--no-legend", "--no-pager", g_tmpl);
        char name[256], state[64];
        if (out && sscanf(out, "%255s %63s", name, state) == 2) st = xxsnap_strdup(state);
        CHECK_MSG(st != NULL, "list-unit-files %s: no line", g_tmpl);
        if (st) expect_rec(&r, g_tmpl, "start_type", st);
        free(st);
        free(out);
    }
    recs_free(&r);
    if ((d = compare(pa, pb)) != NULL) {
        added[0] = g_unit;
        added[1] = g_tmpl;
        added[2] = NULL;
        CHECK(own_changes(d, "A->B", XXSNAP_CHANGE_ADDED, added) == 2);
        xxsnap_diff_close(d);
    }

    /* C: started, enabled for this boot, plus one template instance */
    CHECK(sysctl4("enable", "--runtime", g_unit, NULL) == 0);
    CHECK(sysctl4("start", g_unit, NULL, NULL) == 0);
    CHECK(sysctl4("start", g_inst, NULL, NULL) == 0);
    if (!capture(pc, NULL) || !recs_load(pc, &r)) return 1;
    pid = show_value(g_unit, "MainPID");
    CHECK_MSG(pid && atol(pid) > 0, "MainPID %s", S(pid));
    {
        char comm_path[64], comm[64] = "";
        FILE *f;
        snprintf(comm_path, sizeof(comm_path), "/proc/%s/comm", S(pid));
        if ((f = fopen(comm_path, "r")) != NULL) {
            if (fgets(comm, sizeof(comm), f)) comm[strcspn(comm, "\n")] = 0;
            fclose(f);
        }
        CHECK_MSG(!strcmp(comm, "sleep"), "MainPID %s runs '%s'", S(pid), comm);
    }
    expect_rec(&r, g_unit, "state", "active (running)");
    expect_rec(&r, g_unit, "start_type", "enabled-runtime");
    expect_rec(&r, g_unit, "pid", pid);
    free(pid);
    pid = show_value(g_inst, "MainPID");
    expect_rec(&r, g_inst, "state", "active (running)");
    expect_rec(&r, g_inst, "pid", pid);
    expect_rec(&r, g_inst, "display", "xxsnapshot live template abc");
    expect_rec(&r, g_inst, "unit_path", g_tmpl_path);
    expect_rec(&r, g_inst, "binary", "/bin/sleep 601");
    {
        const rec *t = recs_find(&r, g_tmpl);
        expect_rec(&r, g_inst, "start_type", t ? fv(t, "start_type") : NULL);
    }
    free(pid);
    recs_free(&r);
    if ((d = compare(pb, pc)) != NULL) {
        char *list;
        added[0] = g_inst;
        added[1] = NULL;
        CHECK(own_changes_x(d, "B->C added", XXSNAP_CHANGE_ADDED, added, g_unit) == 1);
        expect_field(d, g_unit, "state", "not loaded", "active (running)");
        expect_field(d, g_unit, "start_type", "disabled", "enabled-runtime");
        list = changed_fields(d, g_unit, NULL, NULL, NULL);
        CHECK_MSG(list && !strcmp(list, "start_type,state"), "B->C unit fields '%s', expected start_type,state", S(list));
        free(list);
        xxsnap_diff_close(d);
    }

    /* D: the unit file rewritten while it runs */
    snprintf(text, sizeof(text),
             "[Unit]\nDescription=xxsnapshot live test unit, changed\nWants=network.target\nRequires=sysinit.target\n\n"
             "[Service]\nType=simple\nExecStart=/bin/sleep 700\nUser=nobody\nGroup=%s\nRestart=on-failure\n\n"
             "[Install]\nWantedBy=multi-user.target\n",
             group);
    {
        char *old_sha = file_sha(g_unit_path), *new_sha;
        CHECK(write_text(g_unit_path, text));
        CHECK(sysctl4("daemon-reload", NULL, NULL, NULL) == 0);
        new_sha = file_sha(g_unit_path);
        if (!capture(pd, NULL)) { free(old_sha); free(new_sha); return 1; }
        if ((d = compare(pc, pd)) != NULL) {
            char *list = changed_fields(d, g_unit, NULL, NULL, NULL);
            CHECK_MSG(list && !strcmp(list, "display,binary,sha256,extra"), "C->D unit fields '%s'", S(list));
            expect_field(d, g_unit, "display", "xxsnapshot live test unit", "xxsnapshot live test unit, changed");
            expect_field(d, g_unit, "binary", "/bin/sleep 600", "/bin/sleep 700");
            expect_field(d, g_unit, "extra", "type=simple; restart=no; wanted_by=multi-user.target",
                         "type=simple; restart=on-failure; wanted_by=multi-user.target");
            {
                char *b = NULL, *a = NULL, *l2 = changed_fields(d, g_unit, "sha256", &b, &a);
                CHECK_MSG(hex_eq(b, old_sha) && hex_eq(a, new_sha), "C->D sha256 %s -> %s, expected %s -> %s", S(b), S(a),
                          S(old_sha), S(new_sha));
                free(l2);
                free(b);
                free(a);
            }
            free(list);
            added[0] = g_unit;
            added[1] = NULL;
            CHECK(own_changes(d, "C->D modified", XXSNAP_CHANGE_MODIFIED, added) == 1);
            xxsnap_diff_close(d);
        }
        free(old_sha);
        free(new_sha);
    }

    /* E: everything stopped and removed */
    g_root_active = false;
    stop_and_remove_all();
    if (!capture(pe, NULL)) return 1;
    if (recs_load(pe, &r)) {
        CHECK_MSG(!recs_find(&r, g_unit) && !recs_find(&r, g_tmpl) && !recs_find(&r, g_inst), "test units left in E");
        recs_free(&r);
    }
    if ((d = compare(pd, pe)) != NULL) {
        added[0] = g_unit;
        added[1] = g_tmpl;
        added[2] = g_inst;
        CHECK(own_changes(d, "D->E removed", XXSNAP_CHANGE_REMOVED, added) == 3);
        xxsnap_diff_close(d);
    }
    if ((d = compare(pa, pe)) != NULL) {
        CHECK(own_changes(d, "A->E", XXSNAP_CHANGE_REMOVED, none) == 0);
        xxsnap_diff_close(d);
    }
    xxsnap_platform_remove(pa);
    xxsnap_platform_remove(pb);
    xxsnap_platform_remove(pc);
    xxsnap_platform_remove(pd);
    xxsnap_platform_remove(pe);
    return 0;
}

int main(int argc, char **argv)
{
    char *base, path[600], path2[600];
    int root;
    (void)argc;
    (void)argv;
    test_plist();
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_SERVICES)) {
        printf("live_services: plist checks passed (%d checks); no services provider\n", g_checks);
        return g_failures ? 1 : 77;
    }
    if (access("/usr/bin/systemctl", X_OK) == 0) g_systemctl = "/usr/bin/systemctl";
    else if (access("/bin/systemctl", X_OK) == 0) g_systemctl = "/bin/systemctl";
    if (!g_systemctl || sysctl4("list-units", "--no-pager", "--no-legend", "--type=target") != 0) {
        printf("live_services: plist checks passed (%d checks); no running systemd, service part skipped\n", g_checks);
        return g_failures ? 1 : 77;
    }
    base = xxsnap_platform_temp_path("-live-services");
    if (!base) return 1;
    snprintf(path, sizeof(path), "%s.xxsnap", base);
    snprintf(path2, sizeof(path2), "%s-x.xxsnap", base);
    {
        units pre;
        bool ok;
        memset(&pre, 0, sizeof(pre));
        CHECK_MSG(load_show(&pre), "systemctl show failed");
        ok = capture(path, NULL);
        if (ok) check_oracle(path, &pre);
        units_free(&pre);
        if (ok) check_exclude(path, path2);
    }
    xxsnap_platform_remove(path);
    root = test_root(base);
    free(base);
    if (root == 77 && !g_failures) printf("live_services: root part skipped\n");
    return test_result("live_services");
}

#endif
