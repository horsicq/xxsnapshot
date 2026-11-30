/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Services provider, Linux (systemd, SysV fallback).
 *
 * systemd: the unit list is the union of
 *   systemctl list-units --type=service --all --plain --no-legend --no-pager
 *     (load/active/sub state and description of loaded units) and
 *   systemctl list-unit-files --type=service --plain --no-legend --no-pager
 *     (unit-file state = start_type: enabled, disabled, static, masked, ...),
 * plus MainPID from "systemctl show --property=Id,MainPID <units>" (the names
 * of list-units in batches of 256: a '*.service' pattern matches only some
 * of the loaded units, the active ones on systemd 259). The
 * unit file is the first match in /etc/systemd/system, /run/systemd/system,
 * /usr/lib/systemd/system, /lib/systemd/system (instances "a@b.service" fall
 * back to the template "a@.service"); it gives sha256 (files up to 1 MB),
 * binary (first non-empty ExecStart=), account (User=), group (Group=),
 * depends (Requires= and Wants=), display (Description=, when the unit is not
 * loaded) and extra (Type=, Restart=, WantedBy=). Drop-in .conf files are
 * not read. Without systemctl, or when both list commands fail: SysV scripts
 * in /etc/init.d (LSB header Short-Description and Required-Start) with
 * start_type from the S/K links in /etc/rc?.d ("S:2345 K:016").
 * Key = unit name bytes.
 *
 * Tested on Linux (WSL Ubuntu 26.04, systemd 259) by tests/live_services_posix.c:
 * names, state, display, pid, start_type, unit_path, User=/Group= and sha256
 * against systemctl and sha256sum, and runtime test units added, started,
 * enabled, rewritten and removed (root). Not verified: other systemd
 * versions' column layouts (the leading status marker is skipped
 * defensively) and the SysV fallback (no SysV-only system was available). */
#include "../xxsnap_internal.h"

#if defined(__linux__)

#include <xxfclib/algo/sha/xx_sha.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define LX_OUTPUT_MAX (16u * 1024u * 1024u)
#define LX_TIMEOUT_MS 20000u
#define LX_FILE_MAX (1024u * 1024u)

static const char *const g_unit_dirs[] = {"/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"};

static const char *find_systemctl(void)
{
    static const char *const paths[] = {"/usr/bin/systemctl", "/bin/systemctl"};
    size_t i;
    for (i = 0; i < XXSNAP_COUNTOF(paths); ++i)
        if (access(paths[i], X_OK) == 0) return paths[i];
    return NULL;
}

bool xxsnap_services_available(void)
{
    struct stat st;
    return find_systemctl() != NULL || (stat("/etc/init.d", &st) == 0 && S_ISDIR(st.st_mode));
}

/* ------------------------------------------------------------- helpers */

static bool ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && !memcmp(s + n - m, suffix, m);
}

/* Next blank-separated token of a line (NUL-terminates it in place). */
static char *token(char **p)
{
    char *s = *p, *e;
    while (*s == ' ' || *s == '\t' || *s == '\r') ++s;
    if (!*s) {
        *p = s;
        return NULL;
    }
    e = s;
    while (*e && *e != ' ' && *e != '\t' && *e != '\r') ++e;
    if (*e) *e++ = 0;
    *p = e;
    return s;
}

static char *trim(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t') ++s;
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n')) s[--n] = 0;
    return s;
}

/* Reads a regular file of at most max bytes (NUL-terminated copy).
 * *regular is false for devices and other non-regular files (for example a
 * unit masked by a link to /dev/null), *too_big for larger files. */
static char *read_file(const char *path, size_t max, size_t *size, bool *regular, bool *too_big, int *error)
{
    struct stat st;
    char *buf;
    size_t done = 0;
    int fd;
    *size = 0;
    *regular = false;
    *too_big = false;
    *error = 0;
    fd = open(path, O_RDONLY | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
    if (fd < 0) {
        *error = errno;
        return NULL;
    }
    if (fstat(fd, &st) != 0) {
        *error = errno;
        close(fd);
        return NULL;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return NULL;
    }
    *regular = true;
    if (st.st_size < 0 || (uint64_t)st.st_size > max) {
        *too_big = true;
        close(fd);
        return NULL;
    }
    buf = (char *)malloc((size_t)st.st_size + 1);
    if (!buf) {
        *error = ENOMEM;
        close(fd);
        return NULL;
    }
    while (done < (size_t)st.st_size) {
        ssize_t n = read(fd, buf + done, (size_t)st.st_size - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        done += (size_t)n;
    }
    close(fd);
    buf[done] = 0;
    *size = done;
    return buf;
}

static char *run(const char *const *argv, int *exit_code)
{
    return xxsnap_spawn_capture(argv, LX_OUTPUT_MAX, LX_TIMEOUT_MS, exit_code);
}

/* ------------------------------------------------------------ systemd */

typedef struct lx_rec {
    const char *name;
    const char *load, *active, *sub, *desc; /* list-units */
    const char *file_state;                 /* list-unit-files */
    long long pid;                          /* show MainPID */
    bool has_unit, has_file, has_pid;
} lx_rec;

typedef struct lx_recs {
    lx_rec *items;
    size_t count, capacity;
} lx_recs;

static lx_rec *recs_add(lx_recs *r, const char *name)
{
    lx_rec *it;
    if (r->count == r->capacity) {
        size_t cap = r->capacity ? r->capacity * 2 : 512;
        lx_rec *p = (lx_rec *)realloc(r->items, cap * sizeof(lx_rec));
        if (!p) return NULL;
        r->items = p;
        r->capacity = cap;
    }
    it = &r->items[r->count++];
    memset(it, 0, sizeof(*it));
    it->name = name;
    return it;
}

static int rec_cmp(const void *a, const void *b)
{
    return strcmp(((const lx_rec *)a)->name, ((const lx_rec *)b)->name);
}

static bool parse_units(char *out, lx_recs *r)
{
    char *line = out, *next;
    for (; line && *line; line = next) {
        char *p, *unit, *load, *active, *sub;
        lx_rec *rec;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        p = line;
        unit = token(&p);
        /* failed/not-found units can carry a status marker column */
        if (unit && (!strcmp(unit, "\xE2\x97\x8F") || !strcmp(unit, "*") || !strcmp(unit, "x"))) unit = token(&p);
        load = token(&p);
        active = token(&p);
        sub = token(&p);
        if (!unit || !sub || !ends_with(unit, ".service")) continue;
        rec = recs_add(r, unit);
        if (!rec) return false;
        rec->load = load;
        rec->active = active;
        rec->sub = sub;
        p = trim(p);
        rec->desc = *p ? p : NULL;
        rec->has_unit = true;
    }
    return true;
}

static bool parse_unit_files(char *out, lx_recs *r)
{
    char *line = out, *next;
    for (; line && *line; line = next) {
        char *p, *unit, *state;
        lx_rec *rec;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        p = line;
        unit = token(&p);
        state = token(&p);
        if (!unit || !state || !ends_with(unit, ".service")) continue;
        rec = recs_add(r, unit);
        if (!rec) return false;
        rec->file_state = state;
        rec->has_file = true;
    }
    return true;
}

/* "Key=Value" blocks separated by blank lines. */
static bool parse_show(char *out, lx_recs *r)
{
    char *line = out, *next, *id = NULL;
    long long pid = -1;
    for (;;) {
        bool end = !line || !*line;
        if (!end) {
            next = strchr(line, '\n');
            if (next) *next++ = 0;
        } else {
            next = NULL;
        }
        if (end || !*trim(line)) {
            if (id && pid >= 0 && ends_with(id, ".service")) {
                lx_rec *rec = recs_add(r, id);
                if (!rec) return false;
                rec->pid = pid;
                rec->has_pid = true;
            }
            id = NULL;
            pid = -1;
            if (end) break;
        } else if (!strncmp(line, "Id=", 3)) {
            id = trim(line + 3);
        } else if (!strncmp(line, "MainPID=", 8)) {
            char *e;
            long long v = strtoll(line + 8, &e, 10);
            if (e != line + 8 && v >= 0) pid = v;
        }
        line = next;
    }
    return true;
}

#define LX_SHOW_BATCH 256u

/* MainPID of every unit list-units gave (the records so far), by name in
 * batches. The outputs are kept in *outs (records point into them). False
 * only when out of memory; a failing systemctl is a warning. */
static bool run_show(xxsnap_cap *cap, const char *systemctl, lx_recs *r, char ***outs, size_t *out_count)
{
    size_t names = r->count, start, i;
    const char **argv = (const char **)malloc((LX_SHOW_BATCH + 6) * sizeof(char *));
    const char **list = (const char **)malloc((names ? names : 1) * sizeof(char *));
    bool ok = argv && list;
    *outs = NULL;
    *out_count = 0;
    for (i = 0; ok && i < names; ++i) list[i] = r->items[i].name;
    if (ok && names) {
        *outs = (char **)calloc((names + LX_SHOW_BATCH - 1) / LX_SHOW_BATCH, sizeof(char *));
        ok = *outs != NULL;
    }
    xxsnap_cap_status(cap, "systemctl show");
    for (start = 0; ok && start < names; start += LX_SHOW_BATCH) {
        size_t n = names - start < LX_SHOW_BATCH ? names - start : LX_SHOW_BATCH, a = 0;
        int code = -1;
        char *out;
        if (xxsnap_cap_stopped(cap)) break;
        argv[a++] = systemctl;
        argv[a++] = "show";
        argv[a++] = "--property=Id,MainPID";
        argv[a++] = "--no-pager";
        argv[a++] = "--";
        for (i = 0; i < n; ++i) argv[a++] = list[start + i];
        argv[a] = NULL;
        out = run(argv, &code);
        if (!out || code != 0) {
            free(out);
            xxsnap_cap_warning(cap, "systemctl show --property=Id,MainPID failed (exit %d): pid unknown", code);
            break;
        }
        (*outs)[(*out_count)++] = out;
        if (!parse_show(out, r)) ok = false;
    }
    free(argv);
    free(list);
    return ok;
}

/* Sorts by name and merges the rows of one unit into one. */
static void recs_merge(lx_recs *r)
{
    size_t i, o = 0;
    if (r->count > 1) qsort(r->items, r->count, sizeof(lx_rec), rec_cmp);
    for (i = 0; i < r->count; ++i) {
        lx_rec *s = &r->items[i];
        if (o && !strcmp(r->items[o - 1].name, s->name)) {
            lx_rec *d = &r->items[o - 1];
            if (s->has_unit) {
                d->load = s->load;
                d->active = s->active;
                d->sub = s->sub;
                d->desc = s->desc;
                d->has_unit = true;
            }
            if (s->has_file) {
                d->file_state = s->file_state;
                d->has_file = true;
            }
            if (s->has_pid) {
                d->pid = s->pid;
                d->has_pid = true;
            }
        } else {
            r->items[o++] = *s;
        }
    }
    r->count = o;
}

static const lx_rec *recs_find(const lx_recs *r, const char *name)
{
    lx_rec k;
    memset(&k, 0, sizeof(k));
    k.name = name;
    return r->count ? (const lx_rec *)bsearch(&k, r->items, r->count, sizeof(lx_rec), rec_cmp) : NULL;
}

/* "a@b.service" -> "a@.service"; false for names that are not instances. */
static bool template_name(const char *name, xxsnap_sb *out)
{
    const char *at = strchr(name, '@');
    if (!at || !ends_with(name, ".service") || at[1] == '.') return false;
    xxsnap_sb_clear(out);
    xxsnap_sb_append(out, name, (size_t)(at - name) + 1);
    xxsnap_sb_puts(out, ".service");
    return !out->failed;
}

typedef struct lx_unit_info {
    xxsnap_sb exec, user, group, desc, depends, type, restart, wanted, extra;
    bool exec_set;
} lx_unit_info;

static void info_init(lx_unit_info *u)
{
    memset(u, 0, sizeof(*u));
}

static void info_clear(lx_unit_info *u)
{
    xxsnap_sb_clear(&u->exec);
    xxsnap_sb_clear(&u->user);
    xxsnap_sb_clear(&u->group);
    xxsnap_sb_clear(&u->desc);
    xxsnap_sb_clear(&u->depends);
    xxsnap_sb_clear(&u->type);
    xxsnap_sb_clear(&u->restart);
    xxsnap_sb_clear(&u->wanted);
    xxsnap_sb_clear(&u->extra);
    u->exec_set = false;
}

static void info_free(lx_unit_info *u)
{
    xxsnap_sb_free(&u->exec);
    xxsnap_sb_free(&u->user);
    xxsnap_sb_free(&u->group);
    xxsnap_sb_free(&u->desc);
    xxsnap_sb_free(&u->depends);
    xxsnap_sb_free(&u->type);
    xxsnap_sb_free(&u->restart);
    xxsnap_sb_free(&u->wanted);
    xxsnap_sb_free(&u->extra);
}

static void sb_set(xxsnap_sb *sb, const char *value)
{
    xxsnap_sb_clear(sb);
    xxsnap_sb_puts(sb, value);
}

static void sb_add_list(xxsnap_sb *sb, const char *value)
{
    if (!*value) return;
    if (sb->size) xxsnap_sb_puts(sb, ", ");
    xxsnap_sb_puts(sb, value);
}

static void unit_assign(lx_unit_info *u, int section, const char *key, const char *value)
{
    if (section == 2) {
        if (!strcmp(key, "ExecStart")) {
            if (!u->exec_set && *value) {
                sb_set(&u->exec, value);
                u->exec_set = true;
            }
        } else if (!strcmp(key, "User")) sb_set(&u->user, value);
        else if (!strcmp(key, "Group")) sb_set(&u->group, value);
        else if (!strcmp(key, "Type")) sb_set(&u->type, value);
        else if (!strcmp(key, "Restart")) sb_set(&u->restart, value);
    } else if (section == 1) {
        if (!strcmp(key, "Description")) sb_set(&u->desc, value);
        else if (!strcmp(key, "Requires") || !strcmp(key, "Wants")) sb_add_list(&u->depends, value);
    } else if (section == 3) {
        if (!strcmp(key, "WantedBy")) sb_add_list(&u->wanted, value);
    }
}

/* systemd unit syntax: [Section], Key=Value, '#' and ';' comments, a
 * trailing backslash continues the line. text is modified. */
static void parse_unit_file(char *text, lx_unit_info *u)
{
    xxsnap_sb logical;
    char *line = text, *next;
    int section = 0;
    xxsnap_sb_init(&logical);
    for (; line && *line; line = next) {
        size_t n;
        char *l, *eq;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        n = strlen(line);
        while (n && line[n - 1] == '\r') line[--n] = 0;
        if (n && line[n - 1] == '\\' && next && logical.size < LX_FILE_MAX) {
            line[n - 1] = ' ';
            xxsnap_sb_puts(&logical, line);
            continue;
        }
        xxsnap_sb_puts(&logical, line);
        if (!xxsnap_sb_reserve(&logical, 0) || logical.failed) break;
        l = trim(logical.data);
        if (*l == '[') {
            if (!strncmp(l, "[Unit]", 6)) section = 1;
            else if (!strncmp(l, "[Service]", 9)) section = 2;
            else if (!strncmp(l, "[Install]", 9)) section = 3;
            else section = 0;
        } else if (*l && *l != '#' && *l != ';' && (eq = strchr(l, '=')) != NULL) {
            *eq = 0;
            unit_assign(u, section, trim(l), trim(eq + 1));
        }
        xxsnap_sb_clear(&logical);
    }
    xxsnap_sb_free(&logical);
    if (u->type.size) xxsnap_sb_printf(&u->extra, "type=%s", u->type.data);
    if (u->restart.size) xxsnap_sb_printf(&u->extra, "%srestart=%s", u->extra.size ? "; " : "", u->restart.data);
    if (u->wanted.size) xxsnap_sb_printf(&u->extra, "%swanted_by=%s", u->extra.size ? "; " : "", u->wanted.data);
}

/* First of the unit directories that holds name (lstat: a dangling link or
 * a mask link counts as found). */
static bool unit_path(const char *name, xxsnap_sb *out)
{
    size_t i;
    for (i = 0; i < XXSNAP_COUNTOF(g_unit_dirs); ++i) {
        struct stat st;
        xxsnap_sb_clear(out);
        xxsnap_sb_printf(out, "%s/%s", g_unit_dirs[i], name);
        if (!out->failed && lstat(out->data, &st) == 0) return true;
    }
    xxsnap_sb_clear(out);
    return false;
}

static void v_sb(xxsnap_value *v, xxsnap_sb *sb)
{
    xxsnap_v_text(v, xxsnap_sb_cstr(sb), sb->size);
}

typedef struct lx_counts {
    size_t big, unreadable, nofile;
} lx_counts;

static xxsnap_status emit_unit(xxsnap_cap *cap, const lx_recs *recs, const lx_rec *r, lx_unit_info *u, xxsnap_sb *path, xxsnap_sb *tmp, xxsnap_sb *state,
                               xxsnap_sb *display, bool have_units, lx_counts *counts)
{
    xxsnap_value v[XXSNAP_SVC_FIELD_COUNT];
    uint8_t digest[32];
    const char *file_state = r->has_file ? r->file_state : NULL;
    bool found, have_file = false, have_hash = false;
    size_t i;

    for (i = 0; i < XXSNAP_SVC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    info_clear(u);
    xxsnap_sb_clear(display);
    xxsnap_escape_name(display, r->name, strlen(r->name));
    if (xxsnap_cap_excluded(cap, xxsnap_sb_cstr(display))) return XXSNAP_OK;

    found = unit_path(r->name, path);
    if (template_name(r->name, tmp)) {
        if (!found) found = unit_path(tmp->data, path);
        if (!file_state) {
            const lx_rec *t = recs_find(recs, tmp->data);
            if (t && t->has_file) file_state = t->file_state;
        }
    }
    if (found) {
        size_t size;
        bool regular, too_big;
        int error;
        char *text = read_file(path->data, LX_FILE_MAX, &size, &regular, &too_big, &error);
        if (text) {
            have_hash = xx_sha256_memory(text, size, digest);
            parse_unit_file(text, u);
            have_file = true;
            free(text);
        } else if (too_big) {
            counts->big++;
        } else if (regular || error) {
            counts->unreadable++;
        }
        v_sb(&v[XXSNAP_SVC_UNIT_PATH], path);
    } else {
        counts->nofile++;
    }

    xxsnap_sb_clear(state);
    if (r->has_unit) {
        if (r->load && strcmp(r->load, "loaded")) xxsnap_sb_printf(state, "%s, ", r->load);
        xxsnap_sb_printf(state, "%s (%s)", r->active ? r->active : "?", r->sub ? r->sub : "?");
        v_sb(&v[XXSNAP_SVC_STATE], state);
    } else if (have_units) {
        xxsnap_v_str(&v[XXSNAP_SVC_STATE], "not loaded");
    }
    if (file_state) xxsnap_v_str(&v[XXSNAP_SVC_START_TYPE], file_state);
    if (r->has_pid) xxsnap_v_int(&v[XXSNAP_SVC_PID], r->pid);
    if (r->has_unit && r->desc) xxsnap_v_str(&v[XXSNAP_SVC_DISPLAY], r->desc);
    else if (have_file && u->desc.size) v_sb(&v[XXSNAP_SVC_DISPLAY], &u->desc);
    if (have_file) {
        v_sb(&v[XXSNAP_SVC_BINARY], &u->exec);
        v_sb(&v[XXSNAP_SVC_ACCOUNT], &u->user);
        v_sb(&v[XXSNAP_SVC_GROUP], &u->group);
        v_sb(&v[XXSNAP_SVC_DEPENDS], &u->depends);
        v_sb(&v[XXSNAP_SVC_EXTRA], &u->extra);
    }
    if (have_hash) xxsnap_v_blob(&v[XXSNAP_SVC_SHA256], digest, sizeof(digest));
    if (display->failed || path->failed || state->failed) return XXSNAP_OUT_OF_MEMORY;
    return xxsnap_cap_emit(cap, 0, r->name, strlen(r->name), r->name, strlen(r->name), XXSNAP_KIND_SERVICE, XXSNAP_STATE_OK, NULL, v) ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

/* Returns false when systemd gave nothing usable (the caller falls back to
 * SysV); *status is the provider result otherwise. */
static bool capture_systemd(xxsnap_cap *cap, const char *systemctl, xxsnap_status *status)
{
    const char *units_argv[] = {systemctl, "list-units", "--type=service", "--all", "--plain", "--no-legend", "--no-pager", NULL};
    const char *files_argv[] = {systemctl, "list-unit-files", "--type=service", "--plain", "--no-legend", "--no-pager", NULL};
    char *units = NULL, *files = NULL;
    char **shows = NULL;
    size_t show_count = 0;
    int units_exit = -1, files_exit = -1;
    lx_recs recs;
    lx_unit_info u;
    lx_counts counts;
    xxsnap_sb path, tmp, state, display;
    xxsnap_status st = XXSNAP_OK;
    bool have_units, have_files, used = true;
    size_t i;

    memset(&recs, 0, sizeof(recs));
    memset(&counts, 0, sizeof(counts));
    info_init(&u);
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&tmp);
    xxsnap_sb_init(&state);
    xxsnap_sb_init(&display);
    xxsnap_cap_status(cap, "systemctl list-units");
    units = run(units_argv, &units_exit);
    if (xxsnap_cap_stopped(cap)) {
        st = XXSNAP_CANCELLED;
        goto done;
    }
    xxsnap_cap_status(cap, "systemctl list-unit-files");
    files = run(files_argv, &files_exit);
    if (xxsnap_cap_stopped(cap)) {
        st = XXSNAP_CANCELLED;
        goto done;
    }
    have_units = units && units_exit == 0;
    have_files = files && files_exit == 0;
    if (!have_units && !have_files) {
        xxsnap_cap_warning(cap, "systemctl list-units/list-unit-files failed (exit %d/%d); using /etc/init.d", units_exit, files_exit);
        used = false;
        goto done;
    }
    if (!have_units) xxsnap_cap_warning(cap, "systemctl list-units failed (exit %d): state unknown", units_exit);
    if (!have_files) xxsnap_cap_warning(cap, "systemctl list-unit-files failed (exit %d): start_type unknown", files_exit);
    if ((have_units && !parse_units(units, &recs)) || (have_units && !run_show(cap, systemctl, &recs, &shows, &show_count)) ||
        (have_files && !parse_unit_files(files, &recs))) {
        st = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (xxsnap_cap_stopped(cap)) {
        st = XXSNAP_CANCELLED;
        goto done;
    }
    recs_merge(&recs);
    xxsnap_cap_set_roots(cap, "systemd\n/etc/systemd/system\n/run/systemd/system\n/usr/lib/systemd/system\n/lib/systemd/system");
    for (i = 0; i < recs.count && st == XXSNAP_OK; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        if ((i & 31) == 0) xxsnap_cap_status(cap, recs.items[i].name);
        st = emit_unit(cap, &recs, &recs.items[i], &u, &path, &tmp, &state, &display, have_units, &counts);
    }
    if (counts.big) xxsnap_cap_warning(cap, "%zu unit files larger than 1 MB were not read", counts.big);
    if (counts.unreadable) xxsnap_cap_warning(cap, "%zu unit files could not be read", counts.unreadable);

done:
    free(units);
    free(files);
    for (i = 0; i < show_count; ++i) free(shows[i]);
    free(shows);
    free(recs.items);
    info_free(&u);
    xxsnap_sb_free(&path);
    xxsnap_sb_free(&tmp);
    xxsnap_sb_free(&state);
    xxsnap_sb_free(&display);
    *status = st;
    return used;
}

/* --------------------------------------------------------------- SysV */

typedef struct sv_link {
    char *name;
    char kind;  /* 'S' or 'K' */
    char level; /* '0'..'6', 'S' */
} sv_link;

typedef struct sv_links {
    sv_link *items;
    size_t count, capacity;
} sv_links;

static int str_ptr_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static bool links_read(sv_links *l)
{
    static const char levels[] = "0123456S";
    size_t i;
    for (i = 0; levels[i]; ++i) {
        char dir[32];
        DIR *d;
        struct dirent *e;
        snprintf(dir, sizeof(dir), "/etc/rc%c.d", levels[i]);
        d = opendir(dir);
        if (!d) continue;
        while ((e = readdir(d)) != NULL) {
            const char *n = e->d_name, *p;
            sv_link *it;
            if (n[0] != 'S' && n[0] != 'K') continue;
            p = n + 1;
            while (*p >= '0' && *p <= '9') ++p;
            if (p == n + 1 || !*p) continue;
            if (l->count == l->capacity) {
                size_t cap = l->capacity ? l->capacity * 2 : 256;
                sv_link *q = (sv_link *)realloc(l->items, cap * sizeof(sv_link));
                if (!q) {
                    closedir(d);
                    return false;
                }
                l->items = q;
                l->capacity = cap;
            }
            it = &l->items[l->count];
            it->name = xxsnap_strdup(p);
            if (!it->name) {
                closedir(d);
                return false;
            }
            it->kind = n[0];
            it->level = levels[i];
            l->count++;
        }
        closedir(d);
    }
    return true;
}

/* "S:2345 K:016", or "no links". */
static void sysv_start_type(const sv_links *l, const char *name, xxsnap_sb *out)
{
    static const char levels[] = "0123456S";
    char s[16], k[16];
    size_t i, j, ns = 0, nk = 0;
    for (j = 0; levels[j]; ++j) {
        bool has_s = false, has_k = false;
        for (i = 0; i < l->count; ++i) {
            if (l->items[i].level != levels[j] || strcmp(l->items[i].name, name)) continue;
            if (l->items[i].kind == 'S') has_s = true;
            else has_k = true;
        }
        if (has_s) s[ns++] = levels[j];
        if (has_k) k[nk++] = levels[j];
    }
    s[ns] = 0;
    k[nk] = 0;
    xxsnap_sb_clear(out);
    if (!ns && !nk) {
        xxsnap_sb_puts(out, "no links");
        return;
    }
    if (ns) xxsnap_sb_printf(out, "S:%s", s);
    if (nk) xxsnap_sb_printf(out, "%sK:%s", ns ? " " : "", k);
}

/* LSB comment header fields. */
static void sysv_header(char *text, xxsnap_sb *desc, xxsnap_sb *depends)
{
    char *line = text, *next;
    for (; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (line[0] != '#') continue;
        line = trim(line + 1);
        if (!strncmp(line, "Short-Description:", 18)) sb_set(desc, trim(line + 18));
        else if (!strncmp(line, "Required-Start:", 15)) sb_set(depends, trim(line + 15));
        else if (!strncmp(line, "### END INIT INFO", 17)) break;
    }
}

static xxsnap_status capture_sysv(xxsnap_cap *cap)
{
    DIR *d;
    struct dirent *e;
    char **names = NULL;
    size_t count = 0, capacity = 0, i, unreadable = 0;
    sv_links links;
    xxsnap_sb path, start, desc, depends, display;
    xxsnap_status st = XXSNAP_OK;

    memset(&links, 0, sizeof(links));
    xxsnap_cap_set_roots(cap, "/etc/init.d");
    d = opendir("/etc/init.d");
    if (!d) {
        xxsnap_cap_warning(cap, "/etc/init.d: %s", strerror(errno));
        return XXSNAP_UNSUPPORTED;
    }
    while ((e = readdir(d)) != NULL) {
        char full[512];
        struct stat sb;
        if (e->d_name[0] == '.' || !strcmp(e->d_name, "README") || !strcmp(e->d_name, "skeleton")) continue;
        if (snprintf(full, sizeof(full), "/etc/init.d/%s", e->d_name) >= (int)sizeof(full)) continue;
        if (stat(full, &sb) != 0 || !S_ISREG(sb.st_mode) || !(sb.st_mode & 0111)) continue;
        if (count == capacity) {
            size_t cap_new = capacity ? capacity * 2 : 128;
            char **p = (char **)realloc(names, cap_new * sizeof(char *));
            if (!p) {
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            names = p;
            capacity = cap_new;
        }
        if (!(names[count] = xxsnap_strdup(e->d_name))) {
            st = XXSNAP_OUT_OF_MEMORY;
            break;
        }
        count++;
    }
    closedir(d);
    if (st == XXSNAP_OK && !links_read(&links)) st = XXSNAP_OUT_OF_MEMORY;
    if (count > 1) qsort(names, count, sizeof(char *), str_ptr_cmp);
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&start);
    xxsnap_sb_init(&desc);
    xxsnap_sb_init(&depends);
    xxsnap_sb_init(&display);
    for (i = 0; st == XXSNAP_OK && i < count; ++i) {
        xxsnap_value v[XXSNAP_SVC_FIELD_COUNT];
        uint8_t digest[32];
        size_t k, size;
        bool regular, too_big, hashed = false;
        int error;
        char *text;
        if (xxsnap_cap_stopped(cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        for (k = 0; k < XXSNAP_SVC_FIELD_COUNT; ++k) xxsnap_v_null(&v[k]);
        xxsnap_sb_clear(&display);
        xxsnap_escape_name(&display, names[i], strlen(names[i]));
        if (xxsnap_cap_excluded(cap, xxsnap_sb_cstr(&display))) continue;
        xxsnap_sb_clear(&path);
        xxsnap_sb_clear(&desc);
        xxsnap_sb_clear(&depends);
        xxsnap_sb_printf(&path, "/etc/init.d/%s", names[i]);
        text = read_file(xxsnap_sb_cstr(&path), LX_FILE_MAX, &size, &regular, &too_big, &error);
        if (text) {
            hashed = xx_sha256_memory(text, size, digest);
            sysv_header(text, &desc, &depends);
            free(text);
            v_sb(&v[XXSNAP_SVC_DEPENDS], &depends);
            if (desc.size) v_sb(&v[XXSNAP_SVC_DISPLAY], &desc);
        } else {
            unreadable++;
        }
        sysv_start_type(&links, names[i], &start);
        v_sb(&v[XXSNAP_SVC_START_TYPE], &start);
        v_sb(&v[XXSNAP_SVC_UNIT_PATH], &path);
        if (hashed) xxsnap_v_blob(&v[XXSNAP_SVC_SHA256], digest, sizeof(digest));
        if (path.failed || start.failed || desc.failed || depends.failed || display.failed) {
            st = XXSNAP_OUT_OF_MEMORY;
            break;
        }
        if (!xxsnap_cap_emit(cap, 0, names[i], strlen(names[i]), names[i], strlen(names[i]), XXSNAP_KIND_SERVICE, XXSNAP_STATE_OK, NULL, v)) st = XXSNAP_DATABASE_ERROR;
    }
    if (unreadable) xxsnap_cap_warning(cap, "%zu init scripts could not be read", unreadable);
    for (i = 0; i < count; ++i) free(names[i]);
    free(names);
    for (i = 0; i < links.count; ++i) free(links.items[i].name);
    free(links.items);
    xxsnap_sb_free(&path);
    xxsnap_sb_free(&start);
    xxsnap_sb_free(&desc);
    xxsnap_sb_free(&depends);
    xxsnap_sb_free(&display);
    return st;
}

xxsnap_status xxsnap_services_capture(xxsnap_cap *cap)
{
    const char *systemctl = find_systemctl();
    xxsnap_status st = XXSNAP_OK;
    if (systemctl && capture_systemd(cap, systemctl, &st)) return st;
    return capture_sysv(cap);
}

#endif
