/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Drivers provider, Linux: the loaded kernel modules of /proc/modules, with
 * /sys/module/<name>/{version,srcversion,taint} and the module file from
 * /lib/modules/<release>/modules.dep. One flat record per module, key = the
 * module name bytes (module names are case-sensitive).
 * Dependencies are the loaded modules whose "used by" column (4th column of
 * /proc/modules) names this module; the used-by lists themselves are not
 * stored, so loading a module does not also modify the modules it uses.
 * Tested on Linux (WSL Ubuntu 26.04, kernel 6.18) by tests/live_drivers_posix.c:
 * every field against /proc/modules, /sys/module, modinfo -n, sha256sum and
 * lsmod, and (root) vcan + can_dev loaded and unloaded between captures.
 * Not verified: the column layout of /proc/modules on old kernels (no state
 * or address column), modules.dep with absolute paths, compressed module
 * files (.ko.xz, .ko.zst, .ko.gz: this kernel has none), and the behaviour
 * without CONFIG_MODULES (no /proc/modules: provider not available).
 * Built-in modules (modules.builtin) are not listed. */
#include "../xxsnap_internal.h"

#if defined(__linux__)

#include <xxfclib/algo/sha/xx_sha.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#define LDRV_PROC_MODULES "/proc/modules"
#define LDRV_MAX_PROC (16u * 1024u * 1024u)
#define LDRV_MAX_DEP (64u * 1024u * 1024u)
#define LDRV_HASH_LIMIT (64ull * 1024u * 1024u)
#define LDRV_IO_CHUNK (256u * 1024u)

typedef struct ldrv_dep {
    char *name;   /* module name ('-' folded to '_') */
    char *path;   /* absolute file path */
    size_t order; /* line number, tie-break for duplicates */
} ldrv_dep;

typedef struct ldrv_module {
    char *name, *used_by, *state, *taint_column;
    int64_t size, refcount;
    bool has_refcount;
    uint64_t address;
    size_t index; /* line in /proc/modules (0 = loaded last) */
} ldrv_module;

typedef struct ldrv_ctx {
    xxsnap_cap *cap;
    ldrv_module *modules;
    size_t module_count, module_capacity;
    ldrv_dep *deps;
    size_t dep_count, dep_capacity;
    bool hash;
    uint64_t hash_limit;
    uint8_t *io;
    size_t hash_failures, hash_too_big;
    xxsnap_sb hash_first;
} ldrv_ctx;

/* Reads a whole file (procfs and sysfs report size 0, so read to EOF). */
static char *ldrv_read_file(const char *path, size_t max, size_t *size)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    xxsnap_sb sb;
    bool failed = false;
    if (fd < 0) return NULL;
    xxsnap_sb_init(&sb);
    for (;;) {
        ssize_t n;
        if (!xxsnap_sb_reserve(&sb, 65536)) {
            failed = true;
            break;
        }
        n = read(fd, sb.data + sb.size, 65536);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            failed = true;
            break;
        }
        if (n == 0) break;
        sb.size += (size_t)n;
        if (sb.size > max) {
            failed = true;
            break;
        }
    }
    close(fd);
    if (failed) {
        xxsnap_sb_free(&sb);
        return NULL;
    }
    if (size) *size = sb.size;
    return xxsnap_sb_take(&sb);
}

static bool ldrv_safe_name(const char *name)
{
    return *name && !strchr(name, '/') && strcmp(name, ".") && strcmp(name, "..");
}

/* /sys/module/<name>/<attr>, trimmed; NULL when missing or empty. */
static char *ldrv_sys_value(const char *module, const char *attr)
{
    char path[512];
    char *text;
    size_t n = 0;
    if (!ldrv_safe_name(module)) return NULL;
    if ((size_t)snprintf(path, sizeof(path), "/sys/module/%s/%s", module, attr) >= sizeof(path)) return NULL;
    text = ldrv_read_file(path, 4096, &n);
    if (!text) return NULL;
    while (n && (text[n - 1] == '\n' || text[n - 1] == ' ' || text[n - 1] == '\t')) text[--n] = 0;
    if (!n) {
        free(text);
        return NULL;
    }
    return text;
}

static char *ldrv_trim(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t') ++s;
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) s[--n] = 0;
    return s;
}

/* ------------------------------------------------------- /proc/modules */

static bool ldrv_add_module(ldrv_ctx *c, char *line)
{
    char *f[8], *save = NULL, *tok;
    size_t nf = 0;
    ldrv_module *m;
    for (tok = strtok_r(line, " \t", &save); tok && nf < 8; tok = strtok_r(NULL, " \t", &save)) f[nf++] = tok;
    if (nf < 2 || !ldrv_safe_name(f[0])) return true;
    if (c->module_count == c->module_capacity) {
        size_t n = c->module_capacity ? c->module_capacity * 2 : 256;
        ldrv_module *p = (ldrv_module *)realloc(c->modules, n * sizeof(ldrv_module));
        if (!p) return false;
        c->modules = p;
        c->module_capacity = n;
    }
    m = &c->modules[c->module_count];
    memset(m, 0, sizeof(*m));
    m->index = c->module_count;
    m->name = xxsnap_strdup(f[0]);
    m->size = strtoll(f[1], NULL, 10);
    if (nf > 2 && strcmp(f[2], "-")) {
        m->refcount = strtoll(f[2], NULL, 10);
        m->has_refcount = true;
    }
    if (nf > 3 && strcmp(f[3], "-")) m->used_by = xxsnap_strdup(f[3]);
    if (nf > 4) {
        size_t i;
        m->state = xxsnap_strdup(f[4]);
        for (i = 0; m->state && m->state[i]; ++i)
            if (m->state[i] >= 'A' && m->state[i] <= 'Z') m->state[i] = (char)(m->state[i] - 'A' + 'a');
    }
    if (nf > 5) m->address = strtoull(f[5], NULL, 16);
    if (nf > 6 && f[6][0] == '(') {
        size_t n = strlen(f[6]);
        if (n > 2 && f[6][n - 1] == ')') m->taint_column = xxsnap_strndup(f[6] + 1, n - 2);
    }
    if (!m->name) return false;
    c->module_count++;
    return true;
}

static bool ldrv_load_modules(ldrv_ctx *c)
{
    char *text = ldrv_read_file(LDRV_PROC_MODULES, LDRV_MAX_PROC, NULL), *line, *save = NULL;
    if (!text) {
        xxsnap_cap_warning(c->cap, "cannot read %s: %s", LDRV_PROC_MODULES, strerror(errno));
        return true;
    }
    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        if (!ldrv_add_module(c, line)) {
            free(text);
            return false;
        }
    }
    free(text);
    return true;
}

/* -------------------------------------------------------- modules.dep */

static int ldrv_dep_cmp(const void *a, const void *b)
{
    const ldrv_dep *x = (const ldrv_dep *)a, *y = (const ldrv_dep *)b;
    int r = strcmp(x->name, y->name);
    if (r) return r;
    return x->order < y->order ? -1 : x->order > y->order;
}

static char *ldrv_fold_name(const char *s, size_t n)
{
    char *p = xxsnap_strndup(s, n);
    size_t i;
    for (i = 0; p && p[i]; ++i)
        if (p[i] == '-') p[i] = '_';
    return p;
}

static bool ldrv_load_deps(ldrv_ctx *c)
{
    struct utsname u;
    char dir[512], file[600];
    char *text, *line, *save = NULL;
    if (uname(&u) != 0) {
        xxsnap_cap_warning(c->cap, "uname failed: module file paths unknown");
        return true;
    }
    if ((size_t)snprintf(dir, sizeof(dir), "/lib/modules/%s", u.release) >= sizeof(dir)) return true;
    snprintf(file, sizeof(file), "%s/modules.dep", dir);
    text = ldrv_read_file(file, LDRV_MAX_DEP, NULL);
    if (!text) {
        xxsnap_cap_warning(c->cap, "cannot read %s (%s): module file paths unknown", file, strerror(errno));
        return true;
    }
    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *colon = strchr(line, ':'), *path, *base, *ko;
        ldrv_dep *d;
        xxsnap_sb full;
        if (!colon) continue;
        *colon = 0;
        path = ldrv_trim(line);
        if (!*path) continue;
        base = strrchr(path, '/');
        base = base ? base + 1 : path;
        ko = strstr(base, ".ko");
        if (!ko || ko == base) continue;
        if (c->dep_count == c->dep_capacity) {
            size_t n = c->dep_capacity ? c->dep_capacity * 2 : 4096;
            ldrv_dep *p = (ldrv_dep *)realloc(c->deps, n * sizeof(ldrv_dep));
            if (!p) {
                free(text);
                return false;
            }
            c->deps = p;
            c->dep_capacity = n;
        }
        d = &c->deps[c->dep_count];
        d->order = c->dep_count;
        d->name = ldrv_fold_name(base, (size_t)(ko - base));
        xxsnap_sb_init(&full);
        if (path[0] != '/') xxsnap_sb_printf(&full, "%s/", dir);
        xxsnap_sb_puts(&full, path);
        d->path = xxsnap_sb_take(&full);
        if (!d->name || !d->path) {
            free(d->name);
            free(d->path);
            free(text);
            return false;
        }
        c->dep_count++;
    }
    free(text);
    if (c->dep_count) qsort(c->deps, c->dep_count, sizeof(ldrv_dep), ldrv_dep_cmp);
    return true;
}

static const char *ldrv_module_path(const ldrv_ctx *c, const char *name)
{
    size_t lo = 0, hi = c->dep_count;
    char *folded = ldrv_fold_name(name, strlen(name));
    const char *found = NULL;
    if (!folded) return NULL;
    while (lo < hi) { /* first entry with this name */
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(c->deps[mid].name, folded) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo < c->dep_count && !strcmp(c->deps[lo].name, folded)) found = c->deps[lo].path;
    free(folded);
    return found;
}

/* ------------------------------------------------------------- records */

static bool ldrv_list_has(const char *list, const char *name)
{
    size_t n = strlen(name);
    const char *p = list;
    while (p && *p) {
        const char *end = strchr(p, ',');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == n && !memcmp(p, name, n)) return true;
        p = end ? end + 1 : NULL;
    }
    return false;
}

static int ldrv_module_cmp(const void *a, const void *b)
{
    return strcmp(((const ldrv_module *)a)->name, ((const ldrv_module *)b)->name);
}

static bool ldrv_hash_file(ldrv_ctx *c, const char *path, uint8_t digest[32], int *error, bool *too_big)
{
    int fd;
    struct stat st;
    xx_sha256_context sha;
    uint64_t total = 0;
    *error = 0;
    *too_big = false;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        *error = errno;
        return false;
    }
    if (fstat(fd, &st) != 0) {
        *error = errno;
        close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        *error = EINVAL;
        close(fd);
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > c->hash_limit) {
        *too_big = true;
        close(fd);
        return false;
    }
    xx_sha256_init(&sha);
    for (;;) {
        ssize_t n = read(fd, c->io, LDRV_IO_CHUNK);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            *error = errno;
            close(fd);
            return false;
        }
        if (n == 0) break;
        xx_sha256_update(&sha, c->io, (size_t)n);
        total += (uint64_t)n;
        if (total > c->hash_limit) {
            *too_big = true;
            close(fd);
            return false;
        }
        if (xxsnap_cap_stopped(c->cap)) {
            *error = ECANCELED;
            close(fd);
            return false;
        }
    }
    close(fd);
    return xx_sha256_final(&sha, digest, 32);
}

static void ldrv_extra_item(xxsnap_sb *x, const char *name, const char *value)
{
    if (!value || !*value) return;
    if (x->size) xxsnap_sb_puts(x, "; ");
    xxsnap_sb_printf(x, "%s=%s", name, value);
}

static xxsnap_status ldrv_emit(ldrv_ctx *c, const ldrv_module *m)
{
    xxsnap_value v[XXSNAP_DRV_FIELD_COUNT];
    xxsnap_sb label, display, depends, extra;
    const char *path = ldrv_module_path(c, m->name);
    char *version = NULL, *srcversion = NULL, *taint = NULL;
    uint8_t digest[32];
    bool have_digest = false, missing = false;
    xxsnap_status status = XXSNAP_OK;
    size_t i;

    xxsnap_sb_init(&label);
    xxsnap_sb_init(&display);
    xxsnap_sb_init(&depends);
    xxsnap_sb_init(&extra);
    if (!xxsnap_escape_name(&label, m->name, strlen(m->name)) || !xxsnap_join_path(&display, "", 0, xxsnap_sb_cstr(&label))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&display))) goto done;
    xxsnap_cap_status(c->cap, xxsnap_sb_cstr(&display));
    for (i = 0; i < XXSNAP_DRV_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);

    /* modules sorted by name, so the dependency list comes out sorted */
    for (i = 0; i < c->module_count; ++i) {
        const ldrv_module *d = &c->modules[i];
        if (d == m || !d->used_by || !ldrv_list_has(d->used_by, m->name)) continue;
        if (depends.size) xxsnap_sb_puts(&depends, ", ");
        xxsnap_sb_puts(&depends, d->name);
    }
    version = ldrv_sys_value(m->name, "version");
    srcversion = ldrv_sys_value(m->name, "srcversion");
    taint = ldrv_sys_value(m->name, "taint");
    if (path) {
        struct stat st;
        if (stat(path, &st) != 0) missing = errno == ENOENT || errno == ENOTDIR;
        else if (c->hash && S_ISREG(st.st_mode)) {
            int e = 0;
            bool too_big = false;
            have_digest = ldrv_hash_file(c, path, digest, &e, &too_big);
            if (!have_digest && too_big) c->hash_too_big++;
            else if (!have_digest && e != ECANCELED && !c->hash_failures++) xxsnap_sb_printf(&c->hash_first, "%s: %s", path, strerror(e));
        }
        xxsnap_v_str(&v[XXSNAP_DRV_PATH], path);
    }
    xxsnap_v_int(&v[XXSNAP_DRV_LOADED], 1);
    xxsnap_v_int(&v[XXSNAP_DRV_SIZE], m->size);
    xxsnap_v_int(&v[XXSNAP_DRV_LOAD_ORDER], (int64_t)m->index);
    if (m->address) xxsnap_v_int(&v[XXSNAP_DRV_BASE], (int64_t)m->address);
    xxsnap_v_str(&v[XXSNAP_DRV_STATE], m->state);
    xxsnap_v_str(&v[XXSNAP_DRV_VERSION], version);
    if (m->has_refcount) xxsnap_v_int(&v[XXSNAP_DRV_REFCOUNT], m->refcount);
    if (depends.size) xxsnap_v_text(&v[XXSNAP_DRV_DEPENDS], depends.data, depends.size);
    if (have_digest) xxsnap_v_blob(&v[XXSNAP_DRV_SHA256], digest, sizeof(digest));
    ldrv_extra_item(&extra, "srcversion", srcversion);
    ldrv_extra_item(&extra, "taint", taint ? taint : m->taint_column);
    if (!path) ldrv_extra_item(&extra, "file", "unknown");
    else if (missing) ldrv_extra_item(&extra, "file", "missing");
    if (depends.failed || extra.failed) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (extra.size) xxsnap_v_text(&v[XXSNAP_DRV_EXTRA], extra.data, extra.size);
    if (!xxsnap_cap_emit(c->cap, 0, m->name, strlen(m->name), m->name, strlen(m->name), XXSNAP_KIND_DRIVER, XXSNAP_STATE_OK, NULL, v)) status = XXSNAP_DATABASE_ERROR;

done:
    free(version);
    free(srcversion);
    free(taint);
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&display);
    xxsnap_sb_free(&depends);
    xxsnap_sb_free(&extra);
    return status;
}

static void ldrv_free(ldrv_ctx *c)
{
    size_t i;
    for (i = 0; i < c->module_count; ++i) {
        free(c->modules[i].name);
        free(c->modules[i].used_by);
        free(c->modules[i].state);
        free(c->modules[i].taint_column);
    }
    free(c->modules);
    for (i = 0; i < c->dep_count; ++i) {
        free(c->deps[i].name);
        free(c->deps[i].path);
    }
    free(c->deps);
    free(c->io);
    xxsnap_sb_free(&c->hash_first);
}

bool xxsnap_drivers_available(void)
{
    return access(LDRV_PROC_MODULES, R_OK) == 0;
}

xxsnap_status xxsnap_drivers_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    ldrv_ctx c;
    xxsnap_status status = XXSNAP_OK;
    size_t i;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.hash_first);
    c.hash = o && o->hash != XXSNAP_HASH_NONE;
    c.hash_limit = LDRV_HASH_LIMIT;
    if (o && o->hash == XXSNAP_HASH_MAX_SIZE && o->hash_max_size < c.hash_limit) c.hash_limit = o->hash_max_size;
    if (c.hash && !(c.io = (uint8_t *)malloc(LDRV_IO_CHUNK))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    xxsnap_cap_status(cap, LDRV_PROC_MODULES);
    if (!ldrv_load_modules(&c) || !ldrv_load_deps(&c)) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (c.module_count) qsort(c.modules, c.module_count, sizeof(ldrv_module), ldrv_module_cmp);
    for (i = 0; i < c.module_count && status == XXSNAP_OK; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = ldrv_emit(&c, &c.modules[i]);
    }
    if (status == XXSNAP_OK && xxsnap_cap_stopped(cap)) status = XXSNAP_CANCELLED;
    if (c.hash_failures) xxsnap_cap_warning(cap, "sha256: %zu module files unreadable (first: %s)", c.hash_failures, xxsnap_sb_cstr(&c.hash_first));
    if (c.hash_too_big) xxsnap_cap_warning(cap, "sha256: %zu module files over the %llu byte limit not hashed", c.hash_too_big, (unsigned long long)c.hash_limit);
    xxsnap_cap_set_roots(cap, LDRV_PROC_MODULES);

done:
    ldrv_free(&c);
    return status;
}

#endif
