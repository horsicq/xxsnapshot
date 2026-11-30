/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Services provider, macOS (launchd).
 *
 * One node per job plist in /System/Library/LaunchDaemons,
 * /Library/LaunchDaemons, /System/Library/LaunchAgents, /Library/LaunchAgents
 * and the current user's ~/Library/LaunchAgents, read with the bounded plist
 * reader (XML and bplist00): name = Label (fallback: file name without
 * ".plist"), key = name, NUL, file path (the same label may exist in several
 * directories), binary = Program or ProgramArguments[0], account = UserName,
 * group = GroupName, extra = "args=...; RunAtLoad=1; KeepAlive=1|dict;
 * UserName=...; Disabled=1", unit_path and sha256 of the file. start_type:
 * "disabled" (override from "launchctl print-disabled system" for daemons,
 * else the plist's Disabled key), "auto" (RunAtLoad or KeepAlive), "demand".
 * state/pid from "launchctl list" (PID, Status, Label): it lists the system
 * domain when run as root and the user's domain otherwise, so it is applied
 * to daemons or to agents accordingly and the other side's state is unknown.
 *
 * NEVER RUN: cross-compiled warning-free for arm64 and x86_64 macOS 13 with
 * zig cc (F:\ownCloud_build\CXSnapShot\mac_check), no Mac to run it. Not
 * verified on a real system: the "launchctl list" and "print-disabled"
 * output of current macOS versions (older systems print "=> true/false"
 * instead of "=> disabled/enabled"; both are accepted). The plist reader
 * itself is tested on Windows and Linux (tests/plist_selftest.inc). */
#include "../xxsnap_internal.h"

#if defined(__APPLE__)

#include "plist.h"

#include <xxfclib/algo/sha/xx_sha.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define MAC_OUTPUT_MAX (16u * 1024u * 1024u)
#define MAC_TIMEOUT_MS 20000u
#define MAC_HASH_MAX (4u * 1024u * 1024u)
#define MAC_MAX_FILES 100000u
#define MAC_MAX_ARGS 256u

enum {
    MAC_DAEMON = 1,
    MAC_AGENT = 2
};

typedef struct mac_job { /* a "launchctl list" line */
    const char *label;
    const char *status;
    long long pid; /* -1 = not running */
} mac_job;

typedef struct mac_override { /* a "print-disabled" entry */
    const char *label;
    bool disabled;
} mac_override;

typedef struct mac_ctx {
    xxsnap_cap *cap;
    mac_job *jobs;
    size_t job_count;
    mac_override *overrides;
    size_t override_count;
    bool have_list, list_daemons;
    size_t denied, failed, big;
    xxsnap_sb key, name, path, display, binary, account, group, extra, start, state;
} mac_ctx;

bool xxsnap_services_available(void)
{
    struct stat st;
    return stat("/Library/LaunchDaemons", &st) == 0 || stat("/System/Library/LaunchDaemons", &st) == 0;
}

/* ------------------------------------------------------------ launchctl */

static int job_cmp(const void *a, const void *b)
{
    return strcmp(((const mac_job *)a)->label, ((const mac_job *)b)->label);
}

static int override_cmp(const void *a, const void *b)
{
    return strcmp(((const mac_override *)a)->label, ((const mac_override *)b)->label);
}

/* "PID\tStatus\tLabel" lines; PID "-" = not running. out is modified. */
static bool parse_list(char *out, mac_ctx *c)
{
    char *line = out, *next;
    size_t capacity = 0;
    for (; line && *line; line = next) {
        char *t1, *t2, *label;
        mac_job *j;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        t1 = strchr(line, '\t');
        if (!t1) continue;
        *t1++ = 0;
        t2 = strchr(t1, '\t');
        if (!t2) continue;
        *t2++ = 0;
        label = t2;
        if (label[0] && label[strlen(label) - 1] == '\r') label[strlen(label) - 1] = 0;
        if (!strcmp(line, "PID") || !*label) continue;
        if (c->job_count == capacity) {
            size_t cap = capacity ? capacity * 2 : 512;
            mac_job *p = (mac_job *)realloc(c->jobs, cap * sizeof(mac_job));
            if (!p) return false;
            c->jobs = p;
            capacity = cap;
        }
        j = &c->jobs[c->job_count++];
        j->label = label;
        j->status = t1;
        if (line[0] >= '0' && line[0] <= '9') j->pid = strtoll(line, NULL, 10);
        else j->pid = -1;
    }
    if (c->job_count > 1) qsort(c->jobs, c->job_count, sizeof(mac_job), job_cmp);
    return true;
}

/* disabled services = {
 *     "com.example.job" => disabled      (older systems: => true)
 * } */
static bool parse_disabled(char *out, mac_ctx *c)
{
    char *line = out, *next;
    size_t capacity = 0;
    bool inside = false;
    for (; line && *line; line = next) {
        char *q1, *q2, *arrow, *v;
        mac_override *o;
        next = strchr(line, '\n');
        if (next) *next++ = 0;
        if (!inside) {
            if (strstr(line, "disabled services = {")) inside = true;
            continue;
        }
        if (strchr(line, '}')) break;
        q1 = strchr(line, '"');
        if (!q1) continue;
        q2 = strchr(q1 + 1, '"');
        if (!q2) continue;
        *q2 = 0;
        arrow = strstr(q2 + 1, "=>");
        if (!arrow) continue;
        v = arrow + 2;
        while (*v == ' ' || *v == '\t') ++v;
        if (c->override_count == capacity) {
            size_t cap = capacity ? capacity * 2 : 128;
            mac_override *p = (mac_override *)realloc(c->overrides, cap * sizeof(mac_override));
            if (!p) return false;
            c->overrides = p;
            capacity = cap;
        }
        o = &c->overrides[c->override_count];
        o->label = q1 + 1;
        if (!strncmp(v, "disabled", 8) || !strncmp(v, "true", 4)) o->disabled = true;
        else if (!strncmp(v, "enabled", 7) || !strncmp(v, "false", 5)) o->disabled = false;
        else continue;
        c->override_count++;
    }
    if (c->override_count > 1) qsort(c->overrides, c->override_count, sizeof(mac_override), override_cmp);
    return true;
}

static const mac_job *find_job(const mac_ctx *c, const char *label)
{
    mac_job k;
    k.label = label;
    k.status = NULL;
    k.pid = 0;
    return c->job_count ? (const mac_job *)bsearch(&k, c->jobs, c->job_count, sizeof(mac_job), job_cmp) : NULL;
}

static const mac_override *find_override(const mac_ctx *c, const char *label)
{
    mac_override k;
    k.label = label;
    k.disabled = false;
    return c->override_count ? (const mac_override *)bsearch(&k, c->overrides, c->override_count, sizeof(mac_override), override_cmp) : NULL;
}

/* ---------------------------------------------------------------- files */

static char *read_file(const char *path, size_t max, size_t *size, int *error, bool *too_big)
{
    struct stat st;
    char *buf;
    size_t done = 0;
    int fd;
    *size = 0;
    *error = 0;
    *too_big = false;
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
        *error = EINVAL;
        close(fd);
        return NULL;
    }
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

static int str_ptr_cmp(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static void v_sb(xxsnap_value *v, xxsnap_sb *sb)
{
    xxsnap_v_text(v, xxsnap_sb_cstr(sb), sb->size);
}

static void extra_sep(xxsnap_sb *x)
{
    if (x->size) xxsnap_sb_puts(x, "; ");
}

/* Arguments joined with spaces; an argument with a space or quote is quoted. */
static void join_args(xxsnap_sb *x, const xxsnap_plist_value *args)
{
    size_t i;
    for (i = 0; i < args->count && i < MAC_MAX_ARGS; ++i) {
        const xxsnap_plist_value *a = args->items[i];
        if (i) xxsnap_sb_putc(x, ' ');
        if (!a || a->type != XXSNAP_PLIST_STRING) {
            xxsnap_sb_puts(x, "?");
            continue;
        }
        if (strpbrk(a->text, " \t\"") || !a->text_size) {
            size_t k;
            xxsnap_sb_putc(x, '"');
            for (k = 0; k < a->text_size; ++k) {
                if (a->text[k] == '"' || a->text[k] == '\\') xxsnap_sb_putc(x, '\\');
                xxsnap_sb_putc(x, a->text[k]);
            }
            xxsnap_sb_putc(x, '"');
        } else {
            xxsnap_sb_append(x, a->text, a->text_size);
        }
    }
    if (args->count > MAC_MAX_ARGS) xxsnap_sb_puts(x, " ...");
}

static void sb_reset(mac_ctx *c)
{
    xxsnap_sb_clear(&c->key);
    xxsnap_sb_clear(&c->name);
    xxsnap_sb_clear(&c->path);
    xxsnap_sb_clear(&c->display);
    xxsnap_sb_clear(&c->binary);
    xxsnap_sb_clear(&c->account);
    xxsnap_sb_clear(&c->group);
    xxsnap_sb_clear(&c->extra);
    xxsnap_sb_clear(&c->start);
    xxsnap_sb_clear(&c->state);
}

static bool sb_any_failed(const mac_ctx *c)
{
    return c->key.failed || c->name.failed || c->path.failed || c->display.failed || c->binary.failed || c->account.failed || c->group.failed || c->extra.failed ||
           c->start.failed || c->state.failed;
}

static xxsnap_status emit_job(mac_ctx *c, const char *dir, int domain, const char *file)
{
    xxsnap_value v[XXSNAP_SVC_FIELD_COUNT];
    uint8_t digest[32];
    xxsnap_plist *pl = NULL;
    const xxsnap_plist_value *root = NULL, *label = NULL, *args = NULL, *program;
    char perr[160], err_text[256];
    size_t size = 0, i, stem = strlen(file);
    bool too_big = false, hashed = false;
    int state = XXSNAP_STATE_OK, error = 0;
    const char *error_text = NULL;
    char *data;
    int64_t id;

    sb_reset(c);
    for (i = 0; i < XXSNAP_SVC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_sb_printf(&c->path, "%s/%s", dir, file);
    if (stem > 6 && !strcmp(file + stem - 6, ".plist")) stem -= 6;

    data = read_file(xxsnap_sb_cstr(&c->path), MAC_HASH_MAX, &size, &error, &too_big);
    if (data) {
        hashed = xx_sha256_memory(data, size, digest);
        if (size > XXSNAP_PLIST_MAX_INPUT) {
            state = XXSNAP_STATE_ERROR;
            error_text = "plist larger than 1 MB";
            c->big++;
        } else {
            xxsnap_status ps = xxsnap_plist_parse(data, size, &pl, perr, sizeof(perr));
            if (ps != XXSNAP_OK) {
                snprintf(err_text, sizeof(err_text), "plist: %s: %s", xxsnap_status_string(ps), perr);
                state = XXSNAP_STATE_ERROR;
                error_text = err_text;
                c->failed++;
            } else {
                root = xxsnap_plist_root(pl);
                if (!root || root->type != XXSNAP_PLIST_DICT) {
                    state = XXSNAP_STATE_ERROR;
                    error_text = "plist root is not a dictionary";
                    c->failed++;
                    root = NULL;
                }
            }
        }
    } else {
        snprintf(err_text, sizeof(err_text), "%s", too_big ? "file larger than 4 MB" : strerror(error));
        state = error == EACCES || error == EPERM ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
        error_text = err_text;
        if (state == XXSNAP_STATE_DENIED) c->denied++;
        else if (too_big) c->big++;
        else c->failed++;
    }

    label = root ? xxsnap_plist_dict_get(root, "Label") : NULL;
    if (label && label->type == XXSNAP_PLIST_STRING && label->text_size) xxsnap_sb_append(&c->name, label->text, label->text_size);
    else xxsnap_sb_append(&c->name, file, stem);
    xxsnap_escape_name(&c->display, c->name.data, c->name.size);
    xxsnap_sb_append(&c->key, c->name.data, c->name.size);
    xxsnap_sb_putc(&c->key, 0);
    xxsnap_sb_append(&c->key, c->path.data, c->path.size);
    if (sb_any_failed(c)) {
        xxsnap_plist_free(pl);
        free(data);
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&c->display))) {
        xxsnap_plist_free(pl);
        free(data);
        return XXSNAP_OK;
    }

    v_sb(&v[XXSNAP_SVC_UNIT_PATH], &c->path);
    if (hashed) xxsnap_v_blob(&v[XXSNAP_SVC_SHA256], digest, sizeof(digest));

    if (root) {
        const xxsnap_plist_value *run_at_load = xxsnap_plist_dict_get(root, "RunAtLoad");
        const xxsnap_plist_value *keep_alive = xxsnap_plist_dict_get(root, "KeepAlive");
        const xxsnap_plist_value *disabled = xxsnap_plist_dict_get(root, "Disabled");
        const char *user = xxsnap_plist_string(xxsnap_plist_dict_get(root, "UserName"));
        const char *grp = xxsnap_plist_string(xxsnap_plist_dict_get(root, "GroupName"));
        const mac_override *ov = domain == MAC_DAEMON ? find_override(c, c->name.data) : NULL;
        bool b, runs = false, is_disabled = false;

        program = xxsnap_plist_dict_get(root, "Program");
        args = xxsnap_plist_dict_get(root, "ProgramArguments");
        if (args && args->type != XXSNAP_PLIST_ARRAY) args = NULL;
        if (xxsnap_plist_string(program)) xxsnap_sb_append(&c->binary, program->text, program->text_size);
        else if (args && args->count && xxsnap_plist_string(args->items[0])) xxsnap_sb_append(&c->binary, args->items[0]->text, args->items[0]->text_size);
        v_sb(&v[XXSNAP_SVC_BINARY], &c->binary);
        if (user) xxsnap_sb_puts(&c->account, user);
        if (grp) xxsnap_sb_puts(&c->group, grp);
        v_sb(&v[XXSNAP_SVC_ACCOUNT], &c->account);
        v_sb(&v[XXSNAP_SVC_GROUP], &c->group);

        if (args) {
            xxsnap_sb_puts(&c->extra, "args=");
            join_args(&c->extra, args);
        }
        if (xxsnap_plist_bool(run_at_load, &b)) {
            extra_sep(&c->extra);
            xxsnap_sb_printf(&c->extra, "RunAtLoad=%d", b ? 1 : 0);
            runs = runs || b;
        }
        if (keep_alive) {
            extra_sep(&c->extra);
            if (xxsnap_plist_bool(keep_alive, &b)) {
                xxsnap_sb_printf(&c->extra, "KeepAlive=%d", b ? 1 : 0);
                runs = runs || b;
            } else {
                xxsnap_sb_puts(&c->extra, keep_alive->type == XXSNAP_PLIST_DICT ? "KeepAlive=dict" : "KeepAlive=?");
                runs = runs || keep_alive->type == XXSNAP_PLIST_DICT;
            }
        }
        if (user) {
            extra_sep(&c->extra);
            xxsnap_sb_printf(&c->extra, "UserName=%s", user);
        }
        if (xxsnap_plist_bool(disabled, &b)) {
            extra_sep(&c->extra);
            xxsnap_sb_printf(&c->extra, "Disabled=%d", b ? 1 : 0);
            is_disabled = b;
        }
        if (ov) {
            extra_sep(&c->extra);
            xxsnap_sb_printf(&c->extra, "override=%s", ov->disabled ? "disabled" : "enabled");
            is_disabled = ov->disabled;
        }
        v_sb(&v[XXSNAP_SVC_EXTRA], &c->extra);
        xxsnap_v_str(&v[XXSNAP_SVC_START_TYPE], is_disabled ? "disabled" : runs ? "auto" : "demand");
    }

    if (c->have_list && (domain == MAC_DAEMON) == c->list_daemons) {
        const mac_job *j = find_job(c, c->name.data);
        if (!j) {
            xxsnap_v_str(&v[XXSNAP_SVC_STATE], "not loaded");
        } else {
            if (j->pid >= 0) xxsnap_sb_puts(&c->state, "running");
            else if (j->status && strcmp(j->status, "0")) xxsnap_sb_printf(&c->state, "loaded (last exit %s)", j->status);
            else xxsnap_sb_puts(&c->state, "loaded");
            v_sb(&v[XXSNAP_SVC_STATE], &c->state);
            xxsnap_v_int(&v[XXSNAP_SVC_PID], j->pid >= 0 ? j->pid : 0);
        }
    }
    if (sb_any_failed(c)) {
        xxsnap_plist_free(pl);
        free(data);
        return XXSNAP_OUT_OF_MEMORY;
    }
    id = xxsnap_cap_emit(c->cap, 0, c->key.data, c->key.size, c->name.data, c->name.size, XXSNAP_KIND_SERVICE, state, error_text, v);
    xxsnap_plist_free(pl);
    free(data);
    return id ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

static xxsnap_status scan_dir(mac_ctx *c, const char *dir, int domain)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    char **files = NULL;
    size_t count = 0, capacity = 0, i;
    xxsnap_status st = XXSNAP_OK;
    if (!d) {
        if (errno != ENOENT) xxsnap_cap_warning(c->cap, "%s: %s", dir, strerror(errno));
        return XXSNAP_OK;
    }
    while ((e = readdir(d)) != NULL && count < MAC_MAX_FILES) {
        size_t n = strlen(e->d_name);
        if (e->d_name[0] == '.' || n <= 6 || strcmp(e->d_name + n - 6, ".plist")) continue;
        if (count == capacity) {
            size_t cap = capacity ? capacity * 2 : 256;
            char **p = (char **)realloc(files, cap * sizeof(char *));
            if (!p) {
                st = XXSNAP_OUT_OF_MEMORY;
                break;
            }
            files = p;
            capacity = cap;
        }
        if (!(files[count] = xxsnap_strdup(e->d_name))) {
            st = XXSNAP_OUT_OF_MEMORY;
            break;
        }
        count++;
    }
    closedir(d);
    if (count > 1) qsort(files, count, sizeof(char *), str_ptr_cmp);
    for (i = 0; st == XXSNAP_OK && i < count; ++i) {
        if (xxsnap_cap_stopped(c->cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        if ((i & 31) == 0) xxsnap_cap_status(c->cap, files[i]);
        st = emit_job(c, dir, domain, files[i]);
    }
    for (i = 0; i < count; ++i) free(files[i]);
    free(files);
    return st;
}

static void ctx_free(mac_ctx *c)
{
    free(c->jobs);
    free(c->overrides);
    xxsnap_sb_free(&c->key);
    xxsnap_sb_free(&c->name);
    xxsnap_sb_free(&c->path);
    xxsnap_sb_free(&c->display);
    xxsnap_sb_free(&c->binary);
    xxsnap_sb_free(&c->account);
    xxsnap_sb_free(&c->group);
    xxsnap_sb_free(&c->extra);
    xxsnap_sb_free(&c->start);
    xxsnap_sb_free(&c->state);
}

xxsnap_status xxsnap_services_capture(xxsnap_cap *cap)
{
    static const struct {
        const char *dir;
        int domain;
    } dirs[] = {
        {"/System/Library/LaunchDaemons", MAC_DAEMON},
        {"/Library/LaunchDaemons", MAC_DAEMON},
        {"/System/Library/LaunchAgents", MAC_AGENT},
        {"/Library/LaunchAgents", MAC_AGENT},
    };
    const char *list_argv[] = {"/bin/launchctl", "list", NULL};
    const char *disabled_argv[] = {"/bin/launchctl", "print-disabled", "system", NULL};
    mac_ctx c;
    char *list = NULL, *disabled = NULL;
    int list_exit = -1, disabled_exit = -1;
    xxsnap_sb user_dir, roots;
    xxsnap_status st = XXSNAP_OK;
    struct passwd *pw;
    const char *home = NULL;
    size_t i;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    c.list_daemons = geteuid() == 0;
    xxsnap_sb_init(&user_dir);
    xxsnap_sb_init(&roots);
    pw = getpwuid(getuid());
    if (pw && pw->pw_dir && *pw->pw_dir) home = pw->pw_dir;
    else home = getenv("HOME");
    if (home && *home) xxsnap_sb_printf(&user_dir, "%s/Library/LaunchAgents", home);

    xxsnap_cap_status(cap, "launchctl list");
    list = xxsnap_spawn_capture(list_argv, MAC_OUTPUT_MAX, MAC_TIMEOUT_MS, &list_exit);
    if (list && list_exit == 0) {
        if (!parse_list(list, &c)) st = XXSNAP_OUT_OF_MEMORY;
        c.have_list = true;
    } else {
        xxsnap_cap_warning(cap, "launchctl list failed (exit %d): state and pid unknown", list_exit);
    }
    disabled = xxsnap_spawn_capture(disabled_argv, MAC_OUTPUT_MAX, MAC_TIMEOUT_MS, &disabled_exit);
    if (st == XXSNAP_OK && disabled && disabled_exit == 0) {
        if (!parse_disabled(disabled, &c)) st = XXSNAP_OUT_OF_MEMORY;
    } else if (st == XXSNAP_OK) {
        xxsnap_cap_warning(cap, "launchctl print-disabled system failed (exit %d): overrides not applied", disabled_exit);
    }

    for (i = 0; i < XXSNAP_COUNTOF(dirs); ++i) {
        if (i) xxsnap_sb_putc(&roots, '\n');
        xxsnap_sb_puts(&roots, dirs[i].dir);
    }
    if (user_dir.size) {
        xxsnap_sb_putc(&roots, '\n');
        xxsnap_sb_puts(&roots, user_dir.data);
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&roots));

    for (i = 0; st == XXSNAP_OK && i < XXSNAP_COUNTOF(dirs); ++i) st = scan_dir(&c, dirs[i].dir, dirs[i].domain);
    if (st == XXSNAP_OK && user_dir.size) st = scan_dir(&c, user_dir.data, MAC_AGENT);
    if (c.denied) xxsnap_cap_warning(cap, "%zu job plists could not be read (access denied)", c.denied);
    if (c.failed) xxsnap_cap_warning(cap, "%zu job plists could not be read or parsed", c.failed);
    if (c.big) xxsnap_cap_warning(cap, "%zu job plists were too large to parse", c.big);

    free(list);
    free(disabled);
    xxsnap_sb_free(&user_dir);
    xxsnap_sb_free(&roots);
    ctx_free(&c);
    return st;
}

#endif
