/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Live test of the files provider (Linux / POSIX). Builds a tree under
 * $TMPDIR/xxsnap_live_files_<pid>, captures it, changes it, captures again and
 * checks the exact diff (without and with content hashes and deep details),
 * capture-time excludes, an identical recapture, cancellation and the entry
 * count of an independent openat() walk and of `find`. Removes everything it
 * creates, also on failure (--keep keeps the tree for inspection).
 *
 * The tree holds: regular files, a hard-link pair, a symlink to a file and
 * one to a folder (never followed), a fifo, a socket, names with an invalid
 * UTF-8 byte, a control character and a literal "\xFF" (which displays like
 * the invalid byte but is a different node), a folder without permissions
 * (recorded as access denied unless run as root), a user xattr (when the file
 * system supports it) and a folder chain deeper than PATH_MAX. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#include "test_common.h"

#include <xxfclib/algo/sha/xx_sha.h>
#include <xxfclib/data/xx_pd.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#define LONG_LEVELS 25      /* 25 x 201 bytes: past PATH_MAX (4096) */
#define LONG_NAME_LEN 200

static char g_base[1024], g_tree[1100];
static bool g_keep, g_have_xattr, g_have_socket, g_root;
static char g_long_name[LONG_NAME_LEN + 1];

/* ------------------------------------------------------------ file helpers */

static int tree_fd(void) { return open(g_tree, O_RDONLY | O_DIRECTORY | O_CLOEXEC); }

static bool write_at(int dfd, const char *rel, const char *data)
{
    int fd = openat(dfd, rel, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    size_t n = strlen(data);
    bool ok;
    if (fd < 0) { CHECK_MSG(false, "create %s: %s", rel, strerror(errno)); return false; }
    ok = write(fd, data, n) == (ssize_t)n;
    ok = (close(fd) == 0) && ok;
    CHECK_MSG(ok, "write %s", rel);
    return ok;
}

static bool write_rel(const char *rel, const char *data)
{
    int dfd = tree_fd();
    bool ok;
    if (dfd < 0) return false;
    ok = write_at(dfd, rel, data);
    close(dfd);
    return ok;
}

static bool mkdir_rel(const char *rel, mode_t mode)
{
    int dfd = tree_fd();
    bool ok;
    if (dfd < 0) return false;
    ok = mkdirat(dfd, rel, mode) == 0;
    CHECK_MSG(ok, "mkdir %s: %s", rel, strerror(errno));
    close(dfd);
    return ok;
}

static bool path_in_tree(char *out, size_t size, const char *rel)
{
    int n = snprintf(out, size, "%s/%s", g_tree, rel);
    return n > 0 && (size_t)n < size;
}

/* Removes dfd/name whatever it is (folders made accessible first). */
static void rm_at(int dfd, const char *name)
{
    struct stat st;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        int fd;
        DIR *d;
        struct dirent *e;
        fchmodat(dfd, name, 0700, 0);
        fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0 && (d = fdopendir(fd)) != NULL) {
            while ((e = readdir(d)) != NULL) {
                if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                rm_at(dirfd(d), e->d_name);
                rewinddir(d);   /* the listing changed under us */
            }
            closedir(d);
        } else if (fd >= 0) close(fd);
        unlinkat(dfd, name, AT_REMOVEDIR);
    } else unlinkat(dfd, name, 0);
}

static void rm_path(const char *path)
{
    rm_at(AT_FDCWD, path);
}

/* Leftovers of earlier runs that were killed (their pid is gone). */
static void remove_leftovers(const char *tmp)
{
    DIR *d = opendir(tmp);
    struct dirent *e;
    if (!d) return;
    while ((e = readdir(d)) != NULL) {
        if (!strncmp(e->d_name, "xxsnap_live_files_", 18)) {
            long pid = atol(e->d_name + 18);
            if (pid > 0 && kill((pid_t)pid, 0) != 0 && errno == ESRCH) {
                char p[1100];
                snprintf(p, sizeof(p), "%s/%s", tmp, e->d_name);
                rm_at(AT_FDCWD, p);
                rewinddir(d);
            }
        }
    }
    closedir(d);
}

static bool make_long_chain(void)
{
    int fd = tree_fd(), i;
    bool ok = fd >= 0;
    memset(g_long_name, 'L', LONG_NAME_LEN);
    g_long_name[LONG_NAME_LEN] = 0;
    if (ok && mkdirat(fd, "long", 0755) != 0) ok = false;
    if (ok) {
        int next = openat(fd, "long", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        close(fd);
        fd = next;
        ok = fd >= 0;
    }
    for (i = 0; ok && i < LONG_LEVELS; ++i) {
        int next;
        if (mkdirat(fd, g_long_name, 0755) != 0) { ok = false; break; }
        next = openat(fd, g_long_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        close(fd);
        fd = next;
        ok = fd >= 0;
    }
    if (ok) ok = write_at(fd, "longfile.txt", "abcd");
    if (fd >= 0) close(fd);
    CHECK_MSG(ok, "long chain: %s", strerror(errno));
    return ok;
}

static bool make_socket(void)
{
    struct sockaddr_un a;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    char cwd[PATH_MAX];
    bool ok = false;
    if (s < 0) return false;
    memset(&a, 0, sizeof(a));
    a.sun_family = AF_UNIX;
    strcpy(a.sun_path, "sock");
    /* bind a short relative name from inside the tree */
    if (getcwd(cwd, sizeof(cwd)) && chdir(g_tree) == 0) {
        ok = bind(s, (struct sockaddr *)&a, sizeof(a)) == 0;
        if (chdir(cwd) != 0) ok = false;
    }
    close(s);   /* the socket file stays */
    return ok;
}

static bool build_tree(void)
{
    int dfd;
    char p[1300];
    bool ok;
    if (mkdir(g_tree, 0755) != 0) { CHECK_MSG(false, "mkdir %s: %s", g_tree, strerror(errno)); return false; }
    ok = write_rel("a.txt", "hello") && write_rel("same.txt", "abcdefgh") && write_rel("del.txt", "del") &&
         write_rel("ren_old.txt", "rename me") && write_rel("chmod.txt", "mode") && write_rel("kindchg", "file") &&
         mkdir_rel("dir1", 0755) && write_rel("dir1/x.txt", "x") && mkdir_rel("dir1/sub", 0755) &&
         write_rel("dir1/sub/deep.txt", "deep") && mkdir_rel("gone", 0755) && write_rel("gone/g1.txt", "g1") &&
         mkdir_rel("gone/g2", 0755) && write_rel("gone/g2/g3.txt", "g3") && write_rel("hl1", "hard") &&
         write_rel("bad\xFFname.txt", "invalid utf-8") && write_rel("bad\\xFFname.txt", "literal backslash") &&
         write_rel("nl\nname", "control") && write_rel("xattr.txt", "xattr") && mkdir_rel("locked", 0755) &&
         write_rel("locked/inner.txt", "inner");
    if (!ok) return false;
    dfd = tree_fd();
    if (dfd < 0) return false;
    ok = symlinkat("a.txt", dfd, "slink.txt") == 0 && symlinkat("dir1", dfd, "dlink") == 0 &&
         linkat(dfd, "hl1", dfd, "hl2", 0) == 0 && mkfifoat(dfd, "fifo", 0644) == 0 &&
         fchmodat(dfd, "chmod.txt", 0644, 0) == 0;
    close(dfd);
    CHECK_MSG(ok, "links/fifo: %s", strerror(errno));
    if (!ok) return false;
    path_in_tree(p, sizeof(p), "xattr.txt");
#if defined(__APPLE__)
    g_have_xattr = setxattr(p, "user.test", "v1", 2, 0, 0) == 0;
#else
    g_have_xattr = setxattr(p, "user.test", "v1", 2, 0) == 0;
#endif
    if (!g_have_xattr) printf("note: user xattrs not supported here (%s); xattr checks skipped\n", strerror(errno));
    g_have_socket = make_socket();
    if (!g_have_socket) printf("note: cannot create a unix socket; socket checks skipped\n");
    if (!make_long_chain()) return false;
    path_in_tree(p, sizeof(p), "locked");
    if (chmod(p, 0) != 0) return false;
    return true;
}

/* Nodes below the root that the capture must record. */
static int64_t tree_nodes(void)
{
    /* a same del ren_old chmod kindchg (6), dir1 x sub deep (4), gone g1 g2 g3
     * (4), slink dlink (2), hl1 hl2 (2), fifo, 2 bad names, nl, xattr.txt,
     * locked (+ inner as root), long + 25 levels + longfile.txt */
    return 6 + 4 + 4 + 2 + 2 + 1 + 2 + 1 + 1 + 1 + (g_root ? 1 : 0) + (g_have_socket ? 1 : 0) + 1 + LONG_LEVELS + 1;
}

static bool mutate_tree(void)
{
    int dfd = tree_fd();
    struct stat st;
    struct timespec times[2];
    char p[1300];
    bool ok;
    if (dfd < 0) return false;
    ok = write_at(dfd, "a.txt", "hello world!") && unlinkat(dfd, "del.txt", 0) == 0 &&
         fchmodat(dfd, "chmod.txt", 0600, 0) == 0 && renameat(dfd, "ren_old.txt", dfd, "ren_new.txt") == 0 &&
         write_at(dfd, "new.txt", "new") && unlinkat(dfd, "kindchg", 0) == 0 && mkdirat(dfd, "kindchg", 0755) == 0 &&
         write_at(dfd, "kindchg/k1.txt", "k1") && unlinkat(dfd, "slink.txt", 0) == 0 &&
         symlinkat("same.txt", dfd, "slink.txt") == 0 && unlinkat(dfd, "hl2", 0) == 0;
    CHECK_MSG(ok, "mutate: %s", strerror(errno));
    if (ok) {
        rm_at(dfd, "gone");
        ok = fstatat(dfd, "gone", &st, AT_SYMLINK_NOFOLLOW) != 0;
        CHECK_MSG(ok, "gone still there");
    }
    /* same size and times, different content: only a hash sees it */
    if (ok && fstatat(dfd, "same.txt", &st, 0) == 0) {
#if defined(__APPLE__)
        times[0] = st.st_atimespec;
        times[1] = st.st_mtimespec;
#else
        times[0] = st.st_atim;
        times[1] = st.st_mtim;
#endif
        ok = write_at(dfd, "same.txt", "abcdefgX") && utimensat(dfd, "same.txt", times, 0) == 0;
        CHECK_MSG(ok, "same.txt: %s", strerror(errno));
    }
    close(dfd);
    if (ok && g_have_xattr) {
        path_in_tree(p, sizeof(p), "xattr.txt");
#if defined(__APPLE__)
        ok = setxattr(p, "user.extra", "v2", 2, 0, 0) == 0;
#else
        ok = setxattr(p, "user.extra", "v2", 2, 0) == 0;
#endif
        CHECK_MSG(ok, "setxattr extra: %s", strerror(errno));
    }
    return ok;
}

/* --------------------------------------------------------- capture/inspect */

static bool capture(const char *path, xxsnap_hash_mode hash, bool deep, const char *exclude)
{
    xxsnap_capture_options o;
    const char *roots[1] = { g_tree };
    const char *ex[1];
    char error[512];
    xxsnap_status st;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.file_roots = roots;
    o.file_root_count = 1;
    o.hash = hash;
    o.deep = deep;
    if (exclude) { ex[0] = exclude; o.excludes = ex; o.exclude_count = 1; }
    st = xxsnap_capture(&o, path, NULL, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(st), error);
    return st == XXSNAP_OK;
}

/* Node by "/"-separated display names relative to the root ("" = the root). */
static int64_t find_node_ex(const xxsnap_snapshot *s, const char *rel, int *kind, int *state, char **error)
{
    xxsnap_node_list l;
    int64_t id = 0;
    const char *p = rel;
    char part[1024];
    if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &l) != XXSNAP_OK) return 0;
    if (l.count == 1) { id = l.items[0].id; if (kind) *kind = l.items[0].kind; if (state) *state = l.items[0].state; }
    xxsnap_node_list_free(&l);
    while (id && *p) {
        size_t n = strcspn(p, "/"), i;
        int64_t next = 0;
        if (n >= sizeof(part)) return 0;
        memcpy(part, p, n);
        part[n] = 0;
        p += n;
        if (*p) ++p;
        if (xxsnap_children(s, XXSNAP_PROVIDER_FILES, id, 0, 0, &l) != XXSNAP_OK) return 0;
        for (i = 0; i < l.count; ++i)
            if (!strcmp(l.items[i].name, part)) {
                next = l.items[i].id;
                if (kind) *kind = l.items[i].kind;
                if (state) *state = l.items[i].state;
                if (error && !*p) *error = l.items[i].error ? xxsnap_strdup(l.items[i].error) : NULL;
                break;
            }
        xxsnap_node_list_free(&l);
        id = next;
    }
    return id;
}

static int64_t find_node(const xxsnap_snapshot *s, const char *rel, int *kind)
{
    return find_node_ex(s, rel, kind, NULL, NULL);
}

static char *node_field(const xxsnap_snapshot *s, int64_t id, const char *field)
{
    xxsnap_field_list f;
    char *out = NULL;
    size_t i;
    if (xxsnap_node_fields(s, id, &f) != XXSNAP_OK) return NULL;
    for (i = 0; i < f.count; ++i)
        if (!strcmp(f.items[i].name, field) && f.items[i].value) { out = xxsnap_strdup(f.items[i].value); break; }
    xxsnap_field_list_free(&f);
    return out;
}

static void check_field(const xxsnap_snapshot *s, const char *rel, const char *field, const char *expect)
{
    int kind = 0;
    int64_t id = find_node(s, rel, &kind);
    char *v = id ? node_field(s, id, field) : NULL;
    if (!id) CHECK_MSG(false, "node %s missing", rel);
    else if (!expect) CHECK_MSG(v != NULL, "%s: %s unknown", rel, field);
    else CHECK_MSG(v && !strcmp(v, expect), "%s: %s is '%s', expected '%s'", rel, field, v ? v : "(null)", expect);
    free(v);
}

static void check_no_field(const xxsnap_snapshot *s, const char *rel, const char *field)
{
    int64_t id = find_node(s, rel, NULL);
    char *v = id ? node_field(s, id, field) : NULL;
    CHECK_MSG(id && v == NULL, "%s: %s is '%s', expected none", rel, field, v ? v : "(missing node)");
    free(v);
}

static void check_kind(const xxsnap_snapshot *s, const char *rel, int expect)
{
    int kind = 0;
    int64_t id = find_node(s, rel, &kind);
    CHECK_MSG(id != 0, "node %s missing", rel);
    if (id) CHECK_MSG(kind == expect, "%s: kind %s, expected %s", rel, xxsnap_kind_name(kind), xxsnap_kind_name(expect));
}

static void sha_hex(const char *text, char *out)
{
    uint8_t d[32];
    int i;
    xx_sha256_memory(text, strlen(text), d);
    for (i = 0; i < 32; ++i) sprintf(out + i * 2, "%02x", d[i]);
}

static char *long_rel(const char *leaf)
{
    xxsnap_sb sb;
    int i;
    xxsnap_sb_init(&sb);
    xxsnap_sb_puts(&sb, "long");
    for (i = 0; i < LONG_LEVELS; ++i) { xxsnap_sb_putc(&sb, '/'); xxsnap_sb_puts(&sb, g_long_name); }
    if (leaf) { xxsnap_sb_putc(&sb, '/'); xxsnap_sb_puts(&sb, leaf); }
    return xxsnap_sb_take(&sb);
}

static void check_snapshot_a(const char *path, bool deep)
{
    xxsnap_snapshot *s = NULL;
    char error[256], hex[65], want[200];
    xxsnap_node_list top;
    struct stat st;
    if (xxsnap_open(path, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s: %s", path, error); return; }
    CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top) == XXSNAP_OK);
    CHECK_MSG(top.count == 1, "roots %zu", top.count);
    if (top.count == 1) {
        CHECK_MSG(!strcmp(top.items[0].name, g_tree), "root name '%s'", top.items[0].name);
        CHECK_MSG(top.items[0].descendants == tree_nodes(), "descendants %lld, expected %lld",
                  (long long)top.items[0].descendants, (long long)tree_nodes());
        CHECK(top.items[0].kind == XXSNAP_KIND_DIR && top.items[0].state == XXSNAP_STATE_OK);
    }
    xxsnap_node_list_free(&top);
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_FILES) == (uint64_t)tree_nodes() + 1, "node count %llu",
              (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_FILES));
    check_kind(s, "", XXSNAP_KIND_DIR);
    check_kind(s, "a.txt", XXSNAP_KIND_FILE);
    check_kind(s, "dir1/sub/deep.txt", XXSNAP_KIND_FILE);
    check_kind(s, "slink.txt", XXSNAP_KIND_SYMLINK);
    check_field(s, "slink.txt", "target", "a.txt");
    check_kind(s, "dlink", XXSNAP_KIND_SYMLINK);
    check_field(s, "dlink", "target", "dir1");
    CHECK_MSG(find_node(s, "dlink/x.txt", NULL) == 0, "folder symlink was followed");
    check_kind(s, "fifo", XXSNAP_KIND_FIFO);
    if (g_have_socket) check_kind(s, "sock", XXSNAP_KIND_SOCKET);
    check_kind(s, "nl\\x0Aname", XXSNAP_KIND_FILE);
    {
        /* the invalid byte and the literal text share a display name but are
         * two nodes (keys are the raw bytes) */
        int64_t root = find_node(s, "", NULL);
        xxsnap_node_list l;
        size_t i, same = 0;
        if (root && xxsnap_children(s, XXSNAP_PROVIDER_FILES, root, 0, 0, &l) == XXSNAP_OK) {
            for (i = 0; i < l.count; ++i)
                if (!strcmp(l.items[i].name, "bad\\xFFname.txt")) {
                    char *size = node_field(s, l.items[i].id, "size");
                    ++same;
                    CHECK_MSG(size && (!strcmp(size, "13") || !strcmp(size, "17")), "bad name size %s", size ? size : "(null)");
                    free(size);
                }
            xxsnap_node_list_free(&l);
        }
        CHECK_MSG(same == 2, "%zu nodes named bad\\xFFname.txt, expected 2", same);
    }
    check_field(s, "a.txt", "size", "5");
    check_field(s, "a.txt", "mode", "-rw-r--r-- (0644)");
    check_field(s, "chmod.txt", "mode", "-rw-r--r-- (0644)");
    check_field(s, "dir1", "mode", "drwxr-xr-x (0755)");
    check_field(s, "hl1", "links", "2");
    check_field(s, "hl2", "links", "2");
    check_field(s, "a.txt", "links", "1");
    {
        int64_t h1 = find_node(s, "hl1", NULL), h2 = find_node(s, "hl2", NULL);
        char *i1 = h1 ? node_field(s, h1, "inode") : NULL, *i2 = h2 ? node_field(s, h2, "inode") : NULL;
        CHECK_MSG(i1 && i2 && !strcmp(i1, i2), "hard links inode %s / %s", i1 ? i1 : "-", i2 ? i2 : "-");
        free(i1);
        free(i2);
    }
    snprintf(want, sizeof(want), "%u", (unsigned)getuid());
    check_field(s, "a.txt", "uid", want);
    check_field(s, "a.txt", "modified", NULL);
    check_field(s, "a.txt", "changed", NULL);
    {
        char p[1300];
        path_in_tree(p, sizeof(p), "a.txt");
        if (stat(p, &st) == 0) {
            /* modified matches stat to the 100 ns tick */
            int64_t id = find_node(s, "a.txt", NULL);
            char *v = id ? node_field(s, id, "modified") : NULL;
            struct tm tm;
            char expect[64];
            time_t secs = st.st_mtime;
#if defined(__APPLE__)
            long ns = st.st_mtimespec.tv_nsec;
#else
            long ns = st.st_mtim.tv_nsec;
#endif
            gmtime_r(&secs, &tm);
            snprintf(expect, sizeof(expect), "%04d-%02d-%02d %02d:%02d:%02d", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                     tm.tm_hour, tm.tm_min, tm.tm_sec);
            CHECK_MSG(v && !strncmp(v, expect, strlen(expect)), "a.txt modified %s, stat %s.%09ld", v ? v : "(null)", expect, ns);
            if (ns / 100) {
                char frac[16];
                snprintf(frac, sizeof(frac), ".%07ld", ns / 100);
                CHECK_MSG(v && strstr(v, frac), "a.txt modified %s, expected fraction %s", v ? v : "(null)", frac);
            }
            free(v);
        }
    }
    {
        char *rel = long_rel("longfile.txt");
        CHECK(strlen(g_tree) + 1 + strlen(rel) > PATH_MAX);
        check_kind(s, rel, XXSNAP_KIND_FILE);
        check_field(s, rel, "size", "4");
        free(rel);
    }
    {
        int kind = 0, state = -1;
        char *err = NULL;
        int64_t id = find_node_ex(s, "locked", &kind, &state, &err);
        CHECK_MSG(id && kind == XXSNAP_KIND_DIR, "locked folder missing");
        if (g_root) CHECK_MSG(state == XXSNAP_STATE_OK && find_node(s, "locked/inner.txt", NULL), "root: locked not entered");
        else {
            CHECK_MSG(state == XXSNAP_STATE_DENIED, "locked state %d (%s), expected denied", state, err ? err : "-");
            CHECK(find_node(s, "locked/inner.txt", NULL) == 0);
            {
                const char *warn = xxsnap_provider_warning(s, XXSNAP_PROVIDER_FILES);
                CHECK_MSG(warn && strstr(warn, "1 folders could not be listed (access denied)"), "warning: %s",
                          warn ? warn : "(none)");
            }
        }
        free(err);
    }
    if (deep) {
        sha_hex("hello", hex);
        check_field(s, "a.txt", "sha256", hex);
        sha_hex("abcdefgh", hex);
        check_field(s, "same.txt", "sha256", hex);
        check_no_field(s, "slink.txt", "sha256");
        check_no_field(s, "fifo", "sha256");   /* opening a fifo would block */
        check_field(s, "a.txt", "xattrs", "");
        if (g_have_xattr) {
            sha_hex("v1", hex);
            snprintf(want, sizeof(want), "user.test=%s", hex);
            check_field(s, "xattr.txt", "xattrs", want);
        }
    } else {
        check_no_field(s, "a.txt", "sha256");
        check_no_field(s, "xattr.txt", "xattrs");
    }
    xxsnap_close(s);
}

/* ------------------------------------------------------------- the diff */

typedef struct expect {
    const char *rel;   /* "" = the root */
    int change;
    bool inherited;
    bool hit;
} expect;

static void check_exact(const xxsnap_diff *d, expect *ex, size_t n)
{
    xxsnap_diff_filter f;
    xxsnap_change_list l;
    size_t i, j, root_len = strlen(g_tree);
    bool bad = false;
    memset(&f, 0, sizeof(f));
    f.providers = XXSNAP_PROVIDER_FILES;
    f.flat = true;
    f.include_inherited = true;
    for (j = 0; j < n; ++j) ex[j].hit = false;
    if (xxsnap_diff_children(d, 0, &f, 0, 0, &l) != XXSNAP_OK) { CHECK_MSG(false, "diff children"); return; }
    for (i = 0; i < l.count; ++i) {
        const xxsnap_change *c = &l.items[i];
        const char *rel;
        bool found = false;
        if (c->change == XXSNAP_CHANGE_CONTEXT) continue;
        if (strncmp(c->path, g_tree, root_len) || (c->path[root_len] && c->path[root_len] != '/')) {
            CHECK_MSG(false, "change outside the tree: %s", c->path);
            bad = true;
            continue;
        }
        rel = c->path[root_len] ? c->path + root_len + 1 : "";
        for (j = 0; j < n; ++j) {
            if (strcmp(ex[j].rel, rel)) continue;
            found = true;
            ex[j].hit = true;
            CHECK_MSG(c->change == ex[j].change, "%s: %s, expected %s", rel, xxsnap_change_name(c->change),
                      xxsnap_change_name(ex[j].change));
            CHECK_MSG(c->inherited == ex[j].inherited, "%s: inherited %d", rel, (int)c->inherited);
            if (c->change != ex[j].change || c->inherited != ex[j].inherited) bad = true;
        }
        if (!found) { CHECK_MSG(false, "unexpected change: %s %s", xxsnap_change_name(c->change), c->path); bad = true; }
    }
    for (j = 0; j < n; ++j)
        if (!ex[j].hit) { CHECK_MSG(false, "missing change: %s %s", xxsnap_change_name(ex[j].change), ex[j].rel); bad = true; }
    xxsnap_change_list_free(&l);
    if (bad) test_dump(d);
}

/* Every changed field of one change: "field=before->after;". */
static char *change_fields(const xxsnap_diff *d, const char *rel)
{
    xxsnap_change c;
    xxsnap_field_change_list fl;
    xxsnap_sb sb;
    char path[2400];
    size_t i;
    snprintf(path, sizeof(path), "%s/%s", g_tree, rel);
    if (!test_find_change(d, XXSNAP_PROVIDER_FILES, path, &c)) return NULL;
    xxsnap_sb_init(&sb);
    if (xxsnap_diff_fields(d, c.id, &fl) == XXSNAP_OK) {
        for (i = 0; i < fl.count; ++i)
            xxsnap_sb_printf(&sb, "%s=%s->%s;", fl.items[i].field, fl.items[i].before ? fl.items[i].before : "(null)",
                             fl.items[i].after ? fl.items[i].after : "(null)");
        xxsnap_field_change_list_free(&fl);
    }
    test_change_free(&c);
    return xxsnap_sb_take(&sb);
}

static bool has_field_change(const char *fields, const char *field)
{
    char key[64];
    snprintf(key, sizeof(key), "%s=", field);
    return fields && (strncmp(fields, key, strlen(key)) == 0 || strstr(fields, key) != NULL);
}

static void compare_and_check(const char *a, const char *b, bool full)
{
    xxsnap_compare_options co;
    xxsnap_diff *d = NULL;
    char error[512], *f;
    xxsnap_status st;
    expect ex[20] = {
        { "a.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "del.txt", XXSNAP_CHANGE_REMOVED, false, false },
        { "chmod.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "ren_old.txt", XXSNAP_CHANGE_REMOVED, false, false },
        { "ren_new.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "new.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "gone", XXSNAP_CHANGE_REMOVED, false, false },
        { "gone/g1.txt", XXSNAP_CHANGE_REMOVED, true, false },
        { "gone/g2", XXSNAP_CHANGE_REMOVED, true, false },
        { "gone/g2/g3.txt", XXSNAP_CHANGE_REMOVED, true, false },
        { "kindchg", XXSNAP_CHANGE_KIND_CHANGED, false, false },
        { "kindchg/k1.txt", XXSNAP_CHANGE_ADDED, false, false },
        { "slink.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "hl1", XXSNAP_CHANGE_MODIFIED, false, false },
        { "hl2", XXSNAP_CHANGE_REMOVED, false, false },
        { "same.txt", XXSNAP_CHANGE_MODIFIED, false, false },
        { "xattr.txt", XXSNAP_CHANGE_MODIFIED, false, false },
    };
    size_t n = full ? (g_have_xattr ? 17 : 16) : 15;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    st = xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "compare: %s %s", xxsnap_status_string(st), error);
    if (st != XXSNAP_OK) return;
    check_exact(d, ex, n);
    {
        xxsnap_summary s;
        uint64_t modified = 4u + (full ? 1u + (g_have_xattr ? 1u : 0u) : 0u);
        CHECK(xxsnap_diff_summary(d, &s) == XXSNAP_OK);
        CHECK_MSG(s.top[0][XXSNAP_CHANGE_ADDED] == 3 && s.top[0][XXSNAP_CHANGE_REMOVED] == 4 &&
                  s.total[0][XXSNAP_CHANGE_REMOVED] == 7 && s.top[0][XXSNAP_CHANGE_KIND_CHANGED] == 1 &&
                  s.top[0][XXSNAP_CHANGE_MODIFIED] == modified,
                  "summary +%llu -%llu (-%llu total) *%llu ~%llu", (unsigned long long)s.top[0][1],
                  (unsigned long long)s.top[0][2], (unsigned long long)s.total[0][2], (unsigned long long)s.top[0][3],
                  (unsigned long long)s.top[0][4]);
    }
    f = change_fields(d, "a.txt");
    CHECK_MSG(f && strstr(f, "size=5->12;") && has_field_change(f, "modified"), "a.txt fields: %s", f ? f : "(none)");
    CHECK_MSG(f && (has_field_change(f, "sha256") == full), "a.txt sha256: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "chmod.txt");
    CHECK_MSG(f && !strcmp(f, "mode=-rw-r--r-- (0644)->-rw------- (0600);"), "chmod.txt fields: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "kindchg");
    CHECK_MSG(f && strstr(f, "kind=file->directory;"), "kindchg fields: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "slink.txt");
    CHECK_MSG(f && strstr(f, "target=a.txt->same.txt;") && strstr(f, "size=5->8;"), "slink.txt fields: %s", f ? f : "(none)");
    free(f);
    f = change_fields(d, "hl1");
    CHECK_MSG(f && !strcmp(f, "links=2->1;"), "hl1 fields: %s", f ? f : "(none)");
    free(f);
    {
        /* the rename is reported as a move (same size + mtime, same inode) */
        char *text = test_report(d, XXSNAP_FORMAT_TEXT, false, false);
        CHECK_MSG(text && strstr(text, "ren_old.txt    (moved to ") && strstr(text, "ren_new.txt    (moved from "),
                  "move not reported");
        free(text);
    }
    if (full) {
        char before[65], after[65], want[400];
        sha_hex("abcdefgh", before);
        sha_hex("abcdefgX", after);
        snprintf(want, sizeof(want), "sha256=%s->%s;", before, after);
        f = change_fields(d, "same.txt");
        CHECK_MSG(f && !strcmp(f, want), "same.txt fields: %s", f ? f : "(none)");
        free(f);
        if (g_have_xattr) {
            char v1[65], v2[65];
            sha_hex("v1", v1);
            sha_hex("v2", v2);
            snprintf(want, sizeof(want), "xattrs=user.test=%s->user.extra=%s;user.test=%s;", v1, v2, v1);
            f = change_fields(d, "xattr.txt");
            CHECK_MSG(f && !strcmp(f, want), "xattr.txt fields: %s", f ? f : "(none)");
            free(f);
        }
    }
    xxsnap_diff_close(d);
}

static void compare_empty(const char *a, const char *b, const char *what)
{
    xxsnap_diff *d = NULL;
    xxsnap_compare_options co;
    xxsnap_summary s;
    char error[512];
    uint64_t sum = 0;
    int k;
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    if (xxsnap_compare(a, b, &co, NULL, NULL, &d, error, sizeof(error)) != XXSNAP_OK) {
        CHECK_MSG(false, "compare %s: %s", what, error);
        return;
    }
    xxsnap_diff_summary(d, &s);
    for (k = 1; k < 6; ++k) sum += s.total[0][k];
    CHECK_MSG(sum == 0, "%s: %llu changes", what, (unsigned long long)sum);
    if (sum) test_dump(d);
    xxsnap_diff_close(d);
}

static void check_exclude(const char *a, const char *c)
{
    xxsnap_snapshot *s = NULL;
    char error[256];
    xxsnap_diff *d = NULL;
    xxsnap_compare_options co;
    if (xxsnap_open(c, &s, error, sizeof(error)) != XXSNAP_OK) { CHECK_MSG(false, "open %s", c); return; }
    CHECK_MSG(xxsnap_node_count(s, XXSNAP_PROVIDER_FILES) == (uint64_t)tree_nodes() + 1 - 4, "excluded count %llu",
              (unsigned long long)xxsnap_node_count(s, XXSNAP_PROVIDER_FILES));
    CHECK(find_node(s, "dir1", NULL) == 0);
    CHECK(find_node(s, "dlink", NULL) != 0);
    xxsnap_close(s);
    xxsnap_compare_options_init(&co);
    co.no_default_noise = true;
    if (xxsnap_compare(a, c, &co, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK) {
        expect ex[4] = {
            { "dir1", XXSNAP_CHANGE_REMOVED, false, false },
            { "dir1/x.txt", XXSNAP_CHANGE_REMOVED, true, false },
            { "dir1/sub", XXSNAP_CHANGE_REMOVED, true, false },
            { "dir1/sub/deep.txt", XXSNAP_CHANGE_REMOVED, true, false },
        };
        xxsnap_change ch;
        char path[2400];
        snprintf(path, sizeof(path), "%s/dir1", g_tree);
        check_exact(d, ex, 4);
        if (test_find_change(d, XXSNAP_PROVIDER_FILES, path, &ch)) {
            CHECK_MSG(ch.subtree == 3, "dir1 subtree %lld", (long long)ch.subtree);
            test_change_free(&ch);
        }
        xxsnap_diff_close(d);
    } else CHECK_MSG(false, "compare exclude: %s", error);
}

/* Cancellation in the middle of a walk of /usr: a thread stops the capture. */
static void *stop_later(void *param)
{
    struct timespec ts = { 0, 100000000L };
    nanosleep(&ts, NULL);
    xx_pd_stop((xx_pd_struct *)param);
    return NULL;
}

static double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void check_cancel(const char *path, xxsnap_hash_mode hash)
{
    xxsnap_capture_options o;
    xx_pd_struct pd = xx_pd_init();
    const char *roots[1] = { "/usr" };
    char partial[2500], error[512];
    pthread_t t;
    xxsnap_status st;
    double t0, seconds;
    xxsnap_capture_options_init(&o);
    o.providers = XXSNAP_PROVIDER_FILES;
    o.file_roots = roots;
    o.file_root_count = 1;
    o.hash = hash;
    if (pthread_create(&t, NULL, stop_later, &pd) != 0) return;
    t0 = now_seconds();
    st = xxsnap_capture(&o, path, &pd, error, sizeof(error));
    seconds = now_seconds() - t0;
    pthread_join(t, NULL);
    snprintf(partial, sizeof(partial), "%s.partial", path);
    printf("cancel (hash %d): %s after %.3f s\n", (int)hash, xxsnap_status_string(st), seconds);
    CHECK_MSG(st == XXSNAP_CANCELLED, "cancel: %s %s", xxsnap_status_string(st), error);
    CHECK_MSG(seconds < 3.0, "cancel took %.2f s", seconds);
    CHECK(!xxsnap_platform_exists(path));
    CHECK(!xxsnap_platform_exists(partial));
    if (xxsnap_platform_exists(path)) xxsnap_platform_remove(path);
}

/* --------------------------------------------------------------- oracles */

/* Independent openat() walk: entries below dfd, symlinks not followed,
 * unreadable folders counted but not entered. */
static long walk_count(int dfd)
{
    DIR *d;
    struct dirent *e;
    long n = 0;
    int fd = dup(dfd);
    if (fd < 0 || !(d = fdopendir(fd))) { if (fd >= 0) close(fd); return 0; }
    while ((e = readdir(d)) != NULL) {
        struct stat st;
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        ++n;
        if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(st.st_mode)) {
            int sub = openat(dirfd(d), e->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sub >= 0) { n += walk_count(sub); close(sub); }
        }
    }
    closedir(d);
    return n;
}

/* `find <tree> -mindepth 1 | wc -l` (names hold a newline: count NULs). */
static long find_count(void)
{
    char cmd[1400];
    FILE *p;
    long n = 0;
    int ch;
    snprintf(cmd, sizeof(cmd), "find '%s' -mindepth 1 -print0 2>/dev/null", g_tree);
    p = popen(cmd, "r");
    if (!p) return -1;
    while ((ch = fgetc(p)) != EOF) if (ch == 0) ++n;
    pclose(p);
    return n;
}

int main(int argc, char **argv)
{
    char a[1400], a1[1400], a2[1400], b[1400], b2[1400], c[1400], cancel[1400];
    const char *tmp = getenv("TMPDIR");
    struct stat st;
    int i;
    for (i = 1; i < argc; ++i) if (!strcmp(argv[i], "--keep")) g_keep = true;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider not available");
    if (!tmp || !*tmp || stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) tmp = "/tmp";
    g_root = geteuid() == 0;
    remove_leftovers(tmp);
    snprintf(g_base, sizeof(g_base), "%s%sxxsnap_live_files_%ld", tmp, tmp[strlen(tmp) - 1] == '/' ? "" : "/", (long)getpid());
    {
        /* the root is recorded as given; use the real path so it matches */
        char real[PATH_MAX];
        if (mkdir(g_base, 0700) != 0) SKIP_TEST("cannot create %s: %s", g_base, strerror(errno));
        if (realpath(g_base, real)) snprintf(g_base, sizeof(g_base), "%s", real);
    }
    snprintf(g_tree, sizeof(g_tree), "%s/tree", g_base);
    snprintf(a, sizeof(a), "%s/a.xxsnap", g_base);
    snprintf(a1, sizeof(a1), "%s/a1.xxsnap", g_base);
    snprintf(a2, sizeof(a2), "%s/a2.xxsnap", g_base);
    snprintf(b, sizeof(b), "%s/b.xxsnap", g_base);
    snprintf(b2, sizeof(b2), "%s/b2.xxsnap", g_base);
    snprintf(c, sizeof(c), "%s/c.xxsnap", g_base);
    snprintf(cancel, sizeof(cancel), "%s/cancel.xxsnap", g_base);

    if (build_tree()) {
        char ex[1400];
        long walked, found;
        bool ok = capture(a, XXSNAP_HASH_NONE, false, NULL) && capture(a1, XXSNAP_HASH_NONE, false, NULL) &&
                  capture(a2, XXSNAP_HASH_FULL, true, NULL);
        snprintf(ex, sizeof(ex), "files:%s/dir1", g_tree);
        ok = ok && capture(c, XXSNAP_HASH_NONE, false, ex);
        if (ok) {
            check_snapshot_a(a, false);
            check_snapshot_a(a2, true);
            compare_empty(a, a1, "identical recapture");
            check_exclude(a, c);
        }
        {
            int fd = tree_fd();
            walked = fd >= 0 ? walk_count(fd) : -1;
            if (fd >= 0) close(fd);
        }
        found = find_count();
        printf("openat walk: %ld, find: %ld, capture: %lld nodes below the root\n", walked, found, (long long)tree_nodes());
        CHECK_MSG(walked == tree_nodes(), "walk count %ld, expected %lld", walked, (long long)tree_nodes());
        CHECK_MSG(found == tree_nodes(), "find count %ld, expected %lld", found, (long long)tree_nodes());
        if (ok && mutate_tree() && capture(b, XXSNAP_HASH_NONE, false, NULL) && capture(b2, XXSNAP_HASH_FULL, true, NULL)) {
            compare_and_check(a, b, false);
            compare_and_check(a2, b2, true);
        }
        check_cancel(cancel, XXSNAP_HASH_NONE);
        check_cancel(cancel, XXSNAP_HASH_FULL);
    }
    if (!g_keep) {
        rm_path(g_base);
        CHECK_MSG(lstat(g_base, &st) != 0, "cleanup left %s", g_base);
    } else printf("kept %s\n", g_base);
    return test_result("xxsnapshot_live_files");
}
