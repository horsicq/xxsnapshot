/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* POSIX names must remain distinct throughout browsing and report export. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char synthetic_parent[] = "/escape\\\\root/dir\\\\";

static const struct {
    const char *raw, *display;
} names[] = {
    {"test\tfile", "test\\x09file"},
    {"test\\x09file", "test\\\\x09file"},
    {"bad\xFF", "bad\\xFF"},
    {"bad\\xFF", "bad\\\\xFF"},
    {"sur\xED\xA0\x80", "sur\\uD800"},
    {"sur\\uD800", "sur\\\\uD800"},
    {"two\\\\x09", "two\\\\\\\\x09"},
    {"utf8-\xC3\xA9", "utf8-\xC3\xA9"}
};

typedef struct fixture {
    bool populated;
    int64_t root, dir, nodes[XXSNAP_COUNTOF(names)];
} fixture;

static int64_t emit(xxsnap_cap *cap, int64_t parent, const char *name, int kind)
{
    return xxsnap_cap_emit(cap, parent, name, strlen(name), name, strlen(name), kind, XXSNAP_STATE_OK, NULL, NULL);
}

static xxsnap_status capture_names(xxsnap_cap *cap, uint32_t provider, void *user)
{
    fixture *f = (fixture *)user;
    size_t i;
    (void)provider;
    f->root = emit(cap, 0, "/escape\\root", XXSNAP_KIND_DIR);
    f->dir = emit(cap, f->root, "dir\\", XXSNAP_KIND_DIR);
    if (!f->root || !f->dir) return XXSNAP_DATABASE_ERROR;
    if (f->populated) {
        for (i = 0; i < XXSNAP_COUNTOF(names); ++i) {
            f->nodes[i] = emit(cap, f->dir, names[i].raw, XXSNAP_KIND_FILE);
            if (!f->nodes[i]) return XXSNAP_DATABASE_ERROR;
        }
    }
    return XXSNAP_OK;
}

static void set_posix_os(const char *path)
{
    xxsql_db *db = NULL;
    /* Explicit metadata also exercises reading POSIX snapshots on Windows. */
    CHECK(xxsql_open(path, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
    if (db) {
        CHECK(xxsql_exec(db, "UPDATE meta SET value='Linux' WHERE key='os'") == XXSQL_OK);
        xxsql_close(db);
    }
}

static void check_raw_names(const char *path, const fixture *f, size_t count)
{
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    size_t i;
    CHECK(xxsql_open(path, XXSQL_OPEN_READONLY, &db) == XXSQL_OK);
    if (!db) return;
    CHECK(xxsql_prepare(db, "SELECT name FROM node WHERE id=?1", &st, NULL) == XXSQL_OK);
    if (!st) {
        xxsql_close(db);
        return;
    }
    for (i = 0; i < count; ++i) {
        size_t size = 0;
        const void *raw;
        CHECK(xxsql_reset(st) == XXSQL_OK);
        CHECK(xxsql_bind_int64(st, 1, f->nodes[i]) == XXSQL_OK);
        CHECK(xxsql_step(st) == XXSQL_ROW);
        raw = xxsql_column_blob(st, 0, &size);
        CHECK(size == strlen(names[i].raw));
        CHECK(raw && size == strlen(names[i].raw) && !memcmp(raw, names[i].raw, size));
    }
    xxsql_finalize(st);
    xxsql_close(db);
}

static void expected_path(xxsnap_sb *out, const char *parent, const char *name)
{
    xxsnap_sb_clear(out);
    xxsnap_sb_puts(out, parent);
    xxsnap_sb_putc(out, '/');
    xxsnap_sb_puts(out, name);
}

static void check_windows_root(void)
{
    const xxsnap_provider_desc *files = xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES);
    xxsnap_row row = {0};
    xxsnap_sb label;
    row.name = (const uint8_t *)"C:\\";
    row.name_size = 3;
    xxsnap_sb_init(&label);
    CHECK(xxsnap_row_label(files, &row, '\\', &label));
    CHECK(label.data && !strcmp(label.data, "C:\\"));
    xxsnap_sb_free(&label);
}

static void check_browse(const xxsnap_snapshot *s, const fixture *f, size_t count, const char *parent_path)
{
    xxsnap_node_list list;
    xxsnap_sb path;
    char *parent;
    size_t i, j;
    CHECK(xxsnap_path_separator(s, XXSNAP_PROVIDER_FILES) == '/');
    CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, f->dir, 0, 0, &list) == XXSNAP_OK);
    CHECK(list.count == count);
    parent = xxsnap_node_path(s, f->dir);
    CHECK(parent && !strcmp(parent, parent_path));
    xxsnap_sb_init(&path);
    for (i = 0; i < count; ++i) {
        char *full = xxsnap_node_path(s, f->nodes[i]);
        size_t found = 0;
        expected_path(&path, parent_path, names[i].display);
        CHECK(full && !strcmp(full, path.data));
        for (j = 0; j < list.count; ++j) {
            if (list.items[j].id == f->nodes[i]) {
                char *child = xxsnap_child_path(parent, '/', list.items[j].name);
                CHECK(!strcmp(list.items[j].name, names[i].display));
                CHECK(child && !strcmp(child, path.data));
                free(child);
                ++found;
            }
        }
        CHECK(found == 1);
        free(full);
    }
    xxsnap_sb_free(&path);
    free(parent);
    xxsnap_node_list_free(&list);
}

static void check_diff(const xxsnap_diff *d, size_t count, const char *parent_path)
{
    xxsnap_sb path, encoded;
    size_t i;
    int format;
    xxsnap_sb_init(&path);
    xxsnap_sb_init(&encoded);
    for (i = 0; i < count; ++i) {
        xxsnap_change c;
        bool found;
        expected_path(&path, parent_path, names[i].display);
        found = test_find_change(d, XXSNAP_PROVIDER_FILES, path.data, &c);
        CHECK(found);
        if (found) {
            CHECK(c.change == XXSNAP_CHANGE_ADDED);
            CHECK(!strcmp(c.name, names[i].display));
            test_change_free(&c);
        }
    }
    for (format = XXSNAP_FORMAT_TEXT; format <= XXSNAP_FORMAT_CSV; ++format) {
        char *report = test_report(d, (xxsnap_format)format, true, false);
        CHECK(report != NULL);
        if (!report) continue;
        for (i = 0; i < count; ++i) {
            expected_path(&path, parent_path, names[i].display);
            xxsnap_sb_clear(&encoded);
            if (format == XXSNAP_FORMAT_JSON) xxsnap_json_escape(&encoded, path.data, path.size);
            else xxsnap_sb_puts(&encoded, path.data);
            CHECK_MSG(strstr(report, encoded.data) != NULL, "format %d missing %s", format, encoded.data);
        }
        free(report);
    }
    xxsnap_sb_free(&encoded);
    xxsnap_sb_free(&path);
}

#ifndef _WIN32
static void check_live_pair(void)
{
    char *root = xxsnap_platform_temp_path("-escape-live");
    char *a = xxsnap_platform_temp_path("-escape-live-a.xxsnap"), *b = xxsnap_platform_temp_path("-escape-live-b.xxsnap");
    char directory[4096] = "", parent[4096] = "", paths[2][4096] = {{0}}, error[256] = "";
    const char *roots[1] = {root};
    xxsnap_capture_options options;
    xxsnap_snapshot *s = NULL;
    xxsnap_diff *d = NULL;
    xxsnap_node_list list;
    fixture f = {0};
    size_t i, j;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider not available");
    CHECK(root && a && b);
    if (!root || !a || !b) goto done;
    CHECK(mkdir(root, 0700) == 0);
    snprintf(directory, sizeof(directory), "%s/dir\\", root);
    CHECK(mkdir(directory, 0700) == 0);
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = roots;
    options.file_root_count = 1;
    CHECK_MSG(xxsnap_capture(&options, a, NULL, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    for (i = 0; i < 2; ++i) {
        FILE *file;
        snprintf(paths[i], sizeof(paths[i]), "%s/%s", directory, names[i].raw);
        file = fopen(paths[i], "wb");
        CHECK(file != NULL);
        if (file) {
            CHECK(fputs(i ? "backslash" : "tab", file) >= 0);
            CHECK(fclose(file) == 0);
        }
    }
    CHECK_MSG(xxsnap_capture(&options, b, NULL, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    CHECK_MSG(xxsnap_open(b, &s, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    if (s) {
        CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, 0, 0, 0, &list) == XXSNAP_OK);
        CHECK(list.count == 1);
        if (list.count == 1) {
            f.root = list.items[0].id;
            /* Root normalization and escaping also apply to a custom TMPDIR. */
            snprintf(parent, sizeof(parent), "%s/dir\\\\", list.items[0].name);
        }
        xxsnap_node_list_free(&list);
        CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, f.root, 0, 0, &list) == XXSNAP_OK);
        CHECK(list.count == 1);
        if (list.count == 1) f.dir = list.items[0].id;
        xxsnap_node_list_free(&list);
        CHECK(xxsnap_children(s, XXSNAP_PROVIDER_FILES, f.dir, 0, 0, &list) == XXSNAP_OK);
        CHECK(list.count == 2);
        for (i = 0; i < 2; ++i) {
            for (j = 0; j < list.count; ++j)
                if (!strcmp(list.items[j].name, names[i].display)) f.nodes[i] = list.items[j].id;
            CHECK(f.nodes[i] > 0);
        }
        xxsnap_node_list_free(&list);
        check_raw_names(b, &f, 2);
        check_browse(s, &f, 2, parent);
    }
    CHECK_MSG(xxsnap_compare(a, b, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    if (d) check_diff(d, 2, parent);
done:
    if (d) xxsnap_diff_close(d);
    if (s) xxsnap_close(s);
    for (i = 0; i < 2; ++i) if (paths[i][0]) unlink(paths[i]);
    if (directory[0]) rmdir(directory);
    if (root) rmdir(root);
    if (a) xxsnap_platform_remove(a);
    if (b) xxsnap_platform_remove(b);
    free(root);
    free(a);
    free(b);
}
#endif

int main(int argc, char **argv)
{
    char *a = xxsnap_platform_temp_path("-escape-a.xxsnap"), *b = xxsnap_platform_temp_path("-escape-b.xxsnap");
    char error[256] = "";
    xxsnap_capture_options options;
    xxsnap_snapshot *s = NULL;
    xxsnap_diff *d = NULL;
    fixture f = {0};
#ifndef _WIN32
    if (argc == 2 && !strcmp(argv[1], "--live")) {
        free(a);
        free(b);
        check_live_pair();
        return test_result("xxsnapshot_live_posix_escapes");
    }
#else
    (void)argc;
    (void)argv;
#endif
    check_windows_root();
    CHECK(a && b);
    if (!a || !b) goto done;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    CHECK_MSG(xxsnap_capture_with(&options, a, NULL, capture_names, &f, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    f.populated = true;
    CHECK_MSG(xxsnap_capture_with(&options, b, NULL, capture_names, &f, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    set_posix_os(a);
    set_posix_os(b);
    CHECK_MSG(xxsnap_open(b, &s, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    if (s) {
        check_raw_names(b, &f, XXSNAP_COUNTOF(names));
        check_browse(s, &f, XXSNAP_COUNTOF(names), synthetic_parent);
        xxsnap_close(s);
    }
    CHECK_MSG(xxsnap_compare(a, b, NULL, NULL, NULL, &d, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    if (d) {
        check_diff(d, XXSNAP_COUNTOF(names), synthetic_parent);
        xxsnap_diff_close(d);
    }
done:
    if (a) xxsnap_platform_remove(a);
    if (b) xxsnap_platform_remove(b);
    free(a);
    free(b);
    return test_result("xxsnapshot_posix_escapes");
}
