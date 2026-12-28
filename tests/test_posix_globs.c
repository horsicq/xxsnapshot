/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* POSIX file globs separate path components only at '/', including when a
 * snapshot is read on a different OS. Excludes match escaped display paths. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"

#if defined(__linux__) || defined(__APPLE__)
#include <sys/stat.h>
#include <unistd.h>
#endif

static void check_matchers(void)
{
    const char *literal = "/tmp/a\\\\b.txt"; /* a literal backslash, escaped for display */
    xxsnap_patterns patterns = {0};

    CHECK(!xxsnap_glob_match_path("**/a/*.txt", literal, false, '/'));
    CHECK(!xxsnap_glob_match_path("**/a/**", literal, false, '/'));
    CHECK(xxsnap_glob_match_path("**/*.txt", literal, false, '/'));
    CHECK(xxsnap_glob_match_path("**/a*.txt", literal, false, '/'));
    CHECK(xxsnap_glob_match_path("/tmp/a??b.txt", literal, false, '/'));
    CHECK(xxsnap_glob_match_path("**/a/*.txt", "/tmp/a/b.txt", false, '/'));
    CHECK(!xxsnap_glob_match_path("/tmp/*.txt", "/tmp/a/b.txt", false, '/'));
    CHECK(xxsnap_glob_match_path("/tmp/a\\\\b.txt", literal, false, '/'));
    CHECK(!xxsnap_glob_match_path("/tmp/a/b.txt", literal, false, '/'));
    CHECK(xxsnap_glob_match_path("/TMP/A*.TXT", literal, true, '/'));
    CHECK(!xxsnap_glob_match_path("/TMP/A*.TXT", literal, false, '/'));

    /* Windows and the public legacy matcher continue accepting either slash. */
    CHECK(xxsnap_glob_match_path("C:/a/*.txt", "C:\\a\\b.txt", true, '\\'));
    CHECK(xxsnap_glob_match_path("C:\\a\\*.txt", "C:/a/b.txt", true, '\\'));
    CHECK(!xxsnap_glob_match_path("C:/a/*.txt", "C:\\a\\b.txt", true, '/'));
    CHECK(xxsnap_glob_match("C:/a/*.txt", "C:\\a\\b.txt", true));

    /* These begin with a literal run, so they also exercise literal_ok. */
    CHECK(xxsnap_patterns_add(&patterns, "files:/tmp/a/*.txt"));
    CHECK(!xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_FILES, literal, false, '/'));
    CHECK(xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_FILES, "/tmp/a/b.txt", false, '/'));
    CHECK(xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_FILES, "\\tmp\\a\\b.txt", false, '\\'));
    xxsnap_patterns_free(&patterns);
    CHECK(xxsnap_patterns_add(&patterns, "files:/tmp/a*.txt"));
    CHECK(xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_FILES, literal, false, '/'));
    CHECK(!xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_FILES, literal, false, '\\'));
    xxsnap_patterns_free(&patterns);
    CHECK(xxsnap_patterns_add(&patterns, "registry:HKLM/SOFTWARE/*"));
    CHECK(xxsnap_patterns_match(&patterns, XXSNAP_PROVIDER_REGISTRY, "HKLM\\SOFTWARE\\Example", true, '/'));
    xxsnap_patterns_free(&patterns);
}

typedef struct fixture {
    bool populated, windows;
} fixture;

static int64_t emit(xxsnap_cap *cap, int64_t parent, const char *name, int kind)
{
    return xxsnap_cap_emit(cap, parent, name, strlen(name), name, strlen(name), kind, XXSNAP_STATE_OK, NULL, NULL);
}

static xxsnap_status capture_names(xxsnap_cap *cap, uint32_t provider, void *user)
{
    fixture *f = (fixture *)user;
    int64_t root, dir;
    (void)provider;
    root = emit(cap, 0, f->windows ? "C:\\glob-root" : "/glob-root", XXSNAP_KIND_DIR);
    dir = root ? emit(cap, root, "a", XXSNAP_KIND_DIR) : 0;
    if (!root || !dir) return XXSNAP_DATABASE_ERROR;
    if (f->populated) {
        if (!emit(cap, dir, "b.txt", XXSNAP_KIND_FILE)) return XXSNAP_DATABASE_ERROR;
        if (!f->windows && !emit(cap, root, "a\\b.txt", XXSNAP_KIND_FILE)) return XXSNAP_DATABASE_ERROR;
    }
    return XXSNAP_OK;
}

static void set_source_os(const char *path, bool windows)
{
    xxsql_db *db = NULL;
    CHECK(xxsql_open(path, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
    if (db) {
        CHECK(xxsql_exec(db, windows ? "UPDATE meta SET value='Windows' WHERE key='os'" : "UPDATE meta SET value='Linux' WHERE key='os'") == XXSQL_OK);
        CHECK(xxsql_close(db) == XXSQL_OK);
    }
}

static void check_change(const xxsnap_diff *diff, const char *path, bool expected)
{
    xxsnap_change change;
    bool found = test_find_change(diff, XXSNAP_PROVIDER_FILES, path, &change);
    CHECK_MSG(found == expected, "path %s: found=%d expected=%d", path, found, expected);
    if (found) {
        CHECK(change.change == XXSNAP_CHANGE_ADDED);
        test_change_free(&change);
    }
}

static void compare_excluding(const char *a, const char *b, const char *pattern, bool windows, bool nested, bool literal)
{
    xxsnap_compare_options options;
    xxsnap_diff *diff = NULL;
    char error[512] = "";
    xxsnap_status status;
    xxsnap_compare_options_init(&options);
    options.no_default_noise = true;
    options.excludes = &pattern;
    options.exclude_count = pattern ? 1 : 0;
    status = xxsnap_compare(a, b, &options, NULL, NULL, &diff, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "compare %s: %s", pattern ? pattern : "without excludes", error);
    if (!diff) return;
    check_change(diff, windows ? "C:\\glob-root\\a\\b.txt" : "/glob-root/a/b.txt", nested);
    if (!windows) check_change(diff, "/glob-root/a\\\\b.txt", literal);
    xxsnap_diff_close(diff);
}

static void check_comparison(bool windows)
{
    char *a = xxsnap_platform_temp_path("-glob-a.xxsnap"), *b = xxsnap_platform_temp_path("-glob-b.xxsnap");
    xxsnap_capture_options options;
    fixture f = {false, windows};
    char error[512] = "";
    xxsnap_status status;
    CHECK(a && b);
    if (!a || !b) goto done;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    status = xxsnap_capture_with(&options, a, NULL, capture_names, &f, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture before: %s", error);
    if (status != XXSNAP_OK) goto done;
    f.populated = true;
    status = xxsnap_capture_with(&options, b, NULL, capture_names, &f, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture after: %s", error);
    if (status != XXSNAP_OK) goto done;
    /* Set metadata explicitly: source OS, rather than reader host, decides. */
    set_source_os(a, windows);
    set_source_os(b, windows);
    compare_excluding(a, b, NULL, windows, true, true);
    compare_excluding(a, b, "files:**/a/*.txt", windows, false, true);
    compare_excluding(a, b, "files:**/a/**", windows, false, true);
    compare_excluding(a, b, "files:**/*.txt", windows, false, false);
    if (!windows) compare_excluding(a, b, "files:**/a*.txt", false, true, false);
    else compare_excluding(a, b, "files:**\\a\\*.txt", true, false, false);
done:
    if (a) xxsnap_platform_remove(a);
    if (b) xxsnap_platform_remove(b);
    free(a);
    free(b);
}

#if defined(__linux__) || defined(__APPLE__)
static bool write_file(const char *path)
{
    FILE *file = fopen(path, "wb");
    bool ok;
    if (!file) return false;
    ok = fwrite("content", 1, 7, file) == 7;
    if (fclose(file)) ok = false;
    return ok;
}

static int64_t child_named(const xxsnap_snapshot *snapshot, int64_t parent, const char *name)
{
    xxsnap_node_list children = {0};
    int64_t result = 0;
    xxsnap_status status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, parent, 0, 0, &children);
    size_t i;
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK) {
        for (i = 0; i < children.count; ++i)
            if (!strcmp(children.items[i].name, name)) result = children.items[i].id;
    }
    xxsnap_node_list_free(&children);
    return result;
}

static void capture_excluding(const char *output, const char *root, const char *pattern, bool nested, bool literal)
{
    xxsnap_capture_options options;
    xxsnap_snapshot *snapshot = NULL;
    int64_t root_id, dir_id;
    char error[512] = "";
    xxsnap_status status;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = &root;
    options.file_root_count = 1;
    options.excludes = &pattern;
    options.exclude_count = 1;
    status = xxsnap_capture(&options, output, NULL, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture %s: %s", pattern, error);
    if (status != XXSNAP_OK) return;
    status = xxsnap_open(output, &snapshot, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "open: %s", error);
    if (status != XXSNAP_OK) return;
    root_id = child_named(snapshot, 0, root);
    CHECK(root_id != 0);
    dir_id = child_named(snapshot, root_id, "a");
    CHECK(dir_id != 0);
    CHECK_MSG((child_named(snapshot, dir_id, "b.txt") != 0) == nested, "%s: nested file", pattern);
    CHECK_MSG((child_named(snapshot, root_id, "a\\\\b.txt") != 0) == literal, "%s: literal backslash file", pattern);
    xxsnap_close(snapshot);
}

static void check_capture(void)
{
    char temporary[] = "/tmp/xxsnap-posix-globs-XXXXXX";
    char root[1024], dir[1024], nested[1024], literal[1024], output[1024];
    bool created = mkdtemp(temporary) != NULL;
    CHECK(created);
    if (!created) return;
    snprintf(root, sizeof(root), "%s/tree", temporary);
    snprintf(dir, sizeof(dir), "%s/tree/a", temporary);
    snprintf(nested, sizeof(nested), "%s/tree/a/b.txt", temporary);
    snprintf(literal, sizeof(literal), "%s/tree/a\\b.txt", temporary);
    snprintf(output, sizeof(output), "%s/capture.xxsnap", temporary);
    if (mkdir(root, 0700) || mkdir(dir, 0700) || !write_file(nested) || !write_file(literal)) {
        CHECK_MSG(false, "cannot create POSIX fixture");
        goto done;
    }
    capture_excluding(output, root, "files:**/a/**", false, true);
    capture_excluding(output, root, "files:**/*.txt", false, false);
    capture_excluding(output, root, "files:**/a*.txt", true, false);
done:
    unlink(output);
    unlink(literal);
    unlink(nested);
    rmdir(dir);
    rmdir(root);
    CHECK(rmdir(temporary) == 0);
}
#endif

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--live")) {
#if defined(__linux__) || defined(__APPLE__)
        check_capture();
        return test_result("xxsnapshot_posix_globs_live");
#else
        SKIP_TEST("POSIX capture fixture is unavailable on this platform");
#endif
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--live]\n", argv[0]);
        return 2;
    }
    check_matchers();
    check_comparison(false);
    check_comparison(true);
    return test_result("xxsnapshot_posix_globs");
}
