/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Explicit POSIX roots use the same normalized display-path filters as entries. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "test_common.h"
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

static bool write_file(const char *path)
{
    FILE *file = fopen(path, "wb");
    bool ok;
    if (!file) return false;
    ok = fwrite("content", 1, 7, file) == 7;
    if (fclose(file)) ok = false;
    return ok;
}

static bool has_child(const xxsnap_snapshot *snapshot, int64_t parent, const char *name)
{
    xxsnap_node_list children = {0};
    bool found = false;
    size_t i;
    CHECK(xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, parent, 0, 0, &children) == XXSNAP_OK);
    for (i = 0; i < children.count; ++i)
        if (!strcmp(children.items[i].name, name)) found = true;
    xxsnap_node_list_free(&children);
    return found;
}

static void check_snapshot(const char *path, uint64_t nodes, const char *only_root, const char *absent_child)
{
    xxsnap_snapshot *snapshot = NULL;
    xxsnap_node_list top = {0};
    xxsnap_sb display;
    char error[512] = "";
    xxsnap_status status = xxsnap_open(path, &snapshot, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "open: %s", error);
    if (status != XXSNAP_OK) return;
    CHECK_MSG(xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES) == nodes, "expected %llu nodes, got %llu",
              (unsigned long long)nodes, (unsigned long long)xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES));
    CHECK(!strcmp(xxsnap_provider_status(snapshot, XXSNAP_PROVIDER_FILES), "ok"));
    CHECK(xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top) == XXSNAP_OK);
    CHECK(top.count == (only_root ? 1U : 0U));
    if (only_root && top.count == 1) {
        xxsnap_sb_init(&display);
        CHECK(xxsnap_escape_posix_name(&display, only_root, strlen(only_root)));
        CHECK_MSG(!strcmp(top.items[0].name, xxsnap_sb_cstr(&display)), "root %s, expected %s", top.items[0].name, only_root);
        CHECK(top.items[0].state == XXSNAP_STATE_OK);
        if (absent_child) CHECK(!has_child(snapshot, top.items[0].id, absent_child));
        xxsnap_sb_free(&display);
    }
    xxsnap_node_list_free(&top);
    xxsnap_close(snapshot);
}

static void capture_roots(const char *const *roots, size_t count, const char *const *patterns, size_t pattern_count,
                          uint64_t nodes, const char *only_root, const char *absent_child)
{
    xxsnap_capture_options options;
    char error[512] = "";
    xxsnap_status status;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = roots;
    options.file_root_count = count;
    options.excludes = patterns;
    options.exclude_count = pattern_count;
    status = xxsnap_capture(&options, "capture.xxsnap", NULL, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture %s: %s", roots[0], error);
    if (status == XXSNAP_OK) check_snapshot("capture.xxsnap", nodes, only_root, absent_child);
}

/* Generic capture hooks retain control of filtering and emitted parent IDs. */
static xxsnap_status capture_generic(xxsnap_cap *cap, uint32_t provider, void *user)
{
    int64_t root;
    (void)provider;
    (void)user;
    root = xxsnap_cap_emit(cap, 0, "/synthetic", 10, "/synthetic", 10, XXSNAP_KIND_DIR, XXSNAP_STATE_OK, NULL, NULL);
    return root && xxsnap_cap_emit(cap, root, "child", 5, "child", 5, XXSNAP_KIND_FILE, XXSNAP_STATE_OK, NULL, NULL)
               ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

int main(void)
{
    char temporary[] = "/tmp/xxsnap_root_exclusions_XXXXXX";
    char original[PATH_MAX], cwd[PATH_MAX], absolute[PATH_MAX + 64], exact_pattern[PATH_MAX + 80];
    const char *root = "testroot", *unicode = "testroot/\xC3\x96.txt", *literal = "testroot/a\\b.txt", *skip = "testroot/skip";
    const char *pattern;
    const char *mixed[] = {"./testroot/\xC3\x96.txt", "./testroot/skip/./", "./testroot/./keep.txt"};
    const char *all[] = {"testroot", "././testroot/./"};
    const char *two_patterns[] = {"files:**/\xC3\x96.txt", "files:**/skip"};
    bool entered = false;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider unavailable");
    if (!getcwd(original, sizeof(original)) || !mkdtemp(temporary)) SKIP_TEST("cannot create temporary directory");
    if (chdir(temporary)) { CHECK(false); goto done; }
    entered = true;
    if (!getcwd(cwd, sizeof(cwd)) || mkdir(root, 0700) || mkdir("testroot/a", 0700) || mkdir(skip, 0700) ||
        !write_file(unicode) || !write_file(literal) || !write_file("testroot/a/b.txt") ||
        !write_file("testroot/keep.txt") || !write_file("testroot/skip/inside.txt")) {
        CHECK_MSG(false, "cannot create fixture");
        goto done;
    }
    snprintf(absolute, sizeof(absolute), "%s/testroot", cwd);
    capture_roots(&root, 1, NULL, 0, 8, absolute, NULL);
    pattern = "files:**/\xC3\x96.txt";
    capture_roots(&root, 1, &pattern, 1, 7, absolute, "\xC3\x96.txt");
    capture_roots(&unicode, 1, &pattern, 1, 0, NULL, NULL);
    pattern = "files:**/skip";
    capture_roots(&root, 1, &pattern, 1, 6, absolute, "skip");
    capture_roots(&skip, 1, &pattern, 1, 0, NULL, NULL);

    /* Literal backslashes are doubled in display paths and are never separators. */
    pattern = "files:**/a\\\\b.txt";
    capture_roots(&root, 1, &pattern, 1, 7, absolute, "a\\\\b.txt");
    capture_roots(&literal, 1, &pattern, 1, 0, NULL, NULL);
    snprintf(absolute, sizeof(absolute), "%s/%s", cwd, literal);
    pattern = "files:**/a/*.txt";
    capture_roots(&literal, 1, &pattern, 1, 1, absolute, NULL);
    {
        const char *nested = "testroot/a/b.txt";
        capture_roots(&nested, 1, &pattern, 1, 0, NULL, NULL);
    }
    pattern = "files:**/a\\b.txt";
    capture_roots(&literal, 1, &pattern, 1, 1, absolute, NULL);

    /* Normalize before matching an exact absolute display-path pattern. */
    snprintf(exact_pattern, sizeof(exact_pattern), "files:%s/testroot", cwd);
    pattern = exact_pattern;
    capture_roots(all, 2, &pattern, 1, 0, NULL, NULL);
    snprintf(exact_pattern, sizeof(exact_pattern), "files:%s/testroot/keep.txt", cwd);
    {
        const char *normalized = "./testroot/./keep.txt";
        capture_roots(&normalized, 1, &pattern, 1, 0, NULL, NULL);
    }
    capture_roots(mixed, 2, two_patterns, 2, 0, NULL, NULL);
    snprintf(absolute, sizeof(absolute), "%s/testroot/keep.txt", cwd);
    capture_roots(mixed, 3, two_patterns, 2, 1, absolute, NULL);
    {
        const char *missing = "./testroot/missing";
        pattern = "files:**/missing";
        capture_roots(&missing, 1, &pattern, 1, 0, NULL, NULL);
    }
    {
        xxsnap_capture_options options;
        char error[512] = "";
        xxsnap_status status;
        xxsnap_capture_options_init(&options);
        options.providers = XXSNAP_PROVIDER_FILES;
        pattern = "files:**";
        options.excludes = &pattern;
        options.exclude_count = 1;
        status = xxsnap_capture_with(&options, "capture.xxsnap", NULL, capture_generic, NULL, error, sizeof(error));
        CHECK_MSG(status == XXSNAP_OK, "generic capture: %s", error);
        if (status == XXSNAP_OK) check_snapshot("capture.xxsnap", 2, "/synthetic", NULL);
    }
done:
    if (entered) {
        unlink("capture.xxsnap");
        unlink(unicode);
        unlink(literal);
        unlink("testroot/a/b.txt");
        unlink("testroot/keep.txt");
        unlink("testroot/skip/inside.txt");
        rmdir("testroot/a");
        rmdir(skip);
        rmdir(root);
        CHECK(chdir(original) == 0);
    }
    CHECK(rmdir(temporary) == 0);
    return test_result("xxsnapshot_root_exclusions");
}
