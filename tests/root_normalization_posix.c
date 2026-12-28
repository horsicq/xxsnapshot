/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Equivalent POSIX root spellings must produce the same keys and one walk. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include "test_common.h"

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

static bool write_text(const char *path)
{
    FILE *file = fopen(path, "wb");
    bool ok;
    if (!file) return false;
    ok = fwrite("content", 1, 7, file) == 7;
    if (fclose(file)) ok = false;
    return ok;
}

static bool capture_roots(const char *path, const char *const *roots, size_t count)
{
    xxsnap_capture_options options;
    char error[512];
    xxsnap_status status;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = roots;
    options.file_root_count = count;
    status = xxsnap_capture(&options, path, NULL, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture %s: %s %s", path, xxsnap_status_string(status), error);
    return status == XXSNAP_OK;
}

static void check_tree(const char *path, const char *root, const char *child)
{
    xxsnap_snapshot *snapshot = NULL;
    xxsnap_node_list top = {0}, children = {0};
    char error[512];
    xxsnap_status status = xxsnap_open(path, &snapshot, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "open %s: %s", path, error);
    if (status != XXSNAP_OK) return;
    CHECK(xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES) == 2);
    status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top);
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK) {
        CHECK(top.count == 1);
        if (top.count == 1) {
            CHECK_MSG(!strcmp(top.items[0].name, root), "root '%s', expected '%s'", top.items[0].name, root);
            CHECK(top.items[0].kind == XXSNAP_KIND_DIR && top.items[0].state == XXSNAP_STATE_OK);
            status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, top.items[0].id, 0, 0, &children);
            CHECK(status == XXSNAP_OK);
            if (status == XXSNAP_OK) {
                CHECK(children.count == 1);
                if (children.count == 1) {
                    CHECK_MSG(!strcmp(children.items[0].name, child), "child '%s', expected '%s'", children.items[0].name, child);
                    CHECK(children.items[0].kind == XXSNAP_KIND_FILE && children.items[0].state == XXSNAP_STATE_OK);
                }
            }
        }
    }
    xxsnap_node_list_free(&children);
    xxsnap_node_list_free(&top);
    xxsnap_close(snapshot);
}

static void check_unchanged(const char *a, const char *b)
{
    xxsnap_compare_options options;
    xxsnap_diff *diff = NULL;
    xxsnap_summary summary;
    char error[512];
    xxsnap_status status;
    uint64_t changes = 0;
    size_t kind;
    xxsnap_compare_options_init(&options);
    options.no_default_noise = true;
    status = xxsnap_compare(a, b, &options, NULL, NULL, &diff, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "compare %s: %s", b, error);
    if (status != XXSNAP_OK) return;
    status = xxsnap_diff_summary(diff, &summary);
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK) {
        for (kind = XXSNAP_CHANGE_ADDED; kind <= XXSNAP_CHANGE_ACCESS_CHANGED; ++kind) changes += summary.total[0][kind];
        CHECK_MSG(changes == 0, "%s: %llu false changes", b, (unsigned long long)changes);
        if (changes) test_dump(diff);
    }
    xxsnap_diff_close(diff);
}

static void check_not_directory(const char *path, const char *root)
{
    xxsnap_snapshot *snapshot = NULL;
    xxsnap_node_list top = {0};
    char error[512], expected_error[64];
    xxsnap_status status = xxsnap_open(path, &snapshot, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "open %s: %s", path, error);
    if (status != XXSNAP_OK) return;
    CHECK(xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES) == 1);
    status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top);
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK) {
        CHECK(top.count == 1);
        if (top.count == 1) {
            snprintf(expected_error, sizeof(expected_error), "(errno %d)", ENOTDIR);
            CHECK(!strcmp(top.items[0].name, root));
            CHECK(top.items[0].state == XXSNAP_STATE_ERROR);
            CHECK(top.items[0].error && strstr(top.items[0].error, expected_error));
        }
    }
    xxsnap_node_list_free(&top);
    xxsnap_close(snapshot);
}

int main(void)
{
    char temporary[] = "/tmp/xxsnap_root_normalization_XXXXXX";
    char original[PATH_MAX], cwd[PATH_MAX], absolute[PATH_MAX + 32], expected[PATH_MAX + 32];
    const char *variants[] = {"testroot", "./testroot", "././testroot/./", "testroot/.", absolute};
    const char *outputs[] = {"plain.xxsnap", "variant1.xxsnap", "variant2.xxsnap", "variant3.xxsnap", "variant4.xxsnap",
                             "duplicate.xxsnap", "symlink.xxsnap", "parent.xxsnap", "file-dot.xxsnap", "symlink-file-dot.xxsnap"};
    const char *symlink_root[] = {"./link/./"};
    const char *parent_root[] = {"./link/./../chosen/."};
    const char *file_dot_root[] = {"./testroot/child.txt/."};
    const char *symlink_file_dot_root[] = {"./filelink/./"};
    size_t i;
    bool entered = false;

    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider not available");
    if (!getcwd(original, sizeof(original)) || !mkdtemp(temporary)) SKIP_TEST("cannot create temporary directory");
    if (chdir(temporary)) { CHECK(false); goto done; }
    entered = true;
    if (!getcwd(cwd, sizeof(cwd)) || mkdir("testroot", 0700) || !write_text("testroot/child.txt") ||
        mkdir("physical", 0700) || mkdir("physical/inner", 0700) || !write_text("physical/inner/linked.txt") ||
        mkdir("physical/chosen", 0700) || !write_text("physical/chosen/right.txt") ||
        mkdir("chosen", 0700) || !write_text("chosen/wrong.txt") || symlink("physical/inner", "link") ||
        symlink("testroot/child.txt", "filelink")) {
        CHECK_MSG(false, "cannot create fixture");
        goto done;
    }
    snprintf(absolute, sizeof(absolute), "%s/./testroot/./", cwd);
    snprintf(expected, sizeof(expected), "%s/testroot", cwd);
    for (i = 0; i < sizeof(variants) / sizeof(variants[0]); ++i) {
        if (capture_roots(outputs[i], &variants[i], 1)) {
            check_tree(outputs[i], expected, "child.txt");
            if (i) check_unchanged(outputs[0], outputs[i]);
        }
    }
    if (capture_roots("duplicate.xxsnap", variants, sizeof(variants) / sizeof(variants[0]))) {
        check_tree("duplicate.xxsnap", expected, "child.txt");
        check_unchanged(outputs[0], "duplicate.xxsnap");
    }
    /* Do not resolve a root symlink to its target spelling. */
    snprintf(expected, sizeof(expected), "%s/link", cwd);
    if (capture_roots("symlink.xxsnap", symlink_root, 1)) check_tree("symlink.xxsnap", expected, "linked.txt");
    /* Cancelling link/.. would capture chosen/wrong.txt instead. */
    snprintf(expected, sizeof(expected), "%s/link/../chosen", cwd);
    if (capture_roots("parent.xxsnap", parent_root, 1)) check_tree("parent.xxsnap", expected, "right.txt");
    /* A final dot requires a directory, including after a symlink. */
    snprintf(expected, sizeof(expected), "%s/testroot/child.txt/.", cwd);
    if (capture_roots("file-dot.xxsnap", file_dot_root, 1)) check_not_directory("file-dot.xxsnap", expected);
    snprintf(expected, sizeof(expected), "%s/filelink/.", cwd);
    if (capture_roots("symlink-file-dot.xxsnap", symlink_file_dot_root, 1)) check_not_directory("symlink-file-dot.xxsnap", expected);

done:
    if (entered) {
        for (i = 0; i < sizeof(outputs) / sizeof(outputs[0]); ++i) unlink(outputs[i]);
        unlink("link");
        unlink("filelink");
        unlink("testroot/child.txt");
        unlink("physical/inner/linked.txt");
        unlink("physical/chosen/right.txt");
        unlink("chosen/wrong.txt");
        rmdir("testroot");
        rmdir("physical/inner");
        rmdir("physical/chosen");
        rmdir("physical");
        rmdir("chosen");
        CHECK(chdir(original) == 0);
    }
    CHECK(rmdir(temporary) == 0);
    return test_result("xxsnapshot_root_normalization");
}
