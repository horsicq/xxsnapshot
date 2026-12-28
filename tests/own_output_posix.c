/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* A POSIX capture omits only its active writer, including through path aliases. */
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
    ok = fwrite("previous", 1, 8, file) == 8;
    if (fclose(file)) ok = false;
    return ok;
}

/* Match the API's escaped display spelling of a native POSIX name. */
static int64_t child_named(const xxsnap_snapshot *snapshot, int64_t parent, const char *name)
{
    xxsnap_node_list children = {0};
    xxsnap_sb display;
    int64_t id = 0;
    size_t i;
    xxsnap_status status;
    xxsnap_sb_init(&display);
    CHECK(xxsnap_escape_posix_name(&display, name, strlen(name)));
    status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, parent, 0, 0, &children);
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK && !display.failed) {
        for (i = 0; i < children.count; ++i)
            if (!strcmp(children.items[i].name, display.data)) id = children.items[i].id;
    }
    xxsnap_node_list_free(&children);
    xxsnap_sb_free(&display);
    return id;
}

static void check_snapshot(const char *output, const char *root, const char *basename)
{
    xxsnap_snapshot *snapshot = NULL;
    xxsnap_node_list top = {0}, children = {0};
    char error[512] = "", partial[128], journal[144];
    int64_t root_id;
    xxsnap_status status = xxsnap_open(output, &snapshot, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "open %s: %s", output, error);
    if (status != XXSNAP_OK) return;
    CHECK_MSG(xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES) == (basename ? 7 : 1), "%s: %llu nodes", output,
              (unsigned long long)xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES));
    status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, 0, 0, 0, &top);
    CHECK(status == XXSNAP_OK);
    if (status == XXSNAP_OK) CHECK(top.count == 1);
    root_id = child_named(snapshot, 0, root);
    CHECK(root_id != 0);
    if (root_id) {
        status = xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, root_id, 0, 0, &children);
        CHECK(status == XXSNAP_OK);
        if (status == XXSNAP_OK) {
            size_t i;
            CHECK_MSG(children.count == (basename ? 4 : 0), "%s: %zu children", output, children.count);
            if (children.count != (basename ? 4 : 0))
                for (i = 0; i < children.count; ++i) fprintf(stderr, "  %s\n", children.items[i].name);
        }
        if (basename) {
            int64_t other = child_named(snapshot, root_id, "other");
            snprintf(partial, sizeof(partial), "%s.partial", basename);
            snprintf(journal, sizeof(journal), "%s-journal", partial);
            CHECK(child_named(snapshot, root_id, partial) == 0);
            CHECK(child_named(snapshot, root_id, journal) == 0);
            CHECK(child_named(snapshot, root_id, basename) != 0); /* old destination remains an input */
            CHECK(child_named(snapshot, root_id, "unrelated.partial") != 0);
            CHECK(child_named(snapshot, root_id, "payload.txt") != 0);
            CHECK(other != 0);
            if (other) {
                CHECK(child_named(snapshot, other, partial) != 0);
                CHECK(child_named(snapshot, other, journal) != 0);
            }
        }
    }
    CHECK(!xxsnap_provider_warning(snapshot, XXSNAP_PROVIDER_FILES) || !*xxsnap_provider_warning(snapshot, XXSNAP_PROVIDER_FILES));
    xxsnap_node_list_free(&children);
    xxsnap_node_list_free(&top);
    xxsnap_close(snapshot);
}

static bool capture(const char *output, const char *root, bool deep)
{
    xxsnap_capture_options options;
    char error[512] = "";
    xxsnap_status status;
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = &root;
    options.file_root_count = 1;
    options.deep = deep;
    options.hash = deep ? XXSNAP_HASH_FULL : XXSNAP_HASH_NONE;
    status = xxsnap_capture(&options, output, NULL, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_OK, "capture %s: %s", output, error);
    return status == XXSNAP_OK;
}

static void run_case(size_t number, const char *cwd)
{
    const char *basename = number == 5 ? "s\\db.db" : "s.db";
    char directory[32], alias[32], other[64], payload[64], unrelated[64], relative_output[128], partial[160], other_partial[160], other_journal[176];
    char absolute_root[PATH_MAX + 64], absolute_output[PATH_MAX + 128], expected_root[PATH_MAX + 64], aliased_output[128], relative_root[64];
    const char *root, *output;
    bool have_alias = number == 3 || number == 4;
    snprintf(directory, sizeof(directory), "case%zu", number);
    snprintf(alias, sizeof(alias), "alias%zu", number);
    snprintf(other, sizeof(other), "%s/other", directory);
    snprintf(payload, sizeof(payload), "%s/payload.txt", directory);
    snprintf(unrelated, sizeof(unrelated), "%s/unrelated.partial", directory);
    snprintf(relative_output, sizeof(relative_output), "%s/%s", directory, basename);
    snprintf(partial, sizeof(partial), "%s.partial", relative_output);
    snprintf(other_partial, sizeof(other_partial), "%s/%s.partial", other, basename);
    snprintf(other_journal, sizeof(other_journal), "%s-journal", other_partial);
    snprintf(absolute_root, sizeof(absolute_root), "%s/%s", cwd, directory);
    snprintf(absolute_output, sizeof(absolute_output), "%s/%s", cwd, relative_output);
    snprintf(aliased_output, sizeof(aliased_output), "%s/%s", alias, basename);
    snprintf(relative_root, sizeof(relative_root), "./%s/.", number == 4 ? alias : directory);
    snprintf(expected_root, sizeof(expected_root), "%s/%s", cwd, number == 4 ? alias : directory);
    root = number == 2 || number == 4 || number == 5 ? relative_root : absolute_root;
    output = number == 1 ? relative_output : number == 3 ? aliased_output : absolute_output;
    if (mkdir(directory, 0700) || mkdir(other, 0700) || !write_file(payload) || !write_file(unrelated) ||
        !write_file(relative_output) || !write_file(other_partial) || !write_file(other_journal) || (have_alias && symlink(directory, alias))) {
        CHECK_MSG(false, "cannot create fixture %zu", number);
        goto done;
    }
    if (capture(output, root, number == 5)) check_snapshot(output, expected_root, basename);
done:
    if (have_alias) unlink(alias);
    unlink(partial);
    unlink(relative_output);
    unlink(other_partial);
    unlink(other_journal);
    unlink(unrelated);
    unlink(payload);
    rmdir(other);
    CHECK(rmdir(directory) == 0);
}

static void check_cancelled(const char *cwd)
{
    xxsnap_capture_options options;
    xx_pd_struct pd = xx_pd_init();
    const char *root = "cancelled";
    char error[512] = "", expected_root[PATH_MAX + 32];
    xxsnap_status status;
    CHECK(mkdir(root, 0700) == 0);
    xxsnap_capture_options_init(&options);
    options.providers = XXSNAP_PROVIDER_FILES;
    options.file_roots = &root;
    options.file_root_count = 1;
    xx_pd_stop(&pd);
    status = xxsnap_capture(&options, "cancelled/s.db", &pd, error, sizeof(error));
    CHECK_MSG(status == XXSNAP_CANCELLED, "cancelled capture: %s %s", xxsnap_status_string(status), error);
    CHECK(access("cancelled/s.db.partial", F_OK) != 0);
    CHECK(access("cancelled/s.db", F_OK) != 0);
    snprintf(expected_root, sizeof(expected_root), "%s/cancelled", cwd);
    if (capture("cancelled/s.db", root, false)) check_snapshot("cancelled/s.db", expected_root, NULL);
    unlink("cancelled/s.db.partial");
    unlink("cancelled/s.db");
    CHECK(rmdir(root) == 0);
}

static void check_writer_root(void)
{
    xxsnap_snapshot *snapshot = NULL;
    char error[512] = "";
    CHECK(mkdir("direct", 0700) == 0);
    if (capture("direct/s.db", "direct/s.db.partial", false)) {
        xxsnap_status status = xxsnap_open("direct/s.db", &snapshot, error, sizeof(error));
        CHECK_MSG(status == XXSNAP_OK, "open direct writer root: %s", error);
        if (snapshot) CHECK(xxsnap_node_count(snapshot, XXSNAP_PROVIDER_FILES) == 0);
        xxsnap_close(snapshot);
    }
    unlink("direct/s.db.partial");
    unlink("direct/s.db");
    CHECK(rmdir("direct") == 0);
}

int main(void)
{
    char temporary[] = "/tmp/xxsnap_own_output_XXXXXX";
    char original[PATH_MAX], cwd[PATH_MAX], root[PATH_MAX + 16];
    size_t i;
    bool entered = false;
    if (!xxsnap_provider_available(XXSNAP_PROVIDER_FILES)) SKIP_TEST("files provider not available");
    printf("SQLite runtime: %s\n", xxsql_version());
    if (!getcwd(original, sizeof(original)) || !mkdtemp(temporary)) SKIP_TEST("cannot create temporary directory");
    if (chdir(temporary)) { CHECK(false); goto done; }
    entered = true;
    if (!getcwd(cwd, sizeof(cwd)) || mkdir("empty", 0700)) { CHECK(false); goto done; }
    snprintf(root, sizeof(root), "%s/empty", cwd);
    if (capture("empty/s.db", "./empty", false)) check_snapshot("empty/s.db", root, NULL);
    unlink("empty/s.db");
    CHECK(rmdir("empty") == 0);
    for (i = 0; i < 6; ++i) run_case(i, cwd);
    check_cancelled(cwd);
    check_writer_root();
done:
    if (entered) CHECK(chdir(original) == 0);
    CHECK(rmdir(temporary) == 0);
    return test_result("xxsnapshot_own_output");
}
