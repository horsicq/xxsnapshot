/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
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

#define E_ACUTE "\xC3\xA9"
#define EURO "\xE2\x82\xAC"
#define FACE "\xF0\x9F\x98\x80"

static void check_matchers(void)
{
    static const char *one[] = {"a", E_ACUTE, EURO, FACE};
    static const char *invalid[] = {"\xFF", "\x80", "\xC0\xAF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xE2\x82"};
    size_t i;
    char name[64], pattern[64];
    for (i = 0; i < sizeof(one) / sizeof(one[0]); ++i) {
        snprintf(name, sizeof(name), "%s.txt", one[i]);
        CHECK_MSG(xxsnap_glob_match("?.txt", name, false), "one character: %s", name);
        CHECK(!xxsnap_glob_match("??.txt", name, false));
        CHECK(!xxsnap_glob_match("*??", one[i], false));
        CHECK(!xxsnap_glob_match("**??", one[i], false));
        CHECK(!xxsnap_glob_match("?*?", one[i], false));
        CHECK(xxsnap_glob_match("*?*", one[i], false));
    }
    CHECK(xxsnap_glob_match("???.txt", E_ACUTE EURO FACE ".txt", false));
    CHECK(!xxsnap_glob_match("??.txt", E_ACUTE EURO FACE ".txt", false));
    CHECK(xxsnap_glob_match("??.txt", "e\xCC\x81.txt", false)); /* combining mark */
    CHECK(!xxsnap_glob_match("?.txt", "e\xCC\x81.txt", false));
    CHECK(xxsnap_glob_match(E_ACUTE "?.txt", E_ACUTE FACE ".txt", false));
    CHECK(xxsnap_glob_match("**" E_ACUTE "?.txt", "dir/" E_ACUTE FACE ".txt", false));
    CHECK(xxsnap_glob_match("*??", EURO FACE, false));
    CHECK(xxsnap_glob_match("?.TXT", FACE ".txt", true));
    CHECK(!xxsnap_glob_match("?.TXT", FACE ".txt", false));
    CHECK(xxsnap_glob_match("\xC3\x89.txt", E_ACUTE ".txt", true));
    CHECK(!xxsnap_glob_match("?", "/", false));
    CHECK(!xxsnap_glob_match("?", "\\", false));
    CHECK(xxsnap_glob_match("?/?.txt", EURO "\\" FACE ".txt", false));
    CHECK(xxsnap_glob_match("**/?.txt", "dir/sub/" FACE ".txt", false));
    CHECK(!xxsnap_glob_match("*/?.txt", "dir/sub/" FACE ".txt", false));
    CHECK(!xxsnap_glob_match("*", EURO "/" FACE, false));
    CHECK(!xxsnap_glob_match("*", EURO "\\" FACE, false));
    CHECK(xxsnap_glob_match_path("*", EURO "\\" FACE, false, '/'));
    CHECK(xxsnap_glob_match("**", EURO "/" FACE, false));

    /* Each malformed byte is one unit, rather than an incomplete scalar. */
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        size_t n = strlen(invalid[i]);
        memset(pattern, '?', n);
        pattern[n] = 0;
        CHECK(xxsnap_glob_match(pattern, invalid[i], false));
        pattern[n] = '?';
        pattern[n + 1] = 0;
        CHECK(!xxsnap_glob_match(pattern, invalid[i], false));
        CHECK(xxsnap_glob_match(invalid[i], invalid[i], false));
    }
    CHECK(!xxsnap_glob_match("*\xA9", E_ACUTE, false));
    CHECK(!xxsnap_glob_match("**\x82\xAC", EURO, false));
    CHECK(!xxsnap_glob_match("\xC3?", E_ACUTE, false));
    CHECK(xxsnap_glob_match("\xC3?", "\xC3x", false));
    CHECK(xxsnap_glob_match("", "", false));
    CHECK(!xxsnap_glob_match("?", "", false));
    CHECK(!xxsnap_glob_match(NULL, "", false));
    CHECK(!xxsnap_glob_match("", NULL, false));
    memset(pattern, '*', 33);
    pattern[33] = 0;
    CHECK(!xxsnap_glob_match(pattern, FACE, false));
    {
        char long_pattern[4098];
        memset(long_pattern, '?', sizeof(long_pattern) - 1);
        long_pattern[sizeof(long_pattern) - 1] = 0;
        CHECK(!xxsnap_glob_match(long_pattern, "", false));
    }
}

static void check_prefilter(void)
{
    static const struct { const char *pattern, *path; bool expected; } cases[] = {
        {"files:?.txt", E_ACUTE ".txt", true},
        {"files:?.txt", EURO ".txt", true},
        {"files:?.txt", FACE ".txt", true},
        {"files:??.txt", E_ACUTE ".txt", false},
        {"files:??.txt", E_ACUTE FACE ".txt", true},
        {"files:?/?.txt", E_ACUTE "/" FACE ".txt", true},
        {"files:????????.txt", E_ACUTE EURO FACE "abcde.txt", true},
        {"files:?????????.txt", E_ACUTE EURO FACE "abcdef.txt", true},
        {"files:?" EURO ".txt", FACE EURO ".txt", true},
        {"files:?\\\\?.txt", FACE "\\\\" EURO ".txt", true},
        {"registry:?/?.txt", E_ACUTE "\\" FACE ".txt", true}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        xxsnap_patterns p = {0};
        CHECK(xxsnap_patterns_add(&p, cases[i].pattern));
        CHECK_MSG(xxsnap_patterns_match(&p, !strncmp(cases[i].pattern, "registry:", 9) ? XXSNAP_PROVIDER_REGISTRY : XXSNAP_PROVIDER_FILES,
                                       cases[i].path, false, '/') == cases[i].expected,
                  "%s against %s", cases[i].pattern, cases[i].path);
        xxsnap_patterns_free(&p);
    }
}

static void check_display_escapes(void)
{
    static const struct { const char *raw, *display, *pattern; } cases[] = {
        {"a\\" E_ACUTE ".txt", "a\\\\" E_ACUTE ".txt", "a???.txt"},
        {"\xFF" E_ACUTE ".txt", "\\xFF" E_ACUTE ".txt", "?????.txt"},
        {"\\xFF" E_ACUTE ".txt", "\\\\xFF" E_ACUTE ".txt", "??????.txt"}
    };
    size_t i;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        xxsnap_sb sb;
        xxsnap_sb_init(&sb);
        CHECK(xxsnap_escape_posix_name(&sb, cases[i].raw, strlen(cases[i].raw)));
        CHECK(!strcmp(xxsnap_sb_cstr(&sb), cases[i].display));
        CHECK(xxsnap_glob_match_path(cases[i].pattern, xxsnap_sb_cstr(&sb), false, '/'));
        CHECK(!xxsnap_glob_match_path("?.txt", xxsnap_sb_cstr(&sb), false, '/'));
        xxsnap_sb_free(&sb);
    }
    CHECK(!xxsnap_glob_match_path("a/**", "a\\\\" E_ACUTE ".txt", false, '/'));
    CHECK(xxsnap_glob_match_path("a*?.txt", "a\\\\" E_ACUTE ".txt", false, '/'));
}

static xxsnap_status capture_names(xxsnap_cap *cap, uint32_t provider, void *user)
{
    static const char *names[] = {EURO ".txt", FACE ".txt", "ab.txt"};
    int64_t root = xxsnap_cap_emit(cap, 0, E_ACUTE, 2, E_ACUTE, 2, XXSNAP_KIND_DIR, XXSNAP_STATE_OK, NULL, NULL);
    size_t i;
    (void)provider;
    if (!root) return XXSNAP_DATABASE_ERROR;
    if (*(bool *)user) for (i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (!xxsnap_cap_emit(cap, root, names[i], strlen(names[i]), names[i], strlen(names[i]),
                             XXSNAP_KIND_FILE, XXSNAP_STATE_OK, NULL, NULL)) return XXSNAP_DATABASE_ERROR;
    return XXSNAP_OK;
}

static void check_comparison(bool windows)
{
    static const char *patterns[] = {NULL, "files:?/?.txt", "files:??" "/?.txt", "files:?/*??.txt"};
    char *a = xxsnap_platform_temp_path("-utf8-a.xxsnap"), *b = xxsnap_platform_temp_path("-utf8-b.xxsnap");
    char *noise = xxsnap_platform_temp_path("-utf8-noise.txt");
    xxsnap_capture_options capture;
    bool populated = false;
    char error[512] = "", path[64];
    size_t i, mode, j;
    CHECK(a && b && noise);
    if (!a || !b || !noise) goto done;
    xxsnap_capture_options_init(&capture);
    capture.providers = XXSNAP_PROVIDER_FILES;
    CHECK_MSG(xxsnap_capture_with(&capture, a, NULL, capture_names, &populated, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    populated = true;
    CHECK_MSG(xxsnap_capture_with(&capture, b, NULL, capture_names, &populated, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    for (i = 0; i < 2; ++i) {
        xxsql_db *db = NULL;
        CHECK(xxsql_open(i ? b : a, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
        if (db) {
            CHECK(xxsql_exec(db, windows ? "UPDATE meta SET value='Windows' WHERE key='os'" : "UPDATE meta SET value='Linux' WHERE key='os'") == XXSQL_OK);
            CHECK(xxsql_close(db) == XXSQL_OK);
        }
    }
    for (mode = 0; mode < 2; ++mode) for (i = 0; i < sizeof(patterns) / sizeof(patterns[0]); ++i) {
        xxsnap_compare_options options;
        xxsnap_diff *diff = NULL;
        FILE *file;
        xxsnap_compare_options_init(&options);
        options.no_default_noise = true;
        if (mode && patterns[i]) {
            file = fopen(noise, "wb");
            CHECK(file != NULL);
            if (!file) continue;
            CHECK(fputs(patterns[i], file) >= 0);
            CHECK(fclose(file) == 0);
            options.noise_file = noise;
        } else {
            options.excludes = &patterns[i];
            options.exclude_count = patterns[i] ? 1 : 0;
        }
        CHECK_MSG(xxsnap_compare(a, b, &options, NULL, NULL, &diff, error, sizeof(error)) == XXSNAP_OK, "%s", error);
        if (!diff) continue;
        for (j = 0; j < 3; ++j) {
            xxsnap_change change;
            bool expected = i == 1 ? j == 2 : i == 3 ? j != 2 : true;
            bool found;
            snprintf(path, sizeof(path), "%s%c%s", E_ACUTE, windows ? '\\' : '/', j == 0 ? EURO ".txt" : j == 1 ? FACE ".txt" : "ab.txt");
            found = test_find_change(diff, XXSNAP_PROVIDER_FILES, path, &change);
            CHECK_MSG(found == expected, "mode=%zu pattern=%s path=%s", mode, patterns[i] ? patterns[i] : "none", path);
            if (found) test_change_free(&change);
        }
        xxsnap_diff_close(diff);
    }
done:
    if (a) xxsnap_platform_remove(a);
    if (b) xxsnap_platform_remove(b);
    if (noise) xxsnap_platform_remove(noise);
    free(a);
    free(b);
    free(noise);
}

#if defined(__linux__) || defined(__APPLE__)
static void check_capture(void)
{
    char temporary[] = "/tmp/xxsnap-utf8-globs-XXXXXX";
    char root[1024], path[1024], output[1024], pattern[1024];
    static const char *names[] = {EURO ".txt", FACE ".txt", "ab.txt"};
    size_t i;
    xxsnap_capture_options options;
    xxsnap_snapshot *snapshot = NULL;
    char error[512] = "";
    bool created = mkdtemp(temporary) != NULL;
    CHECK(created);
    if (!created) return;
    snprintf(root, sizeof(root), "%s/tree", temporary);
    snprintf(output, sizeof(output), "%s/capture.xxsnap", temporary);
    if (mkdir(root, 0700)) { CHECK(false); goto done; }
    for (i = 0; i < 3; ++i) {
        FILE *file;
        snprintf(path, sizeof(path), "%s/tree/%s", temporary, names[i]);
        file = fopen(path, "wbx");
        CHECK(file != NULL);
        if (file) CHECK(fclose(file) == 0);
    }
    for (i = 1; i <= 2; ++i) {
        xxsnap_node_list roots = {0}, children = {0};
        const char *exclude = pattern, *root_ptr = root;
        snprintf(pattern, sizeof(pattern), "files:%s/tree/%s.txt", temporary, i == 1 ? "?" : "??");
        xxsnap_capture_options_init(&options);
        options.providers = XXSNAP_PROVIDER_FILES;
        options.file_roots = &root_ptr;
        options.file_root_count = 1;
        options.excludes = &exclude;
        options.exclude_count = 1;
        CHECK_MSG(xxsnap_capture(&options, output, NULL, error, sizeof(error)) == XXSNAP_OK, "%s", error);
        CHECK_MSG(xxsnap_open(output, &snapshot, error, sizeof(error)) == XXSNAP_OK, "%s", error);
        if (!snapshot) continue;
        CHECK(xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, 0, 0, 0, &roots) == XXSNAP_OK);
        CHECK(roots.count == 1);
        if (roots.count == 1) {
            CHECK(xxsnap_children(snapshot, XXSNAP_PROVIDER_FILES, roots.items[0].id, 0, 0, &children) == XXSNAP_OK);
            CHECK(children.count == (i == 1 ? 1 : 2));
            if (i == 1 && children.count == 1) CHECK(!strcmp(children.items[0].name, "ab.txt"));
            if (i == 2 && children.count == 2) {
                CHECK(strcmp(children.items[0].name, "ab.txt"));
                CHECK(strcmp(children.items[1].name, "ab.txt"));
            }
        }
        xxsnap_node_list_free(&children);
        xxsnap_node_list_free(&roots);
        xxsnap_close(snapshot);
        snapshot = NULL;
    }
done:
    unlink(output);
    for (i = 0; i < 3; ++i) {
        snprintf(path, sizeof(path), "%s/tree/%s", temporary, names[i]);
        unlink(path);
    }
    rmdir(root);
    CHECK(rmdir(temporary) == 0);
}
#endif

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--live")) {
#if defined(__linux__) || defined(__APPLE__)
        check_capture();
        return test_result("xxsnapshot_glob_utf8_live");
#else
        SKIP_TEST("POSIX capture fixture is unavailable on this platform");
#endif
    }
    if (argc != 1) {
        fprintf(stderr, "usage: %s [--live]\n", argv[0]);
        return 2;
    }
    check_matchers();
    check_prefilter();
    check_display_escapes();
    check_comparison(false);
    check_comparison(true);
    return test_result("xxsnapshot_glob_utf8");
}
