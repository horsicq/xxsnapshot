/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#include "test_common.h"

static unsigned reports;

static const struct {
    const char *path;
    bool inherited;
    int change;
} rows[] = {
    {"/root/added-dir", false, XXSNAP_CHANGE_ADDED},
    {"/root/added-dir/needle-added", true, XXSNAP_CHANGE_ADDED},
    {"/root/added-dir/sibling-added", true, XXSNAP_CHANGE_ADDED},
    {"/root/removed-dir", false, XXSNAP_CHANGE_REMOVED},
    {"/root/removed-dir/needle-removed", true, XXSNAP_CHANGE_REMOVED},
    {"/root/removed-dir/sibling-removed", true, XXSNAP_CHANGE_REMOVED},
    {"/root/needle-direct", false, XXSNAP_CHANGE_ADDED}
};

static int64_t emit(xxsnap_cap *cap, int64_t parent, const char *name, int kind)
{
    return xxsnap_cap_emit(cap, parent, name, strlen(name), name, strlen(name), kind, XXSNAP_STATE_OK, NULL, NULL);
}

static xxsnap_status capture_tree(xxsnap_cap *cap, uint32_t provider, void *user)
{
    bool added = *(bool *)user;
    int64_t root = emit(cap, 0, "/root", XXSNAP_KIND_DIR), dir;
    (void)provider;
    if (!root) return XXSNAP_DATABASE_ERROR;
    dir = emit(cap, root, added ? "added-dir" : "removed-dir", XXSNAP_KIND_DIR);
    if (!dir || !emit(cap, dir, added ? "needle-added" : "needle-removed", XXSNAP_KIND_FILE) ||
        !emit(cap, dir, added ? "sibling-added" : "sibling-removed", XXSNAP_KIND_FILE)) return XXSNAP_DATABASE_ERROR;
    if (added && !emit(cap, root, "needle-direct", XXSNAP_KIND_FILE)) return XXSNAP_DATABASE_ERROR;
    return XXSNAP_OK;
}

static void set_posix_os(const char *path)
{
    xxsql_db *db = NULL;
    /* Exercise the same source paths when the test runs on Windows. */
    CHECK(xxsql_open(path, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
    if (db) {
        CHECK(xxsql_exec(db, "UPDATE meta SET value='Linux' WHERE key='os'") == XXSQL_OK);
        CHECK(xxsql_close(db) == XXSQL_OK);
    }
}

static size_t occurrences(const char *text, const char *needle, bool text_path)
{
    size_t count = 0, length = strlen(needle);
    while ((text = strstr(text, needle)) != NULL) {
        /* Text rows may end the path with a summary or subtree annotation. */
        if (!text_path || text[length] == ' ' || text[length] == '\n') ++count;
        text += length;
    }
    return count;
}

static void check_report(const xxsnap_diff *diff, xxsnap_report_options *options)
{
    xxsnap_report_options saved = *options;
    xxsnap_diff_filter effective = options->filter;
    xxsnap_sb output;
    uint64_t count = UINT64_MAX;
    size_t expected = 0, actual = 0, i;
    char marker[256];
    const char *text;
    effective.flat = true;
    effective.include_inherited = effective.include_inherited || options->expand;
    CHECK(xxsnap_diff_count(diff, 0, &effective, &count) == XXSNAP_OK);
    xxsnap_sb_init(&output);
    CHECK(xxsnap_report(diff, options, test_sb_write, &output) == XXSNAP_OK);
    ++reports;
    text = xxsnap_sb_cstr(&output);
    for (i = 0; i < XXSNAP_COUNTOF(rows); ++i) {
        bool wanted = (!rows[i].inherited || effective.include_inherited) &&
                      (!effective.path_contains || strstr(rows[i].path, effective.path_contains)) &&
                      (!effective.changes || (effective.changes & (1u << rows[i].change))) &&
                      (!effective.providers || (effective.providers & XXSNAP_PROVIDER_FILES));
        size_t found;
        expected += wanted;
        if (options->format == XXSNAP_FORMAT_TEXT) snprintf(marker, sizeof(marker), "  %s", rows[i].path);
        else if (options->format == XXSNAP_FORMAT_JSON) snprintf(marker, sizeof(marker), "\"path\": \"%s\"", rows[i].path);
        else snprintf(marker, sizeof(marker), ",%s,", rows[i].path);
        found = occurrences(text, marker, options->format == XXSNAP_FORMAT_TEXT);
        CHECK_MSG(found == (size_t)wanted, "format=%d expand=%d inherited=%d search=%s path=%s got=%zu expected=%d",
                  options->format, options->expand, options->filter.include_inherited,
                  effective.path_contains ? effective.path_contains : "(null)", rows[i].path, found, wanted);
        actual += found;
    }
    CHECK(count == expected);
    CHECK(actual == expected);
    /* The report must use a local filter, leaving every caller option intact. */
    CHECK(options->format == saved.format && options->expand == saved.expand && options->fields == saved.fields);
    CHECK(options->filter.providers == saved.filter.providers && options->filter.changes == saved.filter.changes &&
          options->filter.flat == saved.filter.flat && options->filter.path_contains == saved.filter.path_contains &&
          options->filter.include_inherited == saved.filter.include_inherited);
    xxsnap_sb_free(&output);
}

static void check_file_report(const xxsnap_diff *diff, xxsnap_format format)
{
    char *path = xxsnap_platform_temp_path("-report-filter.out");
    xxsnap_report_options options;
    xxsnap_sb expected, actual;
    FILE *file;
    char buffer[1024];
    size_t size;
    CHECK(path != NULL);
    if (!path) return;
    xxsnap_report_options_init(&options);
    options.format = format;
    options.filter.path_contains = "needle";
    options.filter.include_inherited = true;
    xxsnap_sb_init(&expected);
    xxsnap_sb_init(&actual);
    CHECK(xxsnap_report(diff, &options, test_sb_write, &expected) == XXSNAP_OK);
    CHECK(xxsnap_report_file(diff, &options, path) == XXSNAP_OK);
    file = xxsnap_platform_fopen(path, "rb");
    CHECK(file != NULL);
    if (file) {
        while ((size = fread(buffer, 1, sizeof(buffer), file)) != 0) CHECK(xxsnap_sb_append(&actual, buffer, size));
        CHECK(!ferror(file));
        CHECK(fclose(file) == 0);
    }
    CHECK(actual.size == expected.size && !memcmp(xxsnap_sb_cstr(&actual), xxsnap_sb_cstr(&expected), expected.size));
    CHECK(strstr(xxsnap_sb_cstr(&actual), "needle-added") != NULL);
    CHECK(strstr(xxsnap_sb_cstr(&actual), "needle-removed") != NULL);
    CHECK(strstr(xxsnap_sb_cstr(&actual), "needle-direct") != NULL);
    CHECK(strstr(xxsnap_sb_cstr(&actual), "sibling-") == NULL);
    xxsnap_sb_free(&actual);
    xxsnap_sb_free(&expected);
    CHECK(xxsnap_platform_remove(path));
    free(path);
}

int main(void)
{
    static const char *const searches[] = {NULL, "", "needle", "added-dir", "no-match"};
    static const uint32_t providers[] = {0, XXSNAP_PROVIDER_FILES, XXSNAP_PROVIDER_SERVICES};
    static const uint32_t changes[] = {0, 1u << XXSNAP_CHANGE_ADDED, 1u << XXSNAP_CHANGE_REMOVED};
    char *a = xxsnap_platform_temp_path("-report-filter-a.xxsnap"), *b = xxsnap_platform_temp_path("-report-filter-b.xxsnap");
    char error[512];
    bool added = false;
    xxsnap_capture_options capture;
    xxsnap_report_options options;
    xxsnap_diff *diff = NULL;
    size_t s, p, c;
    int format, expand, inherited;
    CHECK(a && b);
    if (!a || !b) goto done;
    xxsnap_capture_options_init(&capture);
    capture.providers = XXSNAP_PROVIDER_FILES;
    CHECK_MSG(xxsnap_capture_with(&capture, a, NULL, capture_tree, &added, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    added = true;
    CHECK_MSG(xxsnap_capture_with(&capture, b, NULL, capture_tree, &added, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    set_posix_os(a); set_posix_os(b);
    CHECK_MSG(xxsnap_compare(a, b, NULL, NULL, NULL, &diff, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    if (!diff) goto done;
    for (format = XXSNAP_FORMAT_TEXT; format <= XXSNAP_FORMAT_CSV; ++format)
        for (expand = 0; expand < 2; ++expand)
            for (inherited = 0; inherited < 2; ++inherited)
                for (s = 0; s < XXSNAP_COUNTOF(searches); ++s)
                    for (p = 0; p < XXSNAP_COUNTOF(providers); ++p)
                        for (c = 0; c < XXSNAP_COUNTOF(changes); ++c) {
                            xxsnap_report_options_init(&options);
                            options.format = (xxsnap_format)format;
                            options.expand = expand != 0;
                            options.filter.include_inherited = inherited != 0;
                            options.filter.path_contains = searches[s];
                            options.filter.providers = providers[p];
                            options.filter.changes = changes[c];
                            check_report(diff, &options);
                        }
    for (format = XXSNAP_FORMAT_TEXT; format <= XXSNAP_FORMAT_CSV; ++format) check_file_report(diff, (xxsnap_format)format);
done:
    xxsnap_diff_close(diff);
    if (a) { xxsnap_platform_remove(a); free(a); }
    if (b) { xxsnap_platform_remove(b); free(b); }
    printf("report_filter: %u reports across text, JSON and CSV\n", reports);
    return test_result("xxsnapshot_report_filter");
}
