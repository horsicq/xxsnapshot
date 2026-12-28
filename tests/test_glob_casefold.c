/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#include "test_common.h"

/* The already verified Unicode 17 C/S inventory is the expected mapping;
 * exercise its use by both glob matching and the exclusion prefilter. */
typedef struct xxsnap_casefold_pair { uint32_t source, folded; } xxsnap_casefold_pair;
#include "xxsnap_casefold.inc"

#define KELVIN "\xE2\x84\xAA"
#define LONG_S "\xC5\xBF"
#define SHARP_S "\xC3\x9F"
#define CAPITAL_SHARP_S "\xE1\xBA\x9E"
#define E_ACUTE "\xC3\xA9"
#define EURO "\xE2\x82\xAC"

static void expect(bool actual, bool expected, const char *pattern, const char *text, bool ci, const char *kind)
{
    ++g_checks;
    if (actual != expected) {
        ++g_failures;
        if (g_failures <= 20) fprintf(stderr, "%s ci=%d pattern=%s text=%s: %d != %d\n", kind, ci, pattern, text, actual, expected);
    }
}

static void check(const char *pattern, const char *text, bool ci, char separator, bool expected)
{
    xxsnap_patterns p = {0};
    xxsnap_sb line;
    xxsnap_sb_init(&line);
    expect(xxsnap_glob_match_path(pattern, text, ci, separator), expected, pattern, text, ci, "direct");
    if (separator == '\\') expect(xxsnap_glob_match(pattern, text, ci), expected, pattern, text, ci, "public");
    CHECK(xxsnap_sb_printf(&line, "files:%s", pattern));
    CHECK(xxsnap_patterns_add(&p, line.data));
    expect(xxsnap_patterns_match(&p, XXSNAP_PROVIDER_FILES, text, ci, separator), expected, pattern, text, ci, "prefilter");
    CHECK(!xxsnap_patterns_match(&p, XXSNAP_PROVIDER_REGISTRY, text, ci, separator));
    xxsnap_patterns_free(&p);
    xxsnap_sb_free(&line);
}

static void encode(uint32_t cp, char out[5])
{
    size_t n;
    if (cp < 0x80) { out[0] = (char)cp; n = 1; }
    else if (cp < 0x800) { out[0] = (char)(0xC0 | cp >> 6); out[1] = (char)(0x80 | (cp & 63)); n = 2; }
    else if (cp < 0x10000) { out[0] = (char)(0xE0 | cp >> 12); out[1] = (char)(0x80 | ((cp >> 6) & 63)); out[2] = (char)(0x80 | (cp & 63)); n = 3; }
    else { out[0] = (char)(0xF0 | cp >> 18); out[1] = (char)(0x80 | ((cp >> 12) & 63)); out[2] = (char)(0x80 | ((cp >> 6) & 63)); out[3] = (char)(0x80 | (cp & 63)); n = 4; }
    out[n] = 0;
}

static void check_inventory(void)
{
    static const char *const patterns[] = {"%s.txt", "pre%s?", "?%s*", "??%s?.txt", "*%s?.txt", "**/%s?", "%s/*?", "%s/**/?"};
    static const char *const texts[] = {"%s.txt", "pre%sx", E_ACUTE "%stail", E_ACUTE EURO "%sx.txt", "prefix%sz.txt", "dir/sub/%sx", "%s/" EURO, "%s/dir/" EURO};
    size_t i, j;
    unsigned reverse, ci;
    for (i = 0; i < XXSNAP_COUNTOF(xxsnap_casefold_pairs); ++i) {
        char a[5], b[5];
        encode(xxsnap_casefold_pairs[i].source, a); encode(xxsnap_casefold_pairs[i].folded, b);
        for (reverse = 0; reverse < 2; ++reverse) {
            const char *p = reverse ? b : a, *t = reverse ? a : b;
            for (j = 0; j < XXSNAP_COUNTOF(patterns); ++j) {
                char pattern[128], text[128];
                snprintf(pattern, sizeof(pattern), patterns[j], p); snprintf(text, sizeof(text), texts[j], t);
                for (ci = 0; ci < 2; ++ci) {
                    check(pattern, text, ci != 0, '/', ci != 0);
                    check(pattern, text, ci != 0, '\\', ci != 0);
                }
            }
            check(p, p, false, '/', true);
            check(p, p, true, '\\', true);
        }
    }
    printf("Unicode C/S pairs exercised: %zu\n", XXSNAP_COUNTOF(xxsnap_casefold_pairs));
}

static void check_controls(void)
{
    static const struct { const char *pattern, *text; bool sensitive, insensitive; } cases[] = {
        {"e.txt", "E.txt", false, true}, {E_ACUTE ".txt", "\xC3\x89.txt", false, true},
        {"\xD0\xB4\xD0\xBE\xD0\xBA*", "\xD0\x94\xD0\x9E\xD0\x9A.txt", false, true},
        {KELVIN, "K", false, true}, {LONG_S, "S", false, true}, {CAPITAL_SHARP_S, SHARP_S, false, true},
        {SHARP_S, "ss", false, false}, {"\xEF\xAC\x80", "ff", false, false},
        {"\xC4\xB0", "i", false, false}, {"\xC4\xB1", "I", false, false},
        {"\xCE\xA3", "\xCF\x82", false, true}, {E_ACUTE, "e\xCC\x81", false, false},
        {"E\xCC\x81", "e\xCC\x81", false, true}, {"?.txt", "e\xCC\x81.txt", false, false},
        {"??.txt", "e\xCC\x81.txt", true, true}, {"?.txt", E_ACUTE ".txt", true, true},
        {E_ACUTE "*", "\xC3\x89/sub", false, false}, {E_ACUTE "**", "\xC3\x89/sub", false, true},
        {"?" KELVIN, EURO "k", false, true}, {"????????" LONG_S "*", EURO EURO EURO EURO EURO EURO EURO EURO "stail", false, true},
        {"?????????" CAPITAL_SHARP_S "?", EURO EURO EURO EURO EURO EURO EURO EURO EURO SHARP_S EURO, false, true},
        {"*\xA9", E_ACUTE, false, false}, {"**\x82\xAC", EURO, false, false},
        {"\xC3?", E_ACUTE, false, false}, {"\xC3?", "\xC3x", true, true},
        {"\xFF" "A", "\xFF" "a", false, true}, {"\xED\xA0\x80" "A", "\xED\xA0\x80" "a", false, true},
        {"\xFF", "\xEF\xBF\xBD", false, false}, {"\xE2\x82", EURO, false, false},
        {"\\xFF", "\xFF", false, false}, {"\xC0\xAF", "\xC0\xAF", true, true}
    };
    size_t i;
    unsigned ci;
    for (i = 0; i < XXSNAP_COUNTOF(cases); ++i) for (ci = 0; ci < 2; ++ci) {
        bool expected = ci ? cases[i].insensitive : cases[i].sensitive;
        check(cases[i].pattern, cases[i].text, ci != 0, '/', expected);
        check(cases[i].pattern, cases[i].text, ci != 0, '\\', expected);
    }
    check(E_ACUTE "\\?", "\xC3\x89/" EURO, true, '\\', true);
    check(E_ACUTE "\\?", "\xC3\x89/" EURO, true, '/', false);
    check("*?", E_ACUTE "\\" EURO, true, '/', true);
    check("*?", E_ACUTE "\\" EURO, true, '\\', false);
    {
        char pattern[4097], text[1370];
        for (i = 0; i < 1365; ++i) { memcpy(pattern + i * 3, KELVIN, 3); text[i] = 'k'; }
        pattern[4095] = '*'; pattern[4096] = 0;
        memcpy(text + 1365, "tail", 5);
        check(pattern, text, true, '/', true);
        check(pattern, text, false, '/', false);
    }
}

static xxsnap_status capture_names(xxsnap_cap *cap, uint32_t provider, void *user)
{
    static const char *const names[] = {LONG_S "\xC3\x84" "x.txt", CAPITAL_SHARP_S ".txt"};
    const char root[] = KELVIN "Root";
    int64_t id = xxsnap_cap_emit(cap, 0, root, sizeof(root)-1, root, sizeof(root)-1, XXSNAP_KIND_DIR, 0, NULL, NULL);
    size_t i;
    (void)provider;
    if (!id) return XXSNAP_DATABASE_ERROR;
    if (*(bool *)user) for (i = 0; i < XXSNAP_COUNTOF(names); ++i)
        if (!xxsnap_cap_emit(cap, id, names[i], strlen(names[i]), names[i], strlen(names[i]), XXSNAP_KIND_FILE, 0, NULL, NULL)) return XXSNAP_DATABASE_ERROR;
    return XXSNAP_OK;
}

static void check_comparison(void)
{
    static const char *const excludes[] = {"files:kroot/s\xC3\xA4?.TXT", "files:?root/" SHARP_S ".txt"};
    char *a = xxsnap_platform_temp_path("-glob-case-a.xxsnap"), *b = xxsnap_platform_temp_path("-glob-case-b.xxsnap");
    char *noise = xxsnap_platform_temp_path("-glob-case-noise.txt"), error[512] = "";
    xxsnap_capture_options capture;
    bool populated = false;
    unsigned windows, mode, i;
    CHECK(a && b && noise);
    if (!a || !b || !noise) goto done;
    xxsnap_capture_options_init(&capture); capture.providers = XXSNAP_PROVIDER_FILES;
    CHECK_MSG(xxsnap_capture_with(&capture, a, NULL, capture_names, &populated, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    populated = true;
    CHECK_MSG(xxsnap_capture_with(&capture, b, NULL, capture_names, &populated, error, sizeof(error)) == XXSNAP_OK, "%s", error);
    for (windows = 0; windows < 2; ++windows) {
        for (i = 0; i < 2; ++i) {
            xxsql_db *db = NULL;
            CHECK(xxsql_open(i ? b : a, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
            if (db) {
                CHECK(xxsql_exec(db, windows ? "UPDATE meta SET value='Windows' WHERE key='os'" : "UPDATE meta SET value='Linux' WHERE key='os'") == XXSQL_OK);
                CHECK(xxsql_close(db) == XXSQL_OK);
            }
        }
        for (mode = 0; mode < 2; ++mode) {
            xxsnap_compare_options options;
            xxsnap_diff *diff = NULL;
            xxsnap_diff_filter filter = {0};
            uint64_t count = UINT64_MAX;
            xxsnap_compare_options_init(&options); options.no_default_noise = true;
            if (mode) {
                FILE *file = xxsnap_platform_fopen(noise, "wb");
                CHECK(file != NULL);
                if (!file) continue;
                for (i = 0; i < XXSNAP_COUNTOF(excludes); ++i) CHECK(fprintf(file, "%s\n", excludes[i]) > 0);
                CHECK(fclose(file) == 0);
                options.noise_file = noise;
            } else { options.excludes = excludes; options.exclude_count = XXSNAP_COUNTOF(excludes); }
            CHECK_MSG(xxsnap_compare(a, b, &options, NULL, NULL, &diff, error, sizeof(error)) == XXSNAP_OK, "%s", error);
            filter.flat = true; filter.include_inherited = true;
            if (diff) CHECK(xxsnap_diff_count(diff, 0, &filter, &count) == XXSNAP_OK && count == (windows ? 0u : 2u));
            xxsnap_diff_close(diff);
        }
    }
done:
    if (a) { xxsnap_platform_remove(a); free(a); }
    if (b) { xxsnap_platform_remove(b); free(b); }
    if (noise) { xxsnap_platform_remove(noise); free(noise); }
}

int main(void)
{
    check_inventory();
    check_controls();
    check_comparison();
    return test_result("xxsnapshot_glob_casefold");
}
