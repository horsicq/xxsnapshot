/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Tiny test helpers shared by the unit and live tests. */
#ifndef XXSNAP_TEST_COMMON_H
#define XXSNAP_TEST_COMMON_H

#include "xxsnap_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures, g_checks;

#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; \
    fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { ++g_checks; if (!(cond)) { ++g_failures; \
    fprintf(stderr, "%s:%d: CHECK failed: %s: ", __FILE__, __LINE__, #cond); fprintf(stderr, __VA_ARGS__); \
    fputc('\n', stderr); } } while (0)
#define SKIP_TEST(...) do { fprintf(stderr, "SKIP: "); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); exit(77); } while (0)

static inline int test_result(const char *name)
{
    if (g_failures) fprintf(stderr, "%s: %d of %d checks FAILED\n", name, g_failures, g_checks);
    else printf("%s: all %d checks passed\n", name, g_checks);
    return g_failures ? 1 : 0;
}

/* Collects a report into memory. */
static inline bool test_sb_write(void *user, const char *data, size_t size)
{
    return xxsnap_sb_append((xxsnap_sb *)user, data, size);
}

static inline char *test_report(const xxsnap_diff *diff, xxsnap_format format, bool expand, bool fields)
{
    xxsnap_report_options o;
    xxsnap_sb sb;
    xxsnap_report_options_init(&o);
    o.format = format;
    o.expand = expand;
    o.fields = fields;
    xxsnap_sb_init(&sb);
    if (xxsnap_report(diff, &o, test_sb_write, &sb) != XXSNAP_OK) { xxsnap_sb_free(&sb); return NULL; }
    return xxsnap_sb_take(&sb);
}

/* Finds a change by path in a flat listing (including inherited rows). */
static inline bool test_find_change(const xxsnap_diff *diff, uint32_t provider, const char *path, xxsnap_change *out)
{
    xxsnap_diff_filter f;
    xxsnap_change_list list;
    size_t i;
    bool found = false;
    memset(&f, 0, sizeof(f));
    f.providers = provider;
    f.flat = true;
    f.include_inherited = true;
    if (xxsnap_diff_children(diff, 0, &f, 0, 0, &list) != XXSNAP_OK) return false;
    for (i = 0; i < list.count; ++i) {
        if (!strcmp(list.items[i].path, path)) {
            *out = list.items[i];
            out->name = xxsnap_strdup(list.items[i].name);
            out->path = xxsnap_strdup(list.items[i].path);
            out->summary = list.items[i].summary ? xxsnap_strdup(list.items[i].summary) : NULL;
            found = true;
            break;
        }
    }
    xxsnap_change_list_free(&list);
    return found;
}

static inline void test_change_free(xxsnap_change *c)
{
    free(c->name);
    free(c->path);
    free(c->summary);
    memset(c, 0, sizeof(*c));
}

/* Prints every change of a diff (for debugging failing tests). */
static inline void test_dump(const xxsnap_diff *diff)
{
    char *text = test_report(diff, XXSNAP_FORMAT_TEXT, true, true);
    if (text) fputs(text, stderr);
    free(text);
}

#endif
