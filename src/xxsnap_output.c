/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Text, JSON and CSV reports from a diff database. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

#define PAGE 2000

typedef struct out_ctx {
    xxsnap_write_fn write;
    void *user;
    bool failed;   /* the writer refused data */
    bool oom;      /* a buffer could not grow */
    bool db_error; /* reading the diff failed */
    xxsnap_sb buf;
} out_ctx;

static void flush(out_ctx *o)
{
    /* Latch an allocation failure before clearing resets it. */
    if (o->buf.failed) o->oom = true;
    if (o->buf.size && !o->failed && !o->oom && !o->write(o->user, o->buf.data, o->buf.size)) o->failed = true;
    xxsnap_sb_clear(&o->buf);
}

static void put(out_ctx *o, const char *text)
{
    xxsnap_sb_puts(&o->buf, text);
    if (o->buf.size > 65536) flush(o);
}

static void putf(out_ctx *o, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    xxsnap_sb_vprintf(&o->buf, format, args);
    va_end(args);
    if (o->buf.size > 65536) flush(o);
}

/* Reads the changed fields of a row; a failure is remembered for the result. */
static bool fields_ok(out_ctx *o, const xxsnap_diff *d, int64_t id, xxsnap_field_change_list *fl)
{
    if (xxsnap_diff_fields(d, id, fl) == XXSNAP_OK) return true;
    o->db_error = true;
    return false;
}

static void json_str(out_ctx *o, const char *text)
{
    if (!text) {
        put(o, "null");
        return;
    }
    xxsnap_sb_putc(&o->buf, '"');
    xxsnap_json_escape(&o->buf, text, strlen(text));
    xxsnap_sb_putc(&o->buf, '"');
    if (o->buf.size > 65536) flush(o);
}

static void csv_field(out_ctx *o, const char *text, bool last)
{
    const char *p;
    bool quote = false;
    if (!text) text = "";
    for (p = text; *p; ++p)
        if (*p == ',' || *p == '"' || *p == '\n' || *p == '\r') {
            quote = true;
            break;
        }
    if (quote) {
        xxsnap_sb_putc(&o->buf, '"');
        for (p = text; *p; ++p) {
            if (*p == '"') xxsnap_sb_putc(&o->buf, '"');
            xxsnap_sb_putc(&o->buf, *p);
        }
        xxsnap_sb_putc(&o->buf, '"');
    } else xxsnap_sb_puts(&o->buf, text);
    xxsnap_sb_puts(&o->buf, last ? "\r\n" : ",");
    if (o->buf.size > 65536) flush(o);
}

void xxsnap_report_options_init(xxsnap_report_options *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->format = XXSNAP_FORMAT_TEXT;
}

static const char *meta(const xxsnap_diff *d, const char *key)
{
    const char *v = xxsnap_diff_meta(d, key);
    return v ? v : "";
}

static void text_side(out_ctx *o, const xxsnap_diff *d, const char *side)
{
    char k[64];
    const char *keys[] = {"path", "host", "created_text", "os", "os_version", "os_build", "elevated", "user"};
    xxsnap_sb v[8];
    size_t i;
    /* Header values come from the file: escape control characters. */
    for (i = 0; i < 8; ++i) {
        const char *t;
        snprintf(k, sizeof(k), "%s.%s", side, keys[i]);
        t = meta(d, k);
        xxsnap_sb_init(&v[i]);
        xxsnap_escape_name(&v[i], t, strlen(t));
    }
    putf(o, "%s: %s\n   host %s, taken %s, %s %s (%s), %s, user %s\n", side[0] == 'a' ? "A" : "B", xxsnap_sb_cstr(&v[0]), xxsnap_sb_cstr(&v[1]), xxsnap_sb_cstr(&v[2]),
         xxsnap_sb_cstr(&v[3]), xxsnap_sb_cstr(&v[4]), xxsnap_sb_cstr(&v[5]), !strcmp(xxsnap_sb_cstr(&v[6]), "1") ? "elevated" : "not elevated", xxsnap_sb_cstr(&v[7]));
    for (i = 0; i < 8; ++i) xxsnap_sb_free(&v[i]);
}

static void text_lines(out_ctx *o, const char *heading, const char *text, const char *prefix)
{
    const char *line = text;
    if (!text || !*text) return;
    put(o, heading);
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        if (n) {
            put(o, prefix);
            xxsnap_escape_name(&o->buf, line, n);
            put(o, "\n");
        }
        if (!end) break;
        line = end + 1;
    }
}

static size_t count_lines(const char *text)
{
    size_t n = 0;
    const char *p;
    if (!text || !*text) return 0;
    for (p = text; *p; ++p)
        if (*p == '\n') ++n;
    return n + 1;
}

static void text_summary_line(out_ctx *o, const xxsnap_summary *s, int pi)
{
    static const char *const words[6] = {NULL, "added", "removed", "modified", "kind changed", "access changed"};
    int k;
    bool any = false;
    for (k = 1; k < 6; ++k) {
        if (!s->top[pi][k]) continue;
        putf(o, "  %s %llu", words[k], (unsigned long long)s->top[pi][k]);
        if (s->total[pi][k] > s->top[pi][k]) putf(o, " (+%llu inside)", (unsigned long long)(s->total[pi][k] - s->top[pi][k]));
        any = true;
    }
    if (!any) put(o, "  no differences");
    put(o, "\n");
}

static xxsnap_status for_each_change(const xxsnap_diff *d, const xxsnap_report_options *opt, uint32_t provider, out_ctx *o,
                                     void (*fn)(out_ctx *, const xxsnap_diff *, const xxsnap_report_options *, const xxsnap_change *, bool *), bool *first)
{
    xxsnap_diff_filter f = opt->filter;
    size_t offset = 0;
    f.providers = provider;
    f.flat = true;
    f.include_inherited = f.include_inherited || opt->expand;
    for (;;) {
        xxsnap_change_list list;
        size_t i, got;
        xxsnap_status st = xxsnap_diff_children(d, 0, &f, offset, PAGE, &list);
        if (st != XXSNAP_OK) return st;
        for (i = 0; i < list.count && !o->failed; ++i) fn(o, d, opt, &list.items[i], first);
        got = list.count;
        offset += got;
        xxsnap_change_list_free(&list);
        if (o->failed) return XXSNAP_IO_ERROR;
        if (got < PAGE) break;
    }
    return XXSNAP_OK;
}

static void text_change(out_ctx *o, const xxsnap_diff *d, const xxsnap_report_options *opt, const xxsnap_change *c, bool *first)
{
    (void)first;
    putf(o, "%c %c  %s", xxsnap_change_symbol(c->change), xxsnap_kind_letter(c->kind), c->path);
    if (c->summary && *c->summary) putf(o, "    %s", c->summary);
    if (!opt->expand && c->subtree > 0 && (c->change == XXSNAP_CHANGE_ADDED || c->change == XXSNAP_CHANGE_REMOVED)) putf(o, "    (+%lld inside)", (long long)c->subtree);
    put(o, "\n");
    if (opt->fields && (c->change == XXSNAP_CHANGE_MODIFIED || c->change == XXSNAP_CHANGE_KIND_CHANGED || c->change == XXSNAP_CHANGE_ACCESS_CHANGED)) {
        xxsnap_field_change_list fl;
        size_t i;
        if (fields_ok(o, d, c->id, &fl)) {
            for (i = 0; i < fl.count; ++i)
                putf(o, "        %s: %s -> %s\n", fl.items[i].field, fl.items[i].before ? fl.items[i].before : "?", fl.items[i].after ? fl.items[i].after : "?");
            xxsnap_field_change_list_free(&fl);
        }
    }
}

static void json_change(out_ctx *o, const xxsnap_diff *d, const xxsnap_report_options *opt, const xxsnap_change *c, bool *first)
{
    xxsnap_field_change_list fl;
    size_t i;
    (void)opt;
    put(o, *first ? "\n    {" : ",\n    {");
    *first = false;
    put(o, "\"provider\": ");
    json_str(o, xxsnap_provider_name(c->provider));
    put(o, ", \"change\": ");
    json_str(o, xxsnap_change_name(c->change));
    put(o, ", \"kind\": ");
    json_str(o, xxsnap_kind_name(c->kind));
    if (c->old_kind != c->kind) {
        put(o, ", \"old_kind\": ");
        json_str(o, xxsnap_kind_name(c->old_kind));
    }
    put(o, ", \"path\": ");
    json_str(o, c->path);
    putf(o, ", \"inherited\": %s, \"subtree\": %lld", c->inherited ? "true" : "false", (long long)c->subtree);
    put(o, ", \"summary\": ");
    json_str(o, c->summary);
    if (fields_ok(o, d, c->id, &fl)) {
        put(o, ", \"fields\": [");
        for (i = 0; i < fl.count; ++i) {
            put(o, i ? ", {\"field\": " : "{\"field\": ");
            json_str(o, fl.items[i].field);
            put(o, ", \"before\": ");
            json_str(o, fl.items[i].before);
            put(o, ", \"after\": ");
            json_str(o, fl.items[i].after);
            put(o, "}");
        }
        put(o, "]");
        xxsnap_field_change_list_free(&fl);
    }
    put(o, "}");
}

static void csv_change(out_ctx *o, const xxsnap_diff *d, const xxsnap_report_options *opt, const xxsnap_change *c, bool *first)
{
    xxsnap_field_change_list fl;
    size_t i;
    (void)opt;
    (void)first;
    if ((c->change == XXSNAP_CHANGE_MODIFIED || c->change == XXSNAP_CHANGE_KIND_CHANGED || c->change == XXSNAP_CHANGE_ACCESS_CHANGED) && fields_ok(o, d, c->id, &fl) &&
        fl.count) {
        for (i = 0; i < fl.count; ++i) {
            csv_field(o, xxsnap_provider_name(c->provider), false);
            csv_field(o, xxsnap_change_name(c->change), false);
            csv_field(o, xxsnap_kind_name(c->kind), false);
            csv_field(o, c->path, false);
            csv_field(o, fl.items[i].field, false);
            csv_field(o, fl.items[i].before, false);
            csv_field(o, fl.items[i].after, false);
            csv_field(o, c->summary, true);
        }
        xxsnap_field_change_list_free(&fl);
        return;
    }
    csv_field(o, xxsnap_provider_name(c->provider), false);
    csv_field(o, xxsnap_change_name(c->change), false);
    csv_field(o, xxsnap_kind_name(c->kind), false);
    csv_field(o, c->path, false);
    csv_field(o, "", false);
    csv_field(o, "", false);
    csv_field(o, "", false);
    csv_field(o, c->summary, true);
}

static void json_side(out_ctx *o, const xxsnap_diff *d, const char *side)
{
    const char *keys[] = {"path", "host", "created_text", "os", "os_version", "os_build", "arch", "elevated", "user"};
    char k[64];
    size_t i;
    putf(o, "  \"%s\": {", side);
    for (i = 0; i < XXSNAP_COUNTOF(keys); ++i) {
        snprintf(k, sizeof(k), "%s.%s", side, keys[i]);
        putf(o, "%s\"%s\": ", i ? ", " : "", keys[i]);
        json_str(o, meta(d, k));
    }
    put(o, "},\n");
}

static void json_list(out_ctx *o, const char *name, const char *text, bool trailing_comma)
{
    const char *line = text;
    bool first = true;
    putf(o, "  \"%s\": [", name);
    while (line && *line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        if (n) {
            char *one = xxsnap_strndup(line, n);
            put(o, first ? "" : ", ");
            json_str(o, one);
            free(one);
            first = false;
        }
        if (!end) break;
        line = end + 1;
    }
    put(o, trailing_comma ? "],\n" : "]\n");
}

xxsnap_status xxsnap_report(const xxsnap_diff *d, const xxsnap_report_options *options, xxsnap_write_fn write, void *user)
{
    xxsnap_report_options defaults;
    xxsnap_summary s;
    out_ctx o;
    xxsnap_status st;
    uint32_t mask, providers;
    size_t p;
    bool first = true;
    if (!d || !write) return XXSNAP_INVALID_ARGUMENT;
    if (!options) {
        xxsnap_report_options_init(&defaults);
        options = &defaults;
    }
    if ((st = xxsnap_diff_summary(d, &s)) != XXSNAP_OK) return st;
    memset(&o, 0, sizeof(o));
    o.write = write;
    o.user = user;
    xxsnap_sb_init(&o.buf);
    providers = xxsnap_diff_providers(d);
    mask = options->filter.providers ? options->filter.providers & providers : providers;

    if (options->format == XXSNAP_FORMAT_TEXT) {
        put(&o, "xxsnapshot difference report\n");
        text_side(&o, d, "a");
        text_side(&o, d, "b");
        text_lines(&o, "Warnings:\n", meta(d, "warnings"), "   - ");
        if (count_lines(meta(d, "noise"))) putf(&o, "Noise filter: %zu patterns applied (use --no-noise to see everything)\n", count_lines(meta(d, "noise")));
        for (p = 0; p < XXSNAP_PROVIDER_COUNT && !o.failed; ++p) {
            uint32_t bit = xxsnap_provider_at(p);
            if (!(mask & bit)) continue;
            putf(&o, "\n[%s]", xxsnap_provider_name(bit));
            text_summary_line(&o, &s, (int)p);
            st = for_each_change(d, options, bit, &o, text_change, &first);
            if (st != XXSNAP_OK) break;
        }
    } else if (options->format == XXSNAP_FORMAT_JSON) {
        put(&o, "{\n  \"format\": \"xxsnapshot-report\",\n  \"version\": 1,\n");
        json_side(&o, d, "a");
        json_side(&o, d, "b");
        json_list(&o, "warnings", meta(d, "warnings"), true);
        json_list(&o, "noise", meta(d, "noise"), true);
        put(&o, "  \"summary\": {");
        for (p = 0; p < XXSNAP_PROVIDER_COUNT; ++p) {
            uint32_t bit = xxsnap_provider_at(p);
            int k;
            if (!(mask & bit)) continue;
            putf(&o, "%s\n    \"%s\": {", first ? "" : ",", xxsnap_provider_name(bit));
            first = false;
            for (k = 1; k < 6; ++k)
                putf(&o, "%s\"%s\": {\"top\": %llu, \"total\": %llu}", k > 1 ? ", " : "", xxsnap_change_name(k), (unsigned long long)s.top[p][k],
                     (unsigned long long)s.total[p][k]);
            put(&o, "}");
        }
        put(&o, "\n  },\n  \"changes\": [");
        first = true;
        for (p = 0; p < XXSNAP_PROVIDER_COUNT && !o.failed; ++p) {
            uint32_t bit = xxsnap_provider_at(p);
            if (!(mask & bit)) continue;
            st = for_each_change(d, options, bit, &o, json_change, &first);
            if (st != XXSNAP_OK) break;
        }
        put(&o, "\n  ]\n}\n");
    } else {
        put(&o, "provider,change,kind,path,field,before,after,summary\r\n");
        for (p = 0; p < XXSNAP_PROVIDER_COUNT && !o.failed; ++p) {
            uint32_t bit = xxsnap_provider_at(p);
            if (!(mask & bit)) continue;
            st = for_each_change(d, options, bit, &o, csv_change, &first);
            if (st != XXSNAP_OK) break;
        }
    }
    flush(&o);
    xxsnap_sb_free(&o.buf);
    if (st == XXSNAP_OK && o.oom) st = XXSNAP_OUT_OF_MEMORY;
    if (st == XXSNAP_OK && o.db_error) st = XXSNAP_DATABASE_ERROR;
    if (st == XXSNAP_OK && o.failed) st = XXSNAP_IO_ERROR;
    return st;
}

static bool write_file(void *user, const char *data, size_t size)
{
    return fwrite(data, 1, size, (FILE *)user) == size;
}

xxsnap_status xxsnap_report_file(const xxsnap_diff *d, const xxsnap_report_options *options, const char *path)
{
    FILE *f;
    xxsnap_status st;
    bool to_stdout = !path || !strcmp(path, "-");
    f = to_stdout ? stdout : xxsnap_platform_fopen(path, "wb");
    if (!f) return XXSNAP_IO_ERROR;
    st = xxsnap_report(d, options, write_file, f);
    if (to_stdout) {
        if (fflush(f) != 0 && st == XXSNAP_OK) st = XXSNAP_IO_ERROR;
    } else if (fclose(f) != 0 && st == XXSNAP_OK) st = XXSNAP_IO_ERROR;
    return st;
}
