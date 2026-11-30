/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* plist reader self-test, shared by live_services.c and live_services_posix.c.
 * Include after test_common.h, providers/plist.h and <time.h>. */
/* ============================================================ plist */

static const char g_xml_sample[] =
    "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
    "<plist version=\"1.0\">\n"
    "<dict>\n"
    "\t<key>Label</key>\n"
    "\t<string>com.example.test</string>\n"
    "\t<key>ProgramArguments</key>\n"
    "\t<array>\n"
    "\t\t<string>/usr/bin/true</string>\n"
    "\t\t<string>-x &amp; &lt;y&gt; &#65;&#x42; &#233;</string>\n"
    "\t</array>\n"
    "\t<key>RunAtLoad</key>\n"
    "\t<true/>\n"
    "\t<key>KeepAlive</key>\n"
    "\t<dict><key>SuccessfulExit</key><false/></dict>\n"
    "\t<key>Nice</key>\n"
    "\t<integer>-5</integer>\n"
    "\t<key>Hex</key>\n"
    "\t<integer> 0x1F </integer>\n"
    "\t<!-- a comment with <tags> inside -->\n"
    "\t<key>Data</key>\n"
    "\t<data>AAEC</data>\n"
    "\t<key>Date</key>\n"
    "\t<date>2026-11-21T10:00:00Z</date>\n"
    "\t<key>Real</key>\n"
    "\t<real>1.5</real>\n"
    "\t<key>Empty</key>\n"
    "\t<string/>\n"
    "\t<key>CD</key>\n"
    "\t<string><![CDATA[a<b]]>&amp;c</string>\n"
    "\t<key>EmptyDict</key>\n"
    "\t<dict/>\n"
    "\t<key>EmptyArray</key>\n"
    "\t<array></array>\n"
    "\t<key>Disabled</key>\n"
    "\t<false></false>\n"
    "</dict>\n"
    "</plist>\n";

/* 366 bytes, written by Python 3 plistlib (FMT_BINARY, sort_keys) from
 * {"Label": "com.example.binary", "ProgramArguments": ["/bin/sh", "-c",
 * "echo caf\u00e9 \U0001F600"], "RunAtLoad": True, "KeepAlive": False,
 * "Nice": -5, "Big": 1 << 40, "Small": 200, "Data": b"\0\1\2", "Date": a
 * datetime, "Real": 1.5, "Uni": "\u03a9\u2248\u00e7",
 * "Nested": {"a": [1, 2, {"b": "c"}]}, "Empty": ""}
 * (lane script probe/gen_bplist.py). */
static const unsigned char g_bplist_sample[] = {
    0x62, 0x70, 0x6C, 0x69, 0x73, 0x74, 0x30, 0x30, 0xDD, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x1C, 0x1D, 0x21,
    0x22, 0x23, 0x24, 0x53, 0x42, 0x69, 0x67, 0x54, 0x44, 0x61, 0x74, 0x61, 0x54, 0x44, 0x61, 0x74,
    0x65, 0x55, 0x45, 0x6D, 0x70, 0x74, 0x79, 0x59, 0x4B, 0x65, 0x65, 0x70, 0x41, 0x6C, 0x69, 0x76,
    0x65, 0x55, 0x4C, 0x61, 0x62, 0x65, 0x6C, 0x56, 0x4E, 0x65, 0x73, 0x74, 0x65, 0x64, 0x54, 0x4E,
    0x69, 0x63, 0x65, 0x5F, 0x10, 0x10, 0x50, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x41, 0x72, 0x67,
    0x75, 0x6D, 0x65, 0x6E, 0x74, 0x73, 0x54, 0x52, 0x65, 0x61, 0x6C, 0x59, 0x52, 0x75, 0x6E, 0x41,
    0x74, 0x4C, 0x6F, 0x61, 0x64, 0x55, 0x53, 0x6D, 0x61, 0x6C, 0x6C, 0x53, 0x55, 0x6E, 0x69, 0x13,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x43, 0x00, 0x01, 0x02, 0x33, 0x41, 0xC8, 0x58,
    0xD1, 0x90, 0x00, 0x00, 0x00, 0x50, 0x08, 0x5F, 0x10, 0x12, 0x63, 0x6F, 0x6D, 0x2E, 0x65, 0x78,
    0x61, 0x6D, 0x70, 0x6C, 0x65, 0x2E, 0x62, 0x69, 0x6E, 0x61, 0x72, 0x79, 0xD1, 0x15, 0x16, 0x51,
    0x61, 0xA3, 0x17, 0x18, 0x19, 0x10, 0x01, 0x10, 0x02, 0xD1, 0x1A, 0x1B, 0x51, 0x62, 0x51, 0x63,
    0x13, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFB, 0xA3, 0x1E, 0x1F, 0x20, 0x57, 0x2F, 0x62,
    0x69, 0x6E, 0x2F, 0x73, 0x68, 0x52, 0x2D, 0x63, 0x6C, 0x00, 0x65, 0x00, 0x63, 0x00, 0x68, 0x00,
    0x6F, 0x00, 0x20, 0x00, 0x63, 0x00, 0x61, 0x00, 0x66, 0x00, 0xE9, 0x00, 0x20, 0xD8, 0x3D, 0xDE,
    0x00, 0x23, 0x3F, 0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x10, 0xC8, 0x63, 0x03, 0xA9,
    0x22, 0x48, 0x00, 0xE7, 0x00, 0x08, 0x00, 0x23, 0x00, 0x27, 0x00, 0x2C, 0x00, 0x31, 0x00, 0x37,
    0x00, 0x41, 0x00, 0x47, 0x00, 0x4E, 0x00, 0x53, 0x00, 0x66, 0x00, 0x6B, 0x00, 0x75, 0x00, 0x7B,
    0x00, 0x7F, 0x00, 0x88, 0x00, 0x8C, 0x00, 0x95, 0x00, 0x96, 0x00, 0x97, 0x00, 0xAC, 0x00, 0xAF,
    0x00, 0xB1, 0x00, 0xB5, 0x00, 0xB7, 0x00, 0xB9, 0x00, 0xBC, 0x00, 0xBE, 0x00, 0xC0, 0x00, 0xC9,
    0x00, 0xCD, 0x00, 0xD5, 0x00, 0xD8, 0x00, 0xF1, 0x00, 0xFA, 0x00, 0xFB, 0x00, 0xFD, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x04,
};

static xxsnap_status plist_try(const void *data, size_t size, size_t *objects)
{
    xxsnap_plist *p = NULL;
    char error[256];
    xxsnap_status st = xxsnap_plist_parse(data, size, &p, error, sizeof(error));
    if (objects) *objects = xxsnap_plist_object_count(p);
    if ((st == XXSNAP_OK) != (p != NULL)) {
        CHECK_MSG(false, "parse returned %s with plist %p", xxsnap_status_string(st), (void *)p);
    }
    xxsnap_plist_free(p);
    return st;
}

static bool str_is(const xxsnap_plist_value *v, const char *expected)
{
    const char *s = xxsnap_plist_string(v);
    return s && v->text_size == strlen(expected) && !memcmp(s, expected, v->text_size);
}

static bool int_is(const xxsnap_plist_value *v, int64_t expected)
{
    return v && v->type == XXSNAP_PLIST_INTEGER && v->integer == expected;
}

static bool bool_is(const xxsnap_plist_value *v, bool expected)
{
    bool b;
    return xxsnap_plist_bool(v, &b) && b == expected;
}

static const xxsnap_plist_value *item_at(const xxsnap_plist_value *v, size_t i)
{
    return v && v->type == XXSNAP_PLIST_ARRAY && i < v->count ? v->items[i] : NULL;
}

static void plist_samples(void)
{
    xxsnap_plist *p = NULL;
    const xxsnap_plist_value *r, *a, *k;
    char error[256];
    xxsnap_status st;

    st = xxsnap_plist_parse(g_xml_sample, sizeof(g_xml_sample) - 1, &p, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "xml sample: %s %s", xxsnap_status_string(st), error);
    if (p) {
        r = xxsnap_plist_root(p);
        CHECK(!xxsnap_plist_is_binary(p));
        CHECK(r && r->type == XXSNAP_PLIST_DICT && r->count == 14);
        CHECK(str_is(xxsnap_plist_dict_get(r, "Label"), "com.example.test"));
        a = xxsnap_plist_dict_get(r, "ProgramArguments");
        CHECK(a && a->type == XXSNAP_PLIST_ARRAY && a->count == 2);
        CHECK(str_is(item_at(a, 0), "/usr/bin/true"));
        CHECK(str_is(item_at(a, 1), "-x & <y> AB \xC3\xA9"));
        CHECK(bool_is(xxsnap_plist_dict_get(r, "RunAtLoad"), true));
        k = xxsnap_plist_dict_get(r, "KeepAlive");
        CHECK(k && k->type == XXSNAP_PLIST_DICT && k->count == 1);
        CHECK(bool_is(xxsnap_plist_dict_get(k, "SuccessfulExit"), false));
        CHECK(int_is(xxsnap_plist_dict_get(r, "Nice"), -5));
        CHECK(int_is(xxsnap_plist_dict_get(r, "Hex"), 31));
        CHECK(xxsnap_plist_dict_get(r, "Data") && xxsnap_plist_dict_get(r, "Data")->type == XXSNAP_PLIST_OTHER);
        CHECK(xxsnap_plist_dict_get(r, "Date") && xxsnap_plist_dict_get(r, "Date")->type == XXSNAP_PLIST_OTHER);
        CHECK(xxsnap_plist_dict_get(r, "Real") && xxsnap_plist_dict_get(r, "Real")->type == XXSNAP_PLIST_OTHER);
        CHECK(str_is(xxsnap_plist_dict_get(r, "Empty"), ""));
        CHECK(str_is(xxsnap_plist_dict_get(r, "CD"), "a<b&c"));
        CHECK(xxsnap_plist_dict_get(r, "EmptyDict") && xxsnap_plist_dict_get(r, "EmptyDict")->count == 0);
        CHECK(xxsnap_plist_dict_get(r, "EmptyArray") && xxsnap_plist_dict_get(r, "EmptyArray")->count == 0);
        CHECK(bool_is(xxsnap_plist_dict_get(r, "Disabled"), false));
        CHECK(xxsnap_plist_dict_get(r, "Missing") == NULL);
        CHECK(xxsnap_plist_dict_get(a, "Label") == NULL);
        xxsnap_plist_free(p);
        p = NULL;
    }

    st = xxsnap_plist_parse(g_bplist_sample, sizeof(g_bplist_sample), &p, error, sizeof(error));
    CHECK_MSG(st == XXSNAP_OK, "binary sample: %s %s", xxsnap_status_string(st), error);
    if (p) {
        const xxsnap_plist_value *n;
        r = xxsnap_plist_root(p);
        CHECK(xxsnap_plist_is_binary(p));
        CHECK(r && r->type == XXSNAP_PLIST_DICT && r->count == 13);
        CHECK(str_is(xxsnap_plist_dict_get(r, "Label"), "com.example.binary"));
        a = xxsnap_plist_dict_get(r, "ProgramArguments");
        CHECK(a && a->count == 3);
        CHECK(str_is(item_at(a, 0), "/bin/sh"));
        CHECK(str_is(item_at(a, 1), "-c"));
        CHECK(str_is(item_at(a, 2), "echo caf\xC3\xA9 \xF0\x9F\x98\x80"));
        CHECK(bool_is(xxsnap_plist_dict_get(r, "RunAtLoad"), true));
        CHECK(bool_is(xxsnap_plist_dict_get(r, "KeepAlive"), false));
        CHECK(int_is(xxsnap_plist_dict_get(r, "Nice"), -5));
        CHECK(int_is(xxsnap_plist_dict_get(r, "Big"), (int64_t)1 << 40));
        CHECK(int_is(xxsnap_plist_dict_get(r, "Small"), 200));
        CHECK(xxsnap_plist_dict_get(r, "Data") && xxsnap_plist_dict_get(r, "Data")->type == XXSNAP_PLIST_OTHER);
        CHECK(xxsnap_plist_dict_get(r, "Date") && xxsnap_plist_dict_get(r, "Date")->type == XXSNAP_PLIST_OTHER);
        CHECK(xxsnap_plist_dict_get(r, "Real") && xxsnap_plist_dict_get(r, "Real")->type == XXSNAP_PLIST_OTHER);
        CHECK(str_is(xxsnap_plist_dict_get(r, "Uni"), "\xCE\xA9\xE2\x89\x88\xC3\xA7"));
        CHECK(str_is(xxsnap_plist_dict_get(r, "Empty"), ""));
        n = xxsnap_plist_dict_get(xxsnap_plist_dict_get(r, "Nested"), "a");
        CHECK(n && n->count == 3 && int_is(item_at(n, 0), 1) && int_is(item_at(n, 1), 2));
        CHECK(str_is(xxsnap_plist_dict_get(item_at(n, 2), "b"), "c"));
        xxsnap_plist_free(p);
    }
}

/* Every prefix of both samples: no crash; the binary ones all fail, the XML
 * ones fail until the closing </plist> is complete. */
static void plist_truncated(void)
{
    size_t i, xml_size = sizeof(g_xml_sample) - 1, xml_end;
    size_t bad_binary = 0, bad_xml = 0;
    const char *close = strstr(g_xml_sample, "</plist>");
    xml_end = (size_t)(close - g_xml_sample) + 8;
    for (i = 0; i < sizeof(g_bplist_sample); ++i)
        if (plist_try(g_bplist_sample, i, NULL) == XXSNAP_OK) ++bad_binary;
    for (i = 0; i < xml_size; ++i) {
        xxsnap_status st = plist_try(g_xml_sample, i, NULL);
        if ((i < xml_end) != (st != XXSNAP_OK)) ++bad_xml;
    }
    CHECK_MSG(bad_binary == 0, "%zu truncated binary samples parsed", bad_binary);
    CHECK_MSG(bad_xml == 0, "%zu XML prefixes gave the wrong result", bad_xml);
}

/* A small bplist00 writer: 2-byte references, 4-byte offsets. */
typedef struct bpw {
    uint8_t *buf;
    size_t size, capacity;
    uint64_t offsets[64 * 1024];
    size_t count;
    bool failed;
} bpw;

static void bpw_put(bpw *w, const void *p, size_t n)
{
    if (w->failed) return;
    if (w->size + n > w->capacity) {
        size_t cap = w->capacity ? w->capacity * 2 : 4096;
        uint8_t *q;
        while (cap < w->size + n) cap *= 2;
        q = (uint8_t *)realloc(w->buf, cap);
        if (!q) { w->failed = true; return; }
        w->buf = q;
        w->capacity = cap;
    }
    memcpy(w->buf + w->size, p, n);
    w->size += n;
}

static void bpw_u8(bpw *w, unsigned v)
{
    uint8_t b = (uint8_t)v;
    bpw_put(w, &b, 1);
}

static void bpw_be(bpw *w, uint64_t v, unsigned n)
{
    while (n--) bpw_u8(w, (unsigned)((v >> (8 * n)) & 0xFF));
}

static void bpw_begin(bpw *w)
{
    free(w->buf);
    memset(w, 0, sizeof(*w));
    bpw_put(w, "bplist00", 8);
}

static void bpw_obj(bpw *w)
{
    if (w->count < XXSNAP_COUNTOF(w->offsets)) w->offsets[w->count++] = w->size;
    else w->failed = true;
}

static void bpw_finish(bpw *w, uint64_t top)
{
    size_t i;
    uint64_t table = w->size;
    for (i = 0; i < w->count; ++i) bpw_be(w, w->offsets[i], 4);
    bpw_be(w, 0, 6);
    bpw_u8(w, 4);
    bpw_u8(w, 2);
    bpw_be(w, w->count, 8);
    bpw_be(w, top, 8);
    bpw_be(w, table, 8);
}

static xxsnap_status bpw_parse(bpw *w, size_t *objects)
{
    if (w->failed) { CHECK_MSG(false, "bplist writer out of memory"); return XXSNAP_OUT_OF_MEMORY; }
    return plist_try(w->buf, w->size, objects);
}

static void patch_be(uint8_t *p, uint64_t v, unsigned n)
{
    while (n--) { p[n] = (uint8_t)(v & 0xFF); v >>= 8; }
}

static xxsnap_status nested_binary(bpw *w, size_t depth)
{
    size_t i;
    bpw_begin(w);
    for (i = 0; i < depth; ++i) {
        bpw_obj(w);
        if (i + 1 < depth) { bpw_u8(w, 0xA1); bpw_be(w, i + 1, 2); }
        else bpw_u8(w, 0xA0);
    }
    bpw_finish(w, 0);
    return bpw_parse(w, NULL);
}

static char *nested_xml(size_t depth)
{
    xxsnap_sb sb;
    size_t i;
    xxsnap_sb_init(&sb);
    xxsnap_sb_puts(&sb, "<plist version=\"1.0\">");
    for (i = 0; i < depth; ++i) xxsnap_sb_puts(&sb, "<array>");
    for (i = 0; i < depth; ++i) xxsnap_sb_puts(&sb, "</array>");
    xxsnap_sb_puts(&sb, "</plist>");
    return xxsnap_sb_take(&sb);
}

static void plist_limits(void)
{
    static bpw w;
    xxsnap_sb sb;
    char *text;
    uint8_t *big, *copy;
    size_t i, objects = 0, n = sizeof(g_bplist_sample), table;
    xxsnap_status st;

    /* Size. */
    big = (uint8_t *)malloc(XXSNAP_PLIST_MAX_INPUT + 1);
    CHECK(big != NULL);
    if (big) {
        static const char head[] = "<plist><string>", tail[] = "</string></plist>";
        memset(big, 'a', XXSNAP_PLIST_MAX_INPUT + 1);
        memcpy(big, head, sizeof(head) - 1);
        memcpy(big + XXSNAP_PLIST_MAX_INPUT - (sizeof(tail) - 1), tail, sizeof(tail) - 1);
        CHECK(plist_try(big, XXSNAP_PLIST_MAX_INPUT, &objects) == XXSNAP_OK && objects == 1);
        CHECK(plist_try(big, XXSNAP_PLIST_MAX_INPUT + 1, NULL) == XXSNAP_LIMIT);
        free(big);
    }

    /* Depth: 64 nested containers are fine, 65 are not. */
    CHECK(nested_binary(&w, 64) == XXSNAP_OK);
    CHECK(nested_binary(&w, 65) == XXSNAP_LIMIT);
    CHECK(nested_binary(&w, 5000) == XXSNAP_LIMIT);
    text = nested_xml(64);
    CHECK(text && plist_try(text, strlen(text), NULL) == XXSNAP_OK);
    free(text);
    text = nested_xml(65);
    CHECK(text && plist_try(text, strlen(text), NULL) == XXSNAP_LIMIT);
    free(text);
    text = nested_xml(100000);
    CHECK(text && plist_try(text, strlen(text), NULL) == XXSNAP_LIMIT);
    free(text);

    /* Object count. */
    xxsnap_sb_init(&sb);
    xxsnap_sb_puts(&sb, "<array>");
    for (i = 0; i < XXSNAP_PLIST_MAX_OBJECTS - 1; ++i) xxsnap_sb_puts(&sb, "<true/>");
    xxsnap_sb_puts(&sb, "</array>");
    CHECK(!sb.failed && plist_try(sb.data, sb.size, &objects) == XXSNAP_OK && objects == XXSNAP_PLIST_MAX_OBJECTS);
    sb.size -= 8;
    xxsnap_sb_puts(&sb, "<true/></array>");
    CHECK(!sb.failed && plist_try(sb.data, sb.size, NULL) == XXSNAP_LIMIT);
    xxsnap_sb_free(&sb);

    /* Cycles. */
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xA1); bpw_be(&w, 0, 2);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xA1); bpw_be(&w, 1, 2);
    bpw_obj(&w); bpw_u8(&w, 0xA2); bpw_be(&w, 2, 2); bpw_be(&w, 0, 2);
    bpw_obj(&w); bpw_u8(&w, 0x09);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xD1); bpw_be(&w, 1, 2); bpw_be(&w, 0, 2);
    bpw_obj(&w); bpw_u8(&w, 0x51); bpw_u8(&w, 'k');
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);

    /* Shared objects are decoded once (no exponential expansion). */
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xAF); bpw_u8(&w, 0x11); bpw_be(&w, 1000, 2);
    for (i = 0; i < 1000; ++i) bpw_be(&w, 1, 2);
    bpw_obj(&w); bpw_u8(&w, 0xAF); bpw_u8(&w, 0x11); bpw_be(&w, 1000, 2);
    for (i = 0; i < 1000; ++i) bpw_be(&w, 2, 2);
    bpw_obj(&w); bpw_u8(&w, 0xAF); bpw_u8(&w, 0x11); bpw_be(&w, 1000, 2);
    for (i = 0; i < 1000; ++i) bpw_be(&w, 3, 2);
    bpw_obj(&w); bpw_u8(&w, 0x51); bpw_u8(&w, 'x');
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, &objects) == XXSNAP_OK && objects == 4);

    /* Out-of-range references, keys, lengths. */
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xA1); bpw_be(&w, 5, 2);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xD1); bpw_be(&w, 1, 2); bpw_be(&w, 1, 2);
    bpw_obj(&w); bpw_u8(&w, 0x10); bpw_u8(&w, 5);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0x5F); bpw_u8(&w, 0x13); bpw_be(&w, UINT64_MAX, 8); bpw_u8(&w, 'x');
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0x6F); bpw_u8(&w, 0x13); bpw_be(&w, (uint64_t)1 << 62, 8); bpw_u8(&w, 'x');
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0xAF); bpw_u8(&w, 0x13); bpw_be(&w, (uint64_t)1 << 63, 8);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    bpw_begin(&w);
    bpw_obj(&w); bpw_u8(&w, 0x70);
    bpw_finish(&w, 0);
    CHECK(bpw_parse(&w, NULL) == XXSNAP_BAD_FORMAT);
    free(w.buf);
    memset(&w, 0, sizeof(w));

    /* Damaged trailer and offset table of the sample. */
    copy = (uint8_t *)malloc(n);
    CHECK(copy != NULL);
    if (copy) {
        uint8_t *t = copy + n - 32;
        memcpy(copy, g_bplist_sample, n);
        table = (size_t)(((uint64_t)t[30] << 8) | t[31]);
        patch_be(t + 16, 999, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 8, XXSNAP_PLIST_MAX_OBJECTS + 1, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_LIMIT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 8, UINT64_MAX, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_LIMIT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 8, 0, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        t[6] = 0;
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        t[7] = 9;
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 24, n, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 24, 3, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(t + 24, UINT64_MAX - 7, 8);
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(copy + table, 0xFFFF, 2);          /* top object offset beyond the table */
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        patch_be(copy + table, 2, 2);               /* top object offset inside the header */
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        memcpy(copy, g_bplist_sample, n);
        copy[7] = '1';                               /* bplist01 */
        CHECK(plist_try(copy, n, NULL) == XXSNAP_BAD_FORMAT);
        free(copy);
    }

    /* Malformed XML. */
    {
        static const char *const bad[] = {
            "<plist><array></dict></plist>",
            "<plist><foo/></plist>",
            "<plist><string>&foo;</string></plist>",
            "<plist><string>&#0;</string></plist>",
            "<plist><string>&#x110000;</string></plist>",
            "<plist><string>&#xZZ;</string></plist>",
            "<plist><integer>99999999999999999999</integer></plist>",
            "<plist><integer>-9223372036854775809</integer></plist>",
            "<plist><integer>12a</integer></plist>",
            "<plist><integer/></plist>",
            "<plist><string>x</string></plist>junk",
            "<plist><string>x</string><string>y</string></plist>",
            "<!-- open <plist><string>x</string></plist>",
            "<plist><dict><string>x</string></dict></plist>",
            "<plist><dict><key>k</key></dict></plist>",
            "<plist/>",
            "<plist><string>a<b</string></plist>",
            "<plist><string attr=\"unterminated></string></plist>",
            "\xFF\xFE<\0p\0",
            "bplist",
            "bplist00",
            "   ",
        };
        static const char *const good[] = {
            "<string>bare root</string>",
            "<plist><integer>-9223372036854775808</integer></plist>",
            "<plist><integer>18446744073709551615</integer></plist>",
            "<?xml version=\"1.0\"?><!DOCTYPE plist [ <!ENTITY x \"]>\"> ]><plist><true/></plist>",
        };
        for (i = 0; i < XXSNAP_COUNTOF(bad); ++i) {
            size_t len = bad[i][0] == '\xFF' ? 6 : strlen(bad[i]);
            st = plist_try(bad[i], len, NULL);
            CHECK_MSG(st == XXSNAP_BAD_FORMAT, "bad XML %zu accepted: %s", i, xxsnap_status_string(st));
        }
        for (i = 0; i < XXSNAP_COUNTOF(good); ++i) {
            st = plist_try(good[i], strlen(good[i]), NULL);
            CHECK_MSG(st == XXSNAP_OK, "good XML %zu rejected: %s", i, xxsnap_status_string(st));
        }
        CHECK(plist_try(NULL, 0, NULL) == XXSNAP_BAD_FORMAT);
        CHECK(xxsnap_plist_parse(NULL, 5, NULL, NULL, 0) == XXSNAP_INVALID_ARGUMENT);
    }
}

/* Random damage: every result must be clean (no crash, no hang). */
static void plist_fuzz(void)
{
    uint8_t buf[4096];
    uint32_t seed = 0x5eed1234u;
    size_t iterations = 40000, i, ok = 0, failed = 0;
    clock_t t0 = clock();
    for (i = 0; i < iterations; ++i) {
        bool binary = (i & 1) != 0;
        size_t n = binary ? sizeof(g_bplist_sample) : sizeof(g_xml_sample) - 1, k, edits;
        memcpy(buf, binary ? (const void *)g_bplist_sample : (const void *)g_xml_sample, n);
        seed = seed * 1664525u + 1013904223u;
        edits = 1 + (seed >> 28) % 4;
        for (k = 0; k < edits; ++k) {
            seed = seed * 1664525u + 1013904223u;
            buf[(seed >> 8) % n] = (uint8_t)(seed >> 3);
        }
        seed = seed * 1664525u + 1013904223u;
        if ((seed >> 24) < 32) n = (seed >> 4) % n;
        if (plist_try(buf, n, NULL) == XXSNAP_OK) ++ok;
        else ++failed;
    }
    printf("plist fuzz: %zu damaged inputs, %zu parsed, %zu rejected, %.2f s\n", iterations, ok, failed,
           (double)(clock() - t0) / CLOCKS_PER_SEC);
    CHECK(ok + failed == iterations);
}

static void test_plist(void)
{
    int before = g_failures;
    plist_samples();
    plist_truncated();
    plist_limits();
    plist_fuzz();
    printf("plist reader: %s\n", g_failures == before ? "ok" : "FAILED");
}
