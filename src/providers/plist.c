/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Minimal bounded plist reader (XML and bplist00) for launchd job files.
 *
 * Binary layout (bplist00): "bplist00", the objects, the offset table, and a
 * 32-byte trailer (5 unused bytes, sort version, offset integer size, object
 * reference size, object count, top object, offset table offset; integers
 * big-endian). Every object byte read is checked to lie in [8, offset
 * table); every reference is checked against the object count; an object
 * that is reached again while it is being decoded is a cycle. Objects are
 * decoded once and shared. */
#include "../xxsnap_internal.h"
#include "plist.h"

#include <stdlib.h>
#include <string.h>

struct xxsnap_plist {
    xxsnap_arena arena;
    const xxsnap_plist_value *root;
    size_t objects;
    bool binary;
};

typedef struct pl_ctx {
    xxsnap_plist *pl;
    const uint8_t *data;
    size_t size;
    xxsnap_status status;
    char *error;
    size_t capacity;
    xxsnap_sb text; /* scratch for XML character data */
    size_t budget;  /* output bytes still allowed (strings + container slots) */
} pl_ctx;

/* All decoded output together may not exceed a fixed multiple of the input:
 * shared or overlapping objects in a binary plist could otherwise expand a
 * small file into gigabytes. */
#define PL_BUDGET_FACTOR 16u
#define PL_BUDGET_MIN (1024u * 1024u)

static bool pl_spend(pl_ctx *c, size_t bytes, uint64_t offset);

static bool pl_err(pl_ctx *c, xxsnap_status status, const char *what, uint64_t offset)
{
    if (c->status == XXSNAP_OK) {
        c->status = status;
        if (c->error && c->capacity) snprintf(c->error, c->capacity, "%s (offset %llu)", what, (unsigned long long)offset);
    }
    return false;
}

static bool pl_spend(pl_ctx *c, size_t bytes, uint64_t offset)
{
    if (bytes > c->budget) {
        pl_err(c, XXSNAP_LIMIT, "decoded data larger than the work budget", offset);
        return false;
    }
    c->budget -= bytes;
    return true;
}

static xxsnap_plist_value *pl_new(pl_ctx *c, int type, uint64_t offset)
{
    xxsnap_plist_value *v;
    if (!pl_spend(c, sizeof(*v), offset)) return NULL;
    if (c->pl->objects >= XXSNAP_PLIST_MAX_OBJECTS) {
        pl_err(c, XXSNAP_LIMIT, "more than 100000 objects", offset);
        return NULL;
    }
    v = (xxsnap_plist_value *)xxsnap_arena_alloc(&c->pl->arena, sizeof(*v));
    if (!v) {
        pl_err(c, XXSNAP_OUT_OF_MEMORY, "out of memory", offset);
        return NULL;
    }
    memset(v, 0, sizeof(*v));
    v->type = type;
    c->pl->objects++;
    return v;
}

static const xxsnap_plist_value **pl_ptrs(pl_ctx *c, size_t count, uint64_t offset)
{
    const xxsnap_plist_value **p;
    if (count > SIZE_MAX / sizeof(void *) || !pl_spend(c, count * sizeof(void *), offset)) return NULL;
    if (count > SIZE_MAX / sizeof(*p) / 2) {
        pl_err(c, XXSNAP_LIMIT, "container too large", offset);
        return NULL;
    }
    p = (const xxsnap_plist_value **)xxsnap_arena_alloc(&c->pl->arena, (count ? count : 1) * sizeof(*p));
    if (!p) pl_err(c, XXSNAP_OUT_OF_MEMORY, "out of memory", offset);
    return p;
}

/* UTF-8, with lone surrogates encoded as three bytes (WTF-8). */
static size_t put_utf8(char *out, uint32_t cp)
{
    if (cp < 0x80) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

static int64_t to_signed(uint64_t u)
{
    if (u <= (uint64_t)INT64_MAX) return (int64_t)u;
    return -(int64_t)(~u) - 1;
}

/* ------------------------------------------------------------- binary */

typedef struct bp_ctx {
    pl_ctx *c;
    unsigned offset_size, ref_size;
    uint64_t objects, top, table;
    uint64_t end;                     /* object bytes lie in [8, end) */
    const xxsnap_plist_value **cache; /* decoded objects */
    uint8_t *state;                   /* 0 = new, 1 = being decoded, 2 = done */
} bp_ctx;

static uint64_t be_read(const uint8_t *p, unsigned n)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < n; ++i) v = (v << 8) | p[i];
    return v;
}

static bool bp_need(const bp_ctx *b, uint64_t pos, uint64_t len)
{
    return pos >= 8 && pos <= b->end && len <= b->end - pos;
}

/* Length of a data, string or container object: the low nibble, or 0xF
 * followed by an integer object. */
static bool bp_count(bp_ctx *b, uint8_t marker, uint64_t *pos, uint64_t *count)
{
    const uint8_t *d = b->c->data;
    unsigned n;
    uint8_t m;
    if ((marker & 0x0F) != 0x0F) {
        *count = marker & 0x0F;
        return true;
    }
    if (!bp_need(b, *pos, 1)) return pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated length", *pos);
    m = d[*pos];
    if ((m & 0xF0) != 0x10 || (m & 0x0F) > 3) return pl_err(b->c, XXSNAP_BAD_FORMAT, "bad length marker", *pos);
    n = 1u << (m & 0x0F);
    if (!bp_need(b, *pos + 1, n)) return pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated length", *pos);
    *count = be_read(d + *pos + 1, n);
    *pos += 1 + n;
    return true;
}

static const xxsnap_plist_value *bp_object(bp_ctx *b, uint64_t index, unsigned depth);

static xxsnap_plist_value *bp_string(bp_ctx *b, uint64_t off, uint64_t pos, uint64_t count, bool utf16)
{
    const uint8_t *d = b->c->data;
    xxsnap_plist_value *v;
    char *out;
    size_t o = 0;
    uint64_t i;
    if (utf16 ? count > b->end / 2 : count > b->end) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "string length out of range", off);
        return NULL;
    }
    if (!bp_need(b, pos, utf16 ? count * 2 : count)) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated string", off);
        return NULL;
    }
    v = pl_new(b->c, XXSNAP_PLIST_STRING, off);
    if (!v) return NULL;
    if (!pl_spend(b->c, (size_t)(utf16 ? count * 3 : count * 2) + 1, off)) return NULL;
    out = (char *)xxsnap_arena_alloc(&b->c->pl->arena, (size_t)(utf16 ? count * 3 : count * 2) + 1);
    if (!out) {
        pl_err(b->c, XXSNAP_OUT_OF_MEMORY, "out of memory", off);
        return NULL;
    }
    if (utf16) {
        for (i = 0; i < count; ++i) {
            uint32_t u = ((uint32_t)d[pos + 2 * i] << 8) | d[pos + 2 * i + 1];
            if (u >= 0xD800 && u <= 0xDBFF && i + 1 < count) {
                uint32_t l = ((uint32_t)d[pos + 2 * i + 2] << 8) | d[pos + 2 * i + 3];
                if (l >= 0xDC00 && l <= 0xDFFF) {
                    u = 0x10000 + ((u - 0xD800) << 10) + (l - 0xDC00);
                    ++i;
                }
            }
            o += put_utf8(out + o, u);
        }
    } else {
        /* "ASCII" strings: bytes above 0x7F are taken as Latin-1. */
        for (i = 0; i < count; ++i) o += put_utf8(out + o, d[pos + i]);
    }
    out[o] = 0;
    v->text = out;
    v->text_size = o;
    return v;
}

static xxsnap_plist_value *bp_container(bp_ctx *b, uint8_t marker, uint64_t off, uint64_t pos, unsigned depth)
{
    const uint8_t *d = b->c->data;
    bool dict = (marker >> 4) == 0xD;
    uint64_t count, i, per = dict ? 2u * b->ref_size : b->ref_size;
    const xxsnap_plist_value **items, **keys = NULL;
    xxsnap_plist_value *v;
    if (depth >= XXSNAP_PLIST_MAX_DEPTH) {
        pl_err(b->c, XXSNAP_LIMIT, "containers nested more than 64 deep", off);
        return NULL;
    }
    if (!bp_count(b, marker, &pos, &count)) return NULL;
    if (count > b->end / per || !bp_need(b, pos, count * per)) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated container", off);
        return NULL;
    }
    v = pl_new(b->c, dict ? XXSNAP_PLIST_DICT : XXSNAP_PLIST_ARRAY, off);
    if (!v) return NULL;
    items = pl_ptrs(b->c, (size_t)count, off);
    if (!items) return NULL;
    if (dict && !(keys = pl_ptrs(b->c, (size_t)count, off))) return NULL;
    for (i = 0; i < count; ++i) {
        const xxsnap_plist_value *item;
        uint64_t ref;
        if (dict) {
            const xxsnap_plist_value *k;
            ref = be_read(d + pos + i * b->ref_size, b->ref_size);
            k = bp_object(b, ref, depth + 1);
            if (!k) return NULL;
            if (k->type != XXSNAP_PLIST_STRING) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "dictionary key is not a string", off);
                return NULL;
            }
            keys[i] = k;
            ref = be_read(d + pos + (count + i) * b->ref_size, b->ref_size);
        } else {
            ref = be_read(d + pos + i * b->ref_size, b->ref_size);
        }
        item = bp_object(b, ref, depth + 1);
        if (!item) return NULL;
        items[i] = item;
    }
    v->count = (size_t)count;
    v->items = items;
    v->keys = keys;
    return v;
}

static const xxsnap_plist_value *bp_object(bp_ctx *b, uint64_t index, unsigned depth)
{
    const uint8_t *d = b->c->data;
    xxsnap_plist_value *v = NULL;
    uint64_t off, pos, count;
    unsigned n;
    uint8_t marker;
    if (index >= b->objects) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "object reference out of range", index);
        return NULL;
    }
    if (b->state[index] == 2) return b->cache[index];
    if (b->state[index] == 1) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "reference cycle", index);
        return NULL;
    }
    off = be_read(d + b->table + index * b->offset_size, b->offset_size);
    if (!bp_need(b, off, 1)) {
        pl_err(b->c, XXSNAP_BAD_FORMAT, "object offset out of range", b->table + index * b->offset_size);
        return NULL;
    }
    b->state[index] = 1;
    marker = d[off];
    pos = off + 1;
    switch (marker >> 4) {
        case 0x0:
            if (marker == 0x08 || marker == 0x09) {
                v = pl_new(b->c, XXSNAP_PLIST_BOOL, off);
                if (v) v->integer = marker == 0x09;
            } else if (marker == 0x00 || marker == 0x0F) {
                v = pl_new(b->c, XXSNAP_PLIST_OTHER, off);
            } else {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "unknown object marker", off);
            }
            break;
        case 0x1:
            n = marker & 0x0F;
            if (n > 4) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "bad integer size", off);
                break;
            }
            n = 1u << n;
            if (!bp_need(b, pos, n)) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated integer", off);
                break;
            }
            v = pl_new(b->c, XXSNAP_PLIST_INTEGER, off);
            if (!v) break;
            if (n == 16) v->integer = to_signed(be_read(d + pos + 8, 8)); /* low 64 bits of a 128-bit integer */
            else if (n == 8) v->integer = to_signed(be_read(d + pos, 8));
            else v->integer = (int64_t)be_read(d + pos, n); /* 1, 2 and 4 bytes are unsigned */
            break;
        case 0x2:
            n = marker & 0x0F;
            if (n > 3 || !bp_need(b, pos, (uint64_t)1 << n)) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "bad real", off);
                break;
            }
            v = pl_new(b->c, XXSNAP_PLIST_OTHER, off);
            break;
        case 0x3:
            if (marker != 0x33 || !bp_need(b, pos, 8)) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "bad date", off);
                break;
            }
            v = pl_new(b->c, XXSNAP_PLIST_OTHER, off);
            break;
        case 0x4:
            if (!bp_count(b, marker, &pos, &count)) break;
            if (!bp_need(b, pos, count)) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated data", off);
                break;
            }
            v = pl_new(b->c, XXSNAP_PLIST_OTHER, off);
            break;
        case 0x5:
        case 0x6:
            if (!bp_count(b, marker, &pos, &count)) break;
            v = bp_string(b, off, pos, count, (marker >> 4) == 0x6);
            break;
        case 0x8:
            if (!bp_need(b, pos, (uint64_t)(marker & 0x0F) + 1)) {
                pl_err(b->c, XXSNAP_BAD_FORMAT, "truncated uid", off);
                break;
            }
            v = pl_new(b->c, XXSNAP_PLIST_OTHER, off);
            break;
        case 0xA:
        case 0xB:
        case 0xC:
        case 0xD: v = bp_container(b, marker, off, pos, depth); break;
        default: pl_err(b->c, XXSNAP_BAD_FORMAT, "unknown object marker", off); break;
    }
    if (!v) return NULL;
    b->state[index] = 2;
    b->cache[index] = v;
    return v;
}

static void parse_binary(pl_ctx *c)
{
    bp_ctx b;
    const uint8_t *t;
    const xxsnap_plist_value *root;
    memset(&b, 0, sizeof(b));
    b.c = c;
    if (c->size < 8 + 1 + 32) {
        pl_err(c, XXSNAP_BAD_FORMAT, "truncated binary plist", c->size);
        return;
    }
    t = c->data + c->size - 32;
    b.offset_size = t[6];
    b.ref_size = t[7];
    b.objects = be_read(t + 8, 8);
    b.top = be_read(t + 16, 8);
    b.table = be_read(t + 24, 8);
    if (b.offset_size < 1 || b.offset_size > 8 || b.ref_size < 1 || b.ref_size > 8) {
        pl_err(c, XXSNAP_BAD_FORMAT, "bad trailer integer sizes", c->size - 32);
        return;
    }
    if (b.objects == 0) {
        pl_err(c, XXSNAP_BAD_FORMAT, "no objects", c->size - 24);
        return;
    }
    if (b.objects > XXSNAP_PLIST_MAX_OBJECTS) {
        pl_err(c, XXSNAP_LIMIT, "more than 100000 objects", c->size - 24);
        return;
    }
    if (b.top >= b.objects) {
        pl_err(c, XXSNAP_BAD_FORMAT, "top object out of range", c->size - 16);
        return;
    }
    if (b.table < 9 || b.table > c->size - 32 || b.objects * b.offset_size > (c->size - 32) - b.table) {
        pl_err(c, XXSNAP_BAD_FORMAT, "offset table out of range", c->size - 8);
        return;
    }
    b.end = b.table;
    b.cache = (const xxsnap_plist_value **)calloc((size_t)b.objects, sizeof(*b.cache));
    b.state = (uint8_t *)calloc((size_t)b.objects, 1);
    if (!b.cache || !b.state) {
        pl_err(c, XXSNAP_OUT_OF_MEMORY, "out of memory", 0);
    } else {
        root = bp_object(&b, b.top, 0);
        if (root) c->pl->root = root;
    }
    free((void *)b.cache);
    free(b.state);
}

/* ---------------------------------------------------------------- XML */

typedef struct xp_ctx {
    pl_ctx *c;
    const char *s;
    size_t n, pos;
} xp_ctx;

typedef struct xp_tag {
    const char *name;
    size_t len;
    size_t at;
    bool close, empty;
} xp_tag;

static bool xp_space(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static bool xp_name_char(char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.' || ch == ':';
}

static bool xp_starts(const xp_ctx *x, const char *lit)
{
    size_t l = strlen(lit);
    return x->n - x->pos >= l && !memcmp(x->s + x->pos, lit, l);
}

/* Moves past the next occurrence of lit; false (and an error) if none. */
static bool xp_skip_past(xp_ctx *x, const char *lit)
{
    size_t l = strlen(lit), i;
    for (i = x->pos; i + l <= x->n; ++i) {
        if (x->s[i] == lit[0] && !memcmp(x->s + i, lit, l)) {
            x->pos = i + l;
            return true;
        }
    }
    return pl_err(x->c, XXSNAP_BAD_FORMAT, "truncated XML", x->pos);
}

/* Whitespace, processing instructions, comments and the DOCTYPE. */
static bool xp_skip_misc(xp_ctx *x)
{
    for (;;) {
        while (x->pos < x->n && xp_space(x->s[x->pos])) x->pos++;
        if (xp_starts(x, "<?")) {
            if (!xp_skip_past(x, "?>")) return false;
        } else if (xp_starts(x, "<!--")) {
            x->pos += 4;
            if (!xp_skip_past(x, "-->")) return false;
        } else if (xp_starts(x, "<!DOCTYPE")) {
            int brackets = 0;
            char quote = 0;
            bool closed = false;
            x->pos += 9;
            while (x->pos < x->n && !closed) {
                char ch = x->s[x->pos++];
                if (quote) {
                    if (ch == quote) quote = 0;
                } else if (ch == '"' || ch == '\'') quote = ch;
                else if (ch == '[') brackets++;
                else if (ch == ']') brackets--;
                else if (ch == '>' && brackets <= 0) closed = true;
            }
            if (!closed) return pl_err(x->c, XXSNAP_BAD_FORMAT, "truncated DOCTYPE", x->pos);
        } else {
            return true;
        }
    }
}

static bool xp_tag_read(xp_ctx *x, xp_tag *t)
{
    size_t start;
    char quote = 0;
    memset(t, 0, sizeof(*t));
    if (x->pos >= x->n) return pl_err(x->c, XXSNAP_BAD_FORMAT, "truncated XML", x->pos);
    if (x->s[x->pos] != '<') return pl_err(x->c, XXSNAP_BAD_FORMAT, "expected an element", x->pos);
    t->at = x->pos++;
    if (x->pos < x->n && x->s[x->pos] == '/') {
        t->close = true;
        x->pos++;
    }
    start = x->pos;
    while (x->pos < x->n && xp_name_char(x->s[x->pos])) x->pos++;
    t->name = x->s + start;
    t->len = x->pos - start;
    if (!t->len) return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad element name", t->at);
    while (x->pos < x->n) {
        char ch = x->s[x->pos];
        if (quote) {
            if (ch == quote) quote = 0;
            x->pos++;
            continue;
        }
        if (ch == '"' || ch == '\'') {
            quote = ch;
            x->pos++;
            continue;
        }
        if (ch == '>') {
            x->pos++;
            return true;
        }
        if (ch == '/' && x->pos + 1 < x->n && x->s[x->pos + 1] == '>') {
            if (t->close) return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad closing element", t->at);
            x->pos += 2;
            t->empty = true;
            return true;
        }
        if (ch == '<') return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad element", t->at);
        x->pos++;
    }
    return pl_err(x->c, XXSNAP_BAD_FORMAT, "truncated element", t->at);
}

static bool xp_tag_is(const xp_tag *t, const char *name)
{
    size_t l = strlen(name);
    return t->len == l && !memcmp(t->name, name, l);
}

static bool xp_entity(xp_ctx *x, xxsnap_sb *out)
{
    size_t start = x->pos + 1, end = start, len, i;
    const char *e;
    uint32_t cp = 0;
    char buf[4];
    while (end < x->n && end - start < 12 && x->s[end] != ';') end++;
    if (end >= x->n || x->s[end] != ';') return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad entity", x->pos);
    e = x->s + start;
    len = end - start;
    if (len == 2 && !memcmp(e, "lt", 2)) cp = '<';
    else if (len == 2 && !memcmp(e, "gt", 2)) cp = '>';
    else if (len == 3 && !memcmp(e, "amp", 3)) cp = '&';
    else if (len == 4 && !memcmp(e, "quot", 4)) cp = '"';
    else if (len == 4 && !memcmp(e, "apos", 4)) cp = '\'';
    else if (len >= 2 && e[0] == '#') {
        bool hex = e[1] == 'x' || e[1] == 'X';
        i = hex ? 2 : 1;
        if (i >= len) return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad character reference", x->pos);
        for (; i < len; ++i) {
            char ch = e[i];
            uint32_t digit;
            if (ch >= '0' && ch <= '9') digit = (uint32_t)(ch - '0');
            else if (hex && ch >= 'a' && ch <= 'f') digit = (uint32_t)(ch - 'a' + 10);
            else if (hex && ch >= 'A' && ch <= 'F') digit = (uint32_t)(ch - 'A' + 10);
            else return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad character reference", x->pos);
            cp = cp * (hex ? 16u : 10u) + digit;
            if (cp > 0x10FFFF) return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad character reference", x->pos);
        }
        if (cp == 0) return pl_err(x->c, XXSNAP_BAD_FORMAT, "bad character reference", x->pos);
    } else {
        return pl_err(x->c, XXSNAP_BAD_FORMAT, "unknown entity", x->pos);
    }
    x->pos = end + 1;
    if (out && !xxsnap_sb_append(out, buf, put_utf8(buf, cp))) return pl_err(x->c, XXSNAP_OUT_OF_MEMORY, "out of memory", x->pos);
    return true;
}

/* Character data up to the closing element </name>, with entities and
 * CDATA sections decoded (appended to out when it is not NULL). */
static bool xp_text(xp_ctx *x, const char *name, xxsnap_sb *out)
{
    for (;;) {
        size_t run = x->pos;
        while (run < x->n && x->s[run] != '<' && x->s[run] != '&') run++;
        if (run > x->pos && out && !xxsnap_sb_append(out, x->s + x->pos, run - x->pos)) return pl_err(x->c, XXSNAP_OUT_OF_MEMORY, "out of memory", x->pos);
        x->pos = run;
        if (x->pos >= x->n) return pl_err(x->c, XXSNAP_BAD_FORMAT, "truncated text", x->pos);
        if (x->s[x->pos] == '&') {
            if (!xp_entity(x, out)) return false;
        } else if (xp_starts(x, "<![CDATA[")) {
            size_t begin = x->pos + 9;
            x->pos = begin;
            if (!xp_skip_past(x, "]]>")) return false;
            if (out && !xxsnap_sb_append(out, x->s + begin, x->pos - 3 - begin)) return pl_err(x->c, XXSNAP_OUT_OF_MEMORY, "out of memory", begin);
        } else if (xp_starts(x, "<!--")) {
            x->pos += 4;
            if (!xp_skip_past(x, "-->")) return false;
        } else {
            xp_tag t;
            if (!xp_tag_read(x, &t)) return false;
            if (!t.close || !xp_tag_is(&t, name)) return pl_err(x->c, XXSNAP_BAD_FORMAT, "unexpected element in text", t.at);
            return true;
        }
    }
}

static xxsnap_plist_value *xp_string(xp_ctx *x, const xp_tag *t, const char *name)
{
    xxsnap_plist_value *v = pl_new(x->c, XXSNAP_PLIST_STRING, t->at);
    xxsnap_sb *sb = &x->c->text;
    char *p;
    if (!v) return NULL;
    xxsnap_sb_clear(sb);
    if (!t->empty && !xp_text(x, name, sb)) return NULL;
    if (!pl_spend(x->c, sb->size + 1, t->at)) return NULL;
    p = (char *)xxsnap_arena_dup(&x->c->pl->arena, sb->size ? sb->data : "", sb->size);
    if (!p) {
        pl_err(x->c, XXSNAP_OUT_OF_MEMORY, "out of memory", t->at);
        return NULL;
    }
    v->text = p;
    v->text_size = sb->size;
    return v;
}

static bool parse_int(const char *s, size_t n, int64_t *out)
{
    size_t i = 0, digits = 0;
    bool neg = false, hex = false;
    uint64_t acc = 0, base;
    while (n && xp_space(s[n - 1])) n--;
    while (i < n && xp_space(s[i])) i++;
    if (i < n && (s[i] == '-' || s[i] == '+')) neg = s[i++] == '-';
    if (i + 1 < n && s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X')) {
        hex = true;
        i += 2;
    }
    base = hex ? 16 : 10;
    for (; i < n; ++i, ++digits) {
        char ch = s[i];
        uint64_t d;
        if (ch >= '0' && ch <= '9') d = (uint64_t)(ch - '0');
        else if (hex && ch >= 'a' && ch <= 'f') d = (uint64_t)(ch - 'a' + 10);
        else if (hex && ch >= 'A' && ch <= 'F') d = (uint64_t)(ch - 'A' + 10);
        else return false;
        if (acc > (UINT64_MAX - d) / base) return false;
        acc = acc * base + d;
    }
    if (!digits) return false;
    if (neg) {
        if (acc > (uint64_t)INT64_MAX + 1) return false;
        *out = acc == (uint64_t)INT64_MAX + 1 ? INT64_MIN : -(int64_t)acc;
    } else {
        *out = to_signed(acc); /* unsigned 64-bit values keep their bits */
    }
    return true;
}

static const xxsnap_plist_value *xp_value(xp_ctx *x, unsigned depth);

typedef struct xp_vec {
    const xxsnap_plist_value **items;
    size_t count, capacity;
} xp_vec;

static bool xp_push(xp_ctx *x, xp_vec *v, const xxsnap_plist_value *item)
{
    if (v->count == v->capacity) {
        size_t cap = v->capacity ? v->capacity * 2 : 16;
        const xxsnap_plist_value **p = (const xxsnap_plist_value **)realloc((void *)v->items, cap * sizeof(*p));
        if (!p) return pl_err(x->c, XXSNAP_OUT_OF_MEMORY, "out of memory", x->pos);
        v->items = p;
        v->capacity = cap;
    }
    v->items[v->count++] = item;
    return true;
}

static const xxsnap_plist_value **xp_finish(xp_ctx *x, const xp_vec *v)
{
    const xxsnap_plist_value **p = pl_ptrs(x->c, v->count, x->pos);
    if (p && v->count) memcpy((void *)p, (const void *)v->items, v->count * sizeof(*p));
    return p;
}

static const xxsnap_plist_value *xp_container(xp_ctx *x, const xp_tag *open, unsigned depth)
{
    bool dict = xp_tag_is(open, "dict");
    xxsnap_plist_value *v;
    xp_vec keys, items;
    bool ok = true;
    if (depth >= XXSNAP_PLIST_MAX_DEPTH) {
        pl_err(x->c, XXSNAP_LIMIT, "containers nested more than 64 deep", open->at);
        return NULL;
    }
    v = pl_new(x->c, dict ? XXSNAP_PLIST_DICT : XXSNAP_PLIST_ARRAY, open->at);
    if (!v) return NULL;
    if (open->empty) return v;
    memset(&keys, 0, sizeof(keys));
    memset(&items, 0, sizeof(items));
    while (ok) {
        xp_tag t;
        size_t save;
        const xxsnap_plist_value *item;
        if (!xp_skip_misc(x)) {
            ok = false;
            break;
        }
        save = x->pos;
        if (!xp_tag_read(x, &t)) {
            ok = false;
            break;
        }
        if (t.close) {
            if (!xp_tag_is(&t, dict ? "dict" : "array")) ok = pl_err(x->c, XXSNAP_BAD_FORMAT, "mismatched closing element", t.at);
            break;
        }
        if (dict) {
            const xxsnap_plist_value *k;
            if (!xp_tag_is(&t, "key")) {
                ok = pl_err(x->c, XXSNAP_BAD_FORMAT, "expected <key>", t.at);
                break;
            }
            k = xp_string(x, &t, "key");
            if (!k || !xp_push(x, &keys, k)) {
                ok = false;
                break;
            }
        } else {
            x->pos = save;
        }
        item = xp_value(x, depth + 1);
        if (!item || !xp_push(x, &items, item)) {
            ok = false;
            break;
        }
    }
    if (ok) {
        v->count = items.count;
        v->items = xp_finish(x, &items);
        if (!v->items) ok = false;
        if (ok && dict && !(v->keys = xp_finish(x, &keys))) ok = false;
    }
    free((void *)keys.items);
    free((void *)items.items);
    return ok ? v : NULL;
}

static const xxsnap_plist_value *xp_value(xp_ctx *x, unsigned depth)
{
    xp_tag t;
    xxsnap_plist_value *v;
    if (!xp_skip_misc(x) || !xp_tag_read(x, &t)) return NULL;
    if (t.close) {
        pl_err(x->c, XXSNAP_BAD_FORMAT, "unexpected closing element", t.at);
        return NULL;
    }
    if (xp_tag_is(&t, "dict") || xp_tag_is(&t, "array")) return xp_container(x, &t, depth);
    if (xp_tag_is(&t, "string")) return xp_string(x, &t, "string");
    if (xp_tag_is(&t, "integer")) {
        xxsnap_sb *sb = &x->c->text;
        int64_t value;
        if (t.empty) {
            pl_err(x->c, XXSNAP_BAD_FORMAT, "empty integer", t.at);
            return NULL;
        }
        xxsnap_sb_clear(sb);
        if (!xp_text(x, "integer", sb)) return NULL;
        if (!parse_int(xxsnap_sb_cstr(sb), sb->size, &value)) {
            pl_err(x->c, XXSNAP_BAD_FORMAT, "bad integer", t.at);
            return NULL;
        }
        v = pl_new(x->c, XXSNAP_PLIST_INTEGER, t.at);
        if (v) v->integer = value;
        return v;
    }
    if (xp_tag_is(&t, "true") || xp_tag_is(&t, "false")) {
        bool value = xp_tag_is(&t, "true");
        if (!t.empty && !xp_text(x, value ? "true" : "false", NULL)) return NULL;
        v = pl_new(x->c, XXSNAP_PLIST_BOOL, t.at);
        if (v) v->integer = value;
        return v;
    }
    if (xp_tag_is(&t, "real") || xp_tag_is(&t, "date") || xp_tag_is(&t, "data")) {
        char name[8];
        memcpy(name, t.name, t.len);
        name[t.len] = 0;
        if (!t.empty && !xp_text(x, name, NULL)) return NULL;
        return pl_new(x->c, XXSNAP_PLIST_OTHER, t.at);
    }
    pl_err(x->c, XXSNAP_BAD_FORMAT, "unknown element", t.at);
    return NULL;
}

static void parse_xml(pl_ctx *c)
{
    xp_ctx x;
    xp_tag t;
    const xxsnap_plist_value *root;
    size_t save;
    x.c = c;
    x.s = (const char *)c->data;
    x.n = c->size;
    x.pos = 0;
    if (x.n >= 2 && ((c->data[0] == 0xFE && c->data[1] == 0xFF) || (c->data[0] == 0xFF && c->data[1] == 0xFE))) {
        pl_err(c, XXSNAP_BAD_FORMAT, "UTF-16 XML is not supported", 0);
        return;
    }
    if (x.n >= 3 && c->data[0] == 0xEF && c->data[1] == 0xBB && c->data[2] == 0xBF) x.pos = 3;
    if (!xp_skip_misc(&x)) return;
    save = x.pos;
    if (!xp_tag_read(&x, &t)) return;
    if (!t.close && xp_tag_is(&t, "plist")) {
        if (t.empty) {
            pl_err(c, XXSNAP_BAD_FORMAT, "empty plist", t.at);
            return;
        }
        root = xp_value(&x, 0);
        if (!root) return;
        if (!xp_skip_misc(&x) || !xp_tag_read(&x, &t)) return;
        if (!t.close || !xp_tag_is(&t, "plist")) {
            pl_err(c, XXSNAP_BAD_FORMAT, "expected </plist>", t.at);
            return;
        }
    } else {
        x.pos = save;
        root = xp_value(&x, 0);
        if (!root) return;
    }
    if (!xp_skip_misc(&x)) return;
    if (x.pos != x.n) {
        pl_err(c, XXSNAP_BAD_FORMAT, "trailing data", x.pos);
        return;
    }
    c->pl->root = root;
}

/* ---------------------------------------------------------------- API */

xxsnap_status xxsnap_plist_parse(const void *data, size_t size, xxsnap_plist **out, char *error, size_t capacity)
{
    pl_ctx c;
    xxsnap_plist *pl;
    if (error && capacity) error[0] = 0;
    if (!out) return XXSNAP_INVALID_ARGUMENT;
    *out = NULL;
    if (!data && size) return XXSNAP_INVALID_ARGUMENT;
    if (size > XXSNAP_PLIST_MAX_INPUT) {
        if (error && capacity) snprintf(error, capacity, "input larger than 1 MB");
        return XXSNAP_LIMIT;
    }
    if (!size) {
        if (error && capacity) snprintf(error, capacity, "empty input");
        return XXSNAP_BAD_FORMAT;
    }
    pl = (xxsnap_plist *)calloc(1, sizeof(*pl));
    if (!pl) return XXSNAP_OUT_OF_MEMORY;
    memset(&c, 0, sizeof(c));
    c.pl = pl;
    c.data = (const uint8_t *)data;
    c.size = size;
    c.budget = size * PL_BUDGET_FACTOR > PL_BUDGET_MIN ? size * PL_BUDGET_FACTOR : PL_BUDGET_MIN;
    c.status = XXSNAP_OK;
    c.error = error;
    c.capacity = capacity;
    xxsnap_sb_init(&c.text);
    if (size >= 6 && !memcmp(data, "bplist", 6)) {
        pl->binary = true;
        if (size < 8 || memcmp(c.data + 6, "00", 2)) pl_err(&c, XXSNAP_BAD_FORMAT, "unsupported binary plist version", 6);
        else parse_binary(&c);
    } else {
        parse_xml(&c);
    }
    xxsnap_sb_free(&c.text);
    if (c.status == XXSNAP_OK && !pl->root) pl_err(&c, XXSNAP_BAD_FORMAT, "no root object", 0);
    if (c.status != XXSNAP_OK) {
        xxsnap_plist_free(pl);
        return c.status;
    }
    *out = pl;
    return XXSNAP_OK;
}

void xxsnap_plist_free(xxsnap_plist *plist)
{
    if (!plist) return;
    xxsnap_arena_free(&plist->arena);
    free(plist);
}

const xxsnap_plist_value *xxsnap_plist_root(const xxsnap_plist *plist)
{
    return plist ? plist->root : NULL;
}
size_t xxsnap_plist_object_count(const xxsnap_plist *plist)
{
    return plist ? plist->objects : 0;
}
bool xxsnap_plist_is_binary(const xxsnap_plist *plist)
{
    return plist && plist->binary;
}

const xxsnap_plist_value *xxsnap_plist_dict_get(const xxsnap_plist_value *dict, const char *key)
{
    size_t i, n;
    if (!dict || dict->type != XXSNAP_PLIST_DICT || !key || !dict->keys) return NULL;
    n = strlen(key);
    /* The last duplicate wins, as in CoreFoundation (what launchd uses). */
    for (i = dict->count; i > 0; --i) {
        const xxsnap_plist_value *k = dict->keys[i - 1];
        if (k && k->text_size == n && !memcmp(k->text, key, n)) return dict->items[i - 1];
    }
    return NULL;
}

const char *xxsnap_plist_string(const xxsnap_plist_value *value)
{
    return value && value->type == XXSNAP_PLIST_STRING ? value->text : NULL;
}

bool xxsnap_plist_bool(const xxsnap_plist_value *value, bool *out)
{
    if (!value || value->type != XXSNAP_PLIST_BOOL) return false;
    if (out) *out = value->integer != 0;
    return true;
}
