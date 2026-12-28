/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

/* --------------------------------------------------------- status/names */

const char *xxsnap_status_string(xxsnap_status status)
{
    switch (status) {
        case XXSNAP_OK: return "ok";
        case XXSNAP_INVALID_ARGUMENT: return "invalid argument";
        case XXSNAP_OUT_OF_MEMORY: return "out of memory";
        case XXSNAP_IO_ERROR: return "I/O error";
        case XXSNAP_DATABASE_ERROR: return "database error";
        case XXSNAP_BAD_FORMAT: return "not a valid snapshot file";
        case XXSNAP_UNSUPPORTED: return "not supported on this system";
        case XXSNAP_CANCELLED: return "cancelled";
        case XXSNAP_ACCESS_DENIED: return "access denied";
        case XXSNAP_NOT_FOUND: return "not found";
        case XXSNAP_LIMIT: return "size limit exceeded";
    }
    return "unknown status";
}

const char *xxsnap_version(void)
{
    return XXSNAP_VERSION_STRING;
}

static const char *const g_provider_names[XXSNAP_PROVIDER_COUNT] = {"files", "registry", "objects", "processes", "services", "drivers"};

uint32_t xxsnap_provider_at(size_t index)
{
    return index < XXSNAP_PROVIDER_COUNT ? (1u << index) : 0u;
}

int xxsnap_provider_index(uint32_t provider)
{
    int i;
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i)
        if (provider == (1u << i)) return i;
    return -1;
}

const char *xxsnap_provider_name(uint32_t provider)
{
    int i = xxsnap_provider_index(provider);
    return i < 0 ? "unknown" : g_provider_names[i];
}

uint32_t xxsnap_provider_from_name(const char *name)
{
    int i;
    if (!name) return 0;
    for (i = 0; i < XXSNAP_PROVIDER_COUNT; ++i)
        if (!xxsnap_ascii_casecmp(name, g_provider_names[i])) return 1u << i;
    if (!xxsnap_ascii_casecmp(name, "objectmanager") || !xxsnap_ascii_casecmp(name, "winobj")) return XXSNAP_PROVIDER_OBJECTS;
    if (!xxsnap_ascii_casecmp(name, "reg")) return XXSNAP_PROVIDER_REGISTRY;
    return 0;
}

const char *xxsnap_kind_name(int kind)
{
    switch (kind) {
        case XXSNAP_KIND_FILE: return "file";
        case XXSNAP_KIND_DIR: return "directory";
        case XXSNAP_KIND_SYMLINK: return "symlink";
        case XXSNAP_KIND_JUNCTION: return "junction";
        case XXSNAP_KIND_REPARSE: return "reparse point";
        case XXSNAP_KIND_DEVICE: return "device";
        case XXSNAP_KIND_FIFO: return "fifo";
        case XXSNAP_KIND_SOCKET: return "socket";
        case XXSNAP_KIND_STREAM: return "stream";
        case XXSNAP_KIND_REG_KEY: return "key";
        case XXSNAP_KIND_REG_VALUE: return "value";
        case XXSNAP_KIND_REG_LINK: return "link key";
        case XXSNAP_KIND_OBJ_DIRECTORY: return "object directory";
        case XXSNAP_KIND_OBJ_SYMLINK: return "symbolic link";
        case XXSNAP_KIND_OBJ_OTHER: return "object";
        case XXSNAP_KIND_PROCESS: return "process";
        case XXSNAP_KIND_MODULE: return "module";
        case XXSNAP_KIND_SERVICE: return "service";
        case XXSNAP_KIND_DRIVER: return "driver";
        default: return "unknown";
    }
}

char xxsnap_kind_letter(int kind)
{
    switch (kind) {
        case XXSNAP_KIND_FILE: return 'F';
        case XXSNAP_KIND_DIR: return 'D';
        case XXSNAP_KIND_SYMLINK: return 'L';
        case XXSNAP_KIND_JUNCTION: return 'J';
        case XXSNAP_KIND_REPARSE: return 'R';
        case XXSNAP_KIND_DEVICE: return 'C';
        case XXSNAP_KIND_FIFO: return 'Q';
        case XXSNAP_KIND_SOCKET: return 'Z';
        case XXSNAP_KIND_STREAM: return 'A';
        case XXSNAP_KIND_REG_KEY: return 'K';
        case XXSNAP_KIND_REG_VALUE: return 'V';
        case XXSNAP_KIND_REG_LINK: return 'N';
        case XXSNAP_KIND_OBJ_DIRECTORY: return 'O';
        case XXSNAP_KIND_OBJ_SYMLINK: return 'L';
        case XXSNAP_KIND_OBJ_OTHER: return 'O';
        case XXSNAP_KIND_PROCESS: return 'P';
        case XXSNAP_KIND_MODULE: return 'M';
        case XXSNAP_KIND_SERVICE: return 'S';
        case XXSNAP_KIND_DRIVER: return 'D';
        default: return '?';
    }
}

const char *xxsnap_change_name(int change)
{
    switch (change) {
        case XXSNAP_CHANGE_CONTEXT: return "context";
        case XXSNAP_CHANGE_ADDED: return "added";
        case XXSNAP_CHANGE_REMOVED: return "removed";
        case XXSNAP_CHANGE_MODIFIED: return "modified";
        case XXSNAP_CHANGE_KIND_CHANGED: return "kind changed";
        case XXSNAP_CHANGE_ACCESS_CHANGED: return "access changed";
        default: return "unknown";
    }
}

char xxsnap_change_symbol(int change)
{
    switch (change) {
        case XXSNAP_CHANGE_ADDED: return '+';
        case XXSNAP_CHANGE_REMOVED: return '-';
        case XXSNAP_CHANGE_MODIFIED: return '*';
        case XXSNAP_CHANGE_KIND_CHANGED: return '~';
        case XXSNAP_CHANGE_ACCESS_CHANGED: return '!';
        default: return ' ';
    }
}

void xxsnap_free(void *memory)
{
    free(memory);
}

/* -------------------------------------------------------------- strings */

void xxsnap_sb_init(xxsnap_sb *sb)
{
    memset(sb, 0, sizeof(*sb));
}

void xxsnap_sb_free(xxsnap_sb *sb)
{
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
}

void xxsnap_sb_clear(xxsnap_sb *sb)
{
    sb->size = 0;
    sb->failed = false;
    if (sb->data) sb->data[0] = 0;
}

bool xxsnap_sb_reserve(xxsnap_sb *sb, size_t extra)
{
    size_t need, cap;
    char *p;
    if (sb->failed) return false;
    if (extra > SIZE_MAX - sb->size - 1) {
        sb->failed = true;
        return false;
    }
    need = sb->size + extra + 1;
    if (need <= sb->capacity) return true;
    cap = sb->capacity ? sb->capacity : 64;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            cap = need;
            break;
        }
        cap *= 2;
    }
    p = (char *)realloc(sb->data, cap);
    if (!p) {
        sb->failed = true;
        return false;
    }
    p[sb->size] = 0;
    sb->data = p;
    sb->capacity = cap;
    return true;
}

bool xxsnap_sb_append(xxsnap_sb *sb, const void *data, size_t size)
{
    if (!xxsnap_sb_reserve(sb, size)) return false;
    if (size) memcpy(sb->data + sb->size, data, size);
    sb->size += size;
    sb->data[sb->size] = 0;
    return true;
}

bool xxsnap_sb_puts(xxsnap_sb *sb, const char *text)
{
    return xxsnap_sb_append(sb, text ? text : "", text ? strlen(text) : 0);
}

bool xxsnap_sb_putc(xxsnap_sb *sb, char c)
{
    return xxsnap_sb_append(sb, &c, 1);
}

bool xxsnap_sb_vprintf(xxsnap_sb *sb, const char *format, va_list args)
{
    va_list copy;
    int n;
    va_copy(copy, args);
    n = vsnprintf(NULL, 0, format, copy);
    va_end(copy);
    if (n < 0) {
        sb->failed = true;
        return false;
    }
    if (!xxsnap_sb_reserve(sb, (size_t)n)) return false;
    vsnprintf(sb->data + sb->size, (size_t)n + 1, format, args);
    sb->size += (size_t)n;
    return true;
}

bool xxsnap_sb_printf(xxsnap_sb *sb, const char *format, ...)
{
    va_list args;
    bool ok;
    va_start(args, format);
    ok = xxsnap_sb_vprintf(sb, format, args);
    va_end(args);
    return ok;
}

char *xxsnap_sb_take(xxsnap_sb *sb)
{
    char *p;
    if (sb->failed) {
        xxsnap_sb_free(sb);
        return NULL;
    }
    if (!sb->data && !xxsnap_sb_reserve(sb, 0)) return NULL;
    p = sb->data;
    p[sb->size] = 0;
    memset(sb, 0, sizeof(*sb));
    return p;
}

const char *xxsnap_sb_cstr(xxsnap_sb *sb)
{
    if (!sb->data && !xxsnap_sb_reserve(sb, 0)) return "";
    return sb->data;
}

char *xxsnap_strndup(const char *text, size_t size)
{
    char *p;
    if (!text) return NULL;
    p = (char *)malloc(size + 1);
    if (!p) return NULL;
    memcpy(p, text, size);
    p[size] = 0;
    return p;
}

char *xxsnap_strdup(const char *text)
{
    return text ? xxsnap_strndup(text, strlen(text)) : NULL;
}

void xxsnap_set_error(char *error, size_t capacity, const char *format, ...)
{
    va_list args;
    if (!error || !capacity) return;
    va_start(args, format);
    vsnprintf(error, capacity, format, args);
    va_end(args);
}

static int ascii_lower(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

int xxsnap_ascii_casecmp(const char *a, const char *b)
{
    for (;; ++a, ++b) {
        int ca = ascii_lower((unsigned char)*a), cb = ascii_lower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        if (!ca) return 0;
    }
}

bool xxsnap_ascii_icontains(const char *haystack, const char *needle)
{
    size_t n, i, j;
    if (!needle || !*needle) return true;
    if (!haystack) return false;
    n = strlen(needle);
    for (i = 0; haystack[i]; ++i) {
        for (j = 0; j < n && haystack[i + j]; ++j)
            if (ascii_lower((unsigned char)haystack[i + j]) != ascii_lower((unsigned char)needle[j])) break;
        if (j == n) return true;
    }
    return false;
}

/* Decodes one UTF-8 sequence. Returns its length and the code point, or 0
 * when the bytes are not a valid sequence. Surrogates (WTF-8) are decoded and
 * flagged so the caller can escape them. */
static size_t utf8_decode(const uint8_t *s, size_t n, uint32_t *cp, bool *surrogate)
{
    uint32_t c;
    size_t len, i;
    *surrogate = false;
    if (!n) return 0;
    if (s[0] < 0x80) {
        *cp = s[0];
        return 1;
    }
    if ((s[0] & 0xE0) == 0xC0) {
        len = 2;
        c = s[0] & 0x1F;
    } else if ((s[0] & 0xF0) == 0xE0) {
        len = 3;
        c = s[0] & 0x0F;
    } else if ((s[0] & 0xF8) == 0xF0) {
        len = 4;
        c = s[0] & 0x07;
    } else return 0;
    if (n < len) return 0;
    for (i = 1; i < len; ++i) {
        if ((s[i] & 0xC0) != 0x80) return 0;
        c = (c << 6) | (s[i] & 0x3F);
    }
    if ((len == 2 && c < 0x80) || (len == 3 && c < 0x800) || (len == 4 && (c < 0x10000 || c > 0x10FFFF))) return 0;
    if (c >= 0xD800 && c <= 0xDFFF) *surrogate = true;
    *cp = c;
    return len;
}

size_t xxsnap_utf8_unit_size(const char *text, size_t remaining)
{
    uint32_t cp;
    bool surrogate;
    size_t len;
    if (!remaining) return 0;
    len = utf8_decode((const uint8_t *)text, remaining, &cp, &surrogate);
    return len && !surrogate ? len : 1;
}

typedef struct xxsnap_casefold_pair { uint32_t source, folded; } xxsnap_casefold_pair;
#include "xxsnap_casefold.inc"

uint32_t xxsnap_unicode_simple_fold(uint32_t scalar)
{
    size_t first = 0, last = XXSNAP_COUNTOF(xxsnap_casefold_pairs);
    if (scalar < 0x80) return (uint32_t)ascii_lower((int)scalar);
    while (first < last) {
        size_t mid = first + (last - first) / 2;
        if (xxsnap_casefold_pairs[mid].source < scalar) first = mid + 1;
        else last = mid;
    }
    return first < XXSNAP_COUNTOF(xxsnap_casefold_pairs) && xxsnap_casefold_pairs[first].source == scalar
        ? xxsnap_casefold_pairs[first].folded : scalar;
}

size_t xxsnap_utf8_folded_unit(const char *text, size_t size, uint32_t *folded)
{
    bool surrogate;
    uint32_t cp;
    size_t n = utf8_decode((const uint8_t *)text, size, &cp, &surrogate);
    if (!n || surrogate) {
        *folded = 0x110000u + (unsigned char)*text;
        return 1;
    }
    *folded = xxsnap_unicode_simple_fold(cp);
    return n;
}

bool xxsnap_utf8_pattern_init(xxsnap_utf8_pattern *pattern, const char *needle, size_t size)
{
    size_t at, count = 0, i;
    memset(pattern, 0, sizeof(*pattern));
    if (!needle && size) return false;
    for (at = 0; at < size; at += xxsnap_utf8_unit_size(needle + at, size - at)) ++count;
    if (!count) return true;
    if (count > SIZE_MAX / sizeof(*pattern->units)) return false;
    pattern->units = (xxsnap_folded_unit *)malloc(count * sizeof(*pattern->units));
    if (!pattern->units) return false;
    pattern->count = count;
    for (at = 0, i = 0; i < count; ++i) {
        uint32_t cp;
        size_t prefix = i ? pattern->units[i - 1].fallback : 0;
        at += xxsnap_utf8_folded_unit(needle + at, size - at, &cp);
        pattern->units[i].scalar = cp;
        while (prefix && pattern->units[prefix].scalar != cp) prefix = pattern->units[prefix - 1].fallback;
        if (i && pattern->units[prefix].scalar == cp) ++prefix;
        pattern->units[i].fallback = prefix;
    }
    return true;
}

void xxsnap_utf8_pattern_free(xxsnap_utf8_pattern *pattern)
{
    free(pattern->units);
    memset(pattern, 0, sizeof(*pattern));
}

bool xxsnap_utf8_contains(const char *text, size_t size, const xxsnap_utf8_pattern *pattern)
{
    size_t at = 0, matched = 0;
    if (!pattern->count) return true;
    if (!text) return false;
    while (at < size) {
        uint32_t cp;
        at += xxsnap_utf8_folded_unit(text + at, size - at, &cp);
        while (matched && pattern->units[matched].scalar != cp) matched = pattern->units[matched - 1].fallback;
        if (pattern->units[matched].scalar == cp) ++matched;
        if (matched == pattern->count) return true;
    }
    return false;
}

static bool escape_name(xxsnap_sb *out, const void *name, size_t size, bool backslashes)
{
    const uint8_t *s = (const uint8_t *)name;
    size_t i = 0;
    if (!xxsnap_sb_reserve(out, size)) return false;
    while (i < size) {
        uint32_t cp;
        bool surrogate;
        size_t len = utf8_decode(s + i, size - i, &cp, &surrogate);
        if (!len) {
            if (!xxsnap_sb_printf(out, "\\x%02X", s[i])) return false;
            ++i;
            continue;
        }
        if (surrogate) {
            if (!xxsnap_sb_printf(out, "\\u%04X", (unsigned)cp)) return false;
        } else if (backslashes && cp == '\\') {
            if (!xxsnap_sb_puts(out, "\\\\")) return false;
        } else if (cp < 0x20 || cp == 0x7F) {
            if (!xxsnap_sb_printf(out, "\\x%02X", (unsigned)cp)) return false;
        } else if (!xxsnap_sb_append(out, s + i, len)) return false;
        i += len;
    }
    return !out->failed;
}

bool xxsnap_escape_name(xxsnap_sb *out, const void *name, size_t size)
{
    return escape_name(out, name, size, false);
}

bool xxsnap_escape_posix_name(xxsnap_sb *out, const void *name, size_t size)
{
    return escape_name(out, name, size, true);
}

bool xxsnap_json_escape(xxsnap_sb *out, const char *text, size_t size)
{
    size_t i;
    for (i = 0; i < size; ++i) {
        unsigned char c = (unsigned char)text[i];
        bool ok;
        switch (c) {
            case '"': ok = xxsnap_sb_puts(out, "\\\""); break;
            case '\\': ok = xxsnap_sb_puts(out, "\\\\"); break;
            case '\n': ok = xxsnap_sb_puts(out, "\\n"); break;
            case '\r': ok = xxsnap_sb_puts(out, "\\r"); break;
            case '\t': ok = xxsnap_sb_puts(out, "\\t"); break;
            default: ok = c < 0x20 ? xxsnap_sb_printf(out, "\\u%04x", c) : xxsnap_sb_putc(out, (char)c);
        }
        if (!ok) return false;
    }
    return true;
}

bool xxsnap_hex(xxsnap_sb *out, const void *data, size_t size)
{
    static const char digits[] = "0123456789abcdef";
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    if (!xxsnap_sb_reserve(out, size * 2)) return false;
    for (i = 0; i < size; ++i) {
        out->data[out->size++] = digits[p[i] >> 4];
        out->data[out->size++] = digits[p[i] & 15];
    }
    out->data[out->size] = 0;
    return true;
}

/* Howard Hinnant's civil_from_days. */
static void civil_from_days(int64_t z, int64_t *y, unsigned *m, unsigned *d)
{
    int64_t era, yoe, doy, mp;
    z += 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    yoe = z - era * 146097;
    yoe = (yoe - yoe / 1460 + yoe / 36524 - yoe / 146096) / 365;
    doy = (z - era * 146097) - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    *d = (unsigned)(doy - (153 * mp + 2) / 5 + 1);
    *m = (unsigned)(mp < 10 ? mp + 3 : mp - 9);
    *y = yoe + era * 400 + (*m <= 2);
}

#define XXSNAP_FILETIME_UNIX_DIFF INT64_C(116444736000000000)

int64_t xxsnap_unix_to_filetime(int64_t seconds, int64_t nanoseconds)
{
    /* Clamp to the FILETIME range instead of overflowing. */
    if (seconds < -11644473600LL) return 0;
    if (seconds > 910692730085LL) return INT64_C(9223372036854775807);
    return seconds * 10000000 + nanoseconds / 100 + XXSNAP_FILETIME_UNIX_DIFF;
}

void xxsnap_utf8_truncate(xxsnap_sb *sb, size_t max)
{
    size_t n;
    if (sb->size <= max || !sb->data) return;
    n = max;
    /* Back off to the first byte of a character. */
    while (n > 0 && ((unsigned char)sb->data[n] & 0xC0) == 0x80) --n;
    sb->size = n;
    sb->data[n] = 0;
}

bool xxsnap_format_filetime(xxsnap_sb *out, int64_t filetime)
{
    int64_t t, secs, days, rem, y;
    int64_t frac;
    unsigned m, d;
    /* Outside 1601..30828: print the raw value (no overflow below). */
    if (filetime < 0 || filetime > INT64_C(9223372036854775807) - XXSNAP_FILETIME_UNIX_DIFF || filetime > INT64_C(2650467743999999999))
        return xxsnap_sb_printf(out, "filetime %lld", (long long)filetime);
    t = filetime - XXSNAP_FILETIME_UNIX_DIFF;
    secs = t >= 0 ? t / 10000000 : -((-t + 9999999) / 10000000);
    frac = t - secs * 10000000;
    days = secs >= 0 ? secs / 86400 : -((-secs + 86399) / 86400);
    rem = secs - days * 86400;
    civil_from_days(days, &y, &m, &d);
    if (frac)
        return xxsnap_sb_printf(out, "%04lld-%02u-%02u %02u:%02u:%02u.%07lldZ", (long long)y, m, d, (unsigned)(rem / 3600), (unsigned)(rem / 60 % 60),
                                (unsigned)(rem % 60), (long long)frac);
    return xxsnap_sb_printf(out, "%04lld-%02u-%02u %02u:%02u:%02uZ", (long long)y, m, d, (unsigned)(rem / 3600), (unsigned)(rem / 60 % 60), (unsigned)(rem % 60));
}

bool xxsnap_join_path(xxsnap_sb *out, const char *parent, char sep, const char *name)
{
    size_t n;
    xxsnap_sb_clear(out);
    if (!parent || !*parent) return xxsnap_sb_puts(out, name);
    /* Children of a flat provider (modules under a process). */
    if (!sep) return xxsnap_sb_puts(out, parent) && xxsnap_sb_puts(out, " > ") && xxsnap_sb_puts(out, name);
    if (!xxsnap_sb_puts(out, parent)) return false;
    n = strlen(parent);
    if (parent[n - 1] != sep && !xxsnap_sb_putc(out, sep)) return false;
    return xxsnap_sb_puts(out, name);
}

bool xxsnap_key_ascii_upper(xxsnap_sb *out, const void *name, size_t size)
{
    const uint8_t *s = (const uint8_t *)name;
    size_t i;
    xxsnap_sb_clear(out);
    if (!xxsnap_sb_reserve(out, size)) return false;
    for (i = 0; i < size; ++i) {
        uint8_t c = s[i];
        out->data[out->size++] = (char)((c >= 'a' && c <= 'z') ? c - 32 : c);
    }
    out->data[out->size] = 0;
    return true;
}

void xxsnap_put_be64(uint8_t *out, uint64_t value)
{
    int i;
    for (i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(value & 0xFF);
        value >>= 8;
    }
}

uint64_t xxsnap_get_be64(const uint8_t *in)
{
    uint64_t v = 0;
    int i;
    for (i = 0; i < 8; ++i) v = (v << 8) | in[i];
    return v;
}

/* ----------------------------------------------------------------- glob */

typedef struct glob_state {
    bool ci, exhausted, backslash_separator;
    unsigned long budget;
    const char *pattern_end, *text_end;
} glob_state;

static bool is_sep(const glob_state *st, char c)
{
    return c == '/' || (st->backslash_separator && c == '\\');
}

/* Exhausting the work budget is permanent and ends every pending loop, so a
 * pathological pattern/text pair costs at most `budget` steps (and fails). */
static bool glob_rec(glob_state *st, const char *p, const char *t)
{
    while (*p) {
        if (st->exhausted || !st->budget) {
            st->exhausted = true;
            return false;
        }
        st->budget--;
        if (p[0] == '*' && p[1] == '*') {
            p += 2;
            while (*p == '*') ++p;
            if (!*p) return true;
            for (;;) {
                if (glob_rec(st, p, t)) return true;
                if (st->exhausted || !*t) return false;
                t += (unsigned char)*t < 0x80 ? 1 : xxsnap_utf8_unit_size(t, (size_t)(st->text_end - t));
            }
        }
        if (*p == '*') {
            ++p;
            if (!*p) {
                return !strchr(t, '/') && (!st->backslash_separator || !strchr(t, '\\'));
            }
            for (;;) {
                if (glob_rec(st, p, t)) return true;
                if (st->exhausted || !*t || is_sep(st, *t)) return false;
                t += (unsigned char)*t < 0x80 ? 1 : xxsnap_utf8_unit_size(t, (size_t)(st->text_end - t));
            }
        }
        if (!*t) return false;
        if (*p == '?') {
            if (is_sep(st, *t)) return false;
            ++p;
            t += (unsigned char)*t < 0x80 ? 1 : xxsnap_utf8_unit_size(t, (size_t)(st->text_end - t));
            continue;
        } else if (is_sep(st, *p)) {
            if (!is_sep(st, *t)) return false;
        } else if (st->ci && ((unsigned char)*p >= 0x80 || (unsigned char)*t >= 0x80)) {
            uint32_t pc, tc;
            size_t pn = xxsnap_utf8_folded_unit(p, (size_t)(st->pattern_end - p), &pc);
            size_t tn = xxsnap_utf8_folded_unit(t, (size_t)(st->text_end - t), &tc);
            if (pc != tc) return false;
            p += pn;
            t += tn;
            continue;
        } else if ((unsigned char)*p >= 0x80) {
            size_t pn = xxsnap_utf8_unit_size(p, (size_t)(st->pattern_end - p));
            size_t tn = xxsnap_utf8_unit_size(t, (size_t)(st->text_end - t));
            if (pn != tn || memcmp(p, t, pn)) return false;
            p += pn;
            t += tn;
            continue;
        } else if (st->ci ? ascii_lower((unsigned char)*p) != ascii_lower((unsigned char)*t) : *p != *t) {
            return false;
        }
        ++p;
        ++t;
    }
    return !*t;
}

bool xxsnap_glob_match_path(const char *pattern, const char *text, bool case_insensitive, char separator)
{
    glob_state st;
    size_t stars = 0;
    const char *q;
    if (!pattern || !text) return false;
    /* Recursion depth is bounded by the number of wildcards. */
    for (q = pattern; *q; ++q)
        if (*q == '*') ++stars;
    if (stars > 32 || (size_t)(q - pattern) > 4096) return false;
    st.ci = case_insensitive;
    st.backslash_separator = separator != '/';
    st.exhausted = false;
    st.budget = 200000;
    st.pattern_end = q;
    st.text_end = text + strlen(text);
    return glob_rec(&st, pattern, text);
}

bool xxsnap_glob_match(const char *pattern, const char *text, bool case_insensitive)
{
    return xxsnap_glob_match_path(pattern, text, case_insensitive, '\\');
}

/* ---------------------------------------------------------------- arena */

typedef struct xxsnap_arena_block {
    struct xxsnap_arena_block *next;
    size_t used, capacity;
    /* data follows, aligned */
} xxsnap_arena_block;

#define XXSNAP_ARENA_ALIGN 16
#define XXSNAP_ARENA_HEADER ((sizeof(xxsnap_arena_block) + XXSNAP_ARENA_ALIGN - 1) & ~(size_t)(XXSNAP_ARENA_ALIGN - 1))

void *xxsnap_arena_alloc(xxsnap_arena *arena, size_t size)
{
    xxsnap_arena_block *b = arena->head;
    size_t need = (size + XXSNAP_ARENA_ALIGN - 1) & ~(size_t)(XXSNAP_ARENA_ALIGN - 1);
    if (size > SIZE_MAX / 2) return NULL;
    if (!need) need = XXSNAP_ARENA_ALIGN;
    if (!b || b->capacity - b->used < need) {
        size_t cap = need > 60000 ? need : 60000;
        b = (xxsnap_arena_block *)malloc(XXSNAP_ARENA_HEADER + cap);
        if (!b) return NULL;
        b->next = arena->head;
        b->used = 0;
        b->capacity = cap;
        arena->head = b;
    }
    b->used += need;
    return (char *)b + XXSNAP_ARENA_HEADER + b->used - need;
}

void *xxsnap_arena_dup(xxsnap_arena *arena, const void *data, size_t size)
{
    char *p = (char *)xxsnap_arena_alloc(arena, size + 1);
    if (!p) return NULL;
    if (size) memcpy(p, data, size);
    p[size] = 0;
    return p;
}

void xxsnap_arena_free(xxsnap_arena *arena)
{
    xxsnap_arena_block *b = arena->head;
    while (b) {
        xxsnap_arena_block *next = b->next;
        free(b);
        b = next;
    }
    arena->head = NULL;
}
