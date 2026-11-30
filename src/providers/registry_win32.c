/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Registry provider (Windows only). The walk uses the native API resolved
 * from ntdll (NtOpenKeyEx, NtEnumerateKey, NtEnumerateValueKey, NtQueryKey,
 * NtQueryValueKey, NtClose) on \REGISTRY, so it sees names with embedded NUL
 * characters and the physical layout without WOW64 redirection. Registry
 * links are opened with OBJ_OPENLINK, recorded with their SymbolicLinkValue
 * and never followed.
 *
 * Tree layout: every root is one top-level key node named by the root string
 * as given ("HKLM", "HKCU\Software\Foo", "\REGISTRY\A"); below a key, its
 * values (sort key 0x02 + folded name) and its subkeys (sort key 0x01 +
 * folded name), so a key and a value with the same name never pair. */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>
#endif

#include "../xxsnap_internal.h"

#if defined(_WIN32)

#include <xxfclib/algo/sha/xx_sha.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------ native API */

typedef LONG xxreg_status;

#define XXREG_OK(s) ((s) >= 0)
#define XXREG_BUFFER_OVERFLOW ((xxreg_status)0x80000005L)
#define XXREG_NO_MORE_ENTRIES ((xxreg_status)0x8000001AL)
#define XXREG_ACCESS_DENIED ((xxreg_status)0xC0000022L)
#define XXREG_BUFFER_TOO_SMALL ((xxreg_status)0xC0000023L)
#define XXREG_NAME_NOT_FOUND ((xxreg_status)0xC0000034L)
#define XXREG_PATH_NOT_FOUND ((xxreg_status)0xC000003AL)
#define XXREG_NO_MEMORY ((xxreg_status)0xC0000017L)
#define XXREG_NAME_TOO_LONG ((xxreg_status)0xC0000106L)

#define XXREG_OBJ_CASE_INSENSITIVE 0x40u
#define XXREG_OBJ_OPENLINK 0x100u
#define XXREG_OPTION_BACKUP_RESTORE 0x4u
#define XXREG_FLAG_LINK 0x2u
#define XXREG_TYPE_LINK 6u

/* KEY_INFORMATION_CLASS / KEY_VALUE_INFORMATION_CLASS values. */
enum {
    XXREG_KEY_NODE_INFO = 1,
    XXREG_KEY_FLAGS_INFO = 5
};
enum {
    XXREG_VALUE_BASIC_INFO = 0,
    XXREG_VALUE_FULL_INFO = 1,
    XXREG_VALUE_PARTIAL_INFO = 2
};

typedef struct xxreg_ustr {
    USHORT Length, MaximumLength;
    PWSTR Buffer;
} xxreg_ustr;

typedef struct xxreg_attributes {
    ULONG Length;
    HANDLE RootDirectory;
    xxreg_ustr *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} xxreg_attributes;

typedef struct xxreg_key_node {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex, ClassOffset, ClassLength, NameLength;
    WCHAR Name[1];
} xxreg_key_node;

typedef struct xxreg_key_flags {
    ULONG Wow64Flags, KeyFlags, ControlFlags;
} xxreg_key_flags;

typedef struct xxreg_value_full {
    ULONG TitleIndex, Type, DataOffset, DataLength, NameLength;
    WCHAR Name[1];
} xxreg_value_full;

typedef struct xxreg_value_basic {
    ULONG TitleIndex, Type, NameLength;
    WCHAR Name[1];
} xxreg_value_basic;

typedef struct xxreg_value_partial {
    ULONG TitleIndex, Type, DataLength;
    UCHAR Data[1];
} xxreg_value_partial;

typedef xxreg_status(NTAPI *xxreg_open_key_ex_fn)(HANDLE *, ACCESS_MASK, xxreg_attributes *, ULONG);
typedef xxreg_status(NTAPI *xxreg_open_key_fn)(HANDLE *, ACCESS_MASK, xxreg_attributes *);
typedef xxreg_status(NTAPI *xxreg_enum_fn)(HANDLE, ULONG, int, PVOID, ULONG, ULONG *);
typedef xxreg_status(NTAPI *xxreg_query_key_fn)(HANDLE, int, PVOID, ULONG, ULONG *);
typedef xxreg_status(NTAPI *xxreg_query_value_fn)(HANDLE, xxreg_ustr *, int, PVOID, ULONG, ULONG *);
typedef xxreg_status(NTAPI *xxreg_close_fn)(HANDLE);
typedef xxreg_status(NTAPI *xxreg_current_user_fn)(xxreg_ustr *);
typedef void(NTAPI *xxreg_free_ustr_fn)(xxreg_ustr *);

typedef struct xxreg_api {
    xxreg_open_key_ex_fn open_ex;
    xxreg_open_key_fn open;
    xxreg_enum_fn enum_key, enum_value;
    xxreg_query_key_fn query_key;
    xxreg_query_value_fn query_value;
    xxreg_close_fn close;
    xxreg_current_user_fn current_user;
    xxreg_free_ustr_fn free_ustr;
} xxreg_api;

/* Resolved once; the values never change (a cache, not mutable state). */
static const xxreg_api *xxreg_get_api(void)
{
    static xxreg_api api;
    static volatile LONG state; /* 0 = not yet, 1 = usable, 2 = unusable */
    if (state == 0) {
        xxreg_api a;
        a.open_ex = (xxreg_open_key_ex_fn)xxsnap_win_ntdll("NtOpenKeyEx");
        a.open = (xxreg_open_key_fn)xxsnap_win_ntdll("NtOpenKey");
        a.enum_key = (xxreg_enum_fn)xxsnap_win_ntdll("NtEnumerateKey");
        a.enum_value = (xxreg_enum_fn)xxsnap_win_ntdll("NtEnumerateValueKey");
        a.query_key = (xxreg_query_key_fn)xxsnap_win_ntdll("NtQueryKey");
        a.query_value = (xxreg_query_value_fn)xxsnap_win_ntdll("NtQueryValueKey");
        a.close = (xxreg_close_fn)xxsnap_win_ntdll("NtClose");
        a.current_user = (xxreg_current_user_fn)xxsnap_win_ntdll("RtlFormatCurrentUserKeyPath");
        a.free_ustr = (xxreg_free_ustr_fn)xxsnap_win_ntdll("RtlFreeUnicodeString");
        api = a;
        InterlockedExchange(&state, ((a.open_ex || a.open) && a.enum_key && a.enum_value && a.query_key && a.query_value && a.close) ? 1 : 2);
    }
    return state == 1 ? &api : NULL;
}

/* ------------------------------------------------------ capture state */

/* Upper bound of one native query buffer (a value's data plus its name). */
#define XXREG_MAX_BUFFER (256u * 1024u * 1024u)
/* The configuration manager limits keys to 512 levels. */
#define XXREG_MAX_DEPTH 1024

typedef struct xxreg_buf {
    uint8_t *p;
    ULONG cap;
} xxreg_buf;

typedef struct xxreg_child {
    size_t name_off, class_off; /* in wchar units into xxreg_children.chars */
    size_t name_len, class_len; /* in wchar units */
    int64_t last_write;
} xxreg_child;

typedef struct xxreg_children {
    xxreg_child *items;
    size_t count, capacity;
    wchar_t *chars;
    size_t nchars, chars_capacity;
} xxreg_children;

typedef struct xxreg_ctx {
    xxsnap_cap *cap;
    const xxreg_api *api;
    size_t inline_max;
    bool has_excludes;
    xxreg_buf kbuf, vbuf;
    xxsnap_sb path; /* display path of the current key */
    xxsnap_sb key, fold, name, label;
    uint64_t keys, values, links;
    uint64_t denied, errors, value_errors, too_deep;
    char first_denied[256], first_error[384];
} xxreg_ctx;

static bool buf_grow(xxreg_buf *b, ULONG need)
{
    ULONG n;
    uint8_t *p;
    if (need <= b->cap) return true;
    if (need > XXREG_MAX_BUFFER) return false;
    n = b->cap ? b->cap : 1024;
    while (n < need) n = n > XXREG_MAX_BUFFER / 2 ? XXREG_MAX_BUFFER : n * 2;
    p = (uint8_t *)realloc(b->p, n);
    if (!p) return false;
    b->p = p;
    b->cap = n;
    return true;
}

typedef enum xxreg_call {
    XXREG_ENUM_KEY,
    XXREG_ENUM_VALUE,
    XXREG_QUERY_KEY,
    XXREG_QUERY_VALUE
} xxreg_call;

/* Length passed on the first try of every query. The kernel's cost of a call
 * grows with the length passed, not with what it returns (measured on this
 * walk: HKU in 1.7 s with 1 KB, 6.3 s with 1 MB), so the buffer that grew for
 * one big value is offered in full only to entries that need it. */
#define XXREG_FIRST_LENGTH 1024u

/* One native query into b, growing the buffer on STATUS_BUFFER_OVERFLOW /
 * STATUS_BUFFER_TOO_SMALL (bounded: the data may grow between calls). On
 * success *got is the number of bytes written. */
static xxreg_status reg_query(const xxreg_api *api, xxreg_call call, HANDLE h, ULONG index, int cls, xxreg_ustr *name, xxreg_buf *b, ULONG *got)
{
    ULONG length = b->cap < XXREG_FIRST_LENGTH ? b->cap : XXREG_FIRST_LENGTH;
    int tries;
    *got = 0;
    for (tries = 0; tries < 12; ++tries) {
        ULONG need = 0;
        xxreg_status st;
        switch (call) {
            case XXREG_ENUM_KEY: st = api->enum_key(h, index, cls, b->p, length, &need); break;
            case XXREG_ENUM_VALUE: st = api->enum_value(h, index, cls, b->p, length, &need); break;
            case XXREG_QUERY_KEY: st = api->query_key(h, cls, b->p, length, &need); break;
            default: st = api->query_value(h, name, cls, b->p, length, &need); break;
        }
        if (st != XXREG_BUFFER_OVERFLOW && st != XXREG_BUFFER_TOO_SMALL) {
            *got = need <= length ? need : length;
            return st;
        }
        if (need > XXREG_MAX_BUFFER) return XXREG_BUFFER_OVERFLOW; /* beyond the bound */
        if (need <= length) need = length < XXREG_MAX_BUFFER / 2 ? (length ? length * 2 : 1024u) : XXREG_MAX_BUFFER;
        else if (need < XXREG_MAX_BUFFER - 256) need += 256; /* room for a little growth */
        if (need <= length) return XXREG_BUFFER_OVERFLOW;
        if (!buf_grow(b, need)) return XXREG_NO_MEMORY;
        length = need;
    }
    return XXREG_BUFFER_OVERFLOW;
}

static void reg_close(xxreg_ctx *c, HANDLE h)
{
    if (h) c->api->close(h);
}

/* Opens name relative to root (or an absolute native path when root is
 * NULL). KEY_READ first; when denied, again with REG_OPTION_BACKUP_RESTORE
 * (SeBackupPrivilege, enabled by the core when the process holds it), then
 * with only the two rights the walk needs. */
static xxreg_status reg_open(xxreg_ctx *c, HANDLE root, const wchar_t *name, size_t length, bool open_link, HANDLE *out)
{
    const xxreg_api *api = c->api;
    xxreg_ustr us;
    xxreg_attributes oa;
    xxreg_status st;
    *out = NULL;
    if (length > 0x7FFF) return XXREG_NAME_TOO_LONG;
    us.Length = us.MaximumLength = (USHORT)(length * sizeof(wchar_t));
    us.Buffer = (PWSTR)name;
    memset(&oa, 0, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.RootDirectory = root;
    oa.ObjectName = &us;
    oa.Attributes = XXREG_OBJ_CASE_INSENSITIVE | (open_link ? XXREG_OBJ_OPENLINK : 0u);
    st = api->open_ex ? api->open_ex(out, KEY_READ, &oa, 0) : api->open(out, KEY_READ, &oa);
    if (XXREG_OK(st) || st != XXREG_ACCESS_DENIED) return st;
    *out = NULL;
    if (api->open_ex && XXREG_OK(api->open_ex(out, KEY_READ, &oa, XXREG_OPTION_BACKUP_RESTORE))) return 0;
    *out = NULL;
    if (XXREG_OK(api->open_ex ? api->open_ex(out, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &oa, 0) : api->open(out, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &oa)))
        return 0;
    *out = NULL;
    return st;
}

/* ---------------------------------------------------------- helpers */

/* Sort key: prefix byte + upcased WTF-8 name. */
static bool make_key(xxreg_ctx *c, uint8_t prefix, const wchar_t *name, size_t length)
{
    xxsnap_sb_clear(&c->key);
    if (!xxsnap_win_key(&c->fold, name, length)) return false;
    return xxsnap_sb_putc(&c->key, (char)prefix) && xxsnap_sb_append(&c->key, c->fold.data, c->fold.size);
}

static bool make_name(xxreg_ctx *c, const wchar_t *name, size_t length)
{
    xxsnap_sb_clear(&c->name);
    return xxsnap_win_wtf8(&c->name, name, length);
}

/* Appends the display label of c->name to c->path (xxsnap_join_path rules:
 * one separator unless the parent already ends with one). Returns the
 * previous length so the caller can restore it. */
static bool path_push(xxreg_ctx *c, bool value, size_t *saved)
{
    *saved = c->path.size;
    xxsnap_sb_clear(&c->label);
    if (value && c->name.size == 0) {
        if (!xxsnap_sb_puts(&c->label, "(Default)")) return false;
    } else if (!xxsnap_escape_name(&c->label, c->name.data, c->name.size)) {
        return false;
    }
    if (c->path.size && c->path.data[c->path.size - 1] != '\\' && !xxsnap_sb_putc(&c->path, '\\')) return false;
    return xxsnap_sb_append(&c->path, c->label.data, c->label.size);
}

static void path_pop(xxreg_ctx *c, size_t saved)
{
    if (c->path.data && saved <= c->path.size) {
        c->path.size = saved;
        c->path.data[saved] = 0;
    }
}

static void note_error(xxreg_ctx *c, const char *path, const char *error)
{
    if (!c->first_error[0]) snprintf(c->first_error, sizeof(c->first_error), "%s: %s", path, error);
}

static void children_free(xxreg_children *l)
{
    free(l->items);
    free(l->chars);
    memset(l, 0, sizeof(*l));
}

static bool children_chars(xxreg_children *l, const void *src, size_t n, size_t *off)
{
    if (l->nchars + n > l->chars_capacity) {
        size_t cap = l->chars_capacity ? l->chars_capacity : 1024;
        wchar_t *p;
        while (cap < l->nchars + n) {
            if (cap > ((size_t)-1) / (2 * sizeof(wchar_t))) return false;
            cap *= 2;
        }
        p = (wchar_t *)realloc(l->chars, cap * sizeof(wchar_t));
        if (!p) return false;
        l->chars = p;
        l->chars_capacity = cap;
    }
    *off = l->nchars;
    if (n) memcpy(l->chars + l->nchars, src, n * sizeof(wchar_t));
    l->nchars += n;
    return true;
}

/* Adds one KEY_NODE_INFORMATION entry; skips an exact repeat of the
 * previous name (a subkey list that shifted under the enumeration). */
static bool children_add(xxreg_children *l, const uint8_t *info, ULONG got)
{
    const xxreg_key_node *ki = (const xxreg_key_node *)info;
    size_t header = offsetof(xxreg_key_node, Name), name_bytes, class_bytes = 0;
    const uint8_t *class_ptr = NULL;
    xxreg_child item;
    if (got < header) return true;
    name_bytes = ki->NameLength;
    if (name_bytes > got - header) name_bytes = got - header;
    if (ki->ClassLength && ki->ClassOffset >= header && ki->ClassOffset < got && ki->ClassLength <= got - ki->ClassOffset) {
        class_ptr = info + ki->ClassOffset;
        class_bytes = ki->ClassLength;
    }
    item.name_len = name_bytes / sizeof(wchar_t);
    item.class_len = class_bytes / sizeof(wchar_t);
    item.last_write = (int64_t)ki->LastWriteTime.QuadPart;
    if (l->count) {
        const xxreg_child *prev = &l->items[l->count - 1];
        if (prev->name_len == item.name_len && !memcmp(l->chars + prev->name_off, info + header, item.name_len * sizeof(wchar_t))) return true;
    }
    if (l->count == l->capacity) {
        size_t cap = l->capacity ? l->capacity * 2 : 64;
        xxreg_child *p;
        if (cap > ((size_t)-1) / sizeof(xxreg_child)) return false;
        p = (xxreg_child *)realloc(l->items, cap * sizeof(xxreg_child));
        if (!p) return false;
        l->items = p;
        l->capacity = cap;
    }
    if (!children_chars(l, info + header, item.name_len, &item.name_off)) return false;
    item.class_off = 0;
    if (item.class_len && !children_chars(l, class_ptr, item.class_len, &item.class_off)) return false;
    l->items[l->count++] = item;
    return true;
}

/* Last-write time and class of an open key (root keys). */
static void query_node(xxreg_ctx *c, HANDLE h, int64_t *last_write, char **class_text)
{
    ULONG got = 0;
    xxreg_status st = reg_query(c->api, XXREG_QUERY_KEY, h, 0, XXREG_KEY_NODE_INFO, NULL, &c->kbuf, &got);
    *last_write = -1;
    *class_text = NULL;
    if (XXREG_OK(st) && got >= offsetof(xxreg_key_node, Name)) {
        const xxreg_key_node *ki = (const xxreg_key_node *)c->kbuf.p;
        *last_write = (int64_t)ki->LastWriteTime.QuadPart;
        if (ki->ClassLength && ki->ClassOffset >= offsetof(xxreg_key_node, Name) && ki->ClassOffset < got && ki->ClassLength <= got - ki->ClassOffset) {
            size_t n = ki->ClassLength / sizeof(wchar_t);
            wchar_t *tmp = (wchar_t *)malloc((n ? n : 1) * sizeof(wchar_t));
            if (tmp) {
                memcpy(tmp, c->kbuf.p + ki->ClassOffset, n * sizeof(wchar_t));
                *class_text = xxsnap_win_wtf8_dup(tmp, n);
                free(tmp);
            }
        }
    }
}

/* Reads a value by name with KeyValuePartialInformation into c->vbuf. */
static const xxreg_value_partial *query_value(xxreg_ctx *c, HANDLE h, const wchar_t *name, ULONG *data_size)
{
    xxreg_ustr us;
    ULONG got = 0;
    xxreg_status st;
    const xxreg_value_partial *pi;
    size_t header = offsetof(xxreg_value_partial, Data);
    us.Length = us.MaximumLength = (USHORT)(wcslen(name) * sizeof(wchar_t));
    us.Buffer = (PWSTR)name;
    st = reg_query(c->api, XXREG_QUERY_VALUE, h, 0, XXREG_VALUE_PARTIAL_INFO, &us, &c->vbuf, &got);
    if (!XXREG_OK(st) || got < header) return NULL;
    pi = (const xxreg_value_partial *)c->vbuf.p;
    *data_size = pi->DataLength <= got - header ? pi->DataLength : (ULONG)(got - header);
    return pi;
}

/* True when the open key is a registry link (REG_FLAG_LINK). Systems
 * without KeyFlagsInformation: a SymbolicLinkValue of type REG_LINK. */
static bool key_is_link(xxreg_ctx *c, HANDLE h)
{
    xxreg_key_flags fi;
    ULONG got = 0, size = 0;
    const xxreg_value_partial *pi;
    memset(&fi, 0, sizeof(fi));
    if (XXREG_OK(c->api->query_key(h, XXREG_KEY_FLAGS_INFO, &fi, sizeof(fi), &got)) && got >= offsetof(xxreg_key_flags, KeyFlags) + sizeof(ULONG))
        return (fi.KeyFlags & XXREG_FLAG_LINK) != 0;
    pi = query_value(c, h, L"SymbolicLinkValue", &size);
    return pi && pi->Type == XXREG_TYPE_LINK;
}

static char *link_target(xxreg_ctx *c, HANDLE h)
{
    ULONG size = 0;
    const xxreg_value_partial *pi = query_value(c, h, L"SymbolicLinkValue", &size);
    size_t n;
    if (!pi) return NULL;
    n = size / sizeof(wchar_t);
    while (n && ((const wchar_t *)(const void *)pi->Data)[n - 1] == 0) --n;
    return xxsnap_win_wtf8_dup((const wchar_t *)(const void *)pi->Data, n);
}

static void key_values(xxsnap_value *v, int64_t last_write, const char *class_text, const char *target)
{
    size_t i;
    for (i = 0; i < XXSNAP_REG_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    if (last_write >= 0) xxsnap_v_int(&v[XXSNAP_REG_LAST_WRITE], last_write);
    if (class_text && *class_text) xxsnap_v_str(&v[XXSNAP_REG_CLASS], class_text);
    if (target) xxsnap_v_str(&v[XXSNAP_REG_LINK_TARGET], target);
}

/* ------------------------------------------------------------ walk */

/* Values of the open key h (node id). A failure that ends the enumeration
 * early is returned in *failure. */
static xxsnap_status walk_values(xxreg_ctx *c, HANDLE h, int64_t id, xxreg_status *failure)
{
    ULONG index;
    size_t header = offsetof(xxreg_value_full, Name);
    for (index = 0;; ++index) {
        ULONG got = 0;
        xxreg_status st;
        size_t name_bytes, saved = 0, i, data_size = 0;
        xxsnap_value v[XXSNAP_REG_FIELD_COUNT];
        const uint8_t *data = NULL;
        uint8_t digest[32];
        int state = XXSNAP_STATE_OK;
        const char *value_error = NULL;

        if ((index & 255) == 255 && xxsnap_cap_stopped(c->cap)) return XXSNAP_CANCELLED;
        st = reg_query(c->api, XXREG_ENUM_VALUE, h, index, XXREG_VALUE_FULL_INFO, NULL, &c->vbuf, &got);
        if (st == XXREG_NO_MORE_ENTRIES) break;
        for (i = 0; i < XXSNAP_REG_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
        if (st == XXREG_BUFFER_OVERFLOW || st == XXREG_NO_MEMORY) {
            /* Data beyond the buffer bound (or no memory for it): name and type only. */
            const xxreg_value_basic *bi;
            size_t bh = offsetof(xxreg_value_basic, Name);
            xxreg_buf small = {NULL, 0};
            bool ok;
            st = reg_query(c->api, XXREG_ENUM_VALUE, h, index, XXREG_VALUE_BASIC_INFO, NULL, &small, &got);
            if (!XXREG_OK(st) || got < bh) {
                free(small.p);
                *failure = st;
                return XXSNAP_OK;
            }
            bi = (const xxreg_value_basic *)small.p;
            name_bytes = bi->NameLength;
            if (name_bytes > got - bh) name_bytes = got - bh;
            xxsnap_v_int(&v[XXSNAP_REG_TYPE], (int64_t)bi->Type);
            ok = make_name(c, bi->Name, name_bytes / sizeof(wchar_t)) && make_key(c, 2, bi->Name, name_bytes / sizeof(wchar_t));
            free(small.p);
            if (!ok) return XXSNAP_OUT_OF_MEMORY;
            value_error = "value data too large to read";
            state = XXSNAP_STATE_ERROR;
            c->value_errors++;
        } else if (!XXREG_OK(st)) {
            /* The key went away or became unreadable mid-walk. */
            *failure = st;
            return XXSNAP_OK;
        } else {
            const xxreg_value_full *vi = (const xxreg_value_full *)c->vbuf.p;
            if (got < header) continue;
            name_bytes = vi->NameLength;
            if (name_bytes > got - header) name_bytes = got - header;
            if (!vi->DataLength) {
                data = (const uint8_t *)""; /* known and empty, not unknown */
            } else if (vi->DataOffset >= header && vi->DataOffset <= got && vi->DataLength <= got - vi->DataOffset) {
                data = c->vbuf.p + vi->DataOffset;
                data_size = vi->DataLength;
            } else {
                data_size = vi->DataLength;
            }
            xxsnap_v_int(&v[XXSNAP_REG_TYPE], (int64_t)vi->Type);
            xxsnap_v_int(&v[XXSNAP_REG_SIZE], (int64_t)data_size);
            if (!data) {
                value_error = "value data outside the returned buffer";
                state = XXSNAP_STATE_ERROR;
                c->value_errors++;
            } else if (data_size <= c->inline_max) {
                xxsnap_v_blob(&v[XXSNAP_REG_DATA], data, data_size);
            } else {
                xx_sha256_memory(data, data_size, digest);
                xxsnap_v_blob(&v[XXSNAP_REG_SHA256], digest, sizeof(digest));
            }
            if (!make_name(c, vi->Name, name_bytes / sizeof(wchar_t)) || !make_key(c, 2, vi->Name, name_bytes / sizeof(wchar_t))) return XXSNAP_OUT_OF_MEMORY;
        }
        if (c->has_excludes) {
            bool excluded;
            if (!path_push(c, true, &saved)) return XXSNAP_OUT_OF_MEMORY;
            excluded = xxsnap_cap_excluded(c->cap, c->path.data);
            path_pop(c, saved);
            if (excluded) continue;
        }
        if (!xxsnap_cap_emit(c->cap, id, c->key.data, c->key.size, c->name.data, c->name.size, XXSNAP_KIND_REG_VALUE, state, value_error, v))
            return XXSNAP_DATABASE_ERROR;
        c->values++;
    }
    return XXSNAP_OK;
}

/* Emits subkey i of list (c->name and c->path already hold its name and
 * display path). *sub is the open handle when its contents are to be walked.
 * Kept out of walk_subkeys so its buffers are not on the stack during the
 * descent. */
static xxsnap_status visit_subkey(xxreg_ctx *c, HANDLE h, const xxreg_children *list, size_t i, int64_t parent, size_t depth, HANDLE *sub, int64_t *sub_id)
{
    const xxreg_child *ch = &list->items[i];
    const wchar_t *name = list->chars + ch->name_off;
    char *class_text = NULL, *target = NULL, open_error[160];
    xxsnap_value v[XXSNAP_REG_FIELD_COUNT];
    xxreg_status st;
    int kind = XXSNAP_KIND_REG_KEY, state = XXSNAP_STATE_OK;

    *sub = NULL;
    *sub_id = 0;
    if (!make_key(c, 1, name, ch->name_len)) return XXSNAP_OUT_OF_MEMORY;
    if ((c->keys++ & 255) == 0) xxsnap_cap_status(c->cap, c->path.data);
    if (ch->class_len && !(class_text = xxsnap_win_wtf8_dup(list->chars + ch->class_off, ch->class_len))) return XXSNAP_OUT_OF_MEMORY;
    open_error[0] = 0;
    st = reg_open(c, h, name, ch->name_len, true, sub);
    if (!XXREG_OK(st)) {
        xxsnap_win_error_text(open_error, sizeof(open_error), (unsigned long)st);
        if (st == XXREG_ACCESS_DENIED) {
            state = XXSNAP_STATE_DENIED;
            if (!c->denied++) snprintf(c->first_denied, sizeof(c->first_denied), "%s", c->path.data);
        } else {
            /* vanished since the enumeration, or unreadable for another reason */
            state = XXSNAP_STATE_ERROR;
            c->errors++;
            note_error(c, c->path.data, open_error);
        }
    } else if (key_is_link(c, *sub)) {
        kind = XXSNAP_KIND_REG_LINK;
        target = link_target(c, *sub);
        c->links++;
        reg_close(c, *sub);
        *sub = NULL;
    } else if (depth + 1 >= XXREG_MAX_DEPTH) {
        state = XXSNAP_STATE_ERROR;
        snprintf(open_error, sizeof(open_error), "deeper than %d levels", XXREG_MAX_DEPTH);
        c->too_deep++;
        reg_close(c, *sub);
        *sub = NULL;
    }
    key_values(v, ch->last_write, class_text, target);
    *sub_id = xxsnap_cap_emit(c->cap, parent, c->key.data, c->key.size, c->name.data, c->name.size, kind, state, open_error[0] ? open_error : NULL, v);
    free(class_text);
    free(target);
    if (!*sub_id) {
        reg_close(c, *sub);
        *sub = NULL;
        return XXSNAP_DATABASE_ERROR;
    }
    return XXSNAP_OK;
}

static xxsnap_status walk_key(xxreg_ctx *c, HANDLE h, int64_t id, size_t depth);

static uint64_t children_hash(const xxreg_children *l, const xxreg_child *ch)
{
    const uint8_t *p = (const uint8_t *)(l->chars + ch->name_off);
    size_t i, n = ch->name_len * sizeof(wchar_t);
    uint64_t h = 1469598103934665603ULL;
    for (i = 0; i < n; ++i) h = (h ^ p[i]) * 1099511628211ULL;
    return h;
}

/* Drops every exact repeat of a name, keeping the first: concurrent changes
 * shift the enumeration index, and children_add only catches a repeat of the
 * previous entry. Returns false when out of memory. */
static bool children_dedupe(xxreg_children *l)
{
    size_t slots = 16, i, kept = 0;
    size_t *table;
    if (l->count < 2) return true;
    while (slots < l->count * 2) slots *= 2;
    table = (size_t *)malloc(slots * sizeof(size_t));
    if (!table) return false;
    for (i = 0; i < slots; ++i) table[i] = (size_t)-1;
    for (i = 0; i < l->count; ++i) {
        const xxreg_child *ch = &l->items[i];
        size_t s = (size_t)(children_hash(l, ch) & (slots - 1));
        bool repeat = false;
        while (table[s] != (size_t)-1) {
            const xxreg_child *o = &l->items[table[s]];
            if (o->name_len == ch->name_len && !memcmp(l->chars + o->name_off, l->chars + ch->name_off, ch->name_len * sizeof(wchar_t))) {
                repeat = true;
                break;
            }
            s = (s + 1) & (slots - 1);
        }
        if (repeat) continue;
        l->items[kept] = *ch;
        table[s] = kept++;
    }
    l->count = kept;
    free(table);
    return true;
}

/* Subkeys of the open key h (node id): the list is read first, then each
 * subkey is opened relative to h by its counted name. */
static xxsnap_status walk_subkeys(xxreg_ctx *c, HANDLE h, int64_t id, size_t depth, xxreg_status *failure)
{
    xxreg_children list;
    xxsnap_status status = XXSNAP_OK;
    ULONG index;
    size_t i;
    memset(&list, 0, sizeof(list));
    for (index = 0;; ++index) {
        ULONG got = 0;
        xxreg_status st = reg_query(c->api, XXREG_ENUM_KEY, h, index, XXREG_KEY_NODE_INFO, NULL, &c->kbuf, &got);
        if (st == XXREG_NO_MORE_ENTRIES) break;
        if (st == XXREG_NO_MEMORY) {
            children_free(&list);
            return XXSNAP_OUT_OF_MEMORY;
        }
        if (!XXREG_OK(st)) {
            *failure = st;
            break;
        }
        if (!children_add(&list, c->kbuf.p, got)) {
            children_free(&list);
            return XXSNAP_OUT_OF_MEMORY;
        }
    }
    if (!children_dedupe(&list)) {
        children_free(&list);
        return XXSNAP_OUT_OF_MEMORY;
    }
    for (i = 0; i < list.count && status == XXSNAP_OK; ++i) {
        const xxreg_child *ch = &list.items[i];
        HANDLE sub = NULL;
        size_t saved = 0;
        int64_t sub_id = 0;
        if (xxsnap_cap_stopped(c->cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        if (!make_name(c, list.chars + ch->name_off, ch->name_len) || !path_push(c, false, &saved)) {
            status = XXSNAP_OUT_OF_MEMORY;
            break;
        }
        if (!c->has_excludes || !xxsnap_cap_excluded(c->cap, c->path.data)) {
            status = visit_subkey(c, h, &list, i, id, depth, &sub, &sub_id);
            if (status == XXSNAP_OK && sub) status = walk_key(c, sub, sub_id, depth + 1);
            reg_close(c, sub);
        }
        path_pop(c, saved);
    }
    children_free(&list);
    return status;
}

/* Records that a key's contents could not be read completely. */
static bool mark_incomplete(xxreg_ctx *c, int64_t id, xxreg_status failure)
{
    char error[160];
    xxsnap_win_error_text(error, sizeof(error), (unsigned long)failure);
    c->errors++;
    note_error(c, c->path.data, error);
    return xxsnap_cap_set_state(c->cap, id, XXSNAP_STATE_ERROR, error);
}

/* Values and subkeys of an emitted, open key. */
static xxsnap_status walk_key(xxreg_ctx *c, HANDLE h, int64_t id, size_t depth)
{
    xxreg_status value_failure = 0, key_failure = 0;
    xxsnap_status st = walk_values(c, h, id, &value_failure);
    if (st == XXSNAP_OK) st = walk_subkeys(c, h, id, depth, &key_failure);
    if (st == XXSNAP_OK && (value_failure || key_failure) && !mark_incomplete(c, id, value_failure ? value_failure : key_failure)) st = XXSNAP_DATABASE_ERROR;
    return st;
}

/* ----------------------------------------------------------- roots */

/* "\REGISTRY\USER\<sid of the current user>" (the caller frees). */
static wchar_t *current_user_path(const xxreg_api *api)
{
    wchar_t *out = NULL;
    HANDLE token = NULL;
    if (api->current_user && api->free_ustr) {
        xxreg_ustr us;
        memset(&us, 0, sizeof(us));
        if (XXREG_OK(api->current_user(&us)) && us.Buffer) {
            size_t n = us.Length / sizeof(wchar_t);
            out = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
            if (out) {
                memcpy(out, us.Buffer, n * sizeof(wchar_t));
                out[n] = 0;
            }
            api->free_ustr(&us);
            if (out) return out;
        }
    }
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) || OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        union {
            TOKEN_USER user;
            uint8_t raw[512];
        } info;
        DWORD got = 0;
        wchar_t *sid = NULL;
        if (GetTokenInformation(token, TokenUser, &info, sizeof(info), &got) && ConvertSidToStringSidW(info.user.User.Sid, &sid)) {
            static const wchar_t prefix[] = L"\\REGISTRY\\USER\\";
            size_t n = wcslen(prefix) + wcslen(sid);
            out = (wchar_t *)malloc((n + 1) * sizeof(wchar_t));
            if (out) {
                wcscpy(out, prefix);
                wcscat(out, sid);
            }
            LocalFree(sid);
        }
        CloseHandle(token);
    }
    return out;
}

static bool prefix_is(const wchar_t *text, const wchar_t *prefix, size_t *rest)
{
    size_t n = wcslen(prefix);
    if (_wcsnicmp(text, prefix, n)) return false;
    if (text[n] != 0 && text[n] != L'\\') return false;
    *rest = n;
    return true;
}

/* Native path of a root string, or NULL with a reason. */
static wchar_t *native_root(const xxreg_api *api, const char *root, const char **why)
{
    static const struct {
        const wchar_t *name;
        const wchar_t *native;
    } map[] = {
        {L"HKLM", L"\\REGISTRY\\MACHINE"},
        {L"HKEY_LOCAL_MACHINE", L"\\REGISTRY\\MACHINE"},
        {L"HKU", L"\\REGISTRY\\USER"},
        {L"HKEY_USERS", L"\\REGISTRY\\USER"},
        {L"HKCC", L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current"},
        {L"HKEY_CURRENT_CONFIG", L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current"},
    };
    wchar_t *w = xxsnap_win_wide(root), *base = NULL, *out;
    const wchar_t *rest = NULL;
    size_t i, n = 0, len;
    *why = NULL;
    if (!w) {
        *why = "out of memory";
        return NULL;
    }
    if (!w[0]) {
        *why = "empty root";
        free(w);
        return NULL;
    }
    if (prefix_is(w, L"HKCR", &n) || prefix_is(w, L"HKEY_CLASSES_ROOT", &n)) {
        *why = "HKCR is a merged view of HKLM\\SOFTWARE\\Classes and HKU\\<sid>_Classes; capture those instead";
        free(w);
        return NULL;
    }
    if (prefix_is(w, L"HKCU", &n) || prefix_is(w, L"HKEY_CURRENT_USER", &n)) {
        base = current_user_path(api);
        if (!base) {
            *why = "the current user's SID is not available";
            free(w);
            return NULL;
        }
        rest = w + n;
    } else if (prefix_is(w, L"\\REGISTRY", &n)) {
        rest = w;
    } else {
        for (i = 0; i < XXSNAP_COUNTOF(map); ++i) {
            if (prefix_is(w, map[i].name, &n)) {
                size_t m = wcslen(map[i].native);
                base = (wchar_t *)malloc((m + 1) * sizeof(wchar_t));
                if (!base) {
                    *why = "out of memory";
                    free(w);
                    return NULL;
                }
                memcpy(base, map[i].native, (m + 1) * sizeof(wchar_t));
                rest = w + n;
                break;
            }
        }
        if (!rest) {
            *why = "unknown root (use HKLM, HKU, HKCU, HKCC or a \\REGISTRY path)";
            free(w);
            return NULL;
        }
    }
    len = (base ? wcslen(base) : 0) + wcslen(rest);
    out = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
    if (!out) {
        *why = "out of memory";
        free(base);
        free(w);
        return NULL;
    }
    out[0] = 0;
    if (base) wcscpy(out, base);
    wcscat(out, rest);
    /* Trailing separators name the same key. */
    while (len > 1 && out[len - 1] == L'\\') out[--len] = 0;
    free(base);
    free(w);
    return out;
}

static xxsnap_status capture_root(xxreg_ctx *c, const char *root, xxsnap_sb *roots, xxsnap_sb *seen_keys)
{
    const char *why = NULL;
    wchar_t *native = native_root(c->api, root, &why), *wroot;
    HANDLE h = NULL;
    xxreg_status st;
    xxsnap_value v[XXSNAP_REG_FIELD_COUNT];
    xxsnap_status status = XXSNAP_OK;
    int64_t id, last_write = -1;
    char *class_text = NULL, error[160];
    int state = XXSNAP_STATE_OK;
    size_t i;

    if (!native) {
        xxsnap_cap_warning(c->cap, "registry root %s skipped: %s", root, why ? why : "invalid");
        return XXSNAP_OK;
    }
    if (c->has_excludes && xxsnap_cap_excluded(c->cap, root)) {
        free(native);
        return XXSNAP_OK;
    }
    wroot = xxsnap_win_wide(root);
    if (!wroot || !make_key(c, 1, wroot, wcslen(wroot)) || !make_name(c, wroot, wcslen(wroot))) {
        free(wroot);
        free(native);
        return XXSNAP_OUT_OF_MEMORY;
    }
    free(wroot);
    /* Two roots with the same key would be one node twice. */
    for (i = 0; i + 4 <= seen_keys->size;) {
        uint32_t n;
        memcpy(&n, seen_keys->data + i, 4);
        if (n == c->key.size && !memcmp(seen_keys->data + i + 4, c->key.data, n)) {
            xxsnap_cap_warning(c->cap, "registry root %s skipped: given twice", root);
            free(native);
            return XXSNAP_OK;
        }
        i += 4 + n;
    }
    {
        uint32_t n = (uint32_t)c->key.size;
        if (!xxsnap_sb_append(seen_keys, &n, 4) || !xxsnap_sb_append(seen_keys, c->key.data, c->key.size)) {
            free(native);
            return XXSNAP_OUT_OF_MEMORY;
        }
    }
    error[0] = 0;
    /* The root itself follows a link (an explicit "HKLM\SYSTEM\CurrentControlSet" means its target). */
    st = reg_open(c, NULL, native, wcslen(native), false, &h);
    free(native);
    if (st == XXREG_NAME_NOT_FOUND || st == XXREG_PATH_NOT_FOUND) {
        /* No node: a root created later then shows up as added. */
        xxsnap_cap_warning(c->cap, "registry root %s does not exist", root);
        return XXSNAP_OK;
    }
    if (!XXREG_OK(st)) {
        xxsnap_win_error_text(error, sizeof(error), (unsigned long)st);
        state = st == XXREG_ACCESS_DENIED ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
        if (state == XXSNAP_STATE_DENIED) {
            if (!c->denied++) snprintf(c->first_denied, sizeof(c->first_denied), "%s", root);
        } else {
            c->errors++;
            note_error(c, root, error);
        }
        h = NULL;
    } else {
        query_node(c, h, &last_write, &class_text);
    }
    key_values(v, last_write, class_text, NULL);
    id = xxsnap_cap_emit(c->cap, 0, c->key.data, c->key.size, c->name.data, c->name.size, XXSNAP_KIND_REG_KEY, state, error[0] ? error : NULL, v);
    free(class_text);
    if (!id) {
        reg_close(c, h);
        return XXSNAP_DATABASE_ERROR;
    }
    c->keys++;
    if (roots->size) xxsnap_sb_putc(roots, '\n');
    xxsnap_sb_puts(roots, root);
    if (h) {
        xxsnap_sb_clear(&c->path);
        if (!xxsnap_sb_puts(&c->path, root)) status = XXSNAP_OUT_OF_MEMORY;
        else {
            xxsnap_cap_status(c->cap, root);
            status = walk_key(c, h, id, 0);
        }
        reg_close(c, h);
    }
    return status;
}

/* ------------------------------------------------------------ entry */

bool xxsnap_registry_available(void)
{
    return xxreg_get_api() != NULL;
}

xxsnap_status xxsnap_registry_capture(xxsnap_cap *cap)
{
    static const char *const default_roots[] = {"HKLM", "HKU"};
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    const char *const *roots = default_roots;
    size_t root_count = XXSNAP_COUNTOF(default_roots), i;
    xxreg_ctx c;
    xxsnap_sb done, seen;
    xxsnap_status status = XXSNAP_OK;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    c.api = xxreg_get_api();
    if (!c.api) return XXSNAP_UNSUPPORTED;
    c.inline_max = o->reg_inline_max ? o->reg_inline_max : 4096u;
    if (c.inline_max > XXSNAP_MAX_TEXT_BYTES) c.inline_max = XXSNAP_MAX_TEXT_BYTES; /* what a reader keeps */
    c.has_excludes = o->excludes && o->exclude_count;
    if (o->registry_roots && o->registry_root_count) {
        roots = o->registry_roots;
        root_count = o->registry_root_count;
    }
    xxsnap_sb_init(&done);
    xxsnap_sb_init(&seen);
    if (!buf_grow(&c.kbuf, 1024) || !buf_grow(&c.vbuf, 16384)) status = XXSNAP_OUT_OF_MEMORY;
    for (i = 0; i < root_count && status == XXSNAP_OK; ++i) {
        if (!roots[i]) continue;
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = capture_root(&c, roots[i], &done, &seen);
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&done));
    if (c.denied) xxsnap_cap_warning(cap, "%llu registry keys denied (first: %s)", (unsigned long long)c.denied, c.first_denied);
    if (c.errors) xxsnap_cap_warning(cap, "%llu registry keys could not be read completely (first: %s)", (unsigned long long)c.errors, c.first_error);
    if (c.value_errors) xxsnap_cap_warning(cap, "%llu registry values could not be read", (unsigned long long)c.value_errors);
    if (c.too_deep) xxsnap_cap_warning(cap, "%llu registry keys deeper than %d levels were not walked", (unsigned long long)c.too_deep, XXREG_MAX_DEPTH);
    free(c.kbuf.p);
    free(c.vbuf.p);
    xxsnap_sb_free(&c.path);
    xxsnap_sb_free(&c.key);
    xxsnap_sb_free(&c.fold);
    xxsnap_sb_free(&c.name);
    xxsnap_sb_free(&c.label);
    xxsnap_sb_free(&done);
    xxsnap_sb_free(&seen);
    return status;
}

#else

bool xxsnap_registry_available(void)
{
    return false;
}
xxsnap_status xxsnap_registry_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}

#endif
