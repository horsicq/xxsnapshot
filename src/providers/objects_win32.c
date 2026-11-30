/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Object Manager namespace provider (Windows only). The directory walk is
 * ported from XWinObj (native/ntobj.c), including its fix for the
 * NtQueryDirectoryObject zero-entry trap. Children are opened relative to
 * their parent's handle with counted names, so names with odd characters
 * (embedded NUL, unpaired surrogates) and paths of any length work. */
#include "../xxsnap_internal.h"

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <stdlib.h>
#include <string.h>

/* NTSTATUS values used here (private names; <winternl.h> is not included). */
#define OBJ_STATUS_SUCCESS ((LONG)0x00000000L)
#define OBJ_STATUS_MORE_ENTRIES ((LONG)0x00000105L)
#define OBJ_STATUS_NO_MORE_ENTRIES ((LONG)0x8000001AL)
#define OBJ_STATUS_NOT_IMPLEMENTED ((LONG)0xC0000002L)
#define OBJ_STATUS_INVALID_PARAMETER ((LONG)0xC000000DL)
#define OBJ_STATUS_NO_MEMORY ((LONG)0xC0000017L)
#define OBJ_STATUS_ACCESS_DENIED ((LONG)0xC0000022L)
#define OBJ_STATUS_BUFFER_TOO_SMALL ((LONG)0xC0000023L)
#define OBJ_STATUS_OBJECT_NAME_INVALID ((LONG)0xC0000033L)
#define OBJ_STATUS_NAME_TOO_LONG ((LONG)0xC0000106L)
#define OBJ_STATUS_CANCELLED ((LONG)0xC0000120L)
#define OBJ_SUCCESS(s) ((LONG)(s) >= 0)

#define OBJ_DIRECTORY_QUERY 0x0001u
#define OBJ_DIRECTORY_TRAVERSE 0x0002u
#define OBJ_SYMBOLIC_LINK_QUERY 0x0001u
#define OBJ_ATTR_CASE_INSENSITIVE 0x00000040u
#define OBJ_INFO_BASIC 0u /* ObjectBasicInformation */

#define OBJ_MAX_DEPTH 256 /* the real namespace is under 10 levels deep */
#define OBJ_QUERY_BUFFER_INITIAL 0x10000u
#define OBJ_QUERY_BUFFER_MAX 0x400000u /* about 20000 entries in one call */
#define OBJ_LINK_BYTES_INITIAL 1024u
#define OBJ_LINK_BYTES_MAX 0xFFFEu /* largest counted UTF-16 string */
#define OBJ_MAX_ENTRIES 16000000u  /* per directory, against endless churn */

typedef struct obj_ustr {
    USHORT Length, MaximumLength;
    WCHAR *Buffer;
} obj_ustr;

typedef struct obj_attributes {
    ULONG Length;
    HANDLE RootDirectory;
    obj_ustr *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} obj_attributes;

typedef struct obj_dir_info {
    obj_ustr Name;
    obj_ustr TypeName;
} obj_dir_info;

typedef struct obj_basic_info {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount, PointerCount, PagedPoolCharge, NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize, TypeInfoSize, SecurityDescriptorSize;
    LARGE_INTEGER CreationTime; /* filled for symbolic links only */
} obj_basic_info;

typedef LONG(NTAPI *obj_open_fn)(HANDLE *, ACCESS_MASK, obj_attributes *);
typedef LONG(NTAPI *obj_query_dir_fn)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);
typedef LONG(NTAPI *obj_query_link_fn)(HANDLE, obj_ustr *, ULONG *);
typedef LONG(NTAPI *obj_query_object_fn)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef LONG(NTAPI *obj_close_fn)(HANDLE);

typedef struct obj_api {
    obj_open_fn open_dir, open_link;
    obj_query_dir_fn query_dir;
    obj_query_link_fn query_link;
    obj_query_object_fn query_object;
    obj_close_fn close;
} obj_api;

static bool obj_api_load(obj_api *nt)
{
    nt->open_dir = (obj_open_fn)xxsnap_win_ntdll("NtOpenDirectoryObject");
    nt->query_dir = (obj_query_dir_fn)xxsnap_win_ntdll("NtQueryDirectoryObject");
    nt->open_link = (obj_open_fn)xxsnap_win_ntdll("NtOpenSymbolicLinkObject");
    nt->query_link = (obj_query_link_fn)xxsnap_win_ntdll("NtQuerySymbolicLinkObject");
    nt->query_object = (obj_query_object_fn)xxsnap_win_ntdll("NtQueryObject");
    nt->close = (obj_close_fn)xxsnap_win_ntdll("NtClose");
    return nt->open_dir && nt->query_dir && nt->close;
}

/* ------------------------------------------------------ directory list */

/* One directory's entries: offsets into a shared UTF-16 pool while the list
 * grows, pointers once it is complete. */
typedef struct obj_entry {
    size_t name_off, name_len, type_off, type_len;
    const WCHAR *name, *type;
} obj_entry;

typedef struct obj_list {
    obj_entry *items;
    size_t count, capacity;
    WCHAR *pool;
    size_t pool_size, pool_capacity;
} obj_list;

static void obj_list_free(obj_list *l)
{
    free(l->items);
    free(l->pool);
    memset(l, 0, sizeof(*l));
}

static bool obj_list_add(obj_list *l, const WCHAR *name, size_t name_len, const WCHAR *type, size_t type_len)
{
    obj_entry *e;
    if (l->count == l->capacity) {
        size_t n = l->capacity ? l->capacity * 2 : 64;
        obj_entry *p = (obj_entry *)realloc(l->items, n * sizeof(obj_entry));
        if (!p) return false;
        l->items = p;
        l->capacity = n;
    }
    if (l->pool_capacity - l->pool_size < name_len + type_len) {
        size_t n = l->pool_capacity ? l->pool_capacity * 2 : 4096;
        WCHAR *p;
        while (n - l->pool_size < name_len + type_len) {
            if (n > ((size_t)256 << 20) / sizeof(WCHAR)) return false; /* 256 MB of names per directory */
            n *= 2;
        }
        p = (WCHAR *)realloc(l->pool, n * sizeof(WCHAR));
        if (!p) return false;
        l->pool = p;
        l->pool_capacity = n;
    }
    e = &l->items[l->count++];
    e->name_off = l->pool_size;
    e->name_len = name_len;
    if (name_len) memcpy(l->pool + l->pool_size, name, name_len * sizeof(WCHAR));
    l->pool_size += name_len;
    e->type_off = l->pool_size;
    e->type_len = type_len;
    if (type_len) memcpy(l->pool + l->pool_size, type, type_len * sizeof(WCHAR));
    l->pool_size += type_len;
    e->name = e->type = NULL;
    return true;
}

static int obj_entry_cmp(const void *pa, const void *pb)
{
    const obj_entry *a = (const obj_entry *)pa, *b = (const obj_entry *)pb;
    size_t n = a->name_len < b->name_len ? a->name_len : b->name_len, i;
    for (i = 0; i < n; ++i)
        if (a->name[i] != b->name[i]) return (uint16_t)a->name[i] < (uint16_t)b->name[i] ? -1 : 1;
    return a->name_len < b->name_len ? -1 : a->name_len > b->name_len ? 1 : 0;
}

/* Resolves the pointers, sorts by exact name and drops repeats: the query
 * context is an index, so an entry can be returned twice when objects come
 * and go between two calls. Returns the number of repeats dropped. */
static size_t obj_list_finish(obj_list *l)
{
    size_t i, out = 0;
    for (i = 0; i < l->count; ++i) {
        l->items[i].name = l->pool + l->items[i].name_off;
        l->items[i].type = l->pool + l->items[i].type_off;
    }
    if (l->count > 1) qsort(l->items, l->count, sizeof(obj_entry), obj_entry_cmp);
    for (i = 0; i < l->count; ++i) {
        if (out && obj_entry_cmp(&l->items[out - 1], &l->items[i]) == 0) continue;
        l->items[out++] = l->items[i];
    }
    i = l->count - out;
    l->count = out;
    return i;
}

/* ------------------------------------------------------------ the walk */

typedef struct obj_walk {
    xxsnap_cap *cap;
    obj_api nt;
    uint8_t *buffer; /* NtQueryDirectoryObject output, shared by every level */
    ULONG buffer_size;
    WCHAR *link; /* symbolic link target buffer */
    size_t link_bytes;
    xxsnap_sb name, key, label, type, target;
    char error[512];
    bool db_failed, oom;
    uint64_t dirs_denied, dirs_error, links_failed, depth_cut, grows;
    char first_denied[600], first_error[600], first_link[600], first_grow[600];
} obj_walk;

static void obj_note(char *slot, size_t capacity, const char *path, const char *error)
{
    if (!slot[0]) snprintf(slot, capacity, "%s: %s", path, error);
}

static LONG obj_open(obj_open_fn fn, HANDLE root, const WCHAR *name, size_t length, ULONG attributes, ACCESS_MASK access, HANDLE *out)
{
    obj_ustr us;
    obj_attributes oa;
    *out = NULL;
    if (!fn) return OBJ_STATUS_NOT_IMPLEMENTED;
    if (length > OBJ_LINK_BYTES_MAX / sizeof(WCHAR)) return OBJ_STATUS_NAME_TOO_LONG;
    us.Length = us.MaximumLength = (USHORT)(length * sizeof(WCHAR));
    us.Buffer = (WCHAR *)name;
    oa.Length = (ULONG)sizeof(oa);
    oa.RootDirectory = root;
    oa.ObjectName = &us;
    oa.Attributes = attributes;
    oa.SecurityDescriptor = NULL;
    oa.SecurityQualityOfService = NULL;
    return fn(out, access, &oa);
}

static bool obj_in_buffer(const obj_walk *w, const obj_ustr *s)
{
    const uint8_t *p = (const uint8_t *)s->Buffer, *end = w->buffer + w->buffer_size;
    if (!s->Length) return true;
    return p >= w->buffer && p < end && (size_t)(end - p) >= s->Length;
}

static bool obj_grow_buffer(obj_walk *w, ULONG n)
{
    uint8_t *p;
    if (n > OBJ_QUERY_BUFFER_MAX) n = OBJ_QUERY_BUFFER_MAX;
    p = (uint8_t *)realloc(w->buffer, n);
    if (!p) return false;
    w->buffer = p;
    w->buffer_size = n;
    return true;
}

/* Reads every entry of an open directory into list. Ported from XWinObj's
 * xobj_enum_directory: STATUS_MORE_ENTRIES with nothing written means the
 * next entry does not fit (a name may be 32767 characters) and the context
 * has not advanced, so the buffer must grow before the same context is asked
 * again, or the loop never ends. Growth is bounded.
 * In addition, a directory that does not fit into the first call is read
 * again from the start with a larger buffer: the context is an index, so
 * objects created or deleted between two calls would make the walk skip or
 * repeat entries. Only directories beyond OBJ_QUERY_BUFFER_MAX are read in
 * several calls (repeats are dropped by obj_list_finish). */
static LONG obj_enum(obj_walk *w, HANDLE dir, const char *path, obj_list *list)
{
    ULONG context = 0;
    BOOLEAN restart = TRUE;
    for (;;) {
        ULONG returned = 0;
        size_t batch = 0;
        bool fresh = list->count == 0 && context == 0;
        const obj_dir_info *info;
        LONG st;
        if (xxsnap_cap_stopped(w->cap)) return OBJ_STATUS_CANCELLED;
        /* A call that writes no entry must not leave the previous directory's
         * entries (whose pointers lie inside the buffer) to be read as ours. */
        if (w->buffer_size >= sizeof(obj_dir_info)) memset(w->buffer, 0, sizeof(obj_dir_info));
        st = w->nt.query_dir(dir, w->buffer, w->buffer_size, FALSE, restart, &context, &returned);
        if (st == OBJ_STATUS_NO_MORE_ENTRIES) return OBJ_STATUS_SUCCESS;
        if (st != OBJ_STATUS_SUCCESS && st != OBJ_STATUS_MORE_ENTRIES && st != OBJ_STATUS_BUFFER_TOO_SMALL) return st;
        restart = FALSE;
        if (st != OBJ_STATUS_BUFFER_TOO_SMALL) {
            for (info = (const obj_dir_info *)w->buffer; (size_t)((const uint8_t *)(info + 1) - w->buffer) <= w->buffer_size && info->Name.Buffer != NULL; ++info) {
                if (!obj_in_buffer(w, &info->Name) || !obj_in_buffer(w, &info->TypeName)) return OBJ_STATUS_INVALID_PARAMETER;
                if (list->count >= OBJ_MAX_ENTRIES) return OBJ_STATUS_NO_MEMORY;
                if (!obj_list_add(list, info->Name.Buffer, info->Name.Length / sizeof(WCHAR), info->TypeName.Buffer ? info->TypeName.Buffer : L"",
                                  info->TypeName.Buffer ? info->TypeName.Length / sizeof(WCHAR) : 0))
                    return OBJ_STATUS_NO_MEMORY;
                ++batch;
            }
            if (st == OBJ_STATUS_SUCCESS) return OBJ_STATUS_SUCCESS;
        }
        if (batch) {
            if (fresh && w->buffer_size < OBJ_QUERY_BUFFER_MAX) {
                if (!obj_grow_buffer(w, w->buffer_size * 4)) return OBJ_STATUS_NO_MEMORY;
                list->count = 0;
                list->pool_size = 0;
                context = 0;
                restart = TRUE;
            }
            continue;
        }
        /* The zero-entry trap: only a giant name gets here, which is itself
         * worth a note. */
        if (w->buffer_size >= OBJ_QUERY_BUFFER_MAX) return OBJ_STATUS_BUFFER_TOO_SMALL;
        if (!obj_grow_buffer(w, returned > w->buffer_size * 2 ? returned : w->buffer_size * 2)) return OBJ_STATUS_NO_MEMORY;
        if (!w->grows++) snprintf(w->first_grow, sizeof(w->first_grow), "%s", path);
    }
}

/* Target of an open symbolic link into w->link; *length in characters. */
static LONG obj_link_target(obj_walk *w, HANDLE link, size_t *length)
{
    size_t bytes = OBJ_LINK_BYTES_INITIAL;
    int attempt;
    *length = 0;
    if (w->link_bytes > bytes + sizeof(WCHAR)) bytes = w->link_bytes - sizeof(WCHAR); /* reuse a grown buffer */
    if (bytes > OBJ_LINK_BYTES_MAX) bytes = OBJ_LINK_BYTES_MAX;
    if (!w->nt.query_link) return OBJ_STATUS_NOT_IMPLEMENTED;
    for (attempt = 0; attempt < 16; ++attempt) {
        obj_ustr us;
        ULONG returned = 0;
        LONG st;
        if (w->link_bytes < bytes + sizeof(WCHAR)) {
            WCHAR *p = (WCHAR *)realloc(w->link, bytes + sizeof(WCHAR));
            if (!p) return OBJ_STATUS_NO_MEMORY;
            w->link = p;
            w->link_bytes = bytes + sizeof(WCHAR);
        }
        us.Length = 0;
        us.MaximumLength = (USHORT)bytes;
        us.Buffer = w->link;
        st = w->nt.query_link(link, &us, &returned);
        if (OBJ_SUCCESS(st)) {
            *length = (us.Length <= bytes ? us.Length : bytes) / sizeof(WCHAR);
            return st;
        }
        if (st != OBJ_STATUS_BUFFER_TOO_SMALL || bytes >= OBJ_LINK_BYTES_MAX) return st;
        bytes = returned > bytes ? returned : bytes * 2;
        if (bytes > OBJ_LINK_BYTES_MAX) bytes = OBJ_LINK_BYTES_MAX;
    }
    return OBJ_STATUS_BUFFER_TOO_SMALL;
}

static bool obj_is_type(const WCHAR *type, size_t length, const WCHAR *what)
{
    size_t n = wcslen(what);
    return length == n && !memcmp(type, what, n * sizeof(WCHAR));
}

static int obj_state_for(LONG st)
{
    return st == OBJ_STATUS_ACCESS_DENIED ? XXSNAP_STATE_DENIED : XXSNAP_STATE_ERROR;
}

static void obj_count_dir_failure(obj_walk *w, int state, const char *path, const char *error)
{
    if (state == XXSNAP_STATE_DENIED) {
        w->dirs_denied++;
        obj_note(w->first_denied, sizeof(w->first_denied), path, error);
    } else {
        w->dirs_error++;
        obj_note(w->first_error, sizeof(w->first_error), path, error);
    }
}

/* name, key and display label of one name into the walk's buffers. */
static bool obj_names(obj_walk *w, const WCHAR *name, size_t length)
{
    xxsnap_sb_clear(&w->name);
    xxsnap_sb_clear(&w->label);
    return xxsnap_win_wtf8(&w->name, name, length) && xxsnap_win_key(&w->key, name, length) &&
           xxsnap_escape_name(&w->label, w->name.data ? w->name.data : "", w->name.size);
}

static xxsnap_status obj_walk_dir(obj_walk *w, int64_t node, HANDLE dir, const char *path, int depth);

/* Emits one entry of a directory (and walks it when it is a directory). */
static xxsnap_status obj_child(obj_walk *w, int64_t parent, HANDLE dir, const obj_entry *e, xxsnap_sb *path, const char *parent_path, int depth)
{
    xxsnap_value v[XXSNAP_OBJ_FIELD_COUNT];
    HANDLE h = NULL;
    LONG st = OBJ_STATUS_SUCCESS;
    int kind, state = XXSNAP_STATE_OK;
    const char *error = NULL;
    int64_t id;
    size_t i;
    bool separator = false;
    xxsnap_status result = XXSNAP_OK;

    if (!obj_names(w, e->name, e->name_len) || !xxsnap_join_path(path, parent_path, '\\', xxsnap_sb_cstr(&w->label))) {
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(w->cap, path->data)) return XXSNAP_OK;
    for (i = 0; i < e->name_len; ++i)
        if (e->name[i] == L'\\') separator = true;
    for (i = 0; i < XXSNAP_OBJ_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    xxsnap_sb_clear(&w->type);
    if (!xxsnap_win_wtf8(&w->type, e->type, e->type_len)) {
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    xxsnap_v_text(&v[XXSNAP_OBJ_TYPE], w->type.data ? w->type.data : "", w->type.size);

    if (obj_is_type(e->type, e->type_len, L"Directory")) kind = XXSNAP_KIND_OBJ_DIRECTORY;
    else if (obj_is_type(e->type, e->type_len, L"SymbolicLink")) kind = XXSNAP_KIND_OBJ_SYMLINK;
    else kind = XXSNAP_KIND_OBJ_OTHER;

    /* An empty name would open the parent itself, a separator would be
     * parsed as a path: never open such entries. */
    if (kind != XXSNAP_KIND_OBJ_OTHER && (e->name_len == 0 || separator)) st = OBJ_STATUS_OBJECT_NAME_INVALID;

    if (kind == XXSNAP_KIND_OBJ_SYMLINK) {
        if (OBJ_SUCCESS(st)) st = obj_open(w->nt.open_link, dir, e->name, e->name_len, 0, OBJ_SYMBOLIC_LINK_QUERY, &h);
        if (OBJ_SUCCESS(st)) {
            size_t length = 0;
            obj_basic_info basic;
            ULONG returned = 0;
            st = obj_link_target(w, h, &length);
            if (OBJ_SUCCESS(st)) {
                xxsnap_sb_clear(&w->target);
                if (!xxsnap_win_wtf8(&w->target, w->link, length)) {
                    w->nt.close(h);
                    w->oom = true;
                    return XXSNAP_OUT_OF_MEMORY;
                }
                xxsnap_v_text(&v[XXSNAP_OBJ_TARGET], w->target.data ? w->target.data : "", w->target.size);
            }
            memset(&basic, 0, sizeof(basic));
            if (w->nt.query_object && OBJ_SUCCESS(w->nt.query_object(h, OBJ_INFO_BASIC, &basic, (ULONG)sizeof(basic), &returned)) && basic.CreationTime.QuadPart > 0)
                xxsnap_v_int(&v[XXSNAP_OBJ_CREATED], basic.CreationTime.QuadPart);
            w->nt.close(h);
            h = NULL;
        }
        if (!OBJ_SUCCESS(st)) {
            char text[400];
            xxsnap_win_error_text(text, sizeof(text), (unsigned long)st);
            snprintf(w->error, sizeof(w->error), "target: %s", text);
            error = w->error;
            state = obj_state_for(st);
            w->links_failed++;
            obj_note(w->first_link, sizeof(w->first_link), path->data, text);
        }
    } else if (kind == XXSNAP_KIND_OBJ_DIRECTORY) {
        /* Paths are copied per level: cap their length so memory stays
         * linear in depth even with 32767-character names. */
        /* The node budget also bounds a directory swapped for a link to an
         * ancestor while the walk runs (NtOpenDirectoryObject cannot refuse
         * to follow links). A real namespace has a few thousand objects. */
        if (depth + 1 >= OBJ_MAX_DEPTH || path->size > 256u * 1024u || xxsnap_cap_count(w->cap) > 4000000u) {
            snprintf(w->error, sizeof(w->error),
                     path->size > 256u * 1024u             ? "not walked: path longer than 256 KB"
                     : xxsnap_cap_count(w->cap) > 4000000u ? "not walked: more than 4000000 objects"
                                                           : "not walked: depth limit %d reached",
                     OBJ_MAX_DEPTH);
            error = w->error;
            state = XXSNAP_STATE_ERROR;
            w->depth_cut++;
        } else {
            if (OBJ_SUCCESS(st)) st = obj_open(w->nt.open_dir, dir, e->name, e->name_len, 0, OBJ_DIRECTORY_QUERY | OBJ_DIRECTORY_TRAVERSE, &h);
            if (!OBJ_SUCCESS(st)) {
                xxsnap_win_error_text(w->error, sizeof(w->error), (unsigned long)st);
                error = w->error;
                state = obj_state_for(st);
                obj_count_dir_failure(w, state, path->data, w->error);
                h = NULL;
            }
        }
    }

    id = xxsnap_cap_emit(w->cap, parent, w->key.data, w->key.size, w->name.data, w->name.size, kind, state, error, v);
    if (!id) {
        if (h) w->nt.close(h);
        w->db_failed = true;
        return XXSNAP_DATABASE_ERROR;
    }
    if (h) {
        char *child_path = xxsnap_strdup(path->data);
        if (!child_path) {
            w->nt.close(h);
            w->oom = true;
            return XXSNAP_OUT_OF_MEMORY;
        }
        result = obj_walk_dir(w, id, h, child_path, depth + 1);
        free(child_path);
        w->nt.close(h);
    }
    return result;
}

/* Emits the children of an open directory node. */
static xxsnap_status obj_walk_dir(obj_walk *w, int64_t node, HANDLE dir, const char *path, int depth)
{
    obj_list list;
    xxsnap_sb child_path;
    xxsnap_status result = XXSNAP_OK;
    LONG st;
    size_t i;

    if (xxsnap_cap_stopped(w->cap)) return XXSNAP_CANCELLED;
    xxsnap_cap_status(w->cap, path);
    memset(&list, 0, sizeof(list));
    st = obj_enum(w, dir, path, &list);
    if (st == OBJ_STATUS_CANCELLED) {
        obj_list_free(&list);
        return XXSNAP_CANCELLED;
    }
    (void)obj_list_finish(&list);
    if (!OBJ_SUCCESS(st)) {
        /* Partial lists are still emitted below; the node records the failure. */
        int state = obj_state_for(st);
        xxsnap_win_error_text(w->error, sizeof(w->error), (unsigned long)st);
        obj_count_dir_failure(w, state, path, w->error);
        if (!xxsnap_cap_set_state(w->cap, node, state, w->error)) {
            obj_list_free(&list);
            w->db_failed = true;
            return XXSNAP_DATABASE_ERROR;
        }
    }
    xxsnap_sb_init(&child_path);
    for (i = 0; i < list.count && result == XXSNAP_OK; ++i) {
        if (xxsnap_cap_stopped(w->cap)) {
            result = XXSNAP_CANCELLED;
            break;
        }
        result = obj_child(w, node, dir, &list.items[i], &child_path, path, depth);
    }
    xxsnap_sb_free(&child_path);
    obj_list_free(&list);
    return result;
}

static void obj_walk_free(obj_walk *w)
{
    free(w->buffer);
    free(w->link);
    xxsnap_sb_free(&w->name);
    xxsnap_sb_free(&w->key);
    xxsnap_sb_free(&w->label);
    xxsnap_sb_free(&w->type);
    xxsnap_sb_free(&w->target);
}

bool xxsnap_objects_available(void)
{
    obj_api nt;
    return obj_api_load(&nt);
}

/* One root: a top-level directory node named as given (trailing separators
 * removed, the namespace root "\" kept), opened case-insensitively. */
static xxsnap_status obj_root(obj_walk *w, const char *root, xxsnap_sb *roots, char ***seen, size_t *seen_count)
{
    xxsnap_value v[XXSNAP_OBJ_FIELD_COUNT];
    wchar_t *wide = xxsnap_win_wide(root);
    size_t length, i;
    HANDLE h = NULL;
    LONG st;
    int state = XXSNAP_STATE_OK;
    const char *error = NULL;
    int64_t id;
    char *path, **grown;
    xxsnap_status result = XXSNAP_OK;

    if (!wide) {
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    length = wcslen(wide);
    while (length > 1 && wide[length - 1] == L'\\') --length;
    if (!length) {
        xxsnap_cap_warning(w->cap, "empty object root ignored");
        free(wide);
        return XXSNAP_OK;
    }
    if (!obj_names(w, wide, length)) {
        free(wide);
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    for (i = 0; i < *seen_count; ++i)
        if (!strcmp((*seen)[i], w->key.data)) {
            xxsnap_cap_warning(w->cap, "duplicate object root ignored: %s", w->label.data);
            free(wide);
            return XXSNAP_OK;
        }
    grown = (char **)realloc(*seen, (*seen_count + 1) * sizeof(char *));
    if (!grown) {
        free(wide);
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    *seen = grown;
    if (!((*seen)[*seen_count] = xxsnap_strdup(w->key.data))) {
        free(wide);
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    ++*seen_count;
    path = xxsnap_strdup(w->label.data);
    if (!path) {
        free(wide);
        w->oom = true;
        return XXSNAP_OUT_OF_MEMORY;
    }
    if (xxsnap_cap_excluded(w->cap, path)) {
        free(path);
        free(wide);
        return XXSNAP_OK;
    }
    if (roots->size) xxsnap_sb_putc(roots, '\n');
    xxsnap_sb_append(roots, w->name.data, w->name.size);

    for (i = 0; i < XXSNAP_OBJ_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    st = obj_open(w->nt.open_dir, NULL, wide, length, OBJ_ATTR_CASE_INSENSITIVE, OBJ_DIRECTORY_QUERY | OBJ_DIRECTORY_TRAVERSE, &h);
    free(wide);
    if (OBJ_SUCCESS(st)) xxsnap_v_str(&v[XXSNAP_OBJ_TYPE], "Directory");
    else {
        xxsnap_win_error_text(w->error, sizeof(w->error), (unsigned long)st);
        error = w->error;
        state = obj_state_for(st);
        obj_count_dir_failure(w, state, path, w->error);
        h = NULL;
    }
    id = xxsnap_cap_emit(w->cap, 0, w->key.data, w->key.size, w->name.data, w->name.size, XXSNAP_KIND_OBJ_DIRECTORY, state, error, v);
    if (!id) {
        if (h) w->nt.close(h);
        free(path);
        w->db_failed = true;
        return XXSNAP_DATABASE_ERROR;
    }
    if (h) {
        result = obj_walk_dir(w, id, h, path, 0);
        w->nt.close(h);
    }
    free(path);
    return result;
}

xxsnap_status xxsnap_objects_capture(xxsnap_cap *cap)
{
    static const char *const default_roots[] = {"\\"};
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    const char *const *roots = default_roots;
    size_t root_count = 1, i, seen_count = 0;
    char **seen = NULL;
    obj_walk w;
    xxsnap_sb root_list;
    xxsnap_status result = XXSNAP_OK;

    memset(&w, 0, sizeof(w));
    w.cap = cap;
    if (!obj_api_load(&w.nt)) return XXSNAP_UNSUPPORTED;
    if (o && o->object_roots && o->object_root_count) {
        roots = o->object_roots;
        root_count = o->object_root_count;
    }
    xxsnap_sb_init(&w.name);
    xxsnap_sb_init(&w.key);
    xxsnap_sb_init(&w.label);
    xxsnap_sb_init(&w.type);
    xxsnap_sb_init(&w.target);
    xxsnap_sb_init(&root_list);
    w.buffer_size = OBJ_QUERY_BUFFER_INITIAL;
    w.buffer = (uint8_t *)malloc(w.buffer_size);
    if (!w.buffer) return XXSNAP_OUT_OF_MEMORY;

    for (i = 0; i < root_count && result == XXSNAP_OK; ++i) {
        if (!roots[i]) continue;
        result = obj_root(&w, roots[i], &root_list, &seen, &seen_count);
    }
    if (result == XXSNAP_OK && xxsnap_cap_stopped(cap)) result = XXSNAP_CANCELLED;
    if (w.db_failed) result = XXSNAP_DATABASE_ERROR;
    else if (result == XXSNAP_CANCELLED && xxsnap_cap_stopped(cap) && !(xxsnap_cap_pd(cap) && xx_pd_is_stopped(xxsnap_cap_pd(cap))))
        result = XXSNAP_DATABASE_ERROR; /* stopped by a failed write, not by the user */

    if (w.dirs_denied) xxsnap_cap_warning(cap, "%llu directories denied (first %s)", (unsigned long long)w.dirs_denied, w.first_denied);
    if (w.dirs_error) xxsnap_cap_warning(cap, "%llu directories unreadable (first %s)", (unsigned long long)w.dirs_error, w.first_error);
    if (w.links_failed) xxsnap_cap_warning(cap, "%llu symbolic link targets unreadable (first %s)", (unsigned long long)w.links_failed, w.first_link);
    if (w.depth_cut) xxsnap_cap_warning(cap, "%llu directories at the depth limit %d not walked", (unsigned long long)w.depth_cut, OBJ_MAX_DEPTH);
    if (w.grows) xxsnap_cap_warning(cap, "%llu directory entries larger than the query buffer (first in %s)", (unsigned long long)w.grows, w.first_grow);
    if (w.oom) xxsnap_cap_warning(cap, "out of memory");
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&root_list));

    for (i = 0; i < seen_count; ++i) free(seen[i]);
    free(seen);
    xxsnap_sb_free(&root_list);
    obj_walk_free(&w);
    return result;
}

#else

bool xxsnap_objects_available(void)
{
    return false;
}
xxsnap_status xxsnap_objects_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}

#endif
