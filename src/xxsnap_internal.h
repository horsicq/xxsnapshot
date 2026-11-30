/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Internal interfaces shared by the core and the providers. */
#ifndef XXSNAP_INTERNAL_H
#define XXSNAP_INTERNAL_H

#include "xxsnapshot/xxsnapshot.h"
#include <xxsql/xxsql.h>
#include <xxfclib/data/xx_pd.h>

#include <stdarg.h>
#include <stdio.h>

#ifdef _WIN32
#include <wchar.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define XXSNAP_COUNTOF(a) (sizeof(a) / sizeof((a)[0]))

/* Hard bounds used when reading untrusted files and when capturing. */
/* A 32767-unit Windows name needs up to 98301 WTF-8 bytes. */
#define XXSNAP_MAX_NAME_BYTES (128u * 1024u)
#define XXSNAP_MAX_TEXT_BYTES (16u * 1024u * 1024u)
#define XXSNAP_MAX_DEPTH 4096
/* The compare engine recurses once per level (a few hundred bytes of stack
 * each); deeper levels are skipped with a warning. */
#define XXSNAP_MAX_COMPARE_DEPTH 1000
#define XXSNAP_BATCH_ROWS 50000

/* ------------------------------------------------------------ strings */

typedef struct xxsnap_sb {
    char *data;
    size_t size, capacity;
    bool failed; /* an allocation failed; contents are truncated */
} xxsnap_sb;

void xxsnap_sb_init(xxsnap_sb *sb);
void xxsnap_sb_free(xxsnap_sb *sb);
void xxsnap_sb_clear(xxsnap_sb *sb);
bool xxsnap_sb_reserve(xxsnap_sb *sb, size_t extra);
bool xxsnap_sb_append(xxsnap_sb *sb, const void *data, size_t size);
bool xxsnap_sb_puts(xxsnap_sb *sb, const char *text);
bool xxsnap_sb_putc(xxsnap_sb *sb, char c);
bool xxsnap_sb_printf(xxsnap_sb *sb, const char *format, ...);
bool xxsnap_sb_vprintf(xxsnap_sb *sb, const char *format, va_list args);
/* Returns the NUL-terminated string and resets sb (caller frees with free()). */
char *xxsnap_sb_take(xxsnap_sb *sb);
const char *xxsnap_sb_cstr(xxsnap_sb *sb); /* never NULL */

/* Shortens to at most max bytes without splitting a UTF-8 sequence. */
void xxsnap_utf8_truncate(xxsnap_sb *sb, size_t max);
char *xxsnap_strdup(const char *text);
char *xxsnap_strndup(const char *text, size_t size);
void xxsnap_set_error(char *error, size_t capacity, const char *format, ...);
int xxsnap_ascii_casecmp(const char *a, const char *b);
bool xxsnap_ascii_icontains(const char *haystack, const char *needle);

/* Display form of a stored name: valid UTF-8 is copied, control characters,
 * NUL and invalid/WTF-8 surrogate sequences become \xNN / \uDXXX escapes. */
bool xxsnap_escape_name(xxsnap_sb *out, const void *name, size_t size);
/* JSON string body escaping (no quotes added); input is display UTF-8. */
bool xxsnap_json_escape(xxsnap_sb *out, const char *text, size_t size);
bool xxsnap_hex(xxsnap_sb *out, const void *data, size_t size);
/* 100 ns intervals since 1601-01-01 UTC to "YYYY-MM-DD hh:mm:ss[.fffffff]Z". */
bool xxsnap_format_filetime(xxsnap_sb *out, int64_t filetime);
int64_t xxsnap_unix_to_filetime(int64_t seconds, int64_t nanoseconds);

/* Path joining for display: parent + separator + name, without doubling a
 * separator the parent already ends with. sep 0 = flat provider: a top-level
 * node is its name alone, a child is "parent > name" (modules of a process). */
bool xxsnap_join_path(xxsnap_sb *out, const char *parent, char sep, const char *name);

/* ------------------------------------------------------------ fields */

typedef enum xxsnap_field_type {
    XXSNAP_FT_INT = 1,
    XXSNAP_FT_TEXT = 3,
    XXSNAP_FT_BLOB = 4
} xxsnap_field_type;

typedef enum xxsnap_field_format {
    XXSNAP_FMT_DEC = 0,
    XXSNAP_FMT_HEX,
    XXSNAP_FMT_TIME, /* 100 ns since 1601 UTC */
    XXSNAP_FMT_SIZE,
    XXSNAP_FMT_BOOL,
    XXSNAP_FMT_WINATTR, /* Windows file attributes */
    XXSNAP_FMT_MODE,    /* POSIX st_mode */
    XXSNAP_FMT_HASH,    /* blob as lowercase hex */
    XXSNAP_FMT_TEXT,
    XXSNAP_FMT_BLOB, /* hex, truncated in text */
    XXSNAP_FMT_REGTYPE,
    XXSNAP_FMT_REGDATA, /* formatted by the row's "type" field */
    XXSNAP_FMT_REPARSE  /* reparse tag name */
} xxsnap_field_format;

typedef enum xxsnap_field_class {
    XXSNAP_FC_NORMAL = 0,
    XXSNAP_FC_VOLATILE = 1, /* stored, compared only with --compare-volatile */
    XXSNAP_FC_HIDDEN = 2    /* stored, compared only when named in compare_fields */
} xxsnap_field_class;

typedef struct xxsnap_field_desc {
    const char *name;
    uint8_t type, format, cls;
} xxsnap_field_desc;

/* One value of a detail row. type is an xxsql_type (NULL/INTEGER/TEXT/BLOB). */
typedef struct xxsnap_value {
    int type;
    int64_t i;
    const void *p;
    size_t size;
} xxsnap_value;

static inline void xxsnap_v_null(xxsnap_value *v)
{
    v->type = XXSQL_NULL;
    v->i = 0;
    v->p = NULL;
    v->size = 0;
}
static inline void xxsnap_v_int(xxsnap_value *v, int64_t x)
{
    v->type = XXSQL_INTEGER;
    v->i = x;
    v->p = NULL;
    v->size = 0;
}
static inline void xxsnap_v_text(xxsnap_value *v, const char *s, size_t n)
{
    v->type = s ? XXSQL_TEXT : XXSQL_NULL;
    v->i = 0;
    v->p = s;
    v->size = s ? n : 0;
}
static inline void xxsnap_v_str(xxsnap_value *v, const char *s);
static inline void xxsnap_v_blob(xxsnap_value *v, const void *p, size_t n)
{
    v->type = p ? XXSQL_BLOB : XXSQL_NULL;
    v->i = 0;
    v->p = p;
    v->size = p ? n : 0;
}

/* A node row with its detail values, as read for comparing and browsing. */
typedef struct xxsnap_row {
    int64_t id, parent;
    const uint8_t *key, *name;
    size_t key_size, name_size;
    int kind, state;
    const char *error;
    int64_t children, descendants;
    uint64_t digest; /* subtree digest of a container (capture time) */
    bool has_digest;
    xxsnap_value *values; /* provider field_count entries */
} xxsnap_row;

/* ------------------------------------------------------------ providers */

typedef struct xxsnap_cap xxsnap_cap;

typedef struct xxsnap_provider_desc {
    uint32_t id;
    const char *name;
    const char *table;     /* detail table */
    char sep;              /* display path separator, 0 = flat list */
    bool case_insensitive; /* for glob matching of display paths */
    const xxsnap_field_desc *fields;
    size_t field_count;
    const char *const *summary_fields; /* shown for added/removed rows; NULL-terminated */
    bool (*available)(void);
    xxsnap_status (*capture)(xxsnap_cap *cap);
    /* Optional: class of field index for a node kind (default: desc cls). */
    int (*field_class)(int kind, size_t field, int cls);
    /* Optional: display label of a node (default: escaped name). */
    bool (*label)(const xxsnap_row *row, xxsnap_sb *out);
} xxsnap_provider_desc;

const xxsnap_provider_desc *xxsnap_provider_desc_get(uint32_t provider);
/* Path separator of file paths captured on an OS ("Windows" -> '\\', any
 * other recorded OS -> '/', unknown -> this build's). */
char xxsnap_files_separator(const char *os);
const xxsnap_provider_desc *xxsnap_provider_desc_at(size_t index);
int xxsnap_field_index(const xxsnap_provider_desc *desc, const char *name);

/* Field indexes. They must match the field tables in xxsnap_providers.c. */
enum {
    XXSNAP_FILE_ATTRIBUTES,
    XXSNAP_FILE_SIZE,
    XXSNAP_FILE_CREATED,
    XXSNAP_FILE_MODIFIED,
    XXSNAP_FILE_ACCESSED,
    XXSNAP_FILE_CHANGED,
    XXSNAP_FILE_MODE,
    XXSNAP_FILE_UID,
    XXSNAP_FILE_GID,
    XXSNAP_FILE_OWNER,
    XXSNAP_FILE_INODE,
    XXSNAP_FILE_DEVICE,
    XXSNAP_FILE_LINKS,
    XXSNAP_FILE_REPARSE_TAG,
    XXSNAP_FILE_TARGET,
    XXSNAP_FILE_FLAGS,
    XXSNAP_FILE_SHA256,
    XXSNAP_FILE_SECURITY,
    XXSNAP_FILE_STREAMS,
    XXSNAP_FILE_XATTRS,
    XXSNAP_FILE_FIELD_COUNT
};
enum {
    XXSNAP_REG_LAST_WRITE,
    XXSNAP_REG_CLASS,
    XXSNAP_REG_LINK_TARGET,
    XXSNAP_REG_TYPE,
    XXSNAP_REG_SIZE,
    XXSNAP_REG_DATA,
    XXSNAP_REG_SHA256,
    XXSNAP_REG_FIELD_COUNT
};
enum {
    XXSNAP_OBJ_TYPE,
    XXSNAP_OBJ_TARGET,
    XXSNAP_OBJ_CREATED,
    XXSNAP_OBJ_FIELD_COUNT
};
enum {
    XXSNAP_PROC_PID,
    XXSNAP_PROC_START_TIME,
    XXSNAP_PROC_PPID,
    XXSNAP_PROC_IMAGE,
    XXSNAP_PROC_PATH,
    XXSNAP_PROC_CMDLINE,
    XXSNAP_PROC_USER,
    XXSNAP_PROC_SESSION,
    XXSNAP_PROC_INTEGRITY,
    XXSNAP_PROC_ARCH,
    XXSNAP_PROC_THREADS,
    XXSNAP_PROC_HANDLES,
    XXSNAP_PROC_PARTIAL,
    XXSNAP_PROC_FIELD_COUNT
};
enum {
    XXSNAP_SVC_DISPLAY,
    XXSNAP_SVC_TYPE,
    XXSNAP_SVC_START_TYPE,
    XXSNAP_SVC_STATE,
    XXSNAP_SVC_PID,
    XXSNAP_SVC_BINARY,
    XXSNAP_SVC_ACCOUNT,
    XXSNAP_SVC_GROUP,
    XXSNAP_SVC_DEPENDS,
    XXSNAP_SVC_DESCRIPTION,
    XXSNAP_SVC_UNIT_PATH,
    XXSNAP_SVC_SHA256,
    XXSNAP_SVC_INSTANCE,
    XXSNAP_SVC_EXTRA,
    XXSNAP_SVC_FIELD_COUNT
};
enum {
    XXSNAP_DRV_PATH,
    XXSNAP_DRV_LOADED,
    XXSNAP_DRV_SIZE,
    XXSNAP_DRV_LOAD_ORDER,
    XXSNAP_DRV_BASE,
    XXSNAP_DRV_SERVICE,
    XXSNAP_DRV_START_TYPE,
    XXSNAP_DRV_STATE,
    XXSNAP_DRV_ALTITUDE,
    XXSNAP_DRV_INSTANCES,
    XXSNAP_DRV_VERSION,
    XXSNAP_DRV_REFCOUNT,
    XXSNAP_DRV_DEPENDS,
    XXSNAP_DRV_SHA256,
    XXSNAP_DRV_EXTRA,
    XXSNAP_DRV_FIELD_COUNT
};

/* Provider entry points (one implementation per platform, stubs elsewhere). */
bool xxsnap_files_available(void);
xxsnap_status xxsnap_files_capture(xxsnap_cap *cap);
bool xxsnap_registry_available(void);
xxsnap_status xxsnap_registry_capture(xxsnap_cap *cap);
bool xxsnap_objects_available(void);
xxsnap_status xxsnap_objects_capture(xxsnap_cap *cap);
bool xxsnap_processes_available(void);
xxsnap_status xxsnap_processes_capture(xxsnap_cap *cap);
bool xxsnap_services_available(void);
xxsnap_status xxsnap_services_capture(xxsnap_cap *cap);
bool xxsnap_drivers_available(void);
xxsnap_status xxsnap_drivers_capture(xxsnap_cap *cap);

/* ---------------------------------------------------- capture context */

/* What a provider may use while capturing. Every call is made on the thread
 * that called the provider's capture function. */
const xxsnap_capture_options *xxsnap_cap_options(const xxsnap_cap *cap);
const xxsnap_provider_desc *xxsnap_cap_provider(const xxsnap_cap *cap);
xx_pd_struct *xxsnap_cap_pd(xxsnap_cap *cap);
/* True when cancellation was requested; the provider returns XXSNAP_CANCELLED. */
bool xxsnap_cap_stopped(xxsnap_cap *cap);
/* Progress text (throttled internally; cheap to call often). */
void xxsnap_cap_status(xxsnap_cap *cap, const char *text);
/* Appends one line to the provider's warning (kept short; capped). */
void xxsnap_cap_warning(xxsnap_cap *cap, const char *format, ...);
/* Records the provider's root list for the snapshot header (newline separated). */
void xxsnap_cap_set_roots(xxsnap_cap *cap, const char *roots);
/* True when the display path matches a capture-time exclude. */
bool xxsnap_cap_excluded(xxsnap_cap *cap, const char *display_path);
/* NULL means "unknown" and is never compared (a value against NULL is not a
 * change). A provider that knows a value is empty must store an empty text or
 * blob, not NULL, or a later non-empty value would go unreported.
 *
 * Adds a node. parent 0 = top level; the parent must have been emitted before.
 * key orders siblings (memcmp) and identifies the node across snapshots;
 * name is the exact name. values has field_count entries or is NULL (all
 * unknown). Returns the new node id (> 0), or 0 after a database failure,
 * which the provider reports by returning XXSNAP_DATABASE_ERROR. */
int64_t xxsnap_cap_emit(xxsnap_cap *cap, int64_t parent, const void *key, size_t key_size, const void *name, size_t name_size, int kind, int state, const char *error,
                        const xxsnap_value *values);
/* Changes the state of an emitted node (for example a directory that turned
 * out to be unreadable once opened). */
bool xxsnap_cap_set_state(xxsnap_cap *cap, int64_t node, int state, const char *error);
uint64_t xxsnap_cap_count(const xxsnap_cap *cap); /* nodes emitted by this provider */

/* Capture with a replacement provider function (tests build synthetic
 * snapshots this way). With a hook, options->providers selects the providers
 * and availability is not checked. */
typedef xxsnap_status (*xxsnap_capture_hook)(xxsnap_cap *cap, uint32_t provider, void *user);
xxsnap_status xxsnap_capture_with(const xxsnap_capture_options *options, const char *path, struct xx_pd_struct *pd, xxsnap_capture_hook hook, void *hook_user,
                                  char *error, size_t capacity);

/* Subtree digests. A row's hash covers its kind, state, key, name and the
 * fields a default comparison looks at (NORMAL class for its kind). A
 * container's digest = its own hash + the sum of mix64(child digest): equal
 * digests on both sides mean a default comparison finds nothing below. */
uint64_t xxsnap_row_hash(const xxsnap_provider_desc *desc, int kind, int state, const void *key, size_t key_size, const void *name, size_t name_size,
                         const xxsnap_value *values);
uint64_t xxsnap_mix64(uint64_t h);

/* Field class after the provider's per-kind override. */
int xxsnap_effective_class(const xxsnap_provider_desc *desc, int kind, size_t field);

/* --------------------------------------------------------------- sort keys */

/* Case-insensitive key (simple upper-casing of every character). The Windows
 * providers use the platform upcase table instead (xxsnap_win_key). */
bool xxsnap_key_ascii_upper(xxsnap_sb *out, const void *name, size_t size);
/* Big-endian encodings, so memcmp orders numbers. */
void xxsnap_put_be64(uint8_t *out, uint64_t value);
uint64_t xxsnap_get_be64(const uint8_t *in);

/* ------------------------------------------------------------- platform */

typedef struct xxsnap_host_info {
    char host[256], os[32], os_version[64], os_build[64], arch[32], privileges[256], user[256];
    bool elevated;
    int64_t boot_time; /* filetime, 0 if unknown */
} xxsnap_host_info;

/* Called once on the capturing thread before any provider runs: resolves
 * cached OS function pointers. Afterwards these helpers are safe to call from
 * provider worker threads: xxsnap_win_wtf8, xxsnap_win_key, xxsnap_win_ntdll,
 * xxsnap_win_error_text, xxsnap_escape_name, xxsnap_sb_*, xx_sha256_*. The
 * xxsnap_cap_* functions are NOT: only the capturing thread may call them. */
void xxsnap_platform_init(void);
/* Fills info; also enables the backup and debug privileges when the process
 * holds them (Windows) and lists what was enabled in info->privileges. */
void xxsnap_platform_host_info(xxsnap_host_info *info, bool enable_privileges);
int64_t xxsnap_platform_now(void); /* filetime, UTC */
bool xxsnap_platform_rename_replace(const char *from, const char *to);
bool xxsnap_platform_remove(const char *path);
bool xxsnap_platform_exists(const char *path);
/* A unique path in the temp directory, ending in suffix. Caller frees. */
char *xxsnap_platform_temp_path(const char *suffix);
const char *xxsnap_platform_os_name(void); /* "Windows", "Linux", "macOS", ... */
unsigned xxsnap_platform_cpu_count(void);
/* Open a FILE for writing a UTF-8 path. */
FILE *xxsnap_platform_fopen(const char *path, const char *mode);

#ifdef _WIN32
/* UTF-8 (WTF-8 accepted) to UTF-16; caller frees with free(). */
wchar_t *xxsnap_win_wide(const char *utf8);
/* UTF-16 to WTF-8 (unpaired surrogates preserved). */
bool xxsnap_win_wtf8(xxsnap_sb *out, const wchar_t *wide, size_t length);
char *xxsnap_win_wtf8_dup(const wchar_t *wide, size_t length);
/* Sort key: every UTF-16 unit upcased with RtlUpcaseUnicodeChar, then WTF-8. */
bool xxsnap_win_key(xxsnap_sb *out, const wchar_t *wide, size_t length);
/* Formats GetLastError()/NTSTATUS for error columns. */
void xxsnap_win_error_text(char *out, size_t capacity, unsigned long code);
/* ntdll function by name (cached). */
void *xxsnap_win_ntdll(const char *name);
/* Expand a few NT path forms (\SystemRoot\, \??\, \DosDevices\, system32\)
 * into a DOS path. Caller frees. */
char *xxsnap_win_normalize_image_path(const wchar_t *path, size_t length);
#endif

/* POSIX helper for the service/driver providers: run argv (argv[0] is an
 * absolute path), capture stdout up to max_bytes within timeout_ms. Returns
 * the output (caller frees) or NULL; *exit_code gets the exit status. */
char *xxsnap_spawn_capture(const char *const *argv, size_t max_bytes, unsigned timeout_ms, int *exit_code);

/* ---------------------------------------------------------------- noise */

typedef struct xxsnap_patterns {
    char **items;                  /* "pattern" without the provider prefix */
    uint32_t *providers;           /* provider bit of each item */
    uint16_t *lit_start, *lit_len; /* literal run after leading "?" chars: a cheap pre-check */
    size_t count, capacity;
} xxsnap_patterns;

void xxsnap_patterns_free(xxsnap_patterns *p);
/* Adds "provider:pattern" lines (one per line; '#' comments, blank lines). */
bool xxsnap_patterns_add_lines(xxsnap_patterns *p, const char *text);
bool xxsnap_patterns_add(xxsnap_patterns *p, const char *line);
bool xxsnap_patterns_match(const xxsnap_patterns *p, uint32_t provider, const char *path, bool case_insensitive);
/* Newline-joined "provider:pattern" list. Caller frees. */
char *xxsnap_patterns_join(const xxsnap_patterns *p);

/* ----------------------------------------------------- database helpers */

/* Schema SQL for snapshot files, generated from the provider tables. */
bool xxsnap_schema_sql(xxsnap_sb *out, bool with_indexes);
bool xxsnap_diff_schema_sql(xxsnap_sb *out, bool with_indexes);
/* Opens read-only and verifies that the file holds exactly the reference
 * schema (built from the same SQL in memory), passes quick_check, and has the
 * expected schema name/version in meta. */
xxsnap_status xxsnap_db_open_verified(const char *path, bool diff, xxsql_db **out, char *error, size_t capacity);
bool xxsnap_db_exec(xxsql_db *db, const char *sql, char *error, size_t capacity);
bool xxsnap_db_set_meta(xxsql_db *db, const char *key, const char *value);
/* Reads every meta row into parallel arrays (caller frees with xxsnap_meta_free). */
typedef struct xxsnap_meta_table {
    char **keys, **values;
    size_t count;
} xxsnap_meta_table;
bool xxsnap_meta_load(xxsql_db *db, xxsnap_meta_table *meta);
const char *xxsnap_meta_find(const xxsnap_meta_table *meta, const char *key);
void xxsnap_meta_free(xxsnap_meta_table *meta);

/* Reads one node row joined with its detail row (statement prepared by
 * xxsnap_row_select_sql). Strings and blobs are copied into arena. */
typedef struct xxsnap_arena {
    struct xxsnap_arena_block *head;
} xxsnap_arena;
void *xxsnap_arena_alloc(xxsnap_arena *arena, size_t size);
void *xxsnap_arena_dup(xxsnap_arena *arena, const void *data, size_t size);
void xxsnap_arena_free(xxsnap_arena *arena);

/* SELECT n.id, n.parent, n.sort_key, n.name, n.kind, n.state, n.error,
 * n.children, n.descendants, n.digest, d.<fields...> FROM node n LEFT JOIN <table> d
 * ON d.id = n.id  + where_order (e.g. "WHERE n.provider=?1 AND n.parent=?2
 * ORDER BY n.sort_key, n.name"). */
bool xxsnap_row_select_sql(xxsnap_sb *out, const xxsnap_provider_desc *desc, const char *where_order);
bool xxsnap_row_read(xxsql_stmt *stmt, const xxsnap_provider_desc *desc, xxsnap_arena *arena, xxsnap_row *row);

/* Formats one field of a row for display. Returns false when the value is
 * unknown (NULL). */
bool xxsnap_format_field(const xxsnap_provider_desc *desc, const xxsnap_row *row, size_t field, xxsnap_sb *out);
bool xxsnap_value_equal(const xxsnap_value *a, const xxsnap_value *b);
/* Display label of a node (provider label callback or escaped name). */
bool xxsnap_row_label(const xxsnap_provider_desc *desc, const xxsnap_row *row, xxsnap_sb *out);
/* Short summary of a row for added/removed lines ("size 12  modified ..."). */
bool xxsnap_row_summary(const xxsnap_provider_desc *desc, const xxsnap_row *row, xxsnap_sb *out);

static inline void xxsnap_v_str(xxsnap_value *v, const char *s)
{
    size_t n = 0;
    if (s)
        while (s[n]) ++n;
    xxsnap_v_text(v, s, n);
}

#ifdef __cplusplus
}
#endif
#endif
