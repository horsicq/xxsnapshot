/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* xxsnapshot - capture the state of a system into a SQLite snapshot file,
 * compare two snapshots into a SQLite diff file, and report the differences.
 *
 * Providers: files (all platforms), registry and Object Manager namespace
 * (Windows), processes, services and drivers (all platforms).
 *
 * All strings are UTF-8. Names that are not valid UTF-8 (unpaired UTF-16
 * surrogates, raw POSIX bytes, registry names with NUL characters) are stored
 * losslessly and escaped only in the display strings this API returns.
 * POSIX file display names escape literal backslashes as \\ and controls or
 * invalid bytes as \xNN (surrogates as \uDXXX), so names remain distinct.
 * Display paths use these escaped names and are not filesystem paths. */
#ifndef XXSNAPSHOT_H
#define XXSNAPSHOT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(XXSNAP_STATIC)
#define XXSNAP_API
#elif defined(_WIN32)
#if defined(XXSNAP_BUILDING_LIBRARY)
#define XXSNAP_API __declspec(dllexport)
#else
#define XXSNAP_API __declspec(dllimport)
#endif
#else
#define XXSNAP_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct xx_pd_struct;

#define XXSNAP_VERSION_STRING "0.1.0"
#define XXSNAP_SCHEMA_VERSION 1
#define XXSNAP_DIFF_SCHEMA_VERSION 1

typedef enum xxsnap_status {
    XXSNAP_OK = 0,
    XXSNAP_INVALID_ARGUMENT,
    XXSNAP_OUT_OF_MEMORY,
    XXSNAP_IO_ERROR,
    XXSNAP_DATABASE_ERROR,
    XXSNAP_BAD_FORMAT,  /* not a snapshot/diff, wrong version, damaged or tampered schema */
    XXSNAP_UNSUPPORTED, /* provider not available on this platform */
    XXSNAP_CANCELLED,
    XXSNAP_ACCESS_DENIED,
    XXSNAP_NOT_FOUND,
    XXSNAP_LIMIT /* a size or count bound was exceeded */
} xxsnap_status;

XXSNAP_API const char *xxsnap_status_string(xxsnap_status status);
XXSNAP_API const char *xxsnap_version(void);

/* ------------------------------------------------------------ providers */

typedef enum xxsnap_provider_id {
    XXSNAP_PROVIDER_FILES = 1,
    XXSNAP_PROVIDER_REGISTRY = 2,
    XXSNAP_PROVIDER_OBJECTS = 4,
    XXSNAP_PROVIDER_PROCESSES = 8,
    XXSNAP_PROVIDER_SERVICES = 16,
    XXSNAP_PROVIDER_DRIVERS = 32
} xxsnap_provider_id;

#define XXSNAP_PROVIDER_ALL 0x3Fu
#define XXSNAP_PROVIDER_COUNT 6

/* "files", "registry", "objects", "processes", "services", "drivers". */
XXSNAP_API const char *xxsnap_provider_name(uint32_t provider);
/* Accepts the names above; returns 0 for an unknown name. */
XXSNAP_API uint32_t xxsnap_provider_from_name(const char *name);
/* Provider index 0..5 to id, and back (-1 when not a single provider bit). */
XXSNAP_API uint32_t xxsnap_provider_at(size_t index);
XXSNAP_API int xxsnap_provider_index(uint32_t provider);
/* True when this build can capture the provider on the running system. */
XXSNAP_API bool xxsnap_provider_available(uint32_t provider);

/* Node kinds. Values are stored in snapshot files and never renumbered. */
typedef enum xxsnap_kind {
    XXSNAP_KIND_FILE = 1,
    XXSNAP_KIND_DIR = 2,
    XXSNAP_KIND_SYMLINK = 3,
    XXSNAP_KIND_JUNCTION = 4, /* Windows mount point */
    XXSNAP_KIND_REPARSE = 5,  /* other reparse point that is not walked */
    XXSNAP_KIND_DEVICE = 6,   /* POSIX character or block device */
    XXSNAP_KIND_FIFO = 7,
    XXSNAP_KIND_SOCKET = 8,
    XXSNAP_KIND_STREAM = 9, /* NTFS alternate data stream (deep mode) */
    XXSNAP_KIND_REG_KEY = 20,
    XXSNAP_KIND_REG_VALUE = 21,
    XXSNAP_KIND_REG_LINK = 22, /* REG_LINK key, recorded and not followed */
    XXSNAP_KIND_OBJ_DIRECTORY = 30,
    XXSNAP_KIND_OBJ_SYMLINK = 31,
    XXSNAP_KIND_OBJ_OTHER = 32,
    XXSNAP_KIND_PROCESS = 40,
    XXSNAP_KIND_MODULE = 41,
    XXSNAP_KIND_SERVICE = 50,
    XXSNAP_KIND_DRIVER = 60
} xxsnap_kind;

XXSNAP_API const char *xxsnap_kind_name(int kind);
/* One letter used in reports: F D L J R C Q Z A K V N O L O P M S D. */
XXSNAP_API char xxsnap_kind_letter(int kind);

/* A node's state describes whether its contents (children) could be read. */
typedef enum xxsnap_node_state {
    XXSNAP_STATE_OK = 0,
    XXSNAP_STATE_DENIED = 1,
    XXSNAP_STATE_ERROR = 2
} xxsnap_node_state;

/* -------------------------------------------------------------- capture */

typedef enum xxsnap_hash_mode {
    XXSNAP_HASH_NONE = 0,
    XXSNAP_HASH_FULL = 1,
    XXSNAP_HASH_MAX_SIZE = 2 /* hash files up to hash_max_size bytes */
} xxsnap_hash_mode;

typedef struct xxsnap_capture_options {
    uint32_t providers;            /* mask; 0 = every provider available here */
    const char *const *file_roots; /* NULL = system drive (Windows) or the system root */
    size_t file_root_count;
    const char *const *registry_roots; /* NULL = HKLM and HKU */
    size_t registry_root_count;
    const char *const *object_roots; /* NULL = "\" */
    size_t object_root_count;
    const char *const *excludes; /* capture-time globs, "provider:pattern" */
    size_t exclude_count;
    xxsnap_hash_mode hash;
    uint64_t hash_max_size;
    uint32_t reg_inline_max; /* registry value bytes stored inline; 0 = 4096 */
    uint32_t threads;        /* 0 = automatic */
    bool deep;               /* per-file opens: file id, owner, streams, xattrs */
    bool one_filesystem;     /* POSIX: stay on the root's device (default true) */
    bool hydrate;            /* Windows: enter cloud folders that recall on open */
    bool all_fixed_volumes;  /* Windows: every local fixed volume */
    bool process_modules;    /* record loaded modules under each process */
} xxsnap_capture_options;

XXSNAP_API void xxsnap_capture_options_init(xxsnap_capture_options *options);

/* Capture into path (written as path.partial and renamed when complete; an
 * existing file at path is replaced). pd may be NULL; xx_pd_stop() cancels.
 * error receives a message on failure; it may be NULL. */
XXSNAP_API xxsnap_status xxsnap_capture(const xxsnap_capture_options *options, const char *path, struct xx_pd_struct *pd, char *error, size_t capacity);

/* ------------------------------------------------------- reading a snapshot */

typedef struct xxsnap_snapshot xxsnap_snapshot;

/* Opens read-only and verifies the file (integrity check, exact schema,
 * version). Snapshots from other machines are treated as untrusted input. */
XXSNAP_API xxsnap_status xxsnap_open(const char *path, xxsnap_snapshot **out, char *error, size_t capacity);
XXSNAP_API void xxsnap_close(xxsnap_snapshot *snapshot);
/* Meta value ("host", "os", "os_version", "created_text", "elevated", "opt.hash", ...)
 * or NULL. The string lives as long as the snapshot. */
XXSNAP_API const char *xxsnap_meta(const xxsnap_snapshot *snapshot, const char *key);
/* Providers captured in this snapshot (mask) and their node counts. */
XXSNAP_API uint32_t xxsnap_providers(const xxsnap_snapshot *snapshot);
XXSNAP_API uint64_t xxsnap_node_count(const xxsnap_snapshot *snapshot, uint32_t provider);
/* Status text and warning recorded for one provider, or NULL. */
XXSNAP_API const char *xxsnap_provider_status(const xxsnap_snapshot *snapshot, uint32_t provider);
XXSNAP_API const char *xxsnap_provider_warning(const xxsnap_snapshot *snapshot, uint32_t provider);

typedef struct xxsnap_node_info {
    int64_t id, parent; /* parent 0 = top level */
    uint32_t provider;
    int kind, state;
    char *name;  /* display name (escaped) */
    char *error; /* NULL unless state != OK */
    int64_t children, descendants;
} xxsnap_node_info;

typedef struct xxsnap_node_list {
    xxsnap_node_info *items;
    size_t count;
} xxsnap_node_list;

typedef struct xxsnap_field {
    char *name;       /* column name, e.g. "size" */
    char *value;      /* formatted, NULL when the value is unknown */
    const void *blob; /* raw bytes for blob fields, else NULL */
    size_t blob_size;
} xxsnap_field;

typedef struct xxsnap_field_list {
    xxsnap_field *items;
    size_t count;
} xxsnap_field_list;

/* Children of parent (0 = top level) in display order, paged. */
XXSNAP_API xxsnap_status xxsnap_children(const xxsnap_snapshot *snapshot, uint32_t provider, int64_t parent, size_t offset, size_t limit, xxsnap_node_list *out);
XXSNAP_API void xxsnap_node_list_free(xxsnap_node_list *list);
XXSNAP_API xxsnap_status xxsnap_node_fields(const xxsnap_snapshot *snapshot, int64_t node, xxsnap_field_list *out);
/* Full display path of a node. Release with xxsnap_free. */
XXSNAP_API char *xxsnap_node_path(const xxsnap_snapshot *snapshot, int64_t node);
/* Path separator of a provider in this snapshot ('\\', '/', or 0 for flat
 * providers whose children are joined with " > "). Lets a tree walk build
 * child paths with xxsnap_child_path instead of one xxsnap_node_path per node. */
XXSNAP_API char xxsnap_path_separator(const xxsnap_snapshot *snapshot, uint32_t provider);
/* parent_path + separator + name (name alone when parent_path is NULL or "").
 * Gives the same result as xxsnap_node_path. Release with xxsnap_free. */
XXSNAP_API char *xxsnap_child_path(const char *parent_path, char separator, const char *name);
XXSNAP_API void xxsnap_field_list_free(xxsnap_field_list *list);
XXSNAP_API void xxsnap_free(void *memory);

/* -------------------------------------------------------------- compare */

typedef enum xxsnap_change_kind {
    XXSNAP_CHANGE_CONTEXT = 0, /* unchanged parent of a change */
    XXSNAP_CHANGE_ADDED = 1,
    XXSNAP_CHANGE_REMOVED = 2,
    XXSNAP_CHANGE_MODIFIED = 3,
    XXSNAP_CHANGE_KIND_CHANGED = 4,
    XXSNAP_CHANGE_ACCESS_CHANGED = 5
} xxsnap_change_kind;

#define XXSNAP_CHANGE_MASK_ALL 0x3Eu /* bits 1..5 */

XXSNAP_API const char *xxsnap_change_name(int change); /* "added", ... */
XXSNAP_API char xxsnap_change_symbol(int change);      /* + - * ~ ! (space for context) */

typedef enum xxsnap_process_match {
    XXSNAP_PROCESS_MATCH_PID = 0,  /* pid + start time */
    XXSNAP_PROCESS_MATCH_IMAGE = 1 /* image path + command line (across reboots) */
} xxsnap_process_match;

typedef struct xxsnap_compare_options {
    uint32_t providers;          /* 0 = every provider present in both */
    const char *const *excludes; /* extra "provider:pattern" globs, compare time */
    size_t exclude_count;
    const char *const *ignore_fields; /* "field" or "provider.field" */
    size_t ignore_field_count;
    const char *const *compare_fields; /* force-compare volatile/hidden fields */
    size_t compare_field_count;
    const char *noise_file; /* extra noise patterns, one per line */
    xxsnap_process_match process_match;
    bool no_default_noise; /* do not apply the built-in noise list */
    bool compare_volatile;
    bool key_times; /* report registry key last-write-only changes */
} xxsnap_compare_options;

XXSNAP_API void xxsnap_compare_options_init(xxsnap_compare_options *options);

/* Compare two snapshot files into diff_path (NULL = a temporary file that is
 * removed by xxsnap_diff_close). On success *out is the open diff (may be
 * NULL when the caller does not want it). */
typedef struct xxsnap_diff xxsnap_diff;
XXSNAP_API xxsnap_status xxsnap_compare(const char *a_path, const char *b_path, const xxsnap_compare_options *options, const char *diff_path, struct xx_pd_struct *pd,
                                        xxsnap_diff **out, char *error, size_t capacity);

/* ----------------------------------------------------------------- diffs */

XXSNAP_API xxsnap_status xxsnap_diff_open(const char *path, xxsnap_diff **out, char *error, size_t capacity);
XXSNAP_API void xxsnap_diff_close(xxsnap_diff *diff);
XXSNAP_API const char *xxsnap_diff_path(const xxsnap_diff *diff);
/* Meta value: "a.host", "b.created_text", "warnings" (newline separated),
 * "noise" (patterns applied), "a.path", ... */
XXSNAP_API const char *xxsnap_diff_meta(const xxsnap_diff *diff, const char *key);
XXSNAP_API uint32_t xxsnap_diff_providers(const xxsnap_diff *diff);

typedef struct xxsnap_summary {
    /* [provider index][change kind] */
    uint64_t top[XXSNAP_PROVIDER_COUNT][6];   /* changes that are not inside an added/removed subtree */
    uint64_t total[XXSNAP_PROVIDER_COUNT][6]; /* including every node of added/removed subtrees */
} xxsnap_summary;
XXSNAP_API xxsnap_status xxsnap_diff_summary(const xxsnap_diff *diff, xxsnap_summary *out);

typedef struct xxsnap_change {
    int64_t id, parent; /* parent 0 = top level */
    uint32_t provider;
    int change, kind, old_kind;  /* old_kind differs from kind for KIND_CHANGED */
    bool inherited;              /* inside an added or removed subtree */
    char *name, *path, *summary; /* display strings */
    int64_t children;            /* change rows directly below */
    int64_t subtree;             /* nodes inside an added/removed subtree */
    int64_t below[6];            /* change rows below by change kind */
} xxsnap_change;

typedef struct xxsnap_change_list {
    xxsnap_change *items;
    size_t count;
} xxsnap_change_list;

typedef struct xxsnap_diff_filter {
    uint32_t providers;        /* 0 = all */
    uint32_t changes;          /* mask of 1 << change kind; 0 = XXSNAP_CHANGE_MASK_ALL */
    const char *path_contains; /* literal UTF-8 substring with Unicode simple case folding. Implies flat. */
    bool flat;                 /* list matching changes by path instead of the tree */
    bool include_inherited;    /* flat lists: also rows inside added/removed subtrees */
} xxsnap_diff_filter;

/* path_contains uses Unicode 17.0.0 default simple case folding (C/S). One
 * scalar maps to one scalar without locale, normalization, Turkic rules or
 * multi-scalar expansions (for example, sharp s does not match "ss").
 * Malformed UTF-8 bytes match identical bytes only, at scalar/byte boundaries.
 * %, _ and backslash are literal characters. Filtering precedes pagination. */

/* Tree mode: children of parent that match (or have matching rows below).
 * Flat mode: parent is ignored; every matching change of a provider in tree
 * (depth-first) order, providers in their fixed order. */
XXSNAP_API xxsnap_status xxsnap_diff_children(const xxsnap_diff *diff, int64_t parent, const xxsnap_diff_filter *filter, size_t offset, size_t limit,
                                              xxsnap_change_list *out);
XXSNAP_API xxsnap_status xxsnap_diff_count(const xxsnap_diff *diff, int64_t parent, const xxsnap_diff_filter *filter, uint64_t *count);
XXSNAP_API void xxsnap_change_list_free(xxsnap_change_list *list);

typedef struct xxsnap_field_change {
    char *field, *before, *after; /* before/after NULL when absent */
    const void *before_blob, *after_blob;
    size_t before_blob_size, after_blob_size;
} xxsnap_field_change;

typedef struct xxsnap_field_change_list {
    xxsnap_field_change *items;
    size_t count;
} xxsnap_field_change_list;

/* Changed fields of a modified/kind-changed row, or every field of an added
 * (after) or removed (before) row. */
XXSNAP_API xxsnap_status xxsnap_diff_fields(const xxsnap_diff *diff, int64_t change, xxsnap_field_change_list *out);
XXSNAP_API void xxsnap_field_change_list_free(xxsnap_field_change_list *list);

/* --------------------------------------------------------------- reports */

typedef enum xxsnap_format {
    XXSNAP_FORMAT_TEXT = 0,
    XXSNAP_FORMAT_JSON = 1,
    XXSNAP_FORMAT_CSV = 2
} xxsnap_format;

/* Returns false to stop writing (reported as XXSNAP_IO_ERROR). */
typedef bool (*xxsnap_write_fn)(void *user, const char *data, size_t size);

typedef struct xxsnap_report_options {
    xxsnap_format format;
    xxsnap_diff_filter filter; /* inherited rows: filter.include_inherited || expand */
    bool expand; /* list every node of added/removed subtrees */
    bool fields; /* text: one line per changed field */
} xxsnap_report_options;

XXSNAP_API void xxsnap_report_options_init(xxsnap_report_options *options);
XXSNAP_API xxsnap_status xxsnap_report(const xxsnap_diff *diff, const xxsnap_report_options *options, xxsnap_write_fn write, void *user);
/* Writes to a file (UTF-8, replaced if it exists); NULL or "-" = stdout. */
XXSNAP_API xxsnap_status xxsnap_report_file(const xxsnap_diff *diff, const xxsnap_report_options *options, const char *path);

/* Built-in noise patterns for an OS name ("Windows", "Linux", "macOS"),
 * newline separated, "provider:pattern". */
XXSNAP_API const char *xxsnap_default_noise(const char *os);

/* General glob: '*' = any run without a separator, '**' = any run,
 * '?' = one UTF-8 code point that is not a separator (each malformed byte
 * counts separately). Case-insensitive matching uses Unicode 17.0.0 default
 * simple case folding (C/S): one scalar per scalar, without normalization,
 * Turkic mappings or multi-scalar expansions. Combining marks count separately.
 * Malformed bytes match identical bytes only, at scalar/byte boundaries.
 * This helper treats '/' and '\\' as equivalent separators. File-provider
 * excludes/noise use source-OS rules internally: only '/' on POSIX, both slash
 * styles on Windows.
 * Provider patterns match the escaped display paths returned by the snapshot API. */
XXSNAP_API bool xxsnap_glob_match(const char *pattern, const char *text, bool case_insensitive);

#ifdef __cplusplus
}
#endif
#endif
