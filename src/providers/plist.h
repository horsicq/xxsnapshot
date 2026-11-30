/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Minimal bounded property-list reader (XML and binary "bplist00") for the
 * launchd job files read by the macOS services provider. Pure C: it builds
 * and is tested on every platform.
 *
 * The input is untrusted. Limits: at most XXSNAP_PLIST_MAX_INPUT bytes, at
 * most XXSNAP_PLIST_MAX_OBJECTS decoded objects, containers nested at most
 * XXSNAP_PLIST_MAX_DEPTH deep. Every binary offset and object reference is
 * range-checked and reference cycles are rejected. Binary objects referenced
 * more than once are decoded once and shared, so the result is a DAG (never a
 * cycle): walk it with your own depth bound. */
#ifndef XXSNAP_PLIST_H
#define XXSNAP_PLIST_H

#include "xxsnapshot/xxsnapshot.h"

#ifdef __cplusplus
extern "C" {
#endif

#define XXSNAP_PLIST_MAX_INPUT (1024u * 1024u)
#define XXSNAP_PLIST_MAX_OBJECTS 100000u
#define XXSNAP_PLIST_MAX_DEPTH 64u

typedef enum xxsnap_plist_type {
    XXSNAP_PLIST_OTHER = 0, /* data, date, real, uid, null: recognised, value not kept */
    XXSNAP_PLIST_DICT = 1,
    XXSNAP_PLIST_ARRAY = 2, /* also binary sets and ordered sets */
    XXSNAP_PLIST_STRING = 3,
    XXSNAP_PLIST_INTEGER = 4,
    XXSNAP_PLIST_BOOL = 5
} xxsnap_plist_type;

typedef struct xxsnap_plist_value xxsnap_plist_value;
struct xxsnap_plist_value {
    int type;                               /* xxsnap_plist_type */
    int64_t integer;                        /* INTEGER; BOOL 0 or 1 */
    const char *text;                       /* STRING: UTF-8 (WTF-8 for lone surrogates), NUL-terminated */
    size_t text_size;                       /* bytes, without the terminating NUL (NUL may occur inside) */
    size_t count;                           /* ARRAY items, DICT entries */
    const xxsnap_plist_value *const *items; /* ARRAY items, DICT values */
    const xxsnap_plist_value *const *keys;  /* DICT keys (STRING values) */
};

typedef struct xxsnap_plist xxsnap_plist;

/* Parses data. Returns XXSNAP_OK, XXSNAP_BAD_FORMAT (malformed, truncated,
 * out-of-range offset or reference, cycle), XXSNAP_LIMIT (a bound above was
 * exceeded), XXSNAP_OUT_OF_MEMORY or XXSNAP_INVALID_ARGUMENT. error (may be
 * NULL) receives a short reason. *out is NULL on failure. */
xxsnap_status xxsnap_plist_parse(const void *data, size_t size, xxsnap_plist **out, char *error, size_t capacity);
void xxsnap_plist_free(xxsnap_plist *plist);
const xxsnap_plist_value *xxsnap_plist_root(const xxsnap_plist *plist);
/* Objects decoded (each shared binary object counts once). */
size_t xxsnap_plist_object_count(const xxsnap_plist *plist);
/* True for "bplist00" input, false for XML. */
bool xxsnap_plist_is_binary(const xxsnap_plist *plist);

/* Value of key in a dictionary, or NULL (not a dictionary, or key missing). */
const xxsnap_plist_value *xxsnap_plist_dict_get(const xxsnap_plist_value *dict, const char *key);
/* Convenience accessors: NULL / false when the value is missing or of another type. */
const char *xxsnap_plist_string(const xxsnap_plist_value *value);
bool xxsnap_plist_bool(const xxsnap_plist_value *value, bool *out);

#ifdef __cplusplus
}
#endif
#endif
