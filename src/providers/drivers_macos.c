/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Drivers provider, macOS: loaded kexts through KextManagerCopyLoadedKextInfo
 * (IOKit; only when XXSNAPSHOT_HAVE_IOKIT is defined, which CMake does when it
 * finds IOKit and CoreFoundation), plus system extensions (DriverKit, network,
 * endpoint security) from `/usr/bin/systemextensionsctl list`, parsed
 * leniently. One flat record per kext or extension; key = name bytes (the
 * bundle identifier; a second entry with the same identifier, for example an
 * old extension version waiting for uninstall, gets " (version)" appended).
 * NEVER RUN (no Mac here). Cross-compiled warning-free for arm64 and x86_64
 * macOS 13 with zig cc without IOKit; the IOKit part was syntax-checked only,
 * against declarations-only CoreFoundation/KextManager stand-ins
 * (F:\ownCloud_build\CXSnapShot\mac_check\iokit_check.sh), never linked
 * against the real frameworks. Unverified: the info dictionary keys (OSBundlePath,
 * OSBundleExecutablePath, OSBundleLoadSize, OSBundleLoadAddress,
 * OSBundleLoadTag, OSBundleRetainCount, OSBundleStarted, OSBundleDependencies,
 * OSBundleUUID, OSKernelResource) on current macOS, and the
 * systemextensionsctl column layout (tab separated: enabled, active, teamID,
 * "bundleID (version)", name, "[state]") on each macOS version. */
#include "../xxsnap_internal.h"

#if defined(__APPLE__)

#include <xxfclib/algo/sha/xx_sha.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(XXSNAPSHOT_HAVE_IOKIT)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/kext/KextManager.h>
#endif

#define MDRV_SYSEXTCTL "/usr/bin/systemextensionsctl"
#define MDRV_HASH_LIMIT (64ull * 1024u * 1024u)
#define MDRV_IO_CHUNK (256u * 1024u)

typedef struct mdrv_rec {
    char *name, *path, *exec_path, *version, *state, *start_type, *depends;
    xxsnap_sb extra;
    int64_t size, tag, base, refcount;
    bool has_size, has_tag, has_base, has_refcount, loaded;
    int64_t *dep_tags;
    size_t dep_count;
} mdrv_rec;

typedef struct mdrv_ctx {
    xxsnap_cap *cap;
    mdrv_rec *recs;
    size_t count, capacity;
    bool hash, got_kexts, got_sysext, out_of_memory;
    uint64_t hash_limit;
    uint8_t *io;
    size_t hash_failures, hash_too_big;
    xxsnap_sb hash_first;
} mdrv_ctx;

static mdrv_rec *mdrv_new(mdrv_ctx *c)
{
    mdrv_rec *r;
    if (c->count == c->capacity) {
        size_t n = c->capacity ? c->capacity * 2 : 256;
        mdrv_rec *p = (mdrv_rec *)realloc(c->recs, n * sizeof(mdrv_rec));
        if (!p) {
            c->out_of_memory = true;
            return NULL;
        }
        c->recs = p;
        c->capacity = n;
    }
    r = &c->recs[c->count++];
    memset(r, 0, sizeof(*r));
    xxsnap_sb_init(&r->extra);
    return r;
}

static void mdrv_extra(mdrv_rec *r, const char *name, const char *value)
{
    if (r->extra.size) xxsnap_sb_puts(&r->extra, "; ");
    xxsnap_sb_puts(&r->extra, name);
    if (value) {
        xxsnap_sb_putc(&r->extra, '=');
        xxsnap_sb_puts(&r->extra, value);
    }
}

static char *mdrv_trim(char *s)
{
    size_t n;
    while (*s == ' ' || *s == '\t') ++s;
    n = strlen(s);
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) s[--n] = 0;
    return s;
}

/* ------------------------------------------------------------------ kexts */

#if defined(XXSNAPSHOT_HAVE_IOKIT)

static char *mdrv_cfstring(CFTypeRef v)
{
    CFIndex len, max;
    char *buf;
    if (!v || CFGetTypeID(v) != CFStringGetTypeID()) return NULL;
    len = CFStringGetLength((CFStringRef)v);
    max = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    if (max <= 0 || max > (CFIndex)XXSNAP_MAX_TEXT_BYTES) return NULL;
    buf = (char *)malloc((size_t)max);
    if (!buf) return NULL;
    if (!CFStringGetCString((CFStringRef)v, buf, max, kCFStringEncodingUTF8)) {
        free(buf);
        return NULL;
    }
    return buf;
}

static bool mdrv_cfnumber(CFTypeRef v, int64_t *out)
{
    long long x = 0;
    if (!v || CFGetTypeID(v) != CFNumberGetTypeID()) return false;
    if (!CFNumberGetValue((CFNumberRef)v, kCFNumberLongLongType, &x)) return false;
    *out = (int64_t)x;
    return true;
}

static bool mdrv_cfbool(CFTypeRef v)
{
    return v && CFGetTypeID(v) == CFBooleanGetTypeID() && CFBooleanGetValue((CFBooleanRef)v);
}

static void mdrv_add_kext(mdrv_ctx *c, CFTypeRef key, CFDictionaryRef info)
{
    mdrv_rec *r;
    char *id = mdrv_cfstring(key);
    CFTypeRef deps, uuid;
    if (!id) id = mdrv_cfstring(CFDictionaryGetValue(info, CFSTR("CFBundleIdentifier")));
    if (!id) return;
    r = mdrv_new(c);
    if (!r) {
        free(id);
        return;
    }
    r->name = id;
    r->loaded = true;
    r->path = mdrv_cfstring(CFDictionaryGetValue(info, CFSTR("OSBundlePath")));
    r->exec_path = mdrv_cfstring(CFDictionaryGetValue(info, CFSTR("OSBundleExecutablePath")));
    r->version = mdrv_cfstring(CFDictionaryGetValue(info, CFSTR("CFBundleVersion")));
    r->has_size = mdrv_cfnumber(CFDictionaryGetValue(info, CFSTR("OSBundleLoadSize")), &r->size);
    r->has_tag = mdrv_cfnumber(CFDictionaryGetValue(info, CFSTR("OSBundleLoadTag")), &r->tag);
    r->has_base = mdrv_cfnumber(CFDictionaryGetValue(info, CFSTR("OSBundleLoadAddress")), &r->base) && r->base != 0;
    r->has_refcount = mdrv_cfnumber(CFDictionaryGetValue(info, CFSTR("OSBundleRetainCount")), &r->refcount);
    r->state = xxsnap_strdup(mdrv_cfbool(CFDictionaryGetValue(info, CFSTR("OSBundleStarted"))) ? "started" : "loaded");
    deps = CFDictionaryGetValue(info, CFSTR("OSBundleDependencies"));
    if (deps && CFGetTypeID(deps) == CFArrayGetTypeID()) {
        CFIndex n = CFArrayGetCount((CFArrayRef)deps), i;
        if (n > 0 && n < 65536) {
            r->dep_tags = (int64_t *)calloc((size_t)n, sizeof(int64_t));
            for (i = 0; r->dep_tags && i < n; ++i)
                if (mdrv_cfnumber(CFArrayGetValueAtIndex((CFArrayRef)deps, i), &r->dep_tags[r->dep_count])) r->dep_count++;
        }
    }
    mdrv_extra(r, "type", "kext");
    uuid = CFDictionaryGetValue(info, CFSTR("OSBundleUUID"));
    if (uuid && CFGetTypeID(uuid) == CFDataGetTypeID()) {
        const UInt8 *p = CFDataGetBytePtr((CFDataRef)uuid);
        CFIndex n = CFDataGetLength((CFDataRef)uuid), i;
        if (p && n > 0 && n <= 64) {
            mdrv_extra(r, "uuid", "");
            for (i = 0; i < n; ++i) xxsnap_sb_printf(&r->extra, "%02x", (unsigned)p[i]);
        }
    }
    if (mdrv_cfbool(CFDictionaryGetValue(info, CFSTR("OSKernelResource")))) mdrv_extra(r, "kernel_resource", NULL);
}

static int mdrv_strcmp(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Dependency load tags to identifiers, sorted (tags change between boots). */
static void mdrv_resolve_dependencies(mdrv_ctx *c)
{
    size_t i, j, k;
    for (i = 0; i < c->count; ++i) {
        mdrv_rec *r = &c->recs[i];
        const char **names;
        size_t n = 0;
        xxsnap_sb sb;
        if (!r->dep_count) continue;
        names = (const char **)calloc(r->dep_count, sizeof(const char *));
        if (!names) {
            c->out_of_memory = true;
            return;
        }
        for (j = 0; j < r->dep_count; ++j)
            for (k = 0; k < c->count; ++k)
                if (c->recs[k].has_tag && c->recs[k].tag == r->dep_tags[j]) {
                    names[n++] = c->recs[k].name;
                    break;
                }
        qsort(names, n, sizeof(const char *), mdrv_strcmp);
        xxsnap_sb_init(&sb);
        for (j = 0; j < n; ++j) {
            if (j) xxsnap_sb_puts(&sb, ", ");
            xxsnap_sb_puts(&sb, names[j]);
        }
        free(names);
        r->depends = n ? xxsnap_sb_take(&sb) : NULL;
        xxsnap_sb_free(&sb);
    }
}

static void mdrv_collect_kexts(mdrv_ctx *c)
{
    CFDictionaryRef all = KextManagerCopyLoadedKextInfo(NULL, NULL);
    const void **keys = NULL, **values = NULL;
    CFIndex n, i;
    xxsnap_cap_status(c->cap, "kexts");
    if (!all) {
        xxsnap_cap_warning(c->cap, "kexts: KextManagerCopyLoadedKextInfo failed");
        return;
    }
    if (CFGetTypeID(all) != CFDictionaryGetTypeID()) {
        CFRelease(all);
        xxsnap_cap_warning(c->cap, "kexts: unexpected answer from KextManagerCopyLoadedKextInfo");
        return;
    }
    n = CFDictionaryGetCount(all);
    if (n > 0 && n < 1000000) {
        keys = (const void **)calloc((size_t)n, sizeof(void *));
        values = (const void **)calloc((size_t)n, sizeof(void *));
        if (!keys || !values) c->out_of_memory = true;
        else {
            CFDictionaryGetKeysAndValues(all, keys, values);
            for (i = 0; i < n && !c->out_of_memory; ++i) {
                if (!values[i] || CFGetTypeID((CFTypeRef)values[i]) != CFDictionaryGetTypeID()) continue;
                mdrv_add_kext(c, (CFTypeRef)keys[i], (CFDictionaryRef)values[i]);
                if (xxsnap_cap_stopped(c->cap)) break;
            }
        }
    }
    free(keys);
    free(values);
    CFRelease(all);
    mdrv_resolve_dependencies(c);
    c->got_kexts = true;
}

#else

static void mdrv_collect_kexts(mdrv_ctx *c)
{
    xxsnap_cap_warning(c->cap, "kexts: not listed (built without IOKit)");
}

#endif

/* ------------------------------------------------------ system extensions */

static void mdrv_add_sysext(mdrv_ctx *c, char **f, size_t nf, const char *category)
{
    char *team = mdrv_trim(f[2]), *bid = mdrv_trim(f[3]), *display = nf > 4 ? mdrv_trim(f[4]) : NULL;
    char *state = nf > 5 ? mdrv_trim(f[5]) : NULL, *version = NULL, *paren;
    mdrv_rec *r;
    paren = strstr(bid, " (");
    if (paren) {
        size_t n;
        *paren = 0;
        version = paren + 2;
        n = strlen(version);
        if (n && version[n - 1] == ')') version[n - 1] = 0;
    }
    bid = mdrv_trim(bid);
    if (!*bid) return;
    if (state && *state == '[') {
        size_t n;
        ++state;
        n = strlen(state);
        if (n && state[n - 1] == ']') state[n - 1] = 0;
    }
    r = mdrv_new(c);
    if (!r) return;
    r->name = xxsnap_strdup(bid);
    r->loaded = strchr(f[1], '*') != NULL;
    r->start_type = xxsnap_strdup(strchr(f[0], '*') ? "enabled" : "disabled");
    r->state = state && *state ? xxsnap_strdup(state) : NULL;
    r->version = version && *version ? xxsnap_strdup(version) : NULL;
    mdrv_extra(r, "type", "system extension");
    if (category && *category) mdrv_extra(r, "category", category);
    if (team && *team) mdrv_extra(r, "team", team);
    if (display && *display) mdrv_extra(r, "display", display);
    if (!r->name || !r->start_type) c->out_of_memory = true;
}

static void mdrv_collect_sysext(mdrv_ctx *c)
{
    static const char *const argv[] = {MDRV_SYSEXTCTL, "list", NULL};
    char *text, *line, *save = NULL;
    char category[256] = "";
    int code = -1;
    size_t unparsed = 0;
    if (access(MDRV_SYSEXTCTL, X_OK) != 0) return; /* before macOS 10.15 */
    xxsnap_cap_status(c->cap, "system extensions");
    text = xxsnap_spawn_capture(argv, 4u * 1024u * 1024u, 15000, &code);
    if (!text) {
        xxsnap_cap_warning(c->cap, "system extensions: %s list failed or timed out", MDRV_SYSEXTCTL);
        return;
    }
    if (code != 0) xxsnap_cap_warning(c->cap, "system extensions: %s list exited with %d", MDRV_SYSEXTCTL, code);
    for (line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *f[8], *p = line, *t;
        size_t nf = 0;
        if (!strncmp(line, "---", 3)) {
            const char *cat = mdrv_trim(line + 3);
            static const char prefix[] = "com.apple.system_extension.";
            if (!strncmp(cat, prefix, sizeof(prefix) - 1)) cat += sizeof(prefix) - 1;
            snprintf(category, sizeof(category), "%s", cat);
            continue;
        }
        if (!strncmp(line, "enabled", 7) || strstr(line, "extension(s)")) continue;
        for (;;) {
            f[nf++] = p;
            t = strchr(p, '\t');
            if (!t || nf == XXSNAP_COUNTOF(f)) break;
            *t = 0;
            p = t + 1;
        }
        if (nf < 4) {
            if (*mdrv_trim(line)) unparsed++;
            continue;
        }
        mdrv_add_sysext(c, f, nf, category);
        if (c->out_of_memory) break;
    }
    free(text);
    if (unparsed) xxsnap_cap_warning(c->cap, "system extensions: %zu lines of %s list not understood", unparsed, MDRV_SYSEXTCTL);
    c->got_sysext = true;
}

/* -------------------------------------------------------------- records */

static int mdrv_rec_cmp(const void *a, const void *b)
{
    const mdrv_rec *x = (const mdrv_rec *)a, *y = (const mdrv_rec *)b;
    int r = strcmp(x->name, y->name);
    if (r) return r;
    if (x->loaded != y->loaded) return x->loaded ? -1 : 1; /* the active one keeps the plain name */
    return strcmp(x->version ? x->version : "", y->version ? y->version : "");
}

/* Entries with an identifier seen before (sorted, so they are adjacent) get
 * " (version)", or " #n" without a version, so keys stay unique. The first
 * entry of each run keeps the plain identifier and is what later entries are
 * compared with. Returns false when out of memory. */
static bool mdrv_unique_names(mdrv_ctx *c)
{
    size_t i, first = 0;
    for (i = 1; i < c->count; ++i) {
        mdrv_rec *r = &c->recs[i];
        xxsnap_sb sb;
        char *renamed;
        size_t k;
        bool taken = false;
        if (strcmp(r->name, c->recs[first].name)) {
            first = i;
            continue;
        }
        xxsnap_sb_init(&sb);
        if (r->version) {
            /* Two entries may share identifier and version (states of one system extension). */
            xxsnap_sb_printf(&sb, "%s (%s)", r->name, r->version);
            for (k = first + 1; k < i && !taken; ++k) taken = !strcmp(c->recs[k].name, xxsnap_sb_cstr(&sb));
            if (taken) xxsnap_sb_printf(&sb, " #%zu", i - first + 1);
        } else {
            xxsnap_sb_printf(&sb, "%s #%zu", r->name, i - first + 1);
        }
        renamed = xxsnap_sb_take(&sb);
        if (!renamed) return false;
        free(r->name);
        r->name = renamed;
    }
    return true;
}

static bool mdrv_hash_file(mdrv_ctx *c, const char *path, uint8_t digest[32], int *error, bool *too_big)
{
    int fd;
    struct stat st;
    xx_sha256_context sha;
    uint64_t total = 0;
    *error = 0;
    *too_big = false;
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        *error = errno;
        return false;
    }
    if (fstat(fd, &st) != 0) {
        *error = errno;
        close(fd);
        return false;
    }
    if (!S_ISREG(st.st_mode)) {
        *error = EINVAL;
        close(fd);
        return false;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > c->hash_limit) {
        *too_big = true;
        close(fd);
        return false;
    }
    xx_sha256_init(&sha);
    for (;;) {
        ssize_t n = read(fd, c->io, MDRV_IO_CHUNK);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) {
            *error = errno;
            close(fd);
            return false;
        }
        if (n == 0) break;
        xx_sha256_update(&sha, c->io, (size_t)n);
        total += (uint64_t)n;
        if (total > c->hash_limit) {
            *too_big = true;
            close(fd);
            return false;
        }
        if (xxsnap_cap_stopped(c->cap)) {
            *error = ECANCELED;
            close(fd);
            return false;
        }
    }
    close(fd);
    return xx_sha256_final(&sha, digest, 32);
}

static xxsnap_status mdrv_emit(mdrv_ctx *c, const mdrv_rec *r)
{
    xxsnap_value v[XXSNAP_DRV_FIELD_COUNT];
    xxsnap_sb label, display;
    uint8_t digest[32];
    bool have_digest = false;
    xxsnap_status status = XXSNAP_OK;
    size_t i;
    xxsnap_sb_init(&label);
    xxsnap_sb_init(&display);
    if (!xxsnap_escape_name(&label, r->name, strlen(r->name)) || !xxsnap_join_path(&display, "", 0, xxsnap_sb_cstr(&label))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&display))) goto done;
    for (i = 0; i < XXSNAP_DRV_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);
    if (c->hash && r->exec_path) {
        int e = 0;
        bool too_big = false;
        have_digest = mdrv_hash_file(c, r->exec_path, digest, &e, &too_big);
        if (!have_digest && too_big) c->hash_too_big++;
        else if (!have_digest && e != ECANCELED && !c->hash_failures++) xxsnap_sb_printf(&c->hash_first, "%s: %s", r->exec_path, strerror(e));
    }
    xxsnap_v_str(&v[XXSNAP_DRV_PATH], r->path);
    xxsnap_v_int(&v[XXSNAP_DRV_LOADED], r->loaded ? 1 : 0);
    if (r->has_size) xxsnap_v_int(&v[XXSNAP_DRV_SIZE], r->size);
    if (r->has_tag) xxsnap_v_int(&v[XXSNAP_DRV_LOAD_ORDER], r->tag);
    if (r->has_base) xxsnap_v_int(&v[XXSNAP_DRV_BASE], r->base);
    xxsnap_v_str(&v[XXSNAP_DRV_START_TYPE], r->start_type);
    xxsnap_v_str(&v[XXSNAP_DRV_STATE], r->state);
    xxsnap_v_str(&v[XXSNAP_DRV_VERSION], r->version);
    if (r->has_refcount) xxsnap_v_int(&v[XXSNAP_DRV_REFCOUNT], r->refcount);
    xxsnap_v_str(&v[XXSNAP_DRV_DEPENDS], r->depends);
    if (have_digest) xxsnap_v_blob(&v[XXSNAP_DRV_SHA256], digest, sizeof(digest));
    if (r->extra.size) xxsnap_v_text(&v[XXSNAP_DRV_EXTRA], r->extra.data, r->extra.size);
    if (!xxsnap_cap_emit(c->cap, 0, r->name, strlen(r->name), r->name, strlen(r->name), XXSNAP_KIND_DRIVER, XXSNAP_STATE_OK, NULL, v)) status = XXSNAP_DATABASE_ERROR;
done:
    xxsnap_sb_free(&label);
    xxsnap_sb_free(&display);
    return status;
}

static void mdrv_free(mdrv_ctx *c)
{
    size_t i;
    for (i = 0; i < c->count; ++i) {
        mdrv_rec *r = &c->recs[i];
        free(r->name);
        free(r->path);
        free(r->exec_path);
        free(r->version);
        free(r->state);
        free(r->start_type);
        free(r->depends);
        free(r->dep_tags);
        xxsnap_sb_free(&r->extra);
    }
    free(c->recs);
    free(c->io);
    xxsnap_sb_free(&c->hash_first);
}

bool xxsnap_drivers_available(void)
{
#if defined(XXSNAPSHOT_HAVE_IOKIT)
    return true;
#else
    return access(MDRV_SYSEXTCTL, X_OK) == 0;
#endif
}

xxsnap_status xxsnap_drivers_capture(xxsnap_cap *cap)
{
    const xxsnap_capture_options *o = xxsnap_cap_options(cap);
    mdrv_ctx c;
    xxsnap_status status = XXSNAP_OK;
    xxsnap_sb roots;
    size_t i;

    memset(&c, 0, sizeof(c));
    c.cap = cap;
    xxsnap_sb_init(&c.hash_first);
    xxsnap_sb_init(&roots);
    c.hash = o && o->hash != XXSNAP_HASH_NONE;
    c.hash_limit = MDRV_HASH_LIMIT;
    if (o && o->hash == XXSNAP_HASH_MAX_SIZE && o->hash_max_size < c.hash_limit) c.hash_limit = o->hash_max_size;
    if (c.hash && !(c.io = (uint8_t *)malloc(MDRV_IO_CHUNK))) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    mdrv_collect_kexts(&c);
    if (!c.out_of_memory && !xxsnap_cap_stopped(cap)) mdrv_collect_sysext(&c);
    if (xxsnap_cap_stopped(cap)) {
        status = XXSNAP_CANCELLED;
        goto done;
    }
    /* every kept record has a name unless an allocation failed */
    if (c.out_of_memory) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    if (c.count) qsort(c.recs, c.count, sizeof(mdrv_rec), mdrv_rec_cmp);
    if (!mdrv_unique_names(&c)) {
        status = XXSNAP_OUT_OF_MEMORY;
        goto done;
    }
    for (i = 0; i < c.count && status == XXSNAP_OK; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            status = XXSNAP_CANCELLED;
            break;
        }
        status = mdrv_emit(&c, &c.recs[i]);
    }
    if (status == XXSNAP_OK && xxsnap_cap_stopped(cap)) status = XXSNAP_CANCELLED;
    if (c.hash_failures) xxsnap_cap_warning(cap, "sha256: %zu kext executables unreadable (first: %s)", c.hash_failures, xxsnap_sb_cstr(&c.hash_first));
    if (c.hash_too_big) xxsnap_cap_warning(cap, "sha256: %zu kext executables over the %llu byte limit not hashed", c.hash_too_big, (unsigned long long)c.hash_limit);
    if (c.got_kexts) xxsnap_sb_puts(&roots, "kexts");
    if (c.got_sysext) {
        if (roots.size) xxsnap_sb_putc(&roots, '\n');
        xxsnap_sb_puts(&roots, "system extensions");
    }
    xxsnap_cap_set_roots(cap, xxsnap_sb_cstr(&roots));

done:
    mdrv_free(&c);
    xxsnap_sb_free(&roots);
    return status;
}

#endif
