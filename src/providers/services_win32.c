/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Services provider, Windows (SCM).
 *
 * One flat node per Win32 service, per-user service template and per-user
 * service instance (drivers belong to the drivers provider). The list comes
 * from EnumServicesStatusExW (name, display name, type, state, pid); each
 * service is then opened with SERVICE_QUERY_CONFIG for QueryServiceConfigW
 * (start type, binary, account, group, dependencies) and QueryServiceConfig2W
 * (description, delayed start, SID type, trigger count, failure actions).
 * A service whose configuration cannot be read keeps its enumeration row
 * (node state OK, configuration fields unknown) and is counted in one
 * warning line.
 *
 * Per-user service instances ("Template_1a2b3c", type with
 * SERVICE_USERSERVICE_INSTANCE) get a new suffix at every logon, so their key
 * is the template's key followed by a NUL byte and "INSTANCE"; the suffix is
 * the volatile field "instance", and the "_suffix" the SCM appends to the
 * instance's display name is removed from the display field. */
#include "../xxsnap_internal.h"

#if defined(_WIN32)

#include <windows.h>
#include <winsvc.h>

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef SERVICE_USER_SERVICE
#define SERVICE_USER_SERVICE 0x00000040
#endif
#ifndef SERVICE_USERSERVICE_INSTANCE
#define SERVICE_USERSERVICE_INSTANCE 0x00000080
#endif

/* Type mask for EnumServicesStatusExW, measured on Windows 11 26100:
 * SERVICE_WIN32 (0x30) alone returns the Win32 services and the per-user
 * service instances (types 0xD0/0xE0/0xF0) but not the per-user templates
 * (0x50/0x60); SERVICE_USER_SERVICE (0x40) adds the templates.
 * SERVICE_USERSERVICE_INSTANCE (0x80) changes nothing there and is kept for
 * other builds. */
#define SVC_TYPES (SERVICE_WIN32 | SERVICE_USER_SERVICE | SERVICE_USERSERVICE_INSTANCE)

#define SVC_ENUM_START (64u * 1024u)
#define SVC_ENUM_MAX (16u * 1024u * 1024u)
#define SVC_ENUM_MAX_CALLS 4096
#define SVC_QUERY_START 8192u
#define SVC_QUERY_MAX (1024u * 1024u)
#define SVC_MAX_ACTIONS 64
#define SVC_LIST_NAMES 6 /* names listed in an aggregated warning */

typedef struct svc_entry {
    wchar_t *name, *display; /* display NULL when the SCM gave none */
    size_t name_len, display_len;
    SERVICE_STATUS_PROCESS status;
} svc_entry;

typedef struct svc_list {
    svc_entry *items;
    size_t count, capacity;
} svc_list;

typedef struct svc_buf {
    BYTE *data;
    DWORD size;
} svc_buf;

typedef struct svc_issue { /* aggregated warning: count + first names */
    size_t count;
    xxsnap_sb names;
} svc_issue;

typedef struct svc_ctx {
    xxsnap_cap *cap;
    SC_HANDLE scm;
    svc_buf cfg, cfg2;
    xxsnap_sb key, name, path, display, binary, account, group, depends, description, instance, extra;
    svc_issue denied, failed, config2;
} svc_ctx;

bool xxsnap_services_available(void)
{
    return true;
}

/* ------------------------------------------------------------- helpers */

/* Length of a NUL-terminated string that must start and end inside the
 * buffer [base, base + size). */
static bool wstr_in(const void *base, size_t size, const wchar_t *s, size_t *len)
{
    uintptr_t b = (uintptr_t)base, p = (uintptr_t)s;
    size_t max, n = 0;
    *len = 0;
    if (!s || p < b || p >= b + size || (p - b) % sizeof(wchar_t)) return false;
    max = (size_t)(b + size - p) / sizeof(wchar_t);
    while (n < max && s[n]) ++n;
    if (n == max) return false;
    *len = n;
    return true;
}

static void sb_wide(xxsnap_sb *sb, const svc_buf *b, const wchar_t *s)
{
    size_t len;
    if (wstr_in(b->data, b->size, s, &len)) xxsnap_win_wtf8(sb, s, len);
}

/* A double-NUL-terminated list inside the buffer, joined with ", ". */
static void sb_multi(xxsnap_sb *sb, const svc_buf *b, const wchar_t *s)
{
    uintptr_t base = (uintptr_t)b->data, end = base + b->size, p = (uintptr_t)s;
    bool first = true;
    if (!s || p < base || p >= end || (p - base) % sizeof(wchar_t)) return;
    while (p + sizeof(wchar_t) <= end) {
        const wchar_t *w = (const wchar_t *)p;
        size_t max = (size_t)(end - p) / sizeof(wchar_t), n = 0;
        while (n < max && w[n]) ++n;
        if (n == 0 || n == max) break;
        if (!first) xxsnap_sb_puts(sb, ", ");
        xxsnap_win_wtf8(sb, w, n);
        first = false;
        p += (n + 1) * sizeof(wchar_t);
    }
}

static wchar_t *wdup(const wchar_t *s, size_t len)
{
    wchar_t *p = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
    if (!p) return NULL;
    memcpy(p, s, len * sizeof(wchar_t));
    p[len] = 0;
    return p;
}

static void list_free(svc_list *l)
{
    size_t i;
    for (i = 0; i < l->count; ++i) {
        free(l->items[i].name);
        free(l->items[i].display);
    }
    free(l->items);
    memset(l, 0, sizeof(*l));
}

/* Copies one enumeration entry (its strings point into the call's buffer).
 * An entry without a readable name is skipped. */
static bool list_add(svc_list *l, const ENUM_SERVICE_STATUS_PROCESSW *e, const BYTE *base, size_t size)
{
    svc_entry *it;
    size_t nlen, dlen;
    if (!wstr_in(base, size, e->lpServiceName, &nlen) || !nlen) return true;
    if (l->count == l->capacity) {
        size_t cap = l->capacity ? l->capacity * 2 : 512;
        svc_entry *p = (svc_entry *)realloc(l->items, cap * sizeof(svc_entry));
        if (!p) return false;
        l->items = p;
        l->capacity = cap;
    }
    it = &l->items[l->count];
    memset(it, 0, sizeof(*it));
    it->name = wdup(e->lpServiceName, nlen);
    it->name_len = nlen;
    if (!it->name) return false;
    if (wstr_in(base, size, e->lpDisplayName, &dlen)) {
        it->display = wdup(e->lpDisplayName, dlen);
        it->display_len = dlen;
        if (!it->display) {
            free(it->name);
            return false;
        }
    }
    it->status = e->ServiceStatusProcess;
    l->count++;
    return true;
}

/* EnumServicesStatusExW with the resume handle, growing the buffer in a
 * bounded loop. Returns a Win32 error (entries listed so far are kept). */
static DWORD svc_enumerate(xxsnap_cap *cap, SC_HANDLE scm, svc_list *list)
{
    BYTE *buf;
    DWORD size = SVC_ENUM_START, resume = 0, err = ERROR_MORE_DATA;
    int calls;
    buf = (BYTE *)malloc(size);
    if (!buf) return ERROR_NOT_ENOUGH_MEMORY;
    for (calls = 0; calls < SVC_ENUM_MAX_CALLS; ++calls) {
        DWORD need = 0, count = 0, i;
        BOOL ok = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SVC_TYPES, SERVICE_STATE_ALL, buf, size, &need, &count, &resume, NULL);
        err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) break;
        if (count > size / sizeof(ENUM_SERVICE_STATUS_PROCESSW)) count = size / (DWORD)sizeof(ENUM_SERVICE_STATUS_PROCESSW);
        for (i = 0; i < count; ++i)
            if (!list_add(list, &((const ENUM_SERVICE_STATUS_PROCESSW *)buf)[i], buf, size)) {
                err = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
        if (ok || err == ERROR_NOT_ENOUGH_MEMORY) break;
        if (xxsnap_cap_stopped(cap)) {
            err = ERROR_CANCELLED;
            break;
        }
        if (!count || need > size) {
            DWORD grow = need > size ? need : size * 2;
            BYTE *p;
            if (grow > SVC_ENUM_MAX) {
                err = ERROR_INSUFFICIENT_BUFFER;
                break;
            }
            p = (BYTE *)realloc(buf, grow);
            if (!p) {
                err = ERROR_NOT_ENOUGH_MEMORY;
                break;
            }
            buf = p;
            size = grow;
        }
        err = ERROR_MORE_DATA; /* stays set if the call limit is reached */
    }
    free(buf);
    return err;
}

static bool buf_reserve(svc_buf *b, DWORD need)
{
    BYTE *p;
    if (need <= b->size) return true;
    p = (BYTE *)realloc(b->data, need);
    if (!p) return false;
    b->data = p;
    b->size = need;
    return true;
}

static DWORD query_config(SC_HANDLE h, svc_buf *b)
{
    int tries;
    for (tries = 0; tries < 4; ++tries) {
        DWORD need = 0, err;
        if (QueryServiceConfigW(h, (LPQUERY_SERVICE_CONFIGW)b->data, b->size, &need)) return ERROR_SUCCESS;
        err = GetLastError();
        if (err != ERROR_INSUFFICIENT_BUFFER || need <= b->size || need > SVC_QUERY_MAX) return err;
        if (!buf_reserve(b, need)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return ERROR_INSUFFICIENT_BUFFER;
}

static DWORD query_config2(SC_HANDLE h, DWORD level, svc_buf *b)
{
    int tries;
    for (tries = 0; tries < 4; ++tries) {
        DWORD need = 0, err;
        if (QueryServiceConfig2W(h, level, b->data, b->size, &need)) return ERROR_SUCCESS;
        err = GetLastError();
        if (err != ERROR_INSUFFICIENT_BUFFER || need <= b->size || need > SVC_QUERY_MAX) return err;
        if (!buf_reserve(b, need)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return ERROR_INSUFFICIENT_BUFFER;
}

static const char *start_type_text(DWORD t, bool delayed, char *tmp, size_t capacity)
{
    switch (t) {
        case SERVICE_BOOT_START: return "boot";
        case SERVICE_SYSTEM_START: return "system";
        case SERVICE_AUTO_START: return delayed ? "auto (delayed)" : "auto";
        case SERVICE_DEMAND_START: return "demand";
        case SERVICE_DISABLED: return "disabled";
        default: snprintf(tmp, capacity, "unknown (%lu)", (unsigned long)t); return tmp;
    }
}

static const char *state_text(DWORD s, char *tmp, size_t capacity)
{
    switch (s) {
        case SERVICE_STOPPED: return "stopped";
        case SERVICE_START_PENDING: return "start pending";
        case SERVICE_STOP_PENDING: return "stop pending";
        case SERVICE_RUNNING: return "running";
        case SERVICE_CONTINUE_PENDING: return "continue pending";
        case SERVICE_PAUSE_PENDING: return "pause pending";
        case SERVICE_PAUSED: return "paused";
        default: snprintf(tmp, capacity, "unknown (%lu)", (unsigned long)s); return tmp;
    }
}

static const char *action_text(int type)
{
    switch (type) {
        case SC_ACTION_NONE: return "none";
        case SC_ACTION_RESTART: return "restart";
        case SC_ACTION_REBOOT: return "reboot";
        case SC_ACTION_RUN_COMMAND: return "run";
        case 4: return "own_restart"; /* SC_ACTION_OWN_RESTART */
        default: return NULL;
    }
}

static void issue_add(svc_issue *is, const xxsnap_sb *path, DWORD err)
{
    if (is->count < SVC_LIST_NAMES) {
        if (is->count) xxsnap_sb_puts(&is->names, ", ");
        xxsnap_sb_append(&is->names, path->data ? path->data : "", path->size);
        if (err != ERROR_ACCESS_DENIED) xxsnap_sb_printf(&is->names, " (error %lu)", (unsigned long)err);
    }
    is->count++;
}

static void issue_warn(xxsnap_cap *cap, svc_issue *is, const char *what)
{
    if (!is->count) return;
    xxsnap_cap_warning(cap, "%s for %zu service%s: %s%s", what, is->count, is->count == 1 ? "" : "s", xxsnap_sb_cstr(&is->names),
                       is->count > SVC_LIST_NAMES ? ", ..." : "");
}

static void extra_sep(xxsnap_sb *x)
{
    if (x->size) xxsnap_sb_puts(x, "; ");
}

/* "delayed=1; sid=unrestricted; triggers=2; failure=restart/60000,none;
 * failure_command=..." from QueryServiceConfig2W. Returns false when none
 * of the levels could be read; *failed receives the error of a level that
 * failed (unchanged when all were read). */
static bool svc_extra(svc_ctx *c, SC_HANDLE h, DWORD start, bool *delayed, DWORD *failed)
{
    xxsnap_sb *x = &c->extra;
    svc_buf *b = &c->cfg2;
    DWORD err;
    *delayed = false;
    if (!(err = query_config2(h, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, b))) {
        BOOL d = ((const SERVICE_DELAYED_AUTO_START_INFO *)b->data)->fDelayedAutostart;
        *delayed = d && start == SERVICE_AUTO_START;
        xxsnap_sb_printf(x, "delayed=%d", d ? 1 : 0);
    } else {
        *failed = err;
    }
    if (!(err = query_config2(h, SERVICE_CONFIG_SERVICE_SID_INFO, b))) {
        DWORD t = ((const SERVICE_SID_INFO *)b->data)->dwServiceSidType;
        extra_sep(x);
        if (t == SERVICE_SID_TYPE_NONE) xxsnap_sb_puts(x, "sid=none");
        else if (t == SERVICE_SID_TYPE_UNRESTRICTED) xxsnap_sb_puts(x, "sid=unrestricted");
        else if (t == SERVICE_SID_TYPE_RESTRICTED) xxsnap_sb_puts(x, "sid=restricted");
        else xxsnap_sb_printf(x, "sid=%lu", (unsigned long)t);
    } else {
        *failed = err;
    }
    if (!(err = query_config2(h, SERVICE_CONFIG_TRIGGER_INFO, b))) {
        extra_sep(x);
        xxsnap_sb_printf(x, "triggers=%lu", (unsigned long)((const SERVICE_TRIGGER_INFO *)b->data)->cTriggers);
    } else {
        *failed = err;
    }
    if (!(err = query_config2(h, SERVICE_CONFIG_FAILURE_ACTIONS, b))) {
        const SERVICE_FAILURE_ACTIONSW *fa = (const SERVICE_FAILURE_ACTIONSW *)b->data;
        uintptr_t base = (uintptr_t)b->data, end = base + b->size, p = (uintptr_t)fa->lpsaActions;
        DWORD n = fa->cActions, i;
        size_t len;
        if (n && p >= base && p < end && n <= (end - p) / sizeof(SC_ACTION)) {
            extra_sep(x);
            xxsnap_sb_puts(x, "failure=");
            for (i = 0; i < n && i < SVC_MAX_ACTIONS; ++i) {
                const SC_ACTION *a = &fa->lpsaActions[i];
                const char *name = action_text((int)a->Type);
                if (i) xxsnap_sb_putc(x, ',');
                if (!name) xxsnap_sb_printf(x, "action%d/%lu", (int)a->Type, (unsigned long)a->Delay);
                else if (a->Type == SC_ACTION_NONE) xxsnap_sb_puts(x, name);
                else xxsnap_sb_printf(x, "%s/%lu", name, (unsigned long)a->Delay);
            }
            if (n > SVC_MAX_ACTIONS) xxsnap_sb_puts(x, ",...");
        }
        if (wstr_in(b->data, b->size, fa->lpCommand, &len) && len) {
            extra_sep(x);
            xxsnap_sb_puts(x, "failure_command=");
            xxsnap_win_wtf8(x, fa->lpCommand, len);
        }
    } else {
        *failed = err;
    }
    return x->size != 0;
}

static void sb_reset(svc_ctx *c)
{
    xxsnap_sb_clear(&c->key);
    xxsnap_sb_clear(&c->name);
    xxsnap_sb_clear(&c->path);
    xxsnap_sb_clear(&c->display);
    xxsnap_sb_clear(&c->binary);
    xxsnap_sb_clear(&c->account);
    xxsnap_sb_clear(&c->group);
    xxsnap_sb_clear(&c->depends);
    xxsnap_sb_clear(&c->description);
    xxsnap_sb_clear(&c->instance);
    xxsnap_sb_clear(&c->extra);
}

static bool sb_any_failed(const svc_ctx *c)
{
    return c->key.failed || c->name.failed || c->path.failed || c->display.failed || c->binary.failed || c->account.failed || c->group.failed || c->depends.failed ||
           c->description.failed || c->instance.failed || c->extra.failed;
}

static void v_sb(xxsnap_value *v, xxsnap_sb *sb)
{
    xxsnap_v_text(v, xxsnap_sb_cstr(sb), sb->size);
}

/* ------------------------------------------------------------- capture */

static xxsnap_status svc_emit(svc_ctx *c, const svc_entry *e, size_t index)
{
    xxsnap_value v[XXSNAP_SVC_FIELD_COUNT];
    char start_tmp[32], state_tmp[32];
    bool instance = (e->status.dwServiceType & SERVICE_USERSERVICE_INSTANCE) != 0;
    bool have_config = false, have_desc = false, have_extra = false, delayed = false;
    DWORD config2_err = 0;
    size_t split = 0, i;
    DWORD start = 0;
    SC_HANDLE h;
    int64_t id;

    sb_reset(c);
    for (i = 0; i < XXSNAP_SVC_FIELD_COUNT; ++i) xxsnap_v_null(&v[i]);

    /* Name, sort key, display path. */
    xxsnap_win_wtf8(&c->name, e->name, e->name_len);
    if (instance) {
        for (i = e->name_len; i > 0; --i)
            if (e->name[i - 1] == L'_') {
                split = i - 1;
                break;
            }
        if (split) {
            xxsnap_win_key(&c->key, e->name, split);
            xxsnap_win_wtf8(&c->instance, e->name + split + 1, e->name_len - split - 1);
        } else {
            xxsnap_win_key(&c->key, e->name, e->name_len);
        }
        xxsnap_sb_putc(&c->key, 0);
        xxsnap_sb_puts(&c->key, "INSTANCE");
    } else {
        xxsnap_win_key(&c->key, e->name, e->name_len);
    }
    xxsnap_escape_name(&c->path, c->name.data, c->name.size);
    if (sb_any_failed(c)) return XXSNAP_OUT_OF_MEMORY;
    if ((index & 15) == 0) xxsnap_cap_status(c->cap, xxsnap_sb_cstr(&c->path));
    if (xxsnap_cap_excluded(c->cap, xxsnap_sb_cstr(&c->path))) return XXSNAP_OK;

    /* Enumeration fields. */
    if (e->display) {
        size_t dlen = e->display_len;
        if (split) {
            size_t slen = e->name_len - split; /* "_" + suffix */
            if (dlen > slen && slen <= INT_MAX && CompareStringOrdinal(e->display + dlen - slen, (int)slen, e->name + split, (int)slen, TRUE) == CSTR_EQUAL) dlen -= slen;
        }
        xxsnap_win_wtf8(&c->display, e->display, dlen);
        v_sb(&v[XXSNAP_SVC_DISPLAY], &c->display);
    }
    xxsnap_v_int(&v[XXSNAP_SVC_TYPE], e->status.dwServiceType);
    xxsnap_v_str(&v[XXSNAP_SVC_STATE], state_text(e->status.dwCurrentState, state_tmp, sizeof(state_tmp)));
    xxsnap_v_int(&v[XXSNAP_SVC_PID], e->status.dwProcessId);
    if (split) v_sb(&v[XXSNAP_SVC_INSTANCE], &c->instance);

    /* Configuration. */
    h = OpenServiceW(c->scm, e->name, SERVICE_QUERY_CONFIG);
    if (!h) {
        DWORD err = GetLastError();
        issue_add(err == ERROR_ACCESS_DENIED ? &c->denied : &c->failed, &c->path, err);
    } else {
        DWORD err = query_config(h, &c->cfg);
        if (!err) {
            const QUERY_SERVICE_CONFIGW *q = (const QUERY_SERVICE_CONFIGW *)c->cfg.data;
            have_config = true;
            start = q->dwStartType;
            sb_wide(&c->binary, &c->cfg, q->lpBinaryPathName);
            sb_wide(&c->account, &c->cfg, q->lpServiceStartName);
            sb_wide(&c->group, &c->cfg, q->lpLoadOrderGroup);
            sb_multi(&c->depends, &c->cfg, q->lpDependencies);
        } else {
            issue_add(err == ERROR_ACCESS_DENIED ? &c->denied : &c->failed, &c->path, err);
        }
        if (!(err = query_config2(h, SERVICE_CONFIG_DESCRIPTION, &c->cfg2))) {
            sb_wide(&c->description, &c->cfg2, ((const SERVICE_DESCRIPTIONW *)c->cfg2.data)->lpDescription);
            have_desc = true;
        } else {
            config2_err = err;
        }
        have_extra = svc_extra(c, h, start, &delayed, &config2_err);
        if (config2_err && have_config) issue_add(&c->config2, &c->path, config2_err);
        CloseServiceHandle(h);
    }
    if (have_config) {
        xxsnap_v_str(&v[XXSNAP_SVC_START_TYPE], start_type_text(start, delayed, start_tmp, sizeof(start_tmp)));
        v_sb(&v[XXSNAP_SVC_BINARY], &c->binary);
        v_sb(&v[XXSNAP_SVC_ACCOUNT], &c->account);
        v_sb(&v[XXSNAP_SVC_GROUP], &c->group);
        v_sb(&v[XXSNAP_SVC_DEPENDS], &c->depends);
    }
    if (have_desc) v_sb(&v[XXSNAP_SVC_DESCRIPTION], &c->description);
    if (have_extra) v_sb(&v[XXSNAP_SVC_EXTRA], &c->extra);
    if (sb_any_failed(c)) return XXSNAP_OUT_OF_MEMORY;

    id = xxsnap_cap_emit(c->cap, 0, c->key.data, c->key.size, c->name.data, c->name.size, XXSNAP_KIND_SERVICE, XXSNAP_STATE_OK, NULL, v);
    return id ? XXSNAP_OK : XXSNAP_DATABASE_ERROR;
}

static void ctx_free(svc_ctx *c)
{
    free(c->cfg.data);
    free(c->cfg2.data);
    xxsnap_sb_free(&c->key);
    xxsnap_sb_free(&c->name);
    xxsnap_sb_free(&c->path);
    xxsnap_sb_free(&c->display);
    xxsnap_sb_free(&c->binary);
    xxsnap_sb_free(&c->account);
    xxsnap_sb_free(&c->group);
    xxsnap_sb_free(&c->depends);
    xxsnap_sb_free(&c->description);
    xxsnap_sb_free(&c->instance);
    xxsnap_sb_free(&c->extra);
    xxsnap_sb_free(&c->denied.names);
    xxsnap_sb_free(&c->failed.names);
    xxsnap_sb_free(&c->config2.names);
    if (c->scm) CloseServiceHandle(c->scm);
}

xxsnap_status xxsnap_services_capture(xxsnap_cap *cap)
{
    svc_ctx c;
    svc_list list;
    xxsnap_status st = XXSNAP_OK;
    char text[256];
    DWORD err;
    size_t i;

    memset(&c, 0, sizeof(c));
    memset(&list, 0, sizeof(list));
    c.cap = cap;
    xxsnap_cap_set_roots(cap, "SCM");
    c.scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    if (!c.scm) {
        err = GetLastError();
        xxsnap_win_error_text(text, sizeof(text), err);
        xxsnap_cap_warning(cap, "OpenSCManager: %s", text);
        return err == ERROR_ACCESS_DENIED ? XXSNAP_ACCESS_DENIED : XXSNAP_IO_ERROR;
    }
    xxsnap_cap_status(cap, "enumerating services");
    err = svc_enumerate(cap, c.scm, &list);
    if (err == ERROR_CANCELLED) {
        st = XXSNAP_CANCELLED;
    } else if (err == ERROR_NOT_ENOUGH_MEMORY) {
        st = XXSNAP_OUT_OF_MEMORY;
    } else if (err) {
        xxsnap_win_error_text(text, sizeof(text), err);
        xxsnap_cap_warning(cap, "EnumServicesStatusEx: %s (%zu services listed before the error)", text, list.count);
    }
    if (st == XXSNAP_OK) {
        c.cfg.data = (BYTE *)malloc(SVC_QUERY_START);
        c.cfg2.data = (BYTE *)malloc(SVC_QUERY_START);
        if (!c.cfg.data || !c.cfg2.data) st = XXSNAP_OUT_OF_MEMORY;
        c.cfg.size = c.cfg2.size = SVC_QUERY_START;
    }
    for (i = 0; st == XXSNAP_OK && i < list.count; ++i) {
        if (xxsnap_cap_stopped(cap)) {
            st = XXSNAP_CANCELLED;
            break;
        }
        st = svc_emit(&c, &list.items[i], i);
    }
    issue_warn(cap, &c.denied, "access denied reading the configuration (row kept from the enumeration)");
    issue_warn(cap, &c.failed, "configuration not readable (row kept from the enumeration)");
    issue_warn(cap, &c.config2, "QueryServiceConfig2 failed for some levels");
    list_free(&list);
    ctx_free(&c);
    return st;
}

#endif
