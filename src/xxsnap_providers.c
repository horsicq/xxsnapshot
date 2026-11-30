/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Provider descriptors: the detail-table schema of every provider. The field
 * order is part of the snapshot format (schema version 1); the field index
 * enums in xxsnap_internal.h must follow it. */
#include "xxsnap_internal.h"

#include <string.h>

#define F(name, type, format, cls) {name, (uint8_t)(type), (uint8_t)(format), (uint8_t)(cls)}

static const xxsnap_field_desc g_file_fields[] = {
    F("attributes", XXSNAP_FT_INT, XXSNAP_FMT_WINATTR, XXSNAP_FC_NORMAL),
    F("size", XXSNAP_FT_INT, XXSNAP_FMT_SIZE, XXSNAP_FC_NORMAL),
    F("created", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_NORMAL),
    F("modified", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_NORMAL),
    F("accessed", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_VOLATILE),
    F("changed", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_VOLATILE),
    F("mode", XXSNAP_FT_INT, XXSNAP_FMT_MODE, XXSNAP_FC_NORMAL),
    F("uid", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),
    F("gid", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),
    F("owner", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("inode", XXSNAP_FT_INT, XXSNAP_FMT_HEX, XXSNAP_FC_HIDDEN),
    F("device", XXSNAP_FT_INT, XXSNAP_FMT_HEX, XXSNAP_FC_HIDDEN),
    F("links", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),
    F("reparse_tag", XXSNAP_FT_INT, XXSNAP_FMT_REPARSE, XXSNAP_FC_NORMAL),
    F("target", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("flags", XXSNAP_FT_INT, XXSNAP_FMT_HEX, XXSNAP_FC_NORMAL),
    F("sha256", XXSNAP_FT_BLOB, XXSNAP_FMT_HASH, XXSNAP_FC_NORMAL),
    F("security", XXSNAP_FT_BLOB, XXSNAP_FMT_HASH, XXSNAP_FC_NORMAL),
    F("streams", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("xattrs", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
};

static const xxsnap_field_desc g_reg_fields[] = {
    F("last_write", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_VOLATILE), F("class", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("link_target", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL), F("type", XXSNAP_FT_INT, XXSNAP_FMT_REGTYPE, XXSNAP_FC_NORMAL),
    F("size", XXSNAP_FT_INT, XXSNAP_FMT_SIZE, XXSNAP_FC_NORMAL),         F("data", XXSNAP_FT_BLOB, XXSNAP_FMT_REGDATA, XXSNAP_FC_NORMAL),
    F("sha256", XXSNAP_FT_BLOB, XXSNAP_FMT_HASH, XXSNAP_FC_NORMAL),
};

static const xxsnap_field_desc g_obj_fields[] = {
    F("type", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("target", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("created", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_VOLATILE),
};

static const xxsnap_field_desc g_proc_fields[] = {
    F("pid", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),         F("start_time", XXSNAP_FT_INT, XXSNAP_FMT_TIME, XXSNAP_FC_NORMAL),
    F("ppid", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),        F("image", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("path", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),      F("cmdline", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("user", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),      F("session", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_NORMAL),
    F("integrity", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL), F("arch", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("threads", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),   F("handles", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),
    F("partial", XXSNAP_FT_INT, XXSNAP_FMT_BOOL, XXSNAP_FC_HIDDEN),
};

static const xxsnap_field_desc g_svc_fields[] = {
    F("display", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),    F("type", XXSNAP_FT_INT, XXSNAP_FMT_HEX, XXSNAP_FC_NORMAL),
    F("start_type", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL), F("state", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("pid", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),        F("binary", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("account", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),    F("group", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("depends", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),    F("description", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("unit_path", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),  F("sha256", XXSNAP_FT_BLOB, XXSNAP_FMT_HASH, XXSNAP_FC_NORMAL),
    F("instance", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_VOLATILE), F("extra", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
};

static const xxsnap_field_desc g_drv_fields[] = {
    F("path", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),       F("loaded", XXSNAP_FT_INT, XXSNAP_FMT_BOOL, XXSNAP_FC_NORMAL),
    F("size", XXSNAP_FT_INT, XXSNAP_FMT_SIZE, XXSNAP_FC_NORMAL),        F("load_order", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),
    F("base", XXSNAP_FT_INT, XXSNAP_FMT_HEX, XXSNAP_FC_VOLATILE),       F("service", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("start_type", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL), F("state", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
    F("altitude", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),   F("instances", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),
    F("version", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),    F("refcount", XXSNAP_FT_INT, XXSNAP_FMT_DEC, XXSNAP_FC_VOLATILE),
    F("depends", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),    F("sha256", XXSNAP_FT_BLOB, XXSNAP_FMT_HASH, XXSNAP_FC_NORMAL),
    F("extra", XXSNAP_FT_TEXT, XXSNAP_FMT_TEXT, XXSNAP_FC_NORMAL),
};

#undef F

static const char *const g_file_summary[] = {"size", "modified", "target", NULL};
static const char *const g_reg_summary[] = {"type", "data", "link_target", NULL};
static const char *const g_obj_summary[] = {"type", "target", NULL};
static const char *const g_proc_summary[] = {"ppid", "user", "path", "cmdline", NULL};
static const char *const g_svc_summary[] = {"start_type", "state", "account", "binary", "unit_path", NULL};
static const char *const g_drv_summary[] = {"path", "loaded", "start_type", "service", "altitude", NULL};

/* Directory times and sizes change whenever an entry is added or removed;
 * that is already reported through the entries themselves. */
static int file_field_class(int kind, size_t field, int cls)
{
    if (kind == XXSNAP_KIND_DIR && (field == XXSNAP_FILE_MODIFIED || field == XXSNAP_FILE_SIZE || field == XXSNAP_FILE_LINKS)) return XXSNAP_FC_VOLATILE;
    return cls;
}

/* Registry keys have no value fields and values no key fields; nothing to do
 * beyond the defaults. Processes: "image (pid)". */
static bool process_label(const xxsnap_row *row, xxsnap_sb *out)
{
    const xxsnap_value *image, *pid;
    if (row->kind != XXSNAP_KIND_PROCESS || !row->values) return xxsnap_escape_name(out, row->name, row->name_size);
    image = &row->values[XXSNAP_PROC_IMAGE];
    pid = &row->values[XXSNAP_PROC_PID];
    if (image->type == XXSQL_TEXT) {
        if (!xxsnap_escape_name(out, image->p, image->size)) return false;
    } else if (!xxsnap_escape_name(out, row->name, row->name_size)) return false;
    if (pid->type == XXSQL_INTEGER) return xxsnap_sb_printf(out, " (%lld)", (long long)pid->i);
    return true;
}

/* Registry value names are shown with "(Default)" for the empty name. */
static bool registry_label(const xxsnap_row *row, xxsnap_sb *out)
{
    if (row->kind == XXSNAP_KIND_REG_VALUE && row->name_size == 0) return xxsnap_sb_puts(out, "(Default)");
    return xxsnap_escape_name(out, row->name, row->name_size);
}

#ifdef _WIN32
#define XXSNAP_FILES_CI true
#else
#define XXSNAP_FILES_CI false
#endif

static const xxsnap_provider_desc g_providers[XXSNAP_PROVIDER_COUNT] = {
    {XXSNAP_PROVIDER_FILES, "files", "file_attr",
#ifdef _WIN32
     '\\',
#else
     '/',
#endif
     XXSNAP_FILES_CI, g_file_fields, XXSNAP_COUNTOF(g_file_fields), g_file_summary, xxsnap_files_available, xxsnap_files_capture, file_field_class, NULL},
    {XXSNAP_PROVIDER_REGISTRY, "registry", "reg", '\\', true, g_reg_fields, XXSNAP_COUNTOF(g_reg_fields), g_reg_summary, xxsnap_registry_available,
     xxsnap_registry_capture, NULL, registry_label},
    {XXSNAP_PROVIDER_OBJECTS, "objects", "object", '\\', true, g_obj_fields, XXSNAP_COUNTOF(g_obj_fields), g_obj_summary, xxsnap_objects_available,
     xxsnap_objects_capture, NULL, NULL},
    {XXSNAP_PROVIDER_PROCESSES, "processes", "process", 0, true, g_proc_fields, XXSNAP_COUNTOF(g_proc_fields), g_proc_summary, xxsnap_processes_available,
     xxsnap_processes_capture, NULL, process_label},
    {XXSNAP_PROVIDER_SERVICES, "services", "service", 0, true, g_svc_fields, XXSNAP_COUNTOF(g_svc_fields), g_svc_summary, xxsnap_services_available,
     xxsnap_services_capture, NULL, NULL},
    {XXSNAP_PROVIDER_DRIVERS, "drivers", "driver", 0, true, g_drv_fields, XXSNAP_COUNTOF(g_drv_fields), g_drv_summary, xxsnap_drivers_available, xxsnap_drivers_capture,
     NULL, NULL},
};

/* Compile-time checks that the index enums follow the tables. */
typedef char xxsnap_check_files[(XXSNAP_COUNTOF(g_file_fields) == XXSNAP_FILE_FIELD_COUNT) ? 1 : -1];
typedef char xxsnap_check_reg[(XXSNAP_COUNTOF(g_reg_fields) == XXSNAP_REG_FIELD_COUNT) ? 1 : -1];
typedef char xxsnap_check_obj[(XXSNAP_COUNTOF(g_obj_fields) == XXSNAP_OBJ_FIELD_COUNT) ? 1 : -1];
typedef char xxsnap_check_proc[(XXSNAP_COUNTOF(g_proc_fields) == XXSNAP_PROC_FIELD_COUNT) ? 1 : -1];
typedef char xxsnap_check_svc[(XXSNAP_COUNTOF(g_svc_fields) == XXSNAP_SVC_FIELD_COUNT) ? 1 : -1];
typedef char xxsnap_check_drv[(XXSNAP_COUNTOF(g_drv_fields) == XXSNAP_DRV_FIELD_COUNT) ? 1 : -1];

const xxsnap_provider_desc *xxsnap_provider_desc_get(uint32_t provider)
{
    int i = xxsnap_provider_index(provider);
    return i < 0 ? NULL : &g_providers[i];
}

const xxsnap_provider_desc *xxsnap_provider_desc_at(size_t index)
{
    return index < XXSNAP_PROVIDER_COUNT ? &g_providers[index] : NULL;
}

int xxsnap_field_index(const xxsnap_provider_desc *desc, const char *name)
{
    size_t i;
    if (!desc || !name) return -1;
    for (i = 0; i < desc->field_count; ++i)
        if (!strcmp(desc->fields[i].name, name)) return (int)i;
    return -1;
}

char xxsnap_files_separator(const char *os)
{
    if (os && !strcmp(os, "Windows")) return '\\';
    if (os && *os) return '/';
    return xxsnap_provider_desc_get(XXSNAP_PROVIDER_FILES)->sep;
}

bool xxsnap_provider_available(uint32_t provider)
{
    const xxsnap_provider_desc *d = xxsnap_provider_desc_get(provider);
    return d && d->available && d->available();
}
