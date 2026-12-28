/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Execute the published SQL, not a reconstruction of its table definitions. */
#include "test_common.h"

static char *read_document(const char *path)
{
    FILE *file = xxsnap_platform_fopen(path, "rb");
    xxsnap_sb text;
    char buffer[4096];
    size_t size;
    CHECK(file != NULL);
    if (!file) return NULL;
    xxsnap_sb_init(&text);
    while ((size = fread(buffer, 1, sizeof(buffer), file)) != 0)
        if (text.size + size > 1024 * 1024 || !xxsnap_sb_append(&text, buffer, size)) {
            text.failed = true;
            break;
        }
    CHECK(!ferror(file) && !text.failed);
    fclose(file);
    if (text.failed) {
        xxsnap_sb_free(&text);
        return NULL;
    }
    return xxsnap_sb_take(&text);
}

static void check_reader(const char *path, bool diff, xxsnap_status wanted)
{
    char error[512] = "";
    xxsnap_snapshot *snapshot = NULL;
    xxsnap_diff *changes = NULL;
    xxsnap_status status;
    const char *schema = diff ? "xxsnapdiff" : "xxsnapshot";
    status = diff ? xxsnap_diff_open(path, &changes, error, sizeof(error)) : xxsnap_open(path, &snapshot, error, sizeof(error));
    CHECK_MSG(status == wanted, "%s: %s (%s), expected %s", schema, xxsnap_status_string(status), error, xxsnap_status_string(wanted));
    if (status == XXSNAP_OK) {
        const char *value = diff ? xxsnap_diff_meta(changes, "schema") : xxsnap_meta(snapshot, "schema");
        CHECK(value && !strcmp(value, schema));
        value = diff ? xxsnap_diff_meta(changes, "schema_version") : xxsnap_meta(snapshot, "schema_version");
        CHECK(value && !strcmp(value, "1"));
    } else if (wanted == XXSNAP_BAD_FORMAT) {
        CHECK(strstr(error, "unexpected schema") != NULL);
    }
    xxsnap_close(snapshot);
    xxsnap_diff_close(changes);
}

static void check_example(const char *sql, bool diff, xxsnap_status wanted, const char *extra)
{
    char *path = xxsnap_platform_temp_path(diff ? "-schema-doc.xxsnapdiff" : "-schema-doc.xxsnap");
    xxsql_db *db = NULL;
    CHECK(path != NULL);
    if (!path) return;
    CHECK(xxsql_open(path, XXSQL_OPEN_READWRITE | XXSQL_OPEN_CREATE, &db) == XXSQL_OK);
    if (!db) goto done;
    CHECK_MSG(xxsql_exec(db, sql) == XXSQL_OK, "%s", xxsql_error(db));
    if (extra) CHECK_MSG(xxsql_exec(db, extra) == XXSQL_OK, "%s", xxsql_error(db));
    CHECK(xxsql_close(db) == XXSQL_OK);
    db = NULL;
    check_reader(path, diff, wanted);
done:
    if (db) xxsql_close(db);
    CHECK(xxsnap_platform_remove(path));
    free(path);
}

static bool copy_example(const char *from, const char *to)
{
    FILE *source = xxsnap_platform_fopen(from, "rb"), *copy = xxsnap_platform_fopen(to, "wb");
    char buffer[4096];
    size_t size;
    bool ok = source && copy;
    if (ok) {
        while ((size = fread(buffer, 1, sizeof(buffer), source)) != 0)
            if (fwrite(buffer, 1, size, copy) != size) { ok = false; break; }
        if (ferror(source)) ok = false;
    }
    if (source && fclose(source)) ok = false;
    if (copy && fclose(copy)) ok = false;
    CHECK(ok);
    return ok;
}

static int64_t query_count(xxsql_db *db, const char *sql)
{
    xxsql_stmt *statement = NULL;
    int64_t count = -1;
    CHECK_MSG(xxsql_prepare(db, sql, &statement, NULL) == XXSQL_OK, "%s", xxsql_error(db));
    if (statement) {
        xxsql_result result = xxsql_step(statement);
        CHECK(result == XXSQL_ROW);
        if (result == XXSQL_ROW) count = xxsql_column_int64(statement, 0);
        CHECK(xxsql_step(statement) == XXSQL_DONE);
        CHECK(xxsql_finalize(statement) == XXSQL_OK);
    }
    return count;
}

static void check_statistics(const char *sql, bool diff)
{
    const char *operations[] = {"ANALYZE", "ANALYZE meta", "PRAGMA optimize"};
    const char *statistics = "SELECT count(*) FROM sqlite_schema WHERE name GLOB 'sqlite_stat*'";
    char *original = xxsnap_platform_temp_path("-schema-original.db");
    char *copy = xxsnap_platform_temp_path("-schema-maintenance.db");
    xxsql_db *db = NULL;
    CHECK(original && copy);
    if (!original || !copy) goto done;
    CHECK(xxsql_open(original, XXSQL_OPEN_READWRITE | XXSQL_OPEN_CREATE, &db) == XXSQL_OK);
    if (!db) goto done;
    CHECK_MSG(xxsql_exec(db, sql) == XXSQL_OK, "%s", xxsql_error(db));
    CHECK(query_count(db, statistics) == 0);
    CHECK(xxsql_close(db) == XXSQL_OK);
    db = NULL;
    check_reader(original, diff, XXSNAP_OK);
    for (size_t i = 0; i < XXSNAP_COUNTOF(operations); ++i) {
        int64_t tables;
        if (!copy_example(original, copy)) break;
        check_reader(copy, diff, XXSNAP_OK);
        CHECK(xxsql_open(copy, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
        if (!db) break;
        CHECK(query_count(db, "SELECT count(*) FROM meta") == 2);
        CHECK_MSG(xxsql_exec(db, operations[i]) == XXSQL_OK, "%s: %s", operations[i], xxsql_error(db));
        tables = query_count(db, statistics);
        CHECK(tables >= 0);
        if (i < 2) CHECK(tables > 0);
        if (tables > 0) {
            CHECK(query_count(db, "SELECT count(*) FROM sqlite_schema WHERE name='sqlite_stat1'") == 1);
            if (i < 2) CHECK(query_count(db, "SELECT count(*) FROM sqlite_stat1") > 0);
        }
        CHECK(xxsql_close(db) == XXSQL_OK);
        db = NULL;
        check_reader(copy, diff, tables > 0 ? XXSNAP_BAD_FORMAT : XXSNAP_OK);
        if (tables > 0) {
            int64_t stat4;
            CHECK(xxsql_open(copy, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
            if (!db) break;
            stat4 = query_count(db, "SELECT count(*) FROM sqlite_schema WHERE name='sqlite_stat4'");
            CHECK(stat4 == 0 || stat4 == 1);
            CHECK(xxsql_exec(db, "DELETE FROM sqlite_stat1") == XXSQL_OK);
            CHECK(query_count(db, "SELECT count(*) FROM sqlite_stat1") == 0);
            if (stat4 == 1) {
                CHECK(xxsql_exec(db, "DELETE FROM sqlite_stat4") == XXSQL_OK);
                CHECK(query_count(db, "SELECT count(*) FROM sqlite_stat4") == 0);
            }
            CHECK(xxsql_close(db) == XXSQL_OK);
            db = NULL;
            check_reader(copy, diff, XXSNAP_BAD_FORMAT);
            CHECK(xxsql_open(copy, XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
            if (!db) break;
            CHECK(xxsql_exec(db, "DROP TABLE IF EXISTS sqlite_stat4; DROP TABLE sqlite_stat1") == XXSQL_OK);
            CHECK(query_count(db, statistics) == 0);
            CHECK(xxsql_close(db) == XXSQL_OK);
            db = NULL;
            check_reader(copy, diff, XXSNAP_OK);
        }
        check_reader(original, diff, XXSNAP_OK);
    }
done:
    if (db) xxsql_close(db);
    if (original && xxsnap_platform_exists(original)) CHECK(xxsnap_platform_remove(original));
    if (copy && xxsnap_platform_exists(copy)) CHECK(xxsnap_platform_remove(copy));
    free(original);
    free(copy);
}

static void check_maintenance_documentation(const char *document)
{
    const char *section = strstr(document, "## SQLite maintenance");
    const char *terms[] = {"`ANALYZE`", "`PRAGMA optimize`", "`sqlite_stat1`", "`sqlite_stat4`",
                           "`XXSNAP_BAD_FORMAT`", "`unexpected schema`"};
    CHECK(section != NULL);
    if (!section) return;
    for (size_t i = 0; i < XXSNAP_COUNTOF(terms); ++i) CHECK(strstr(section, terms[i]) != NULL);
}

static char *replace_once(const char *sql, const char *from, const char *to)
{
    const char *found = strstr(sql, from);
    xxsnap_sb changed;
    CHECK(found != NULL);
    if (!found) return NULL;
    xxsnap_sb_init(&changed);
    xxsnap_sb_append(&changed, sql, (size_t)(found - sql));
    xxsnap_sb_puts(&changed, to);
    xxsnap_sb_puts(&changed, found + strlen(from));
    CHECK(!changed.failed);
    return xxsnap_sb_take(&changed);
}

static int print_canonical(void)
{
    xxsnap_sb sql;
    xxsnap_sb_init(&sql);
    for (int diff = 0; diff < 2; ++diff) {
        xxsnap_sb_clear(&sql);
        if (!(diff ? xxsnap_diff_schema_sql(&sql, true) : xxsnap_schema_sql(&sql, true))) {
            xxsnap_sb_free(&sql);
            return 1;
        }
        printf("```sql\n%sINSERT INTO meta(key, value) VALUES('schema', '%s'), ('schema_version', '1');\n```\n",
               sql.data, diff ? "xxsnapdiff" : "xxsnapshot");
    }
    xxsnap_sb_free(&sql);
    return ferror(stdout) ? 1 : 0;
}

int main(int argc, char **argv)
{
    char *document;
    const char *cursor;
    size_t count = 0;
    if (argc == 2 && !strcmp(argv[1], "--print-canonical")) return print_canonical();
    if (argc != 2) return 2;
    printf("SQLite runtime: %s\n", xxsql_version());
    document = read_document(argv[1]);
    if (!document) return 1;
    check_maintenance_documentation(document);
    cursor = document;
    while ((cursor = strstr(cursor, "```sql")) != NULL) {
        const char *start = strchr(cursor, '\n'), *end;
        char *sql, *changed;
        CHECK(start != NULL);
        if (!start) break;
        end = strstr(++start, "\n```");
        CHECK(end != NULL);
        if (!end) break;
        sql = xxsnap_strndup(start, (size_t)(end - start + 1));
        CHECK(sql != NULL);
        if (!sql) break;
        CHECK(count < 2);
        if (count < 2) {
            bool diff = count == 1;
            check_example(sql, diff, XXSNAP_OK, NULL);
            changed = replace_once(sql, "meta(key", "meta( key");
            if (changed) check_example(changed, diff, XXSNAP_BAD_FORMAT, NULL);
            free(changed);
            check_example(sql, diff, XXSNAP_BAD_FORMAT, diff ? "DROP INDEX change_path" : "DROP INDEX node_children");
            check_example(sql, diff, XXSNAP_BAD_FORMAT, "ANALYZE");
            check_example(sql, diff, XXSNAP_OK, "VACUUM; REINDEX");
            check_statistics(sql, diff);
            if (!diff) {
                changed = replace_once(sql, ", digest INTEGER", "");
                if (changed) check_example(changed, false, XXSNAP_BAD_FORMAT, NULL);
                free(changed);
            }
        }
        free(sql);
        cursor = end + 4;
        ++count;
    }
    CHECK(count == 2);
    free(document);
    return test_result("xxsnapshot_schema_docs");
}
