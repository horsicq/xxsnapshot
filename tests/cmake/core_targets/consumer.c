/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#include <xxsnapshot/xxsnapshot.h>
#include <xxsql/xxsql.h>
#include <stdio.h>

int main(void)
{
    const char *path = "core-target-consumer.sqlite";
    xxsql_db *db = NULL;
    xxsql_stmt *statement = NULL;
    xxsnap_snapshot *snapshot = NULL;
    char error[256];
    int result = 1;
    FILE *created = fopen(path, "wbx");
    if (!created) {
        fprintf(stderr, "cannot exclusively create %s; existing files are preserved\n", path);
        return 1;
    }
    if (fclose(created) != 0) goto done;
    if (xxsql_open(path, XXSQL_OPEN_READWRITE, &db) != XXSQL_OK) goto done;
    if (xxsql_exec(db, "CREATE TABLE probe(value INTEGER); INSERT INTO probe VALUES(42);") != XXSQL_OK) goto done;
    if (xxsql_prepare(db, "SELECT value FROM probe", &statement, NULL) != XXSQL_OK) goto done;
    if (xxsql_step(statement) != XXSQL_ROW || xxsql_column_int64(statement, 0) != 42) goto done;
    if (xxsql_step(statement) != XXSQL_DONE) goto done;
    xxsql_finalize(statement);
    statement = NULL;
    if (xxsql_close(db) != XXSQL_OK) goto done;
    db = NULL;
    /* A real SQLite file with an unrelated schema must reach the snapshot
     * validator and be rejected, using the supplied dependency closure. */
    if (xxsnap_open(path, &snapshot, error, sizeof(error)) != XXSNAP_BAD_FORMAT || snapshot || !error[0]) goto done;
    puts("core target consumer: SQL round-trip and snapshot validation passed");
    result = 0;
done:
    if (statement) xxsql_finalize(statement);
    if (db) xxsql_close(db);
    xxsnap_close(snapshot);
    remove(path);
    return result;
}
