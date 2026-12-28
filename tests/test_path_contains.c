/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
#include "test_common.h"

#define UPPER_O "\xC3\x96"
#define LOWER_O "\xC3\xB6"

static bool contains(const char *text, const char *needle)
{
    xxsnap_utf8_pattern pattern;
    bool result;
    CHECK(xxsnap_utf8_pattern_init(&pattern, needle, strlen(needle)));
    result = xxsnap_utf8_contains(text, strlen(text), &pattern);
    xxsnap_utf8_pattern_free(&pattern);
    return result;
}

static void check_helpers(void)
{
    static const struct { const char *a, *b; } pairs[] = {
        {UPPER_O, LOWER_O}, {"\xCE\xA3", "\xCF\x82"}, {"\xCF\x82", "\xCF\x83"},
        {"\xE2\x84\xAA", "k"}, {"\xC5\xBF", "s"}, {"\xE1\xBA\x9E", "\xC3\x9F"},
        {"\xE1\x8E\xA0", "\xEA\xAD\xB0"}, {"\xF0\x90\x90\x80", "\xF0\x90\x90\xA8"},
        {"\xE1\xBE\x88", "\xE1\xBE\x80"}, {"I", "i"}, {"\xD0\x94", "\xD0\xB4"}
    };
    size_t i;
    xxsnap_utf8_pattern pattern;
    char *text, *needle;
    for (i = 0; i < XXSNAP_COUNTOF(pairs); ++i) {
        CHECK(contains(pairs[i].a, pairs[i].b));
        CHECK(contains(pairs[i].b, pairs[i].a));
    }
    CHECK(!contains("\xC3\x9F", "ss"));
    CHECK(!contains("\xC4\xB0", "i"));
    CHECK(!contains("\xC4\xB1", "I"));
    CHECK(!contains(UPPER_O, "o\xCC\x88"));
    CHECK(contains("O\xCC\x88", "o\xCC\x88"));
    CHECK(!contains(UPPER_O, "\x96"));
    CHECK(!contains("\xE2\x82\xAC", "\x82\xAC"));
    CHECK(contains("x\xFF\xC0\xAF", "\xFF\xC0"));
    CHECK(!contains("\xFF", "\xEF\xBF\xBD"));
    CHECK(contains("\xED\xA0\x80", "\xED\xA0\x80"));
    CHECK(!contains("\xE2\x82", "\xE2\x82\xAC"));
    CHECK(contains("", ""));
    CHECK(!contains("", "x"));
    CHECK(!contains("ab", "%"));
    CHECK(!contains("ab", "_"));
    text = (char *)malloc(1024 * 1024 + 1);
    needle = (char *)malloc(65537);
    CHECK(text && needle);
    if (text && needle) {
        memset(text, 'A', 1024 * 1024); text[1024 * 1024] = 0;
        memset(needle, 'a', 65536); needle[65535] = 'b'; needle[65536] = 0;
        CHECK(xxsnap_utf8_pattern_init(&pattern, needle, 65536));
        CHECK(!xxsnap_utf8_contains(text, 1024 * 1024, &pattern));
        text[1024 * 1024 - 1] = 'B';
        CHECK(xxsnap_utf8_contains(text, 1024 * 1024, &pattern));
        xxsnap_utf8_pattern_free(&pattern);
    }
    free(text); free(needle);
}

static void check_query(const xxsnap_diff *diff, const xxsnap_diff_filter *filter, const int64_t *ids, size_t count)
{
    uint64_t actual = UINT64_MAX;
    size_t offset, limit, i;
    CHECK(xxsnap_diff_count(diff, 999, filter, &actual) == XXSNAP_OK);
    CHECK_MSG(actual == count, "query '%s': count %llu, expected %zu", filter->path_contains ? filter->path_contains : "(null)", (unsigned long long)actual, count);
    for (offset = 0; offset <= count + 1; ++offset) {
        for (limit = 0; limit <= 3; ++limit) {
            size_t wanted = offset < count ? count - offset : 0;
            xxsnap_change_list list;
            if (limit && wanted > limit) wanted = limit;
            CHECK(xxsnap_diff_children(diff, 999, filter, offset, limit, &list) == XXSNAP_OK);
            CHECK_MSG(list.count == wanted, "query '%s': offset %zu limit %zu: got %zu, expected %zu", filter->path_contains ? filter->path_contains : "(null)", offset, limit, list.count, wanted);
            for (i = 0; i < list.count && i < wanted; ++i) CHECK(list.items[i].id == ids[offset + i]);
            xxsnap_change_list_free(&list);
        }
    }
}

static void check_diff(void)
{
    static const struct { int id, provider, change, inherited, parent; const char *path; } rows[] = {
        {21,16,2,0,0,"/services/" LOWER_O ".txt"}, {13,1,3,0,10,"/root/A" UPPER_O "_%\\.TXT"},
        {19,1,1,1,18,"/root/" UPPER_O "dir/" UPPER_O ".txt"}, {11,1,1,0,10,"/root/" UPPER_O ".txt"},
        {17,1,1,0,10,"/root/SS.txt"}, {20,1,1,0,10,"/root/O\xCC\x88.txt"}, {12,1,2,0,10,"/root/" LOWER_O ".TXT"},
        {22,8,4,0,0,"/proc/" UPPER_O ".exe"}, {18,1,1,0,10,"/root/" UPPER_O "dir"},
        {14,1,1,0,10,"/root/A" LOWER_O "XQ.TXT"}, {15,1,1,0,10,"/root/\xC3\x9F.txt"},
        {16,1,1,0,10,"/root/\xE1\xBA\x9E.txt"}, {10,1,0,0,0,"/root"}
    };
    static const int64_t all[] = {11,12,13,14,18,22,21}, inherited[] = {11,12,13,14,18,19,22,21};
    static const int64_t files[] = {11,12,13,14,18}, added[] = {11,14,18}, modified[] = {13};
    static const int64_t sharp[] = {15,16}, ss[] = {17}, decomposed[] = {20}, services[] = {21};
    static const int64_t flat[] = {11,12,13,14,15,16,17,18,20,22,21};
    char *path = xxsnap_platform_temp_path("-path-contains.xxsnapdiff"), error[512];
    xxsnap_diff *diff = NULL;
    xxsql_db *db = NULL;
    xxsql_stmt *st = NULL;
    xxsnap_sb sql;
    xxsnap_diff_filter filter = {0};
    size_t i;
    CHECK(path != NULL);
    if (!path) return;
    xxsnap_sb_init(&sql);
    CHECK(xxsnap_diff_schema_sql(&sql, true));
    CHECK(xxsql_open(path, XXSQL_OPEN_CREATE | XXSQL_OPEN_READWRITE, &db) == XXSQL_OK);
    CHECK(db != NULL);
    if (!db) goto done;
    CHECK(xxsql_exec(db, sql.data) == XXSQL_OK);
    CHECK(xxsnap_db_set_meta(db,"schema","xxsnapdiff") && xxsnap_db_set_meta(db,"schema_version","1"));
    CHECK(xxsql_prepare(db,"INSERT INTO change(id,provider,parent,change,inherited,kind,old_kind,name,path) VALUES(?1,?2,?3,?4,?5,1,1,?6,?6)",&st,NULL)==XXSQL_OK);
    if (!st) goto done;
    for (i=0;i<XXSNAP_COUNTOF(rows);++i) {
        CHECK(xxsql_reset(st)==XXSQL_OK);
        CHECK(xxsql_bind_int64(st,1,rows[i].id)==XXSQL_OK && xxsql_bind_int64(st,2,rows[i].provider)==XXSQL_OK);
        CHECK(xxsql_bind_int64(st,3,rows[i].parent)==XXSQL_OK && xxsql_bind_int64(st,4,rows[i].change)==XXSQL_OK);
        CHECK(xxsql_bind_int64(st,5,rows[i].inherited)==XXSQL_OK && xxsql_bind_text(st,6,rows[i].path,strlen(rows[i].path))==XXSQL_OK);
        CHECK(xxsql_step(st)==XXSQL_DONE);
    }
    xxsql_finalize(st); st=NULL;
    CHECK(xxsql_close(db)==XXSQL_OK); db=NULL;
    CHECK_MSG(xxsnap_diff_open(path,&diff,error,sizeof(error))==XXSNAP_OK,"%s",error);
    if (!diff) goto done;
    filter.path_contains=LOWER_O; check_query(diff,&filter,all,XXSNAP_COUNTOF(all));
    filter.path_contains=UPPER_O; check_query(diff,&filter,all,XXSNAP_COUNTOF(all));
    {
        xxsnap_change_list list;
        CHECK(xxsnap_diff_children(diff,999,&filter,SIZE_MAX,1,&list)==XXSNAP_OK && list.count==0);
        xxsnap_change_list_free(&list);
        CHECK(xxsnap_diff_children(diff,999,&filter,0,SIZE_MAX,&list)==XXSNAP_OK && list.count==XXSNAP_COUNTOF(all));
        xxsnap_change_list_free(&list);
    }
    filter.include_inherited=true; check_query(diff,&filter,inherited,XXSNAP_COUNTOF(inherited));
    filter.include_inherited=false; filter.providers=XXSNAP_PROVIDER_FILES; check_query(diff,&filter,files,XXSNAP_COUNTOF(files));
    filter.changes=1u<<XXSNAP_CHANGE_ADDED; check_query(diff,&filter,added,XXSNAP_COUNTOF(added));
    filter.changes=1u<<XXSNAP_CHANGE_MODIFIED; check_query(diff,&filter,modified,1);
    filter.changes=0; filter.providers=XXSNAP_PROVIDER_SERVICES; check_query(diff,&filter,services,1);
    filter.providers=0;
    filter.changes=1u<<XXSNAP_CHANGE_CONTEXT; check_query(diff,&filter,NULL,0); filter.changes=0;
    filter.providers=0x80000000u; check_query(diff,&filter,NULL,0); filter.providers=0;
    filter.path_contains="%"; check_query(diff,&filter,modified,1);
    filter.path_contains="_"; check_query(diff,&filter,modified,1);
    filter.path_contains="\\"; check_query(diff,&filter,modified,1);
    filter.path_contains=LOWER_O "_%\\"; check_query(diff,&filter,modified,1);
    filter.path_contains="\xC3\x9F"; check_query(diff,&filter,sharp,2);
    filter.path_contains="ss"; check_query(diff,&filter,ss,1);
    filter.path_contains="o\xCC\x88"; check_query(diff,&filter,decomposed,1);
    filter.path_contains="no-match"; check_query(diff,&filter,NULL,0);
    filter.path_contains=""; filter.flat=true; check_query(diff,&filter,flat,XXSNAP_COUNTOF(flat));
    filter.path_contains=NULL; check_query(diff,&filter,flat,XXSNAP_COUNTOF(flat));
done:
    if (st) xxsql_finalize(st);
    if (db) xxsql_close(db);
    xxsnap_diff_close(diff);
    xxsnap_sb_free(&sql);
    CHECK(xxsnap_platform_remove(path)); free(path);
}

static xxsnap_status capture_one(xxsnap_cap *cap, uint32_t provider, void *user)
{
    const bool *populated = (const bool *)user;
    const char name[] = UPPER_O ".txt";
    int64_t root;
    (void)provider;
    root = xxsnap_cap_emit(cap,0,"/root",5,"/root",5,XXSNAP_KIND_DIR,XXSNAP_STATE_OK,NULL,NULL);
    if (!root) return XXSNAP_DATABASE_ERROR;
    if (*populated && !xxsnap_cap_emit(cap,root,name,sizeof(name)-1,name,sizeof(name)-1,XXSNAP_KIND_FILE,XXSNAP_STATE_OK,NULL,NULL))
        return XXSNAP_DATABASE_ERROR;
    return XXSNAP_OK;
}

static void check_original_case(void)
{
    char *a=xxsnap_platform_temp_path("-contains-a.xxsnap"), *b=xxsnap_platform_temp_path("-contains-b.xxsnap");
    char error[512];
    bool populated=false;
    xxsnap_capture_options options;
    xxsnap_diff *diff=NULL;
    xxsql_db *db=NULL;
    xxsql_stmt *st=NULL;
    static const char *needles[]={UPPER_O,LOWER_O,"TXT"};
    size_t i;
    CHECK(a && b);
    if (!a || !b) goto done;
    xxsnap_capture_options_init(&options); options.providers=XXSNAP_PROVIDER_FILES;
    CHECK_MSG(xxsnap_capture_with(&options,a,NULL,capture_one,&populated,error,sizeof(error))==XXSNAP_OK,"%s",error);
    populated=true;
    CHECK_MSG(xxsnap_capture_with(&options,b,NULL,capture_one,&populated,error,sizeof(error))==XXSNAP_OK,"%s",error);
    CHECK(xxsql_open(b,XXSQL_OPEN_READONLY,&db)==XXSQL_OK);
    if (db && xxsql_prepare(db,"SELECT name FROM node WHERE kind=1",&st,NULL)==XXSQL_OK) {
        size_t size=0;
        const void *raw;
        CHECK(xxsql_step(st)==XXSQL_ROW);
        raw=xxsql_column_blob(st,0,&size);
        CHECK(raw && size==6 && !memcmp(raw,UPPER_O ".txt",6));
    } else CHECK(false);
    if (st) xxsql_finalize(st);
    if (db) xxsql_close(db);
    CHECK_MSG(xxsnap_compare(a,b,NULL,NULL,NULL,&diff,error,sizeof(error))==XXSNAP_OK,"%s",error);
    if (diff) for (i=0;i<XXSNAP_COUNTOF(needles);++i) {
        xxsnap_diff_filter filter={0};
        xxsnap_change_list list;
        uint64_t count=0;
        filter.path_contains=needles[i];
        CHECK(xxsnap_diff_count(diff,0,&filter,&count)==XXSNAP_OK && count==1);
        CHECK(xxsnap_diff_children(diff,0,&filter,0,1,&list)==XXSNAP_OK && list.count==1);
        if (list.count) CHECK(list.items[0].change==XXSNAP_CHANGE_ADDED);
        xxsnap_change_list_free(&list);
    }
done:
    xxsnap_diff_close(diff);
    if (a) { xxsnap_platform_remove(a); free(a); }
    if (b) { xxsnap_platform_remove(b); free(b); }
}

int main(void)
{
    check_helpers();
    check_diff();
    check_original_case();
    return test_result("xxsnapshot_path_contains");
}
