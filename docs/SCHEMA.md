# xxsnapshot file formats

Both files are SQLite 3 databases written through xxsql. Readers open them read-only, set
`trusted_schema=OFF` and `cell_size_check=ON`, compare `sqlite_schema` with the canonical schema built in memory,
then run `PRAGMA quick_check` and verify `meta.schema` / `meta.schema_version`. Views, triggers, extra tables
(including any `sqlite_stat*` statistics table), extra indexes, or a missing index reject the file.

The authority is the code: `xxsnap_schema_sql` and `xxsnap_diff_schema_sql` in `src/xxsnap_db.c`, and the field
tables in `src/xxsnap_providers.c`. Field order is part of schema version 1.

Each block below can be executed verbatim in its own empty SQLite file. It includes the two required `meta`
rows; the other metadata is optional for an empty example. Keep the statement bodies as shown: reflowing
column lists can change the stored schema SQL and cause rejection even when the definitions are equivalent.
With `XXSNAPSHOT_BUILD_TESTS=ON`, the `xxsnapshot_schema_docs --print-canonical` test executable prints both
blocks from the schema builders;
`ctest --test-dir build -R '^xxsnapshot.schema_docs$' --output-on-failure` checks the published blocks through
`xxsnap_open` and `xxsnap_diff_open`.

## Snapshot (`.xxsnap`, schema "xxsnapshot", version 1)

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL, value TEXT) WITHOUT ROWID;
CREATE TABLE provider(id INTEGER PRIMARY KEY, name TEXT NOT NULL, roots TEXT, nodes INTEGER NOT NULL DEFAULT 0, started INTEGER, finished INTEGER, status TEXT, warning TEXT);
CREATE TABLE node(id INTEGER PRIMARY KEY, provider INTEGER NOT NULL, parent INTEGER NOT NULL, sort_key BLOB NOT NULL, name BLOB NOT NULL, kind INTEGER NOT NULL, state INTEGER NOT NULL, error TEXT, children INTEGER NOT NULL DEFAULT 0, descendants INTEGER NOT NULL DEFAULT 0, digest INTEGER);
CREATE TABLE "file_attr"(id INTEGER PRIMARY KEY, "attributes" INTEGER, "size" INTEGER, "created" INTEGER, "modified" INTEGER, "accessed" INTEGER, "changed" INTEGER, "mode" INTEGER, "uid" INTEGER, "gid" INTEGER, "owner" TEXT, "inode" INTEGER, "device" INTEGER, "links" INTEGER, "reparse_tag" INTEGER, "target" TEXT, "flags" INTEGER, "sha256" BLOB, "security" BLOB, "streams" TEXT, "xattrs" TEXT);
CREATE TABLE "reg"(id INTEGER PRIMARY KEY, "last_write" INTEGER, "class" TEXT, "link_target" TEXT, "type" INTEGER, "size" INTEGER, "data" BLOB, "sha256" BLOB);
CREATE TABLE "object"(id INTEGER PRIMARY KEY, "type" TEXT, "target" TEXT, "created" INTEGER);
CREATE TABLE "process"(id INTEGER PRIMARY KEY, "pid" INTEGER, "start_time" INTEGER, "ppid" INTEGER, "image" TEXT, "path" TEXT, "cmdline" TEXT, "user" TEXT, "session" INTEGER, "integrity" TEXT, "arch" TEXT, "threads" INTEGER, "handles" INTEGER, "partial" INTEGER);
CREATE TABLE "service"(id INTEGER PRIMARY KEY, "display" TEXT, "type" INTEGER, "start_type" TEXT, "state" TEXT, "pid" INTEGER, "binary" TEXT, "account" TEXT, "group" TEXT, "depends" TEXT, "description" TEXT, "unit_path" TEXT, "sha256" BLOB, "instance" TEXT, "extra" TEXT);
CREATE TABLE "driver"(id INTEGER PRIMARY KEY, "path" TEXT, "loaded" INTEGER, "size" INTEGER, "load_order" INTEGER, "base" INTEGER, "service" TEXT, "start_type" TEXT, "state" TEXT, "altitude" TEXT, "instances" INTEGER, "version" TEXT, "refcount" INTEGER, "depends" TEXT, "sha256" BLOB, "extra" TEXT);
CREATE INDEX node_children ON node(provider, parent, sort_key);
INSERT INTO meta(key, value) VALUES('schema', 'xxsnapshot'), ('schema_version', '1');
```

- `provider.id` is the provider bit: files 1, registry 2, objects 4, processes 8, services 16, drivers 32.
- `node.parent` is 0 for a top-level node (a file root, a registry root, a process). A parent always has a smaller
  id than its children. `sort_key` orders siblings (memcmp) and identifies a node across snapshots:
  Windows names upcased with `RtlUpcaseUnicodeChar` then WTF-8; registry subkeys prefixed with byte 0x01 and values
  with 0x02; processes `be64(pid) || be64(start_time)`; POSIX file names as raw bytes.
- `node.name` is the exact name (WTF-8 on Windows, raw bytes on POSIX; NUL allowed).
- `node.state`: 0 ok, 1 denied, 2 error — whether the node's children could be read.
- `node.digest` is an optional 64-bit subtree digest used to skip unchanged subtrees during comparison;
  NULL means unknown.
- `kind` values: see `xxsnap_kind` in `include/xxsnapshot/xxsnapshot.h`.
- Times are FILETIME (100 ns since 1601-01-01 UTC). Detail rows exist for most nodes; a missing row or a NULL
  column means unknown, and unknown values are never reported as changes.
- `meta`: `schema`, `schema_version`, `tool`, `tool_version`, `created`, `created_text`, `host`, `os`,
  `os_version`, `os_build`, `arch`, `user`, `elevated`, `privileges`, `boot_time`, and the capture options as
  `opt.*` (lists newline-separated).

## Diff (`.xxsnapdiff`, schema "xxsnapdiff", version 1)

```sql
CREATE TABLE meta(key TEXT PRIMARY KEY NOT NULL, value TEXT) WITHOUT ROWID;
CREATE TABLE change(id INTEGER PRIMARY KEY, provider INTEGER NOT NULL, parent INTEGER NOT NULL, change INTEGER NOT NULL, inherited INTEGER NOT NULL, kind INTEGER NOT NULL, old_kind INTEGER NOT NULL, name TEXT NOT NULL, path TEXT NOT NULL, a_node INTEGER, b_node INTEGER, summary TEXT, children INTEGER NOT NULL DEFAULT 0, subtree INTEGER NOT NULL DEFAULT 0, below_added INTEGER NOT NULL DEFAULT 0, below_removed INTEGER NOT NULL DEFAULT 0, below_modified INTEGER NOT NULL DEFAULT 0, below_kind INTEGER NOT NULL DEFAULT 0, below_access INTEGER NOT NULL DEFAULT 0);
CREATE TABLE change_field(change INTEGER NOT NULL, field TEXT NOT NULL, before TEXT, after TEXT, before_blob BLOB, after_blob BLOB);
CREATE TABLE summary(provider INTEGER NOT NULL, change INTEGER NOT NULL, top INTEGER NOT NULL, total INTEGER NOT NULL, PRIMARY KEY(provider, change)) WITHOUT ROWID;
CREATE INDEX change_children ON change(parent, provider);
CREATE INDEX change_path ON change(provider, path);
CREATE INDEX change_field_change ON change_field(change);
INSERT INTO meta(key, value) VALUES('schema', 'xxsnapdiff'), ('schema_version', '1');
```

- `change.change`: 0 context (an unchanged parent of a change), 1 added, 2 removed, 3 modified, 4 kind changed,
  5 access changed. Rows are written in depth-first tree order, so `ORDER BY id` is the natural report order.
- `inherited` = 1 for the nodes inside an added or removed subtree; the subtree's top row has `inherited` = 0 and
  `subtree` = its number of descendants. Reports collapse inherited rows unless `--expand`.
- `below_*`: number of non-inherited changes of each kind under the row (tree filtering).
- `change_field`: changed fields of modified/kind-changed/access-changed rows (before/after formatted text, raw
  blobs for blob fields), every known field of added (after) and removed (before) rows, and the pseudo fields
  `name`, `kind`, `access`, `moved_from`, `moved_to`.
- `summary.top` counts rows with `inherited` = 0, `summary.total` all rows.
- `meta`: `schema`, `schema_version`, `created_text`, `a.path`, `b.path`, every snapshot meta key prefixed with
  `a.` / `b.`, `providers` (compared mask), `warnings` and `noise` (newline-separated), `moves`, and the compare
  options as `cmp.*`.

## SQLite maintenance

The canonical v1 schemas contain no planner statistics. Neither `sqlite_stat1` nor `sqlite_stat4` is
permitted. Any `sqlite_stat*` table, even an empty one, makes both readers return `XXSNAP_BAD_FORMAT`
with `unexpected schema`. This prevents file-supplied statistics from steering reader queries.

`ANALYZE` can create statistics tables and make a previously readable snapshot or diff incompatible.
Table-specific analysis such as `ANALYZE meta` has the same risk. `PRAGMA optimize` can also run
`ANALYZE`, depending on the SQLite version and connection's query history. See SQLite's
[ANALYZE documentation](https://www.sqlite.org/lang_analyze.html).
Deleting statistics rows leaves the tables in the schema and does not restore compatibility.

Keep the original file for use with xxsnapshot. Run maintenance that may gather statistics only on a
disposable working copy. Other maintenance, such as `VACUUM` or `REINDEX`, does not itself create
statistics tables. The resulting file must still meet all of the schema checks above.
