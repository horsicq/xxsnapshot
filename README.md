# xxsnapshot

A C11 library that captures and compares filesystem and system snapshots on
Windows, Linux, and macOS. Available data varies by platform.

Snapshots and diffs are stored in SQLite. See the [schema](docs/SCHEMA.md)
and [public headers](include/xxsnapshot/). Build with CMake and sibling
`xxsql` and `xxfclib` checkouts, then link `xxsnapshot::xxsnapshot`.

CXSnapShot is a separate project that provides the user interfaces.
License: [MIT](LICENSE).

Diff `path_contains` searches are literal UTF-8 substrings using Unicode
17.0.0 default simple case folding (all C/S mappings), independent of SQLite
and locale. `Ö` matches `ö`, final sigma matches sigma, and `ẞ` matches `ß`.
`ß` does not match `ss`. There is no Unicode normalization or Turkic mapping.
`%`, `_` and backslash have no wildcard or escape meaning. Results retain
the existing provider/tree order, with pagination applied after matching.
Case-insensitive globs and their literal-prefix optimization use the same
Unicode 17 C/S rules. `K` matches `k`, `ſ` matches `s`, and `ẞ` matches `ß`,
even when their UTF-8 byte lengths differ. Case-sensitive matching keeps exact
literal bytes. `?` consumes one UTF-8 scalar (one byte for malformed input),
`*` stays within a path component, and `**` may cross separators. Invalid bytes
match identical bytes only; they never match a valid scalar or a replacement
character. Provider patterns still match escaped display paths, using the
source OS's separator rules.

The compiled case table has no runtime dependency. Regenerate it with
`tools/generate_casefold.py` and Unicode 17.0.0's
[`CaseFolding.txt`](https://www.unicode.org/Public/17.0.0/ucd/CaseFolding.txt).
`--check` verifies the checked-in table. Unicode data uses the
[Unicode license](UNICODE-LICENSE.txt).
