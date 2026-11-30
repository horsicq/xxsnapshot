# xxsnapshot

A C11 library that captures and compares filesystem and system snapshots on
Windows, Linux, and macOS. Available data varies by platform.

Snapshots and diffs are stored in SQLite. See the [schema](docs/SCHEMA.md)
and [public headers](include/xxsnapshot/). Build with CMake and sibling
`xxsql` and `xxfclib` checkouts, then link `xxsnapshot::xxsnapshot`.

[CXSnapShot](../../CXSnapShot) provides the user interfaces.
License: [MIT](LICENSE).
