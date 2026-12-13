# Changelog

## 1.0.0 (2026-12-13)

First release.

- Baseline of SHA-256, size, mode, owner, group, mtime and symlink target for files and folders
- Include and exclude globs, folder pruning, max size for hashing
- HMAC-SHA256 signed baselines, `keygen`, `verify`, exit code 3 on tampering
- `check` with added, modified and deleted detection, `--update` to accept changes
- `watch` mode that reports each change once and re-verifies the baseline every round
- Severity with a built-in list of critical paths and world-writable detection
- Text, JSON lines and RFC 5424 syslog output, UDP and TCP syslog sending
- systemd timer, Windows scheduled task, Wazuh rules and Filebeat examples
- 17 tests on Linux, Windows and macOS
