# fim-lite

[![tests](https://github.com/mirmueezakhtar/fim-lite/actions/workflows/tests.yml/badge.svg)](https://github.com/mirmueezakhtar/fim-lite/actions/workflows/tests.yml)

A small file integrity monitor (FIM) in pure Python. It takes a snapshot of the files you care about (SHA-256, size, permissions, owner, mtime, symlink target), signs that snapshot with an HMAC key, and later tells you exactly what was added, modified or deleted. Events come out as plain text, one-JSON-per-line for Wazuh / Filebeat / ELK, or RFC 5424 syslog.

It runs on Linux, macOS and Windows with no dependencies, so it fits on a small VPS, a lab VM, or a server where you can't install a full agent.

## Why I made it

In my SOC lab work with Wazuh and ELK I wanted FIM on a few boxes where running the full agent wasn't an option (a tiny VPS, a Windows machine I didn't control, a container). Tools like AIDE and Tripwire exist, but they're Linux-only, their databases aren't signed by default, and their reports aren't easy to ship into a SIEM. I wanted three things:

1. A baseline an attacker can't quietly rewrite. If someone edits a file and then updates the baseline to match, the HMAC check fails and you get exit code 3 and an `ALERT`.
2. Output that a SIEM can read without a custom decoder.
3. Something I could read fully in one sitting. The whole tool is under 600 lines.

## Install

```bash
pip install git+https://github.com/mirmueezakhtar/fim-lite
```

Python 3.10+.

## Quick start

```
$ fim-lite keygen fim.key
wrote fim.key. Keep it away from the monitored machine's normal users, an attacker with the key can re-sign a baseline.

$ fim-lite init /srv/web --key-file fim.key -b base.json
baseline base.json: 3 files, signed

$ fim-lite check -b base.json --key-file fim.key
no changes
```

Now someone drops a web shell, defaces the page and makes the nginx config world-writable:

```
$ fim-lite check -b base.json --key-file fim.key --critical "*.php"
MODIFIED [high  ] /srv/web/conf/nginx.conf  (mode 0o644 -> 0o777)
MODIFIED [low   ] /srv/web/html/index.html  (content, size 14 -> 16, mtime 1797151316 -> 1797151317)
ADDED    [high  ] /srv/web/html/shell.php
1 added, 2 modified, 0 deleted
```

And if the attacker edits the baseline to hide it:

```
$ fim-lite check -b base.json --key-file fim.key
ALERT: baseline signature does not match: the baseline was modified or the key is wrong
```

## Commands

| Command | What it does |
|---|---|
| `fim-lite keygen PATH` | Writes a random 256-bit key (mode 600). Never overwrites. |
| `fim-lite init PATHS... -b FILE` | Scans and writes a baseline. Options: `--include GLOB`, `--exclude GLOB` (repeatable, `logs/` excludes a folder), `--follow-symlinks`, `--max-size BYTES`, `--key-file`. |
| `fim-lite check -b FILE` | Compares now vs. baseline. `--update` accepts the changes into the baseline. |
| `fim-lite watch -b FILE -i 60` | Checks every N seconds and reports each change once. `--count N` to stop. |
| `fim-lite verify -b FILE` | Only checks the signature. |

Options for `check` and `watch`:

| Option | Meaning |
|---|---|
| `-f text\|json\|syslog` | Output format on stdout. |
| `-o FILE` | Append events as JSON lines to a file (what Wazuh/Filebeat should read). |
| `--syslog udp://host:514` | Also send RFC 5424 messages (`tcp://` works too, with octet counting). |
| `--critical GLOB` | Paths that are always high severity. Repeatable. |
| `--no-default-critical` | Turn off the built-in list (`/etc/passwd`, `/etc/shadow`, sudoers, cron, `/etc/ssh/*`, `authorized_keys`, systemd units, `ld.so.preload`, PAM, `.bashrc`...). |
| `--require-signature` | Refuse unsigned baselines. Use this in production. |
| `--include-mtime-only` | Also report files where only the timestamp changed (off by default, `touch` is noisy). |
| `--key-file` | Or set `FIM_LITE_KEY`. |

Exit codes: `0` no changes, `1` changes found, `2` error, `3` baseline tampered or unsigned when it must be signed. That makes it easy to alert from cron or a CI job.

## Severity

- **high**: the path matches a critical glob, or a file became writable by everyone (mode ends in 2, 3, 6 or 7)
- **medium**: a file was deleted, or its owner, group or mode changed
- **low**: everything else (new files, content changes outside critical paths)

Each JSON event also carries a suggested Wazuh `level` (3, 7 or 10).

## Sending events to Wazuh or ELK

Every event is one line of JSON:

```json
{"fim_lite": {"after": {"gid": 0, "group": "root", "mode": "0o777", "mtime": 1797151316, "owner": "root", "sha256": "ae7ea37f...", "size": 11, "uid": 0}, "before": {"...": "..."}, "changed_fields": ["mode"], "event": "modified", "level": 10, "path": "/srv/web/conf/nginx.conf", "severity": "high"}, "host": "vm", "program": "fim-lite", "timestamp": "2026-12-13T08:41:57Z"}
```

- **Wazuh**: `deploy/wazuh/ossec.conf.snippet.xml` adds a `<localfile>` with `log_format json` on the agent, and `deploy/wazuh/local_rules.xml` has rules 100500-100504 on the manager (level 12 with MITRE T1543/T1098 for high severity).
- **Filebeat / ELK**: `deploy/filebeat/fim-lite.yml` is a `filestream` input with the ndjson parser.
- **Any syslog server**: `--syslog udp://10.0.0.5:514`.

## Running it on a schedule

- **Linux (systemd)**: `deploy/systemd/` has a oneshot service, a 15 minute timer and an `install.sh` that creates the key and baseline for `/etc`, `/usr/bin` and `/usr/sbin`.
- **Windows**: `deploy/windows/install-task.ps1` registers a scheduled task running as SYSTEM every 30 minutes and locks the folder down to SYSTEM and Administrators.
- **Cron**: `*/15 * * * * fim-lite check -b /var/lib/fim-lite/baseline.json --key-file /etc/fim-lite/key --require-signature -f json -o /var/log/fim-lite/events.json`

## How it works

- **Scan**: walks each path with `os.walk`, prunes excluded folders before going into them, hashes regular files in 1 MB chunks, and records symlinks by their target instead of following them (a symlink pointing to a folder is tracked as a link). Sockets, FIFOs and devices are skipped. Files it can't read become warnings, not crashes.
- **Baseline**: JSON with the roots, scan options and one record per file. The HMAC-SHA256 is computed over the canonical JSON (sorted keys, no spaces), so formatting changes don't matter but any value change does. The file is written to a temp file and renamed, so a crash never leaves half a baseline.
- **Compare**: set difference for added/deleted, field comparison for modified. Changes that touch only `mtime` are ignored by default.
- **Watch**: keeps the last scan in memory and only reports differences from it, so one change produces one event instead of an alert every interval. It re-verifies the baseline signature each round.

## How it compares

- **Wazuh syscheck**: realtime (inotify), whodata, central management. Much more capable. fim-lite is for places where the agent isn't installed, and it feeds into Wazuh fine.
- **AIDE**: mature and fast, lots of hash types and rules. Linux only, the database isn't signed unless you set that up yourself, and the reports are text. fim-lite is smaller, signs the baseline by default, and outputs JSON/syslog.

## Limitations

- Polling, not realtime. A file changed and changed back between two checks is missed.
- It doesn't record who made the change (no auditd/whodata).
- If the attacker gets root on the box and the key is on the same box, they can re-sign the baseline. Keep the key and a copy of the baseline somewhere they can't write (another server, read-only media), or run the check from outside.
- Owner names come from `pwd`/`grp` on POSIX. On Windows only mode, size, hash and mtime are meaningful.
- Hashing big trees takes time. Use `--max-size` or `--exclude` for large data folders.

## Project layout

```
src/fim_lite/
  core.py     scanning, hashing, baseline signing, comparison, severity
  output.py   text, JSON lines, syslog formatting and sending
  cli.py      keygen, init, check, watch, verify
deploy/       systemd, Windows task, Wazuh and Filebeat examples
tests/        pytest
```

## Tests

```bash
pip install -e . pytest
pytest -q
```

17 tests: hashing, include/exclude, all three change types, mtime-only noise, world-writable detection, symlink retargeting, signature round trip and tampering, unsigned and missing baselines, key handling, critical paths, syslog format, and the full CLI flow including `--update`, `watch` and exit codes. CI runs them on Linux (3.10, 3.12, 3.13), Windows and macOS.

## Things I want to add

- inotify / ReadDirectoryChangesW for near-realtime mode
- Check the running process list for files that are open from deleted paths
- A `diff` command that shows text changes for small config files
- Store the baseline remotely (S3 / SFTP) so the monitored host can't touch it

## License

MIT
