"""Command line interface: init, check, watch, verify, keygen."""

from __future__ import annotations

import argparse
import os
import secrets
import socket
import sys
import time

from . import __version__
from .core import (DEFAULT_CRITICAL, FimError, ScanOptions, SignatureError, build_baseline, compare, load_baseline, load_key,
                   save_baseline, scan, sign)
from .output import render_json_lines, render_text, send_syslog, syslog_line

EXIT_OK, EXIT_CHANGES, EXIT_ERROR, EXIT_TAMPERED = 0, 1, 2, 3


def _key_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--key-file", help="HMAC key used to sign the baseline (or set FIM_LITE_KEY)")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fim-lite", description="Small file integrity monitor.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="create a random key file for signing baselines")
    k.add_argument("path", help="where to write the key (kept with mode 600)")

    i = sub.add_parser("init", help="scan paths and write a baseline")
    i.add_argument("paths", nargs="+", help="files or folders to watch")
    i.add_argument("-b", "--baseline", default="fim-baseline.json")
    i.add_argument("--include", action="append", default=[], metavar="GLOB", help="only these files (repeatable)")
    i.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="skip these (repeatable)")
    i.add_argument("--follow-symlinks", action="store_true")
    i.add_argument("--max-size", type=int, metavar="BYTES", help="don't hash files bigger than this")
    _key_args(i)

    for name, help_ in (("check", "compare the current state with the baseline"),
                        ("watch", "check again every N seconds and report new changes")):
        c = sub.add_parser(name, help=help_)
        c.add_argument("-b", "--baseline", default="fim-baseline.json")
        c.add_argument("-f", "--format", choices=["text", "json", "syslog"], default="text")
        c.add_argument("-o", "--output", metavar="FILE", help="append events to this file (for Wazuh/Filebeat)")
        c.add_argument("--syslog", metavar="URL", help="also send events to a syslog server, e.g. udp://10.0.0.5:514")
        c.add_argument("--critical", action="append", default=[], metavar="GLOB",
                       help="paths that are always high severity, e.g. /etc/passwd (repeatable)")
        c.add_argument("--no-default-critical", action="store_true",
                       help="don't treat the built-in list (passwd, sudoers, cron, ssh, ...) as high severity")
        c.add_argument("--require-signature", action="store_true", help="refuse unsigned baselines")
        c.add_argument("--include-mtime-only", action="store_true", help="also report files where only mtime changed")
        _key_args(c)
        if name == "check":
            c.add_argument("--update", action="store_true", help="accept the changes and rewrite the baseline")
        else:
            c.add_argument("-i", "--interval", type=int, default=300, help="seconds between scans (default 300)")
            c.add_argument("--count", type=int, default=0, help="stop after N scans (default: run forever)")

    v = sub.add_parser("verify", help="only check the baseline signature")
    v.add_argument("-b", "--baseline", default="fim-baseline.json")
    _key_args(v)
    return p


def _options(body: dict) -> ScanOptions:
    o = body.get("options", {})
    return ScanOptions(include=o.get("include", []), exclude=o.get("exclude", []),
                       follow_symlinks=o.get("follow_symlinks", False), max_size=o.get("max_size"))


def _emit(changes, args, host: str) -> None:
    if args.format == "json":
        text = render_json_lines(changes, host, args.critical)
    elif args.format == "syslog":
        text = "\n".join(syslog_line(c, host, args.critical) for c in changes)
    else:
        text = render_text(changes, args.critical)
    if args.output:
        if changes:
            body = render_json_lines(changes, host, args.critical) if args.format == "text" else text
            with open(args.output, "a", encoding="utf-8") as fh:
                fh.write(body + "\n")
    if text and (args.format == "text" or not args.output):
        print(text, flush=True)
    if args.syslog and changes:
        send_syslog([syslog_line(c, host, args.critical) for c in changes], args.syslog)


def cmd_keygen(args) -> int:
    if os.path.exists(args.path):
        print(f"error: {args.path} already exists, not overwriting", file=sys.stderr)
        return EXIT_ERROR
    fd = os.open(args.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secrets.token_hex(32) + "\n")
    print(f"wrote {args.path}. Keep it away from the monitored machine's normal users, "
          "an attacker with the key can re-sign a baseline.")
    return EXIT_OK


def cmd_init(args) -> int:
    key = load_key(args.key_file)
    opts = ScanOptions(args.include, args.exclude, args.follow_symlinks, args.max_size)
    doc, warnings = build_baseline(args.paths, opts, key)
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    if not doc["baseline"]["files"]:
        print("error: no files found to watch", file=sys.stderr)
        return EXIT_ERROR
    save_baseline(doc, args.baseline)
    signed = "signed" if key else "UNSIGNED (pass --key-file to protect it)"
    print(f"baseline {args.baseline}: {len(doc['baseline']['files'])} files, {signed}")
    return EXIT_OK


def _check_once(args, body: dict, key):
    current, warnings = scan(body["roots"], _options(body))
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    return compare(body["files"], current, ignore_mtime_only=not args.include_mtime_only), current


def cmd_check(args) -> int:
    key = load_key(args.key_file)
    body = load_baseline(args.baseline, key, args.require_signature)
    changes, current = _check_once(args, body, key)
    _emit(changes, args, body.get("host") or socket.gethostname())
    if args.update and changes:
        body["files"] = current
        body["updated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_baseline({"baseline": body, "hmac": sign(body, key) if key else None}, args.baseline)
        print(f"baseline updated with {len(changes)} change(s)", file=sys.stderr)
    return EXIT_CHANGES if changes else EXIT_OK


def cmd_watch(args) -> int:
    key = load_key(args.key_file)
    body = load_baseline(args.baseline, key, args.require_signature)
    host = body.get("host") or socket.gethostname()
    known = body["files"]
    n = 0
    print(f"watching {len(known)} files under {', '.join(body['roots'])} every {args.interval}s", file=sys.stderr)
    while True:
        # the baseline file itself could be swapped while we run, so verify it each round
        load_baseline(args.baseline, key, args.require_signature)
        current, warnings = scan(body["roots"], _options(body))
        for w in warnings:
            print(f"warning: {w}", file=sys.stderr)
        # only report what's new since the last scan, so one change isn't repeated forever
        changes = compare(known, current, ignore_mtime_only=not args.include_mtime_only)
        if changes:
            _emit(changes, args, host)
            known = current
        n += 1
        if args.count and n >= args.count:
            return EXIT_OK
        time.sleep(args.interval)


def cmd_verify(args) -> int:
    key = load_key(args.key_file)
    body = load_baseline(args.baseline, key, require_signature=True)
    print(f"ok: {args.baseline} is signed and intact ({len(body['files'])} files, created {body.get('created')})")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd in ("check", "watch") and not args.no_default_critical:
        args.critical = args.critical + DEFAULT_CRITICAL
    try:
        return {"keygen": cmd_keygen, "init": cmd_init, "check": cmd_check,
                "watch": cmd_watch, "verify": cmd_verify}[args.cmd](args)
    except SignatureError as exc:
        print(f"ALERT: {exc}", file=sys.stderr)
        return EXIT_TAMPERED
    except FimError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def run() -> int:
    try:
        return main()
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(run())
