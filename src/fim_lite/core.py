"""Scanning, baselines and comparison."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import socket
import stat
import time
from dataclasses import dataclass, field

FORMAT_VERSION = 1
CHUNK = 1024 * 1024
WATCHED_FIELDS = ("sha256", "size", "mode", "uid", "gid", "mtime", "link")


class FimError(Exception):
    pass


class SignatureError(FimError):
    """Baseline is unsigned when it must be, or its HMAC doesn't match."""


try:  # names are nicer in reports, but only exist on POSIX
    import grp
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = grp = None


def _owner_names(uid: int, gid: int) -> tuple[str, str]:
    user = group = ""
    if pwd is not None:
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            pass
        try:
            group = grp.getgrgid(gid).gr_name
        except KeyError:
            pass
    return user, group


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ScanOptions:
    include: list[str] = field(default_factory=list)  # globs on the path relative to the root
    exclude: list[str] = field(default_factory=list)
    follow_symlinks: bool = False
    max_size: int | None = None  # skip hashing above this many bytes (still tracks size/mtime)


def _matches(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace(os.sep, "/")
    name = rel.rsplit("/", 1)[-1]
    for p in patterns:
        if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(name, p):
            return True
        # "logs/" or "logs/**" excludes a whole folder
        base = p.rstrip("/").removesuffix("/**")
        if base and (rel == base or rel.startswith(base + "/")):
            return True
    return False


def file_record(path: str, opts: ScanOptions) -> dict:
    st = os.stat(path, follow_symlinks=opts.follow_symlinks)
    rec = {
        "size": st.st_size,
        "mode": oct(stat.S_IMODE(st.st_mode)),
        "uid": getattr(st, "st_uid", 0),
        "gid": getattr(st, "st_gid", 0),
        "mtime": int(st.st_mtime),
    }
    user, group = _owner_names(rec["uid"], rec["gid"])
    if user:
        rec["owner"] = user
    if group:
        rec["group"] = group
    if stat.S_ISLNK(st.st_mode):
        rec["link"] = os.readlink(path)
        rec["sha256"] = None
    elif opts.max_size is not None and st.st_size > opts.max_size:
        rec["sha256"] = None
        rec["skipped"] = "too large to hash"
    else:
        rec["sha256"] = sha256_file(path)
    return rec


def scan(roots: list[str], opts: ScanOptions | None = None) -> tuple[dict[str, dict], list[str]]:
    """Return {absolute path: record} and a list of warnings."""
    opts = opts or ScanOptions()
    files: dict[str, dict] = {}
    warnings: list[str] = []
    for root in roots:
        root_abs = os.path.abspath(os.path.expanduser(root))
        if not os.path.exists(root_abs):
            warnings.append(f"path does not exist: {root}")
            continue
        if os.path.isfile(root_abs) or os.path.islink(root_abs):
            candidates = [(root_abs, os.path.basename(root_abs))]
        else:
            candidates = []
            for dirpath, dirnames, filenames in os.walk(root_abs, followlinks=opts.follow_symlinks,
                                                        onerror=lambda e: warnings.append(f"cannot list {e.filename}: {e.strerror}")):
                rel_dir = os.path.relpath(dirpath, root_abs)
                if not opts.follow_symlinks:
                    # os.walk lists links to folders as folders; track them as links instead
                    for d in [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
                        dirnames.remove(d)
                        filenames.append(d)
                # prune excluded folders early so big trees like node_modules aren't walked
                dirnames[:] = sorted(d for d in dirnames
                                     if not _matches(os.path.normpath(os.path.join(rel_dir, d)), opts.exclude))
                for f in sorted(filenames):
                    full = os.path.join(dirpath, f)
                    candidates.append((full, os.path.normpath(os.path.join(rel_dir, f))))
        for full, rel in candidates:
            if opts.exclude and _matches(rel, opts.exclude):
                continue
            if opts.include and not _matches(rel, opts.include):
                continue
            try:
                st = os.lstat(full)
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                    continue  # sockets, fifos, devices
                files[full] = file_record(full, opts)
            except PermissionError:
                warnings.append(f"permission denied: {full}")
            except FileNotFoundError:
                pass  # removed while scanning
            except OSError as exc:
                warnings.append(f"cannot read {full}: {exc.strerror}")
    return files, warnings


# ---------------------------------------------------------------- baseline


def _canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(body: dict, key: bytes) -> str:
    return hmac.new(key, _canonical(body), hashlib.sha256).hexdigest()


def load_key(key_file: str | None = None, env: str = "FIM_LITE_KEY") -> bytes | None:
    if key_file:
        try:
            with open(key_file, "rb") as fh:
                key = fh.read().strip()
        except OSError as exc:
            raise FimError(f"cannot read key file {key_file}: {exc.strerror}") from exc
        if len(key) < 16:
            raise FimError("key file is too short, use at least 16 bytes (try: fim-lite keygen)")
        return key
    value = os.environ.get(env)
    return value.encode() if value else None


def build_baseline(roots: list[str], opts: ScanOptions, key: bytes | None) -> tuple[dict, list[str]]:
    files, warnings = scan(roots, opts)
    body = {
        "format": FORMAT_VERSION,
        "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": socket.gethostname(),
        "roots": [os.path.abspath(os.path.expanduser(r)) for r in roots],
        "options": {"include": opts.include, "exclude": opts.exclude,
                    "follow_symlinks": opts.follow_symlinks, "max_size": opts.max_size},
        "files": files,
    }
    doc = {"baseline": body, "hmac": sign(body, key) if key else None}
    return doc, warnings


def save_baseline(doc: dict, path: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)  # never leave a half-written baseline behind
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def load_baseline(path: str, key: bytes | None, require_signature: bool = False) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError as exc:
        raise FimError(f"baseline not found: {path} (create one with: fim-lite init)") from exc
    except json.JSONDecodeError as exc:
        raise SignatureError(f"baseline {path} is not valid JSON, it may have been tampered with") from exc
    if not isinstance(doc, dict) or "baseline" not in doc:
        raise FimError(f"{path} is not a fim-lite baseline")
    body = doc["baseline"]
    stored = doc.get("hmac")
    if stored:
        if key is None:
            raise SignatureError("baseline is signed but no key was given (--key-file or FIM_LITE_KEY)")
        if not hmac.compare_digest(stored, sign(body, key)):
            raise SignatureError("baseline signature does not match: the baseline was modified or the key is wrong")
    elif require_signature:
        raise SignatureError("baseline is not signed and --require-signature was given")
    return body


# ---------------------------------------------------------------- compare


@dataclass
class Change:
    event: str  # added, modified, deleted
    path: str
    changed: list[str] = field(default_factory=list)
    before: dict | None = None
    after: dict | None = None

    def to_dict(self) -> dict:
        d = {"event": self.event, "path": self.path}
        if self.changed:
            d["changed_fields"] = self.changed
        if self.before is not None:
            d["before"] = self.before
        if self.after is not None:
            d["after"] = self.after
        return d


def compare(old: dict[str, dict], new: dict[str, dict], ignore_mtime_only: bool = True) -> list[Change]:
    changes: list[Change] = []
    for path in sorted(set(old) | set(new)):
        a, b = old.get(path), new.get(path)
        if a is None:
            changes.append(Change("added", path, after=b))
        elif b is None:
            changes.append(Change("deleted", path, before=a))
        else:
            diff = [f for f in WATCHED_FIELDS if a.get(f) != b.get(f)]
            # touch(1) or a backup tool can bump mtime without changing anything real
            if ignore_mtime_only and diff == ["mtime"]:
                continue
            if diff:
                changes.append(Change("modified", path, diff, before=a, after=b))
    return changes


# Files attackers usually touch for persistence or privilege escalation.
DEFAULT_CRITICAL = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/*",
    "/etc/ssh/*", "*/.ssh/authorized_keys", "/etc/crontab", "/etc/cron*", "/var/spool/cron/*",
    "/etc/systemd/system/*", "/etc/ld.so.preload", "/etc/pam.d/*", "/etc/hosts",
    "*/.bashrc", "*/.profile", "C:\\Windows\\System32\\drivers\\etc\\hosts",
]


def severity(change: Change, critical: list[str]) -> str:
    if critical and _matches(change.path.lstrip("/"), critical) or any(
            fnmatch.fnmatch(change.path, p) for p in critical):
        return "high"
    if change.event == "modified" and ("mode" in change.changed or "uid" in change.changed or "gid" in change.changed):
        return "high" if change.after and change.after.get("mode", "0o0")[-1] in "2367" else "medium"
    if change.event == "deleted":
        return "medium"
    return "low"
