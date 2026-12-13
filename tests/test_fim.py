import json
import os
import sys

import pytest

from fim_lite import ScanOptions, SignatureError, build_baseline, compare, load_baseline, scan
from fim_lite.cli import main
from fim_lite.core import FimError, load_key, save_baseline, severity, Change
from fim_lite.output import syslog_line

KEY = b"0123456789abcdef0123456789abcdef"
posix = pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "etc"
    (root / "ssh").mkdir(parents=True)
    (root / "logs").mkdir()
    (root / "passwd").write_bytes(b"root:x:0:0\n")
    (root / "ssh" / "sshd_config").write_bytes(b"PermitRootLogin no\n")
    (root / "logs" / "app.log").write_bytes(b"hello\n")
    return root


def test_scan_hashes_and_excludes_folders(tree):
    files, warnings = scan([str(tree)], ScanOptions(exclude=["logs/"]))
    names = sorted(os.path.relpath(p, tree) for p in files)
    assert names == ["passwd", os.path.join("ssh", "sshd_config")]
    rec = files[str(tree / "passwd")]
    import hashlib
    assert rec["sha256"] == hashlib.sha256(b"root:x:0:0\n").hexdigest()
    assert rec["size"] == 11 and not warnings


def test_include_filter(tree):
    files, _ = scan([str(tree)], ScanOptions(include=["*.log"]))
    assert [os.path.basename(p) for p in files] == ["app.log"]


def test_missing_root_is_a_warning(tmp_path):
    files, warnings = scan([str(tmp_path / "nope")])
    assert files == {} and "does not exist" in warnings[0]


def test_compare_detects_all_change_types(tree):
    before, _ = scan([str(tree)])
    (tree / "ssh" / "sshd_config").write_bytes(b"PermitRootLogin yes\n")
    (tree / "logs" / "app.log").unlink()
    (tree / "evil").write_bytes(b"x")
    after, _ = scan([str(tree)])
    events = {(c.event, os.path.basename(c.path)) for c in compare(before, after)}
    assert events == {("modified", "sshd_config"), ("deleted", "app.log"), ("added", "evil")}
    mod = [c for c in compare(before, after) if c.event == "modified"][0]
    assert "sha256" in mod.changed and "size" in mod.changed


def test_mtime_only_changes_are_ignored_by_default(tree):
    before, _ = scan([str(tree)])
    p = tree / "passwd"
    st = p.stat()
    os.utime(p, (st.st_atime, st.st_mtime + 100))
    after, _ = scan([str(tree)])
    assert compare(before, after) == []
    assert [c.changed for c in compare(before, after, ignore_mtime_only=False)] == [["mtime"]]


@posix
def test_permission_change_to_world_writable_is_high(tree):
    before, _ = scan([str(tree)])
    os.chmod(tree / "logs" / "app.log", 0o666)
    after, _ = scan([str(tree)])
    (c,) = compare(before, after)
    assert c.changed == ["mode"] and severity(c, []) == "high"


@posix
def test_symlink_target_change_is_detected(tree):
    link = tree / "current"
    link.symlink_to(tree / "passwd")
    before, _ = scan([str(tree)])
    link.unlink()
    link.symlink_to(tree / "ssh")
    after, _ = scan([str(tree)])
    (c,) = compare(before, after)
    assert "link" in c.changed and c.after["link"].endswith("ssh")


def test_signed_baseline_round_trip_and_tamper(tree, tmp_path):
    doc, _ = build_baseline([str(tree)], ScanOptions(), KEY)
    path = tmp_path / "b.json"
    save_baseline(doc, str(path))
    assert load_baseline(str(path), KEY)["files"]
    with pytest.raises(SignatureError, match="does not match"):
        load_baseline(str(path), b"x" * 32)
    data = json.loads(path.read_text())
    first = next(iter(data["baseline"]["files"]))
    data["baseline"]["files"][first]["sha256"] = "0" * 64
    path.write_text(json.dumps(data))
    with pytest.raises(SignatureError):
        load_baseline(str(path), KEY)


def test_unsigned_baseline_and_require_signature(tree, tmp_path):
    doc, _ = build_baseline([str(tree)], ScanOptions(), None)
    path = tmp_path / "b.json"
    save_baseline(doc, str(path))
    assert load_baseline(str(path), None)
    with pytest.raises(SignatureError, match="not signed"):
        load_baseline(str(path), None, require_signature=True)
    with pytest.raises(FimError, match="not found"):
        load_baseline(str(tmp_path / "missing.json"), None)


def test_signed_baseline_needs_key(tree, tmp_path):
    doc, _ = build_baseline([str(tree)], ScanOptions(), KEY)
    path = tmp_path / "b.json"
    save_baseline(doc, str(path))
    with pytest.raises(SignatureError, match="no key"):
        load_baseline(str(path), None)


def test_short_key_file_rejected(tmp_path, monkeypatch):
    k = tmp_path / "k"
    k.write_bytes(b"short")
    with pytest.raises(FimError, match="too short"):
        load_key(str(k))
    monkeypatch.setenv("FIM_LITE_KEY", "from-env")
    assert load_key(None) == b"from-env"


def test_default_critical_paths():
    from fim_lite.core import DEFAULT_CRITICAL
    assert severity(Change("added", "/etc/cron.d/miner"), DEFAULT_CRITICAL) == "high"
    assert severity(Change("modified", "/home/ali/.ssh/authorized_keys", ["sha256"], {}, {"mode": "0o600"}), DEFAULT_CRITICAL) == "high"
    assert severity(Change("added", "/srv/app/readme.txt"), DEFAULT_CRITICAL) == "low"


def test_syslog_line_format():
    line = syslog_line(Change("deleted", "/etc/hosts", before={"size": 1}), "web01", [])
    assert line.startswith("<84>1 ") and " web01 fim-lite - deleted - {" in line


def test_cli_full_flow(tree, tmp_path, capsys):
    key = tmp_path / "key"
    base = tmp_path / "base.json"
    events = tmp_path / "events.json"
    assert main(["keygen", str(key)]) == 0
    assert main(["keygen", str(key)]) == 2  # never overwrite a key
    assert main(["init", str(tree), "-b", str(base), "--key-file", str(key), "--exclude", "logs/"]) == 0
    assert main(["check", "-b", str(base), "--key-file", str(key)]) == 0
    (tree / "passwd").write_bytes(b"root:x:0:0\nhacker:x:0:0\n")
    capsys.readouterr()
    assert main(["check", "-b", str(base), "--key-file", str(key), "-o", str(events), "--critical", "*/passwd"]) == 1
    assert "MODIFIED [high  ]" in capsys.readouterr().out
    ev = json.loads(events.read_text().splitlines()[0])
    assert ev["fim_lite"]["event"] == "modified" and ev["program"] == "fim-lite"
    assert main(["check", "-b", str(base), "--key-file", str(key), "--update"]) == 1
    assert main(["check", "-b", str(base), "--key-file", str(key)]) == 0
    assert main(["verify", "-b", str(base), "--key-file", str(key)]) == 0


def test_cli_tampered_baseline_exit_code(tree, tmp_path, capsys):
    key = tmp_path / "key"
    key.write_bytes(b"k" * 32)
    base = tmp_path / "base.json"
    main(["init", str(tree), "-b", str(base), "--key-file", str(key)])
    data = json.loads(base.read_text())
    data["baseline"]["roots"] = ["/tmp"]
    base.write_text(json.dumps(data))
    assert main(["check", "-b", str(base), "--key-file", str(key)]) == 3
    assert "ALERT" in capsys.readouterr().err


def test_cli_watch_reports_each_change_once(tree, tmp_path, capsys):
    base = tmp_path / "base.json"
    main(["init", str(tree), "-b", str(base)])
    (tree / "new").write_bytes(b"x")
    capsys.readouterr()
    assert main(["watch", "-b", str(base), "-i", "0", "--count", "2", "-f", "json"]) == 0
    out = [line for line in capsys.readouterr().out.splitlines() if line.startswith("{")]
    assert len(out) == 1


def test_init_with_nothing_to_watch(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["init", str(empty), "-b", str(tmp_path / "b.json")]) == 2
