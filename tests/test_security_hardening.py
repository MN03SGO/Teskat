"""Security review of the tool itself: symlinks, private storage and secret handling."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
import threading

import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.engine import AuditEngine
from teskat.core.output import render
from teskat.core.storage import connect
from teskat.modules.system_inspector.scanner import SystemSecurityInspector

SECRET = "s3cr3t-T0KEN-value"


def _mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """Point every default path into tmp_path so tests never touch the real home."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    for name in ("TESKAT_DB", "TESKAT_CONFIG", "TESKAT_SUPPRESSIONS", "TESKAT_SCOPE"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(302)
                self.send_header("Location", f"/callback?code={SECRET}#frag-{SECRET}")
                self.send_header("Set-Cookie", f"redirect_state={SECRET}; Path=/")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", f"session={SECRET}; Path=/")
            self.send_header("Set-Cookie", f"csrf={SECRET}; Secure; HttpOnly; SameSite=Strict")
            self.send_header("X-Api-Key", SECRET)
            self.end_headers()
            self.wfile.write(f"<html>{SECRET}<a href='/next?token={SECRET}'>n</a></html>".encode())

        def log_message(self, *_args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/"
    httpd.shutdown()
    httpd.server_close()


# --- Symbolic links -------------------------------------------------------------------------

def test_output_refuses_symlinks_and_creates_private_reports(isolated, server):
    victim = isolated / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    link = isolated / "report.json"
    link.symlink_to(victim)
    result = CliRunner().invoke(app, ["scan", server, "--no-save", "--output", str(link)])
    assert result.exit_code == 3 and "must not be a symlink" in result.stderr
    assert victim.read_text(encoding="utf-8") == "keep me"

    dangling = isolated / "dangling.json"
    dangling.symlink_to(isolated / "created-elsewhere.json")
    assert CliRunner().invoke(app, ["scan", server, "--no-save", "--output", str(dangling)]).exit_code == 3
    assert not (isolated / "created-elsewhere.json").exists()

    fresh = isolated / "fresh.json"
    assert CliRunner().invoke(app, ["scan", server, "--no-save", "--output", str(fresh)]).exit_code == 0
    assert _mode(fresh) == 0o600 and json.loads(fresh.read_text(encoding="utf-8"))["target"] == server


def test_db_refuses_symlinked_file_or_directory(isolated, server):
    victim = isolated / "victim.db"
    victim.write_bytes(b"not a database")
    victim.chmod(0o644)
    link = isolated / "link.db"
    link.symlink_to(victim)
    for args in (["scan", server, "--db", str(link)], ["history", "--db", str(link)],
                 ["diff", "--db", str(link)], ["scan", server, "--db", str(link), "--label", "x"]):
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 3, (args, result.output)
        assert "symlink" in result.stderr
    assert victim.read_bytes() == b"not a database" and _mode(victim) == 0o644

    real_dir = isolated / "elsewhere"
    real_dir.mkdir()
    linked_dir = isolated / "linked-dir"
    linked_dir.symlink_to(real_dir, target_is_directory=True)
    result = CliRunner().invoke(app, ["scan", server, "--db", str(linked_dir / "history.db")])
    assert result.exit_code == 3 and "symlink" in result.stderr
    assert list(real_dir.iterdir()) == []


def test_db_refuses_directories_other_users_can_write(isolated):
    shared = isolated / "shared"
    shared.mkdir()
    shared.chmod(0o777)
    with pytest.raises(PermissionError, match="writable by other users"):
        connect(shared / "history.db")
    shared.chmod(0o1777)  # Sticky directories like /tmp prevent others from swapping the file.
    connect(shared / "history.db").close()


def test_scope_refuses_symlinks(isolated, tmp_path):
    real = tmp_path / "real-scope.txt"
    real.write_text("example.test\n", encoding="utf-8")
    link = tmp_path / "scope.txt"
    link.symlink_to(real)
    result = CliRunner().invoke(app, ["scan", "https://example.test/", "--no-save", "--scope", str(link)])
    assert result.exit_code == 4 and "Scope file must not be a symbolic link" in result.stderr

    default = isolated / "config/teskat/scope.txt"
    default.parent.mkdir(parents=True)
    default.symlink_to(real)
    result = CliRunner().invoke(app, ["scan", "https://example.test/", "--no-save"])
    assert result.exit_code == 4 and "must not be a symbolic link" in result.stderr


def test_config_and_suppressions_refuse_symlinks_including_dangling_ones(isolated, tmp_path):
    real = tmp_path / "real.toml"
    real.write_text('profile = "deep"\n', encoding="utf-8")
    real.chmod(0o600)
    link = tmp_path / "config.toml"
    link.symlink_to(real)
    result = CliRunner().invoke(app, ["config", "show", "--config", str(link)])
    assert result.exit_code == 2 and "Config file must not be a symbolic link" in result.stderr

    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "missing.toml")
    result = CliRunner().invoke(app, ["config", "show", "--config", str(dangling)])
    assert result.exit_code == 2 and "must not be a symbolic link" in result.stderr

    sup_link = tmp_path / "suppressions.toml"
    sup_link.symlink_to(real)
    result = CliRunner().invoke(app, ["system", "--root", str(tmp_path), "--quiet", "--suppressions", str(sup_link)])
    assert result.exit_code == 2 and "must not be a symbolic link" in result.stderr
    result = CliRunner().invoke(app, ["suppress", "add", "--check-id", "sys.mount.tmp", "--reason", "r",
                                      "--expires", "2027-01-01", "--file", str(dangling)])
    assert result.exit_code == 2 and not (tmp_path / "missing.toml").exists()


# --- Private storage ------------------------------------------------------------------------

def test_database_is_always_0600_in_a_0700_directory(isolated):
    previous = os.umask(0)
    try:
        db = connect()
        db.close()
    finally:
        os.umask(previous)
    path = isolated / "data/teskat/teskat.db"
    assert _mode(path) == 0o600 and _mode(path.parent) == 0o700

    path.chmod(0o644)
    path.parent.chmod(0o755)
    connect().close()
    assert _mode(path) == 0o600 and _mode(path.parent) == 0o700

    custom = isolated / "new/nested/history.db"
    connect(custom).close()
    assert _mode(custom) == 0o600 and _mode(custom.parent) == 0o700


def test_saved_runs_keep_private_permissions(isolated, server):
    db = isolated / "audits/history.db"
    assert CliRunner().invoke(app, ["scan", server, "--db", str(db), "--quiet"]).exit_code == 0
    assert _mode(db) == 0o600 and _mode(db.parent) == 0o700


# --- Secrets --------------------------------------------------------------------------------

def test_cookie_values_tokens_and_bodies_never_reach_reports_logs_or_history(isolated, server):
    db = isolated / "history.db"
    report = isolated / "report.json"
    runner = CliRunner()
    outputs = []
    for fmt in ("text", "json", "jsonl", "md", "sarif"):
        result = runner.invoke(app, ["scan", server, "--follow-redirects", "--profile", "deep", "--crawl",
                                     "--crawl-delay", "0", "--db", str(db), "--format", fmt, "--verbose",
                                     "--include-results", "--output", str(report)])
        assert result.exit_code == 0, result.output
        outputs.extend([result.stdout, result.stderr, report.read_text(encoding="utf-8")])
    outputs.append(runner.invoke(app, ["diff", "--db", str(db), "--format", "json"]).stdout)
    outputs.append(runner.invoke(app, ["history", "--db", str(db)]).stdout)
    joined = "\n".join(outputs)
    assert SECRET not in joined
    assert "session: missing" in joined  # cookie names are kept, values are not
    assert "/callback?[redacted]" in joined
    assert SECRET.encode() not in db.read_bytes()


def test_unreachable_redirect_errors_do_not_leak_tokens(isolated):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(301)
            self.send_header("Location", f"https://127.0.0.1:1/login?token={SECRET}")
            self.end_headers()

        def log_message(self, *_args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{httpd.server_address[1]}/"
        result = CliRunner().invoke(app, ["scan", url, "--follow-redirects", "--no-save", "--format", "json",
                                          "--verbose"])
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert SECRET not in result.stdout + result.stderr
    assert "final response unavailable" in result.stdout


def test_system_reports_never_include_password_hashes_or_sudo_commands(tmp_path):
    root = tmp_path / "root"
    for path, content, mode in (
        ("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n", 0o644),
        ("etc/shadow", f"root:$6${SECRET}:1:0:99999:7:::\nalice:$y${SECRET}hash:1:0:99999:7:::\n", 0o640),
        ("etc/sudoers", f"alice ALL=(ALL) NOPASSWD: /opt/{SECRET}/run\n", 0o440),
    ):
        item = root / path
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_text(content, encoding="utf-8")
        item.chmod(mode)
    inspector = SystemSecurityInspector(root=root, profile="deep", privileged=True, max_seconds=5)
    engine = AuditEngine()
    engine.register(inspector)
    result = engine.run(f"test-root:{inspector.root}")
    sudo = next(item for item in result.check_results if item.check_id == "sys.accounts.sudo_nopasswd")
    assert sudo.status == "fail" and "/etc/sudoers:1" in sudo.evidence
    rendered = "\n".join(render(result, fmt, include_results=True) for fmt in ("text", "json", "jsonl", "md", "sarif"))
    assert SECRET not in rendered and SECRET not in result.model_dump_json()


def test_safe_files_reject_symlinks_and_non_regular_files(tmp_path):
    from teskat.core import safe_files
    target = tmp_path / "target.txt"
    target.write_text("data", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(safe_files.SymlinkError):
        safe_files.read_text(link)
    with pytest.raises(safe_files.SymlinkError):
        safe_files.write_text(link, "overwritten")
    assert target.read_text(encoding="utf-8") == "data"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(OSError):
        safe_files.read_text(fifo)
    with pytest.raises(OSError):
        safe_files.write_text(fifo, "x")
    assert Path(tmp_path / "new.txt").exists() is False
    safe_files.write_text(tmp_path / "new.txt", "ok")
    assert _mode(tmp_path / "new.txt") == 0o600
