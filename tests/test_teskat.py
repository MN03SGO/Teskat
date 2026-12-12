import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from cybermirror.cli.main import app
from cybermirror.core.engine import AuditEngine
from cybermirror.core.models import AuditResult, Finding
from cybermirror.modules.system_inspector.scanner import SystemSecurityInspector
from cybermirror.modules.web_inspector.scanner import WebSecurityInspector, inspect_headers, validate_url


def test_finding_validation():
    base = dict(module="test", check_id="test.example", subject="example", title="Title", description="Description", severity="low", target="localhost")
    assert Finding(**base).id
    with pytest.raises(ValidationError):
        Finding(**{**base, "severity": "severe"})
    with pytest.raises(ValidationError):
        Finding(**{**base, "timestamp": "2026-01-01T00:00:00"})
    with pytest.raises(ValidationError):
        Finding(**{**base, "title": "  "})


def test_engine_normalizes_and_continues():
    class First:
        name = "first"
        def scan(self, target):
            return [dict(check_id="test.first", subject="example", module="forged", target="other", title="Valid", description="Description", severity="low"),
                    dict(check_id="test.invalid", subject="example", title="Invalid", description="Description", severity="bogus")]
    class Broken:
        name = "broken"
        def scan(self, target):
            raise RuntimeError("failure")
    class Last:
        name = "last"
        def scan(self, target):
            return [dict(check_id="test.last", subject="example", title="Last", description="Description", severity="informational")]
    engine = AuditEngine()
    for module in (First(), Broken(), Last()):
        engine.register(module)
    with pytest.raises(ValueError):
        engine.register(First())
    result = engine.run("localhost")
    assert [f.module for f in result.findings] == ["first", "last"]
    assert all(f.target == "localhost" for f in result.findings)
    assert len(result.errors) == 2
    assert len(engine.run("localhost", ["last"]).findings) == 1
    with pytest.raises(ValueError):
        engine.run("localhost", ["unknown"])


@pytest.mark.parametrize("url", ["example.com", "ftp://example.com", "http://user:pass@example.com", "https://example.com/?secret=1", "http://example.com:99999", "http://example.com\n", "http://exa mple.com"])
def test_invalid_urls(url):
    with pytest.raises(ValueError):
        validate_url(url)


def test_headers_and_csp_frame_ancestors():
    headers = httpx.Headers({
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "Permissions-Policy": "camera=(), microphone=()",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    })
    assert all(item.status == "pass" for item in inspect_headers("https://example.test/", headers))
    missing = inspect_headers("https://example.test/", httpx.Headers({"Content-Security-Policy": "default-src 'none'"}))
    assert any(f.finding and f.check_id == "web.framing_missing" for f in missing)
    assert all(not f.finding or f.finding.severity != "critical" for f in missing)


@pytest.fixture
def server():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
            self.end_headers()
        def log_message(self, *args):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_port}/"
    httpd.shutdown()
    thread.join()
    httpd.server_close()


def test_cli_scan_and_json(server, tmp_path):
    output = tmp_path / "nested" / "audit.json"
    result = CliRunner().invoke(app, ["scan", server, "--output", str(output)])
    assert result.exit_code == 0, result.output
    report = AuditResult.model_validate(json.loads(output.read_text()))
    assert any(c.check_id == "web.http_response" and c.status == "pass" and "200" in c.detail for c in report.check_results)
    assert not any(f.title == "Missing framing protection" for f in report.findings)
    assert "MEDIUM" in result.output


def test_connection_failure(monkeypatch):
    class Client:
        def __init__(self, **kwargs): pass
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def stream(self, *args, **kwargs): raise httpx.ConnectError("unreachable")
    monkeypatch.setattr(httpx, "Client", Client)
    from cybermirror.core.models import ModuleIssue
    assert any(isinstance(f, ModuleIssue) and "HTTP request failed" in f.message
               for f in WebSecurityInspector().scan("http://localhost/"))


def test_system_module(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    result = AuditEngine()
    inspector = SystemSecurityInspector(root=root)
    result.register(inspector)
    audit = result.run(f"test-root:{inspector.root}")
    assert not audit.errors
    assert audit.check_results
    assert all(f.module == "system_inspector" for f in audit.findings)




def test_cli_basics():
    runner = CliRunner()
    for args in (["--help"], ["version"], ["info"]):
        result = runner.invoke(app, args)
        assert result.exit_code == 0, result.output


def test_tls_invalid_certificate_is_reported(monkeypatch):
    import ssl
    from cybermirror.modules.web_inspector import scanner
    def invalid(*args, **kwargs):
        raise ssl.SSLCertVerificationError("certificate verify failed")
    monkeypatch.setattr(scanner.socket, "create_connection", invalid)
    result = scanner.inspect_tls("https://localhost/")
    assert result[0].finding.title == "TLS certificate verification failed"
    assert result[0].finding.severity == "high"




def test_https_rejects_self_signed_certificate(tmp_path):
    import shutil
    import ssl
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is required to create a test certificate")
    key = tmp_path / "key.pem"
    cert = tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key),
                    "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                   check=True, capture_output=True, timeout=15)
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
        def log_message(self, *args):
            pass
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        results = WebSecurityInspector().scan(f"https://localhost:{httpd.server_port}/")
        assert any(getattr(f, "finding", None) and f.finding.title == "TLS certificate verification failed" for f in results)
        from cybermirror.core.models import ModuleIssue
        assert any(isinstance(f, ModuleIssue) and "HTTP request failed" in f.message for f in results)
        assert not any(isinstance(f, dict) and f["title"] == "HTTP response received" for f in results)
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()




















def test_modules_catalog_cli():
    runner = CliRunner()
    result = runner.invoke(app, ["modules", "list", "--json"])
    assert result.exit_code == 0, result.output
    modules = json.loads(result.output)
    assert {item["name"] for item in modules} == {"web_inspector", "system_inspector"}
    assert all(item["target"] and item["checks"] and item["command"] for item in modules)
    result = runner.invoke(app, ["modules", "info", "web_inspector"])
    assert result.exit_code == 0 and "TLS" in result.output
    result = runner.invoke(app, ["modules", "info", "unknown"])
    assert result.exit_code == 2 and "Unknown module" in result.output


def test_report_reviews_and_filters_local_audit(tmp_path):
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", check_id="test.example", subject="example", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", check_id="test.example", subject="example", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "report.json"
    contents = original.model_dump_json()
    path.write_text(contents, encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(app, ["report", str(path)])
    assert result.exit_code == 0 and "High result" in result.output and "Low result" in result.output
    result = runner.invoke(app, ["report", str(path), "--severity", "high"])
    assert result.exit_code == 0 and "High result" in result.output and "Low result" not in result.output
    assert path.read_text(encoding="utf-8") == contents


@pytest.mark.parametrize("content", ['not json', '{"target":"localhost"}', '{"target":"localhost","findings":[]}'])
def test_report_rejects_incomplete_audit(tmp_path, content):
    path = tmp_path / "invalid.json"
    path.write_text(content, encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path)])
    assert result.exit_code == 3
    assert "valid CyberMirror JSON report" in result.output


@pytest.mark.parametrize(("threshold", "expected"), [
    ("informational", 1), ("low", 1), ("medium", 1), ("high", 1), ("critical", 0),
])
def test_report_fail_on_thresholds(tmp_path, threshold, expected):
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", check_id="test.example", subject="example", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", check_id="test.example", subject="example", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "audit.json"
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--fail-on", threshold])
    assert result.exit_code == expected, result.output


def test_report_json_filter_and_error_precedence(tmp_path):
    from cybermirror.core.models import ModuleError
    original = AuditResult(target="localhost", findings=[
        Finding(module="system_inspector", check_id="test.example", subject="example", title="High result", description="Review", severity="high", target="localhost"),
        Finding(module="system_inspector", check_id="test.example", subject="example", title="Low result", description="Review", severity="low", target="localhost"),
    ])
    path = tmp_path / "audit.json"
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--format", "json", "--severity", "low", "--fail-on", "medium"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert [item["title"] for item in payload["findings"]] == ["Low result"]
    original.errors.append(ModuleError(module="system_inspector", message="Check failed"))
    path.write_text(original.model_dump_json(), encoding="utf-8")
    result = CliRunner().invoke(app, ["report", str(path), "--format", "json", "--fail-on", "low"])
    assert result.exit_code == 3
    assert json.loads(result.stdout)["errors"][0]["message"] == "Check failed"


def test_scan_threshold_still_writes_report(server, tmp_path):
    path = tmp_path / "audit.json"
    result = CliRunner().invoke(app, ["scan", server, "--output", str(path), "--fail-on", "medium"])
    assert result.exit_code == 1, result.output
    audit = AuditResult.model_validate_json(path.read_text(encoding="utf-8"))
    assert any(c.check_id == "web.http_response" and c.status == "pass" for c in audit.check_results)


def test_system_threshold(monkeypatch):
    from cybermirror.cli import main as cli
    def scan(self, target):
        return [{"check_id": "test.unsafe", "subject": "example", "title": "Unsafe permission", "description": "Review", "severity": "high"}]
    monkeypatch.setattr(cli.SystemSecurityInspector, "scan", scan)
    result = CliRunner().invoke(app, ["system", "--fail-on", "high"])
    assert result.exit_code == 1 and "Unsafe permission" in result.output
