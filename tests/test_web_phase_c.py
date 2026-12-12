"""Local fixture tests for Phase C web inspector checks (no internet)."""
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socket
import ssl
import threading

import httpx
import pytest
from typer.testing import CliRunner

from teskat import __version__
from teskat.cli.main import app
from teskat.core.engine import AuditEngine
from teskat.core.models import AuditResult, ModuleMetadata
from teskat.core.output import render
from teskat.modules.web_inspector import scanner as web_scanner
from teskat.modules.web_inspector.scanner import WebSecurityInspector, inspect_headers, inspect_tls


def _start_server(handler_cls):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/"


def _closed_port_url():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    return f"http://127.0.0.1:{port}/"


def _by_id(items):
    return {item.check_id: item for item in items if hasattr(item, "check_id")}


def test_default_scan_is_single_passive_get_with_user_agent():
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(("GET", self.headers.get("Origin"), self.headers.get("User-Agent")))
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"ok")

        def do_OPTIONS(self):
            seen.append(("OPTIONS", self.headers.get("Origin"), self.headers.get("User-Agent")))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server, url = _start_server(Handler)
    try:
        results = WebSecurityInspector().scan(url)
    finally:
        server.shutdown()
        server.server_close()

    assert len(seen) == 1
    assert seen[0][0] == "GET"
    assert seen[0][1] is None
    assert seen[0][2] == f"Teskat/{__version__}"
    checks = _by_id(results)
    assert checks["web.http_response"].status == "pass"
    assert checks["web.strict_transport_security_missing"].status == "unknown"
    assert "not applicable over HTTP" in checks["web.strict_transport_security_missing"].detail


def test_hardened_headers_pass_and_include_metadata():
    headers = httpx.Headers([
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
        ("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Set-Cookie", "session=SUPER_SECRET_VALUE; Secure; HttpOnly; SameSite=Strict"),
        ("Cache-Control", "no-store, private"),
        ("Server", "web"),
    ])
    checks = _by_id(inspect_headers("https://127.0.0.1/", headers))
    for ident in (
        "web.strict_transport_security_missing",
        "web.content_security_policy_missing",
        "web.permissions_policy_missing",
        "web.referrer_policy_missing",
        "web.x_content_type_options_missing",
        "web.framing_missing",
        "web.cookies_insecure",
        "web.cookies_cache_control",
        "web.cors_permissive",
        "web.server_disclosure",
    ):
        assert checks[ident].status == "pass", f"{ident} should pass"
        assert checks[ident].verify
        assert checks[ident].references


def test_weak_headers_fail_by_value_and_hide_cookie_values():
    secret = "DO_NOT_LEAK_TOKEN_12345"

    class WeakHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src *; script-src 'unsafe-inline' 'unsafe-eval'")
            self.send_header("Permissions-Policy", "invalid")
            self.send_header("Referrer-Policy", "unsafe-url")
            self.send_header("X-Content-Type-Options", "sniff")
            self.send_header("X-Frame-Options", "ALLOW-FROM https://evil.test")
            self.send_header("Set-Cookie", f"sid={secret}; Path=/")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Server", "nginx/1.18.0")
            self.send_header("X-Powered-By", "Express/4.17.1")
            self.end_headers()
            self.wfile.write(b"weak")

        def log_message(self, *_args):
            pass

    server, url = _start_server(WeakHandler)
    try:
        checks = _by_id(WebSecurityInspector().scan(url))
    finally:
        server.shutdown()
        server.server_close()

    assert checks["web.strict_transport_security_missing"].status == "unknown"
    assert checks["web.content_security_policy_missing"].status == "fail"
    assert "unsafe-inline" in checks["web.content_security_policy_missing"].finding.evidence
    assert checks["web.permissions_policy_missing"].status == "fail"
    assert checks["web.referrer_policy_missing"].status == "fail"
    assert checks["web.x_content_type_options_missing"].status == "fail"
    assert checks["web.framing_missing"].status == "fail"
    assert checks["web.cookies_insecure"].status == "fail"
    assert "sid" in checks["web.cookies_insecure"].finding.evidence
    assert secret not in checks["web.cookies_insecure"].finding.evidence
    assert checks["web.cookies_cache_control"].status == "fail"
    assert checks["web.cors_permissive"].status == "fail"
    assert checks["web.cors_permissive"].finding.severity.value == "high"
    assert checks["web.server_disclosure"].status == "fail"
    assert "nginx/1.18.0" in checks["web.server_disclosure"].finding.evidence


def test_weak_hsts_over_https_fails():
    headers = httpx.Headers([("Strict-Transport-Security", "max-age=60")])
    checks = _by_id(inspect_headers("https://127.0.0.1/", headers))
    hsts = checks["web.strict_transport_security_missing"]
    assert hsts.status == "fail"
    assert "max-age=60" in hsts.finding.evidence
    assert "includeSubDomains" in hsts.finding.evidence


def test_down_server_reports_module_error_and_unknown_checks():
    engine = AuditEngine()
    engine.register(WebSecurityInspector(timeout=1.0))
    audit = engine.run(_closed_port_url())
    assert audit.module_runs[0].status == "error"
    checks = _by_id(audit.check_results)
    assert checks["web.http_response"].status == "unknown"
    assert checks["web.content_security_policy_missing"].status == "unknown"
    assert checks["web.cors_permissive"].status == "unknown"
    assert checks["web.cookies_insecure"].status == "unknown"
    assert not any(f.check_id == "web.http_response" for f in audit.findings)


def test_tls_checks_standard_and_deep_with_fake_sockets(monkeypatch):
    def make_fake_tls(days, version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", legacy_accept=False):
        expires = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%b %d %H:%M:%S %Y GMT")

        class FakeTLS:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def getpeercert(self):
                return {"notAfter": expires, "issuer": ((("organizationName", "Test CA"),), (("commonName", "Test Root"),))}

            def version(self):
                return version

            def cipher(self):
                return (cipher, version, 256)

        class FakeRaw:
            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        class FakeCtx:
            def __init__(self):
                self.check_hostname = False
                self.verify_mode = None
                self.minimum_version = None
                self.maximum_version = None

            def wrap_socket(self, _raw, server_hostname=None):
                assert self.check_hostname is True
                assert self.verify_mode == ssl.CERT_REQUIRED
                if self.minimum_version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
                    if legacy_accept:
                        return FakeTLS()
                    raise ssl.SSLError("protocol version unsupported")
                return FakeTLS()

        monkeypatch.setattr(web_scanner.ssl, "create_default_context", lambda: FakeCtx())
        monkeypatch.setattr(web_scanner.socket, "create_connection", lambda *_a, **_kw: FakeRaw())

    make_fake_tls(days=60, legacy_accept=False)
    checks = _by_id(inspect_tls("https://127.0.0.1/", deep=True))
    assert checks["web.tls_invalid"].status == "pass"
    assert checks["web.tls_expiring"].status == "pass"
    assert checks["web.tls_version"].status == "pass"
    assert checks["web.tls_cipher"].status == "pass"
    assert checks["web.tls_legacy_protocols"].status == "pass"

    make_fake_tls(days=20)
    checks = _by_id(inspect_tls("https://127.0.0.1/"))
    assert checks["web.tls_expiring"].status == "pass"

    make_fake_tls(days=10)
    checks = _by_id(inspect_tls("https://127.0.0.1/"))
    assert checks["web.tls_expiring"].status == "fail"
    assert checks["web.tls_expiring"].finding.severity.value == "low"
    assert "issuer:" in checks["web.tls_expiring"].finding.evidence
    assert "Test Root" in checks["web.tls_expiring"].finding.evidence

    make_fake_tls(days=3, version="TLSv1.1", cipher="RC4-SHA", legacy_accept=True)
    checks = _by_id(inspect_tls("https://127.0.0.1/", deep=True))
    assert checks["web.tls_expiring"].status == "fail"
    assert checks["web.tls_expiring"].finding.severity.value == "high"
    assert checks["web.tls_version"].status == "fail"
    assert checks["web.tls_cipher"].status == "fail"
    assert checks["web.tls_legacy_protocols"].status == "fail"


def test_tls_cert_verification_error_is_reported(monkeypatch):
    class FakeRaw:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    class FakeCtx:
        def wrap_socket(self, _raw, server_hostname=None):
            err = ssl.SSLCertVerificationError(1, "hostname mismatch")
            err.verify_message = "hostname mismatch"
            raise err

    monkeypatch.setattr(web_scanner.ssl, "create_default_context", lambda: FakeCtx())
    monkeypatch.setattr(web_scanner.socket, "create_connection", lambda *_a, **_kw: FakeRaw())

    checks = _by_id(inspect_tls("https://127.0.0.1/", deep=True))
    assert checks["web.tls_invalid"].status == "fail"
    assert checks["web.tls_invalid"].finding.severity.value == "high"
    assert "hostname mismatch" in checks["web.tls_invalid"].finding.evidence
    assert checks["web.tls_expiring"].status == "unknown"
    assert checks["web.tls_legacy_protocols"].status == "unknown"


def test_redirect_to_https_passes_and_out_of_scope_is_blocked(tmp_path):
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(301)
            if self.path == "/":
                self.send_header("Location", "https://127.0.0.1/secure")
            elif self.path == "/evil":
                self.send_header("Location", "http://evil.invalid/steal")
            elif self.path == "/scheme":
                self.send_header("Location", "file:///etc/passwd")
            elif self.path == "/loop":
                self.send_header("Location", "/loop")
            else:
                self.send_header("Location", f"/step{int(self.path.replace('/step', '') or 0) + 1}")
            self.end_headers()

        def log_message(self, *_args):
            pass

    server, base = _start_server(RedirectHandler)
    try:
        checks = _by_id(WebSecurityInspector(follow_redirects=True).scan(base))
        assert checks["web.http_to_https_redirect"].status == "pass"

        scope_file = tmp_path / "scope.txt"
        scope_file.write_text("127.0.0.1\n")
        checks_evil = _by_id(WebSecurityInspector(follow_redirects=True, scope=scope_file).scan(base + "evil"))
        assert checks_evil["web.http_to_https_redirect"].status == "unknown"
        assert "out of scope" in checks_evil["web.http_to_https_redirect"].detail

        checks_scheme = _by_id(WebSecurityInspector(follow_redirects=True).scan(base + "scheme"))
        assert checks_scheme["web.http_to_https_redirect"].status == "unknown"
        assert "Unsupported redirect scheme" in checks_scheme["web.http_to_https_redirect"].detail

        checks_loop = _by_id(WebSecurityInspector(follow_redirects=True).scan(base + "loop"))
        assert checks_loop["web.http_to_https_redirect"].status == "fail"
        assert "loop" in checks_loop["web.http_to_https_redirect"].finding.evidence.lower()

        checks_max = _by_id(WebSecurityInspector(follow_redirects=True).scan(base + "step0"))
        assert checks_max["web.http_to_https_redirect"].status == "fail"
        assert "Exceeded 5" in checks_max["web.http_to_https_redirect"].finding.evidence
    finally:
        server.shutdown()
        server.server_close()


def test_crawl_requires_deep_profile_and_respects_limits():
    with pytest.raises(ValueError, match="requires --profile deep"):
        WebSecurityInspector(crawl=True, profile="standard")

    cli = CliRunner().invoke(app, ["scan", "http://127.0.0.1/", "--crawl"])
    assert cli.exit_code == 2

    hits = []

    class CrawlHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if self.path == "/":
                body = (
                    '<a href="/page1">p1</a>'
                    '<a href="/page2">p2</a>'
                    '<a href="http://other.invalid/x">ext</a>'
                    '<form action="/submit" method="POST"><input name="x"></form>'
                )
            elif self.path == "/page1":
                body = '<a href="/page3">p3</a>'
            else:
                body = "end"
            self.wfile.write(body.encode())

        def do_POST(self):
            hits.append(f"POST:{self.path}")
            self.send_response(500)
            self.end_headers()

        def log_message(self, *_args):
            pass

    server, url = _start_server(CrawlHandler)
    try:
        items = WebSecurityInspector(
            profile="deep",
            crawl=True,
            crawl_max_depth=1,
            crawl_max_requests=2,
            crawl_delay=0.0,
        ).scan(url)
    finally:
        server.shutdown()
        server.server_close()

    assert "web.crawl_summary" not in _by_id(items)
    crawl = next(item for item in items if isinstance(item, ModuleMetadata) and item.key == "crawl")
    assert crawl.value["pages_requested"] == 2
    assert crawl.value["skipped_cross_origin"] == 1
    assert not any(hit.startswith("POST:") for hit in hits)


def test_response_size_limit_truncates_safely():
    class BigHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"A" * 50000)

        def log_message(self, *_args):
            pass

    server, url = _start_server(BigHandler)
    try:
        checks = _by_id(WebSecurityInspector(max_response_bytes=1024).scan(url))
    finally:
        server.shutdown()
        server.server_close()

    assert "truncated at 1024 bytes" in checks["web.http_response"].detail


@pytest.mark.parametrize("fmt", ["text", "md", "json", "jsonl", "sarif"])
def test_output_escapes_terminal_and_markdown_injection(fmt):
    payload_value = "\x1b[31mRED\x1b[0m\n# Fake Heading\n[evil](https://evil.test)"
    headers = httpx.Headers([
        ("Server", f"Apache/2.4.1 {payload_value}"),
        ("Set-Cookie", "sid\x1b[32m=secret; Path=/"),
    ])
    checks = inspect_headers("https://127.0.0.1/", headers)
    findings = [c.finding for c in checks if c.finding]
    audit = AuditResult(target="https://127.0.0.1/", findings=findings, check_results=checks)
    rendered = render(audit, fmt)

    assert "\x1b[" not in rendered
    if fmt == "md":
        assert "\n# Fake Heading" not in rendered
        assert "[evil](https://evil.test)" not in rendered
    elif fmt in ("json", "jsonl", "sarif"):
        if fmt == "jsonl":
            for line in rendered.splitlines():
                json.loads(line)
        else:
            json.loads(rendered)


def test_non_html_skips_csp_framing_permissions_and_cors_wildcard_is_low():
    headers = httpx.Headers([
        ("Content-Type", "application/json; charset=utf-8"),
        ("Access-Control-Allow-Origin", "*"),
    ])
    checks = _by_id(inspect_headers("https://127.0.0.1/api", headers))
    for ident in ("web.content_security_policy_missing", "web.framing_missing", "web.permissions_policy_missing"):
        assert checks[ident].status == "unknown"
        assert "not applicable to application/json" in checks[ident].detail
    assert checks["web.cors_permissive"].status == "fail"
    assert checks["web.cors_permissive"].finding.severity.value == "low"

    reflected = httpx.Headers([
        ("Access-Control-Allow-Origin", "https://app.example.test"),
        ("Access-Control-Allow-Credentials", "true"),
    ])
    ref_checks = _by_id(inspect_headers("https://127.0.0.1/api", reflected))
    assert ref_checks["web.cors_permissive"].status == "fail"
    assert ref_checks["web.cors_permissive"].finding.severity.value == "high"


def test_unfollowed_redirect_skips_headers_and_permanent_https_lowers_severity():
    class RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/":
                self.send_response(301)
                self.send_header("Location", "https://127.0.0.1/final")
                self.end_headers()
            elif self.path == "/hop":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(b"<html>ok</html>")

        def log_message(self, *_args):
            pass

    server, base = _start_server(RedirectHandler)
    try:
        unfollowed = _by_id(WebSecurityInspector(follow_redirects=False).scan(base))
        assert unfollowed["web.http_unencrypted"].finding.severity.value == "medium"
        for ident in (
            "web.content_security_policy_missing",
            "web.permissions_policy_missing",
            "web.framing_missing",
            "web.cookies_cache_control",
        ):
            assert unfollowed[ident].status == "unknown"
            assert unfollowed[ident].detail == "redirect response"

        perm = _by_id(WebSecurityInspector(follow_redirects=True).scan(base))
        assert perm["web.http_unencrypted"].finding.severity.value == "low"
        assert perm["web.http_unencrypted"].finding.evidence == "redirects to HTTPS"
        assert "chain:" in perm["web.http_response"].detail
        assert "final URL:" in perm["web.http_response"].detail

        followed_final = _by_id(WebSecurityInspector(follow_redirects=True).scan(base + "hop"))
        assert followed_final["web.x_content_type_options_missing"].status == "pass"
        assert followed_final["web.content_security_policy_missing"].status == "fail"
    finally:
        server.shutdown()
        server.server_close()


def test_safe_remediations_and_elementwise_cookie_truncation():
    headers = httpx.Headers([
        ("Set-Cookie", f"cookie_{i}=secret{i}; Path=/") for i in range(8)
    ])
    checks = _by_id(inspect_headers("https://127.0.0.1/", headers))
    cookie_check = checks["web.cookies_insecure"]
    assert cookie_check.status == "fail"
    assert "and 3 more" in cookie_check.finding.evidence
    assert "cookie_4:" in cookie_check.finding.evidence
    assert "cookie_5:" not in cookie_check.finding.evidence
    assert "secret0" not in cookie_check.finding.evidence

    cache_check = checks["web.cookies_cache_control"]
    assert cache_check.status == "fail"
    assert cache_check.finding.severity.value == "low"
    assert "no-store only on authenticated/session responses" in cache_check.finding.remediation

    assert "max-age=300" in checks["web.strict_transport_security_missing"].finding.remediation
    assert "Report-Only" in checks["web.content_security_policy_missing"].finding.remediation



def test_crawl_summary_is_report_metadata_not_a_finding():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<a href="/next">n</a>' if self.path == "/" else b"end")

        def log_message(self, *_args):
            pass

    server, url = _start_server(Handler)
    try:
        engine = AuditEngine()
        engine.register(WebSecurityInspector(profile="deep", crawl=True, crawl_delay=0.0))
        result = engine.run(url)
    finally:
        server.shutdown()
        server.server_close()

    assert not any(item.check_id == "web.crawl_summary" for item in result.check_results)
    assert not any(item.check_id == "web.crawl_summary" for item in result.findings)
    crawl = result.metadata["web_inspector"]["crawl"]
    assert crawl["status"] == "completed" and crawl["pages_requested"] == 2
    assert "REPORT METADATA" in render(result, "text")
    assert "web_inspector.crawl" in render(result, "text")
    assert "## Report metadata" in render(result, "md")
    assert json.loads(render(result, "json"))["metadata"]["web_inspector"]["crawl"]["pages_requested"] == 2
    first = json.loads(render(result, "jsonl").splitlines()[0])
    assert first["type"] == "report_metadata" and first["metadata"]["web_inspector"]["crawl"]["errors"] == 0
    sarif = json.loads(render(result, "sarif"))
    assert sarif["runs"][0]["properties"]["metadata"]["web_inspector"]["crawl"]["status"] == "completed"
    assert AuditResult.model_validate_json(result.model_dump_json()).metadata == result.metadata


GOOD_FINAL_HEADERS = [
    ("Content-Type", "text/html"),
    ("Content-Security-Policy", "default-src 'self'; object-src 'none'; frame-ancestors 'none'"),
    ("Permissions-Policy", "camera=()"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Content-Type-Options", "nosniff"),
    ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
    ("Cache-Control", "no-store"),
]


def _redirect_server(routes):
    """routes: path -> (status, headers)."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            status, headers = routes.get(self.path, (404, []))
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            if status == 200:
                self.wfile.write(b"<html>ok</html>")

        def log_message(self, *_args):
            pass

    return _start_server(Handler)


def test_followed_redirect_evaluates_headers_and_cookies_on_final_response():
    server, base = _redirect_server({
        "/": (302, [("Location", "/step"), ("Set-Cookie", "tracker=1")]),
        "/step": (301, [("Location", "/final")]),
        "/final": (200, GOOD_FINAL_HEADERS),
    })
    try:
        items = WebSecurityInspector(follow_redirects=True).scan(base)
    finally:
        server.shutdown()
        server.server_close()
    checks = _by_id(items)
    for ident in ("web.content_security_policy_missing", "web.permissions_policy_missing", "web.framing_missing",
                  "web.referrer_policy_missing", "web.x_content_type_options_missing", "web.cookies_insecure",
                  "web.cookies_cache_control"):
        assert checks[ident].status == "pass", (ident, checks[ident].detail)
    meta = next(item for item in items if isinstance(item, ModuleMetadata) and item.key == "redirects")
    assert meta.value["chain"] == [base, base + "step", base + "final"]
    assert meta.value["final_url"] == base + "final" and meta.value["final_status"] == 200


def test_unfollowed_redirect_keeps_cookie_check_but_skips_page_checks():
    server, base = _redirect_server({"/": (302, [("Location", "/final"), ("Set-Cookie", "tracker=1")])})
    try:
        items = WebSecurityInspector(follow_redirects=False).scan(base)
    finally:
        server.shutdown()
        server.server_close()
    checks = _by_id(items)
    assert checks["web.cookies_insecure"].status == "fail"
    for ident in ("web.content_security_policy_missing", "web.permissions_policy_missing",
                  "web.framing_missing", "web.cookies_cache_control"):
        assert (checks[ident].status, checks[ident].detail) == ("unknown", "redirect response")
    meta = next(item for item in items if isinstance(item, ModuleMetadata) and item.key == "redirects")
    assert meta.value["chain"] == [base] and meta.value["final_status"] == 302 and meta.value["followed"] is False


def test_stopped_redirect_chain_does_not_evaluate_page_checks_on_3xx():
    server, base = _redirect_server({
        "/": (302, [("Location", "/loop")]),
        "/loop": (302, [("Location", "/")]),
    })
    try:
        checks = _by_id(WebSecurityInspector(follow_redirects=True).scan(base))
    finally:
        server.shutdown()
        server.server_close()
    assert checks["web.http_to_https_redirect"].status == "fail"
    for ident in ("web.content_security_policy_missing", "web.permissions_policy_missing",
                  "web.framing_missing", "web.cookies_cache_control"):
        assert (checks[ident].status, checks[ident].detail) == ("unknown", "redirect response")


def test_unreachable_final_hop_marks_header_checks_unknown_and_reports_chain():
    closed = _closed_port_url().replace("http://", "https://") + "final"
    server, base = _redirect_server({"/": (308, [("Location", closed)])})
    try:
        engine = AuditEngine()
        engine.register(WebSecurityInspector(follow_redirects=True))
        result = engine.run(base)
    finally:
        server.shutdown()
        server.server_close()
    checks = {item.check_id: item for item in result.check_results}
    assert checks["web.http_to_https_redirect"].status == "pass"
    for ident in ("web.content_security_policy_missing", "web.cookies_insecure", "web.x_content_type_options_missing"):
        assert checks[ident].status == "unknown"
        assert checks[ident].detail.startswith("final response unavailable")
    redirects = result.metadata["web_inspector"]["redirects"]
    assert redirects["chain"] == [base, closed] and redirects["final_url"] == closed
    text = render(result, "text")
    assert "web_inspector.redirects" in text and closed in text


def test_http_unencrypted_is_low_only_for_confirmed_permanent_in_scope_https_redirect(tmp_path):
    closed = _closed_port_url().replace("http://", "https://")
    server, base = _redirect_server({
        "/permanent": (301, [("Location", "/permanent2")]),
        "/permanent2": (308, [("Location", closed)]),
        "/temporary": (302, [("Location", "/temporary2")]),
        "/temporary2": (301, [("Location", closed)]),
        "/outside": (301, [("Location", "https://203.0.113.10/")]),
        "/plain": (200, [("Content-Type", "text/html")]),
    })
    scope = tmp_path / "scope.txt"
    scope.write_text("198.51.100.0/24\n", encoding="utf-8")

    def http_check(path, follow):
        items = WebSecurityInspector(follow_redirects=follow, scope=scope).scan(base + path)
        return _by_id(items)["web.http_unencrypted"].finding

    try:
        permanent = http_check("permanent", True)
        assert (permanent.severity.value, permanent.evidence) == ("low", "redirects to HTTPS")
        for path, follow in (("permanent", False), ("temporary", True), ("outside", True), ("plain", True)):
            finding = http_check(path, follow)
            assert finding.severity.value == "medium", (path, follow)
            assert finding.evidence == "Scheme: http"
    finally:
        server.shutdown()
        server.server_close()


def test_certificate_thresholds_come_from_config_and_are_validated(monkeypatch, tmp_path):
    from teskat.cli import main as cli_main
    from teskat.core.user_config import UserConfigError, load_user_config

    defaults = load_user_config(tmp_path / "missing.toml")
    assert (defaults.values["cert_warn_days"], defaults.values["cert_critical_days"]) == (14, 7)

    config = tmp_path / "config.toml"
    config.write_text("cert_warn_days = 30\ncert_critical_days = 10\n", encoding="utf-8")
    config.chmod(0o600)
    captured = {}

    class Recorder(WebSecurityInspector):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

        def scan(self, target):
            return []

    monkeypatch.setattr(cli_main, "WebSecurityInspector", Recorder)
    result = CliRunner().invoke(app, ["scan", "http://127.0.0.1/", "--config", str(config), "--no-save"])
    assert result.exit_code == 0, result.output
    assert (captured["cert_warn_days"], captured["cert_critical_days"]) == (30, 10)

    config.write_text("cert_warn_days = 5\ncert_critical_days = 10\n", encoding="utf-8")
    with pytest.raises(UserConfigError, match="cert_critical_days"):
        load_user_config(config)


@pytest.mark.parametrize("days, status, severity", [(40, "pass", None), (20, "fail", "low"), (5, "fail", "high")])
def test_certificate_expiry_uses_custom_thresholds_and_reports_issuer(monkeypatch, days, status, severity):
    expires = (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%b %d %H:%M:%S %Y GMT")

    class FakeTLS:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def getpeercert(self):
            return {"notAfter": expires, "issuer": ((("commonName", "Example Issuing CA"),),)}

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    class FakeCtx:
        check_hostname = True
        verify_mode = ssl.CERT_REQUIRED

        def wrap_socket(self, _raw, server_hostname=None):
            return FakeTLS()

    class FakeRaw(FakeTLS):
        pass

    monkeypatch.setattr(web_scanner.ssl, "create_default_context", lambda: FakeCtx())
    monkeypatch.setattr(web_scanner.socket, "create_connection", lambda *_a, **_kw: FakeRaw())
    item = _by_id(inspect_tls("https://127.0.0.1/", warn_days=30, critical_days=10))["web.tls_expiring"]
    assert item.status == status
    assert "issuer: CN=Example Issuing CA" in item.evidence
    if severity:
        assert item.finding.severity.value == severity


def test_safe_remediation_guidance_for_hsts_csp_and_cache_control():
    missing = _by_id(inspect_headers("https://127.0.0.1/", httpx.Headers([
        ("Content-Type", "text/html"), ("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax"),
    ])))
    hsts = missing["web.strict_transport_security_missing"].finding.remediation
    assert "max-age=300" in hsts and "increase gradually" in hsts
    assert "includeSubDomains only after confirming every subdomain supports HTTPS" in hsts
    assert "Content-Security-Policy-Report-Only" in missing["web.content_security_policy_missing"].finding.remediation
    cache = missing["web.cookies_cache_control"].finding
    assert cache.severity.value == "low"
    assert cache.remediation.startswith("Prefer not issuing cookies on public pages")
    assert "no-store only on authenticated/session responses" in cache.remediation

    weak = _by_id(inspect_headers("https://127.0.0.1/", httpx.Headers([
        ("Content-Type", "text/html"),
        ("Strict-Transport-Security", "max-age=60"),
        ("Content-Security-Policy", "default-src *"),
    ])))
    assert "max-age=300" in weak["web.strict_transport_security_missing"].finding.remediation
    assert "Report-Only" in weak["web.content_security_policy_missing"].finding.remediation


def test_cookie_evidence_truncates_by_whole_cookie_never_mid_name():
    long_names = [f"session_{i}_" + "x" * 150 for i in range(4)]
    headers = httpx.Headers([("Set-Cookie", f"{name}=v; Path=/") for name in long_names])
    evidence = _by_id(inspect_headers("https://127.0.0.1/", headers))["web.cookies_insecure"].finding.evidence
    entries = evidence.split("; ")
    assert entries[-1].startswith("and ") and entries[-1].endswith(" more")
    shown = entries[:-1]
    assert shown and all(entry.split(":", 1)[0] in long_names for entry in shown)
    assert int(entries[-1].split()[1]) == len(long_names) - len(shown)
    assert "..." not in evidence

    single = httpx.Headers([("Set-Cookie", "n" * 300 + "=v")])
    only = _by_id(inspect_headers("https://127.0.0.1/", single))["web.cookies_insecure"].finding.evidence
    assert only.startswith("n" * 300 + ": missing") and "more" not in only


@pytest.mark.parametrize("value, minimum, status", [
    ("max-age=31536000", 31536000, "pass"),
    ("max-age=31536000; includeSubDomains", 31536000, "pass"),
    ("max-age=20000000; includeSubDomains", 31536000, "fail"),
    ("max-age=20000000", 15552000, "pass"),
    ("max-age=15551999; includeSubDomains", 15552000, "fail"),
    ("includeSubDomains", 31536000, "fail"),
])
def test_hsts_fails_only_on_missing_header_or_short_max_age(value, minimum, status):
    headers = httpx.Headers([("Strict-Transport-Security", value)])
    item = _by_id(inspect_headers("https://127.0.0.1/", headers, hsts_min_max_age=minimum))[
        "web.strict_transport_security_missing"]
    assert item.status == status, item.evidence
    note = "Note: includeSubDomains is not set; add it only after confirming every subdomain supports HTTPS"
    if "includeSubDomains" in value:
        assert "Note:" not in item.evidence
    else:
        assert note in item.evidence
    if status == "fail":
        assert f"at least {minimum}" in item.finding.remediation


def test_hsts_minimum_is_configurable_with_a_180_day_floor(monkeypatch, tmp_path):
    from teskat.cli import main as cli_main
    from teskat.core.user_config import UserConfigError, load_user_config

    assert load_user_config(tmp_path / "missing.toml").values["hsts_min_max_age"] == 31536000
    config = tmp_path / "config.toml"
    config.write_text("hsts_min_max_age = 15552000\n", encoding="utf-8")
    config.chmod(0o600)
    captured = {}

    class Recorder(WebSecurityInspector):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

        def scan(self, target):
            return []

    monkeypatch.setattr(cli_main, "WebSecurityInspector", Recorder)
    result = CliRunner().invoke(app, ["scan", "http://127.0.0.1/", "--config", str(config), "--no-save"])
    assert result.exit_code == 0, result.output
    assert captured["hsts_min_max_age"] == 15552000

    config.write_text("hsts_min_max_age = 86400\n", encoding="utf-8")
    with pytest.raises(UserConfigError, match="at least 15552000"):
        load_user_config(config)
    with pytest.raises(ValueError, match="at least 15552000"):
        WebSecurityInspector(hsts_min_max_age=86400)


def test_followed_http_to_https_runs_tls_checks_on_the_final_url(tmp_path):
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        pytest.skip("openssl is required to create a test certificate")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True, timeout=30)

    class TLSHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_args):
            pass

    tls_server = ThreadingHTTPServer(("127.0.0.1", 0), TLSHandler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
    threading.Thread(target=tls_server.serve_forever, daemon=True).start()
    final = f"https://localhost:{tls_server.server_address[1]}/"
    server, base = _redirect_server({"/": (301, [("Location", final)])})
    try:
        followed = _by_id(WebSecurityInspector(follow_redirects=True).scan(base))
        unfollowed = _by_id(WebSecurityInspector(follow_redirects=False).scan(base))
    finally:
        for httpd in (server, tls_server):
            httpd.shutdown()
            httpd.server_close()
    invalid = followed["web.tls_invalid"]
    assert invalid.status == "fail" and invalid.finding.severity.value == "high"
    assert invalid.finding.note == f"Checked on the redirect target {final}"
    assert f"localhost:{tls_server.server_address[1]}" in invalid.verify
    assert {"web.tls_expiring", "web.tls_version", "web.tls_cipher"} <= set(followed)
    assert not any(ident.startswith("web.tls_") for ident in unfollowed)


def test_final_url_tls_requires_https_in_scope(monkeypatch, tmp_path):
    calls = []

    def fake_tls(url, timeout, deep=False, warn_days=14, critical_days=7):
        calls.append((url, deep, warn_days, critical_days))
        return []

    monkeypatch.setattr(web_scanner, "inspect_tls", fake_tls)
    closed = _closed_port_url().replace("http://", "https://")
    server, base = _redirect_server({
        "/in-scope": (301, [("Location", closed + "app?token=x")]),
        "/outside": (301, [("Location", "https://203.0.113.10/")]),
        "/plain": (301, [("Location", "/final")]),
        "/final": (200, [("Content-Type", "text/html")]),
    })
    scope = tmp_path / "scope.txt"
    scope.write_text("198.51.100.0/24\n", encoding="utf-8")
    try:
        WebSecurityInspector(follow_redirects=True, scope=scope, profile="deep", cert_warn_days=30,
                             cert_critical_days=10).scan(base + "in-scope")
        assert calls == [(closed + "app?token=x", True, 30, 10)]
        calls.clear()
        for path in ("outside", "plain"):
            WebSecurityInspector(follow_redirects=True, scope=scope).scan(base + path)
        WebSecurityInspector(follow_redirects=False, scope=scope).scan(base + "in-scope")
        assert calls == []
    finally:
        server.shutdown()
        server.server_close()
