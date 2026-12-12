import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import httpx
from typer.testing import CliRunner

from teskat.cli.main import app


def test_scan_to_diff_without_network(monkeypatch, tmp_path):
    from teskat.modules.web_inspector import scanner

    response_headers = {}
    real_client = httpx.Client

    def handler(request):
        return httpx.Response(200, headers=response_headers)

    monkeypatch.setattr(scanner.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    monkeypatch.setattr(scanner.socket, "create_connection", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("network")))
    path = tmp_path / "history.db"
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.example\n")
    runner = CliRunner()
    args = ["scan", "http://lab.example/", "--scope", str(scope), "--db", str(path), "--format", "json"]
    first = runner.invoke(app, args + ["--label", "before"])
    assert first.exit_code == 0, first.output
    assert any(item["check_id"] == "web.content_security_policy_missing" for item in json.loads(first.stdout)["findings"])
    response_headers["Content-Security-Policy"] = "default-src 'self'; object-src 'none'; frame-ancestors 'none'"
    second = runner.invoke(app, args + ["--label", "after"])
    assert second.exit_code == 0, second.output
    diff = runner.invoke(app, ["diff", "before", "after", "--db", str(path), "--format", "json"])
    assert diff.exit_code == 0, diff.output
    changes = json.loads(diff.stdout)["changes"]
    assert any(item["status"] == "resolved" and item["before"]["check_id"] == "web.content_security_policy_missing"
               for item in changes)


def test_header_regression_is_detected(monkeypatch, tmp_path):
    from teskat.modules.web_inspector import scanner

    headers = {"Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'"}
    real_client = httpx.Client
    monkeypatch.setattr(scanner.httpx, "Client", lambda **kwargs: real_client(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, headers=headers)), **kwargs))
    db = str(tmp_path / "history.db")
    args = ["scan", "http://localhost", "--db", db]
    runner = CliRunner()
    assert runner.invoke(app, args).exit_code == 0
    headers.clear()
    assert runner.invoke(app, args).exit_code == 0
    result = runner.invoke(app, ["diff", "--db", db, "--format", "json"])
    assert result.exit_code == 1
    assert any(row["status"] == "regression" and row["after"]["check_id"] == "web.content_security_policy_missing"
               for row in json.loads(result.stdout)["changes"] if row["after"])


def test_partial_scan_reports_error_and_does_not_claim_resolution(monkeypatch, tmp_path):
    from teskat.modules.web_inspector import scanner

    failing = False
    real_client = httpx.Client

    def handler(request):
        if failing:
            raise httpx.ConnectError("unreachable", request=request)
        return httpx.Response(200)

    monkeypatch.setattr(scanner.httpx, "Client", lambda **kwargs: real_client(transport=httpx.MockTransport(handler), **kwargs))
    db = tmp_path / "history.db"
    scope = tmp_path / "scope.txt"
    scope.write_text("lab.example\n")
    runner = CliRunner()
    args = ["scan", "http://lab.example", "--scope", str(scope), "--db", str(db)]
    assert runner.invoke(app, args).exit_code == 0
    failing = True
    partial = runner.invoke(app, args)
    assert partial.exit_code == 3 and "Module web_inspector: error" in partial.stderr
    diff = runner.invoke(app, ["diff", "--db", str(db), "--format", "json"])
    changes = json.loads(diff.stdout)["changes"]
    assert any(row["status"] == "unknown" and row["before"]["check_id"] == "web.content_security_policy_missing"
               for row in changes if row["before"])
    assert not any(item["after"] and item["after"]["check_id"] == "web.http_failed" for item in changes)
    assert "HTTP request failed" in json.loads(diff.stdout)["module_errors"][0]["error"]


def test_server_stops_connection_error_is_not_a_finding(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    target = f"http://127.0.0.1:{server.server_port}/"
    db = str(tmp_path / "history.db")
    runner = CliRunner()
    try:
        first = runner.invoke(app, ["scan", target, "--db", db, "--format", "json"])
        assert first.exit_code == 0, first.output
    finally:
        server.shutdown()
        worker.join()
        server.server_close()
    second = runner.invoke(app, ["scan", target, "--db", db, "--format", "json"])
    assert second.exit_code == 3, second.output
    report = json.loads(second.stdout)
    assert not any(item["check_id"] == "web.http_failed" for item in report["findings"])
    assert report["errors"] == []
    assert "HTTP request failed" in report["module_runs"][0]["error"]
    diff = runner.invoke(app, ["diff", "--db", db, "--format", "json"])
    result = json.loads(diff.stdout)
    headers = [c for c in result["changes"] if c["before"] and c["before"]["check_id"].endswith("_missing")]
    assert headers and all(c["status"] == "unknown" for c in headers)
    assert any(c["status"] == "persistent" and c["before"]["check_id"] == "web.http_unencrypted"
               for c in result["changes"] if c["before"])
    text = runner.invoke(app, ["diff", "--db", db]).stdout
    assert "Modules with errors:" in text and "HTTP request failed" in text
