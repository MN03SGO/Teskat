import socket

import httpx
import pytest
from typer.testing import CliRunner

from teskat.cli.main import app
from teskat.core.engine import AuditEngine
from teskat.core.scope import ScopeError, check_scope


def test_scope_hosts_urls_and_networks(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("# authorized assets\nExample.COM\nhttps://site.test:8443/app/\n192.0.2.0/24 # lab\n")
    for target in ("http://EXAMPLE.com:8080/", "https://site.test:8443/app/child/", "http://192.0.2.10/"):
        check_scope(target, scope)
    for target in ("http://example.com.evil/", "https://site.test/app", "http://site.test:8443/app",
                   "https://site.test:8443/application", "http://192.0.3.1/"):
        with pytest.raises(ScopeError):
            check_scope(target, scope)


@pytest.mark.parametrize("target", ["https://user@site.test/app", "https://site.test:8443/app/../other",
                                   "https://site.test:8443/app/%2e%2e/other", "https://site.test:8443/app%2fother"])
def test_scope_rejects_userinfo_and_path_evasions(target, tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("https://site.test:8443/app\n")
    with pytest.raises(ScopeError):
        check_scope(target, scope)


def test_local_without_scope_and_cidr_only_matches_ip(tmp_path):
    missing = tmp_path / "missing"
    for target in ("localhost", "http://localhost:8888/", "http://127.0.0.2/", "http://[::1]/"):
        check_scope(target, missing)
    scope = tmp_path / "scope"
    scope.write_text("192.0.2.0/24\n")
    with pytest.raises(ScopeError):
        check_scope("http://host.example/", scope)


def test_engine_denies_before_module_execution(tmp_path):
    called = []

    class Module:
        name = "probe"

        def scan(self, target):
            called.append(target)
            return []

    engine = AuditEngine()
    engine.register(Module())
    with pytest.raises(ScopeError):
        engine.run("https://example.test", scope=tmp_path / "missing")
    assert not called
    result = CliRunner().invoke(app, ["scan", "https://example.test", "--scope", str(tmp_path / "missing")])
    assert result.exit_code == 4 and "Scope denied" in result.stderr


def test_scope_default_respects_xdg(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    scope = tmp_path / "teskat" / "scope.txt"
    scope.parent.mkdir()
    scope.write_text("example.test\n")
    check_scope("https://example.test/")


def test_scope_case_default_ports_and_userinfo(tmp_path):
    scope = tmp_path / "scope.txt"
    scope.write_text("https://Example.TEST/allowed\nhttp://Other.TEST:80/base\n")
    for target in ("https://EXAMPLE.test:443/allowed/item", "http://OTHER.test/base", "http://other.test:80/base/"):
        check_scope(target, scope)
    for target in ("https://example.test:444/allowed", "http://other.test:81/base",
                   "https://example.test@evil.test/allowed", "https://user@example.test/allowed",
                   "https://example.test.evil/allowed"):
        with pytest.raises(ScopeError):
            check_scope(target, scope)


def test_documentation_address_needs_matching_cidr_or_host(tmp_path):
    from ipaddress import ip_address

    assert not ip_address("192.0.2.1").is_loopback
    scope = tmp_path / "scope.txt"
    scope.write_text("192.0.3.0/24\n")
    with pytest.raises(ScopeError):
        check_scope("http://192.0.2.1/", scope)
    scope.write_text("192.0.2.0/24\n")
    check_scope("http://192.0.2.1:8000/", scope)
    scope.write_text("192.0.2.1\n")
    check_scope("http://192.0.2.1/", scope)


def test_loopback_exemption_and_cli_help(tmp_path):
    missing = tmp_path / "missing"
    for target in ("http://LOCALHOST:80/", "http://127.0.0.1/", "http://127.255.255.254/", "http://[::1]:80/"):
        check_scope(target, missing)
    for command in ("scan", "system"):
        result = CliRunner().invoke(app, [command, "--help"], color=False)
        assert result.exit_code == 0 and "loopback" in result.stdout.lower() and "exempt" in result.stdout.lower()


@pytest.mark.parametrize("target", ["http://192.0.2.1/", "http://unlisted.example/",
                                   "http://allowed.example@192.0.2.1/"])
def test_scope_rejection_precedes_any_network_operation(monkeypatch, tmp_path, target):
    scope = tmp_path / "scope.txt"
    scope.write_text("allowed.example\n")
    called = []

    def no_network(*args, **kwargs):
        called.append(True)
        pytest.fail("Scope must be checked before opening a connection or resolving DNS")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(httpx, "Client", no_network)
    result = CliRunner().invoke(app, ["scan", target, "--scope", str(scope), "--db", str(tmp_path / "history.db")])
    assert result.exit_code in (2, 4), result.output
    assert not called
    assert not (tmp_path / "history.db").exists()
