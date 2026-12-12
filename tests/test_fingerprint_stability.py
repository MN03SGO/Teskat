"""Finding identity must not depend on the product name.

The expected hashes below were computed with the code as it was *before* the
CyberMirror -> Teskat rename (commit 3c49d57). If any of them changes, every
stored history, diff and SARIF upload would treat old findings as new ones.
"""
import json
import sqlite3
import subprocess

import pytest

from teskat.core.models import AuditResult, Finding, check_fingerprint, fingerprint
from teskat.core.output import render
from teskat.core.storage import save_run
from teskat.modules.system_inspector.scanner import SystemSecurityInspector

PRODUCT_NAMES = ("cybermirror", "cyber_mirror", "cyber-mirror", "cyber mirror", "teskat")

WEB_FINGERPRINTS = [
    ("web_inspector", "web.strict_transport_security_missing", "https://EXAMPLE.com:443/", "Strict-Transport-Security",
     "ab5245ee1a5c03d0b90d2a1a7d711d2c3ca6cd5db29cacd52492b11a43c7904d"),
    ("web_inspector", "web.content_security_policy_missing", "https://example.com:8443/app/", "Content-Security-Policy",
     "b71caf85e0a1880fb07cefb7f4c6245e2c585ecd3c0668b8daa6c209bdd8f8e9"),
    ("web_inspector", "web.strict_transport_security_missing", "http://[::1]:80/", "Strict-Transport-Security",
     "159e7696adf03d704bdfc5d59f3f3d16294219e5edb7f2e098b110b58070ecce"),
]

# (check_id, subject) -> fingerprint for a system scan of the fixture below with target "localhost".
SYSTEM_FINGERPRINTS = {
    ("sys.unsafe_permissions", "/etc/passwd"): "dbf25624221b1967873386aaa17d93460182f708f2235301bfcbde1d3e22334e",
    ("sys.unsafe_permissions", "/etc/shadow"): "a676f818df22a3c84e1eafd13120bc3b8fac10bef1aeab19fb008c60efdf4dc8",
    ("sys.package_updates", "apt"): "847a16f607c6d93d9a9783ff3fde0441f5a24a9fd6c18adc5d31f0915172698a",
    ("sys.ssh.permit_root_login", "PermitRootLogin"): "15c4083b2255a026e7e771eac956f344f653d2648cfde3aab85ec68eb2be4e0e",
    ("sys.ssh.weak_algorithms", "algorithms"): "3df5242987085285f4666f700372d182463470643743b77d657982ca14bf718f",
    ("sys.ssh.host_key_permissions", "/etc/ssh/ssh_host_*_key"):
        "c96eaeaa5eb859e7b2ea85da7508a29ad9543eb11fe3c6f2a678ef96474e965c",
    ("sys.accounts.uid_zero", "/etc/passwd"): "f7216aa247ec9ef2e9d6e3e50cdc9ae69283577fec9f694a394383dcf081f436",
    ("sys.accounts.sudo_nopasswd", "/etc/sudoers"): "d5a22f4ae8e2f056f3224a8ddf8c35c32da381a366b6849b1967d879c6820b0b",
    ("sys.kernel.kernel_kptr_restrict", "kernel.kptr_restrict"):
        "a4fe547338cae01bc01789fb9df236d961f913709b4ba91719c7b8979e6b2904",
    ("sys.files.cron_permissions", "/etc/cron*"): "04214f9e9a36aaa6a8bf28f348896a5ee944d22e63914cd88a8e231ccc3812eb",
    ("sys.mount.tmp", "/tmp"): "75fc94cfe6eed73be702d896e1aeb8088e520aeb48d784166559efa1b67a55f4",
    ("sys.kernel.auditd", "auditd"): "9897867f6d5d7448bede2bc9ba43720f7794e371c430688fc8b1eff01579c69d",
    ("sys.system.automatic_updates", "APT"): "039c362f5f499136ea667b4e8cabea6343370385c4d3a1b3fcfc987b75e7f7df",
    ("sys.files.world_writable_directories", "world-writable"):
        "da411e0274cd9eb3ba6555844c61f445f83b22bd3d4f9142d3d95677360dadcb",
}


class FakeRunner:
    def which(self, name):
        return f"/fake/{name}" if name in ("systemctl", "apt") else None

    def run(self, args, *, timeout):
        if args[0] == "systemctl":
            return subprocess.CompletedProcess(args, 0, "service-one\nservice-two\n", "")
        return subprocess.CompletedProcess(args, 0, "Listing...\npackage/stable 1.2 amd64 [upgradable]\n", "")


@pytest.fixture
def fake_root(tmp_path):
    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    passwd = root / "etc" / "passwd"
    passwd.write_text("fixture\n")
    passwd.chmod(0o666)
    shadow = root / "etc" / "shadow"
    shadow.write_text("fixture\n")
    shadow.chmod(0o600)
    return root


@pytest.mark.parametrize(("module", "check_id", "target", "subject", "expected"), WEB_FINGERPRINTS)
def test_web_fingerprints_match_pre_rename_values(module, check_id, target, subject, expected):
    assert check_fingerprint(module, check_id, target, subject) == expected
    finding = Finding(module=module, check_id=check_id, subject=subject, target=target,
                      title="t", description="d", severity="low")
    assert fingerprint(finding) == expected


def test_system_scan_fingerprints_match_pre_rename_values(fake_root):
    results = SystemSecurityInspector(timeout=3, root=fake_root, runner=FakeRunner(), privileged=True).scan("localhost")
    actual = {(item.check_id, item.subject): check_fingerprint(item.module, item.check_id, "localhost", item.subject)
              for item in results}
    for key, expected in SYSTEM_FINGERPRINTS.items():
        assert actual[key] == expected, key


def test_sarif_partial_fingerprint_value_is_unchanged():
    module, check_id, target, subject, expected = WEB_FINGERPRINTS[0]
    finding = Finding(module=module, check_id=check_id, subject=subject, target=target,
                      title="t", description="d", severity="medium")
    sarif = json.loads(render(AuditResult(target=target, findings=[finding]), "sarif"))
    (result,) = sarif["runs"][0]["results"]
    assert list(result["partialFingerprints"].values()) == [expected]


def test_stored_history_does_not_depend_on_product_name(fake_root, tmp_path):
    results = SystemSecurityInspector(timeout=3, root=fake_root, runner=FakeRunner(), privileged=True).scan("localhost")
    failed = [item for item in results if item.status == "fail"]
    findings = [item.finding for item in failed if item.finding is not None]
    audit = AuditResult(target="localhost", findings=findings, check_results=results)
    db_path = tmp_path / "store" / "history.db"
    save_run(audit, db_path, label="identity")

    db = sqlite3.connect(db_path)
    try:
        names = []
        for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type IN ('table', 'index', 'view')"):
            names.append(table)
            names.extend(row[1] for row in db.execute(f'PRAGMA table_info("{table}")'))
        names.extend(sql for (sql,) in db.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL"))
        values = [str(value) for (table,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
                  for row in db.execute(f'SELECT * FROM "{table}"') for value in row if value is not None]
        stored = {row[0]: row[1] for row in db.execute("SELECT check_id || '|' || subject, fingerprint FROM check_results")}
        stored_findings = {row[0]: row[1] for row in db.execute("SELECT check_id || '|' || subject, fingerprint FROM findings")}
    finally:
        db.close()

    for text in names + values:
        assert not any(name in text.lower() for name in PRODUCT_NAMES), text
    for (check_id, subject), expected in SYSTEM_FINGERPRINTS.items():
        assert stored[f"{check_id}|{subject}"] == expected
    assert stored_findings and all(stored_findings[key] == stored[key] for key in stored_findings)
