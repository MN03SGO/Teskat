"""All Linux rules run on synthetic files and an injected command runner."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from teskat.modules.system_inspector.hardening import GRANULAR_CHECK_IDS, SYSCTL_KEYS, all_rules
from teskat.modules.system_inspector.scanner import SystemSecurityInspector


class Runner:
    def __init__(self):
        self.disabled = set()
        self.ssh = {
            "permitrootlogin": "no", "passwordauthentication": "no", "permitemptypasswords": "no",
            "x11forwarding": "no", "maxauthtries": "4", "ciphers": "chacha20-poly1305@openssh.com",
            "macs": "hmac-sha2-256", "kexalgorithms": "curve25519-sha256",
        }
        self.sysctl = {key: str(value) for key, (value, _) in SYSCTL_KEYS.items()}
        self.ss = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
        self.ufw = "Status: active\nDefault: deny (incoming), allow (outgoing)\n"
        self.mac = "Enforcing\n"
        self.audit = "enabled 1\npid 1234\n"
        self.updates = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
        self.apt = "Listing...\n"
        self.calls = []

    def which(self, name):
        available = {"sshd", "sysctl", "ss", "ufw", "nft", "iptables", "aa-status", "getenforce", "auditd", "auditctl", "apt-config", "unattended-upgrade", "apt"}
        return name if name in available and name not in self.disabled else None

    def run(self, args, *, timeout):
        self.calls.append((args, timeout))
        if args[0] == "sshd":
            value = "\n".join(f"{key} {val}" for key, val in self.ssh.items())
        elif args[0] == "sysctl":
            value = self.sysctl[args[-1]]
        elif args[0] == "ss":
            value = self.ss
        elif args[0] == "ufw":
            value = self.ufw
        elif args[0] == "iptables":
            value = "-P INPUT ACCEPT\n"
        elif args[0] == "getenforce":
            value = self.mac
        elif args[0] == "auditctl":
            value = self.audit
        elif args[0] == "apt-config":
            value = self.updates
        elif args[0] == "apt":
            value = self.apt
        else:
            value = ""
        return subprocess.CompletedProcess(args, 0, value, "")


def _by_subject(results, check_id):
    return {item.subject: item for item in results if item.check_id == check_id}


def put(root, path, content, mode=0o644):
    item = root / path.lstrip("/")
    item.parent.mkdir(parents=True, exist_ok=True)
    item.write_text(content)
    item.chmod(mode)
    return item


def _mock_direntry_device(monkeypatch, predicate):
    from contextlib import contextmanager
    original = os.scandir

    class Entry:
        def __init__(self, entry):
            self.entry = entry

        def __getattr__(self, name):
            return getattr(self.entry, name)

        def stat(self, *args, **kwargs):
            info = self.entry.stat(*args, **kwargs)
            if predicate(Path(self.entry.path)):
                fields = list(info)
                fields[2] = info.st_dev + 1
                return os.stat_result(fields)
            return info

    @contextmanager
    def scan(path):
        with original(path) as entries:
            yield (Entry(entry) for entry in entries)

    monkeypatch.setattr(os, "scandir", scan)


@pytest.fixture
def lab(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    put(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:svc:/var/empty:/usr/sbin/nologin\n")
    put(root, "/etc/shadow", "root:!:1:0:99999:7:::\ndaemon:*:1:0:99999:7:::\n", 0o640)
    put(root, "/etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication no\n")
    (root / "etc/ssh").chmod(0o755)
    put(root, "/etc/ssh/ssh_host_rsa_key", "fixture", 0o600)
    put(root, "/etc/sudoers", "root ALL=(ALL:ALL) ALL\n", 0o440)
    (root / "etc/sudoers.d").mkdir()
    put(root, "/etc/crontab", "* * * * * root true\n")
    put(root, "/proc/mounts", "/dev/sda / ext4 rw,nodev,nosuid,noexec 0 0\n")
    for key, (value, _mode) in SYSCTL_KEYS.items():
        put(root, "/proc/sys/" + key.replace(".", "/"), str(value) + "\n")
    put(root, "/usr/bin/normal", "fixture", 0o755)
    (root / "home").mkdir()
    (root / "tmp").mkdir()
    original = Path.stat

    def fixture_owner(path, *args, **kwargs):
        result = original(path, *args, **kwargs)
        if path == root / "etc/ssh" or path == root / "etc/ssh/ssh_host_rsa_key" or path == root / "etc/crontab":
            fields = list(result)
            fields[4] = 0
            return os.stat_result(fields)
        return result

    monkeypatch.setattr(Path, "stat", fixture_owner)
    return root, Runner()


RULE_CASES = [(rule.check_id, rule.subject) for rule in all_rules("deep")]
RULE_CASES += [("sys.unsafe_permissions", "/etc/passwd"), ("sys.unsafe_permissions", "/etc/shadow"),
               ("sys.package_updates", "apt")]


@pytest.mark.parametrize("check_id,subject", RULE_CASES)
@pytest.mark.parametrize("state", ["pass", "fail", "unknown"])
def test_each_check_pass_fail_and_unknown(lab, check_id, subject, state):
    root, runner = lab
    privileged = True
    max_entries = 100000
    if state == "unknown":
        rule = next((item for item in all_rules("deep") if item.check_id == check_id), None)
        if rule and rule.privileged:
            privileged = False
        elif check_id == "sys.unsafe_permissions":
            (root / subject.lstrip("/")).unlink()
        elif check_id == "sys.ssh.directory_permissions":
            shutil.rmtree(root / "etc/ssh")
        elif check_id == "sys.ssh.host_key_permissions":
            (root / "etc/ssh/ssh_host_rsa_key").unlink()
        elif check_id == "sys.files.cron_permissions":
            (root / "etc/crontab").unlink()
        elif check_id == "sys.network.exposed_listeners":
            runner.disabled.add("ss")
        elif check_id in ("sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories"):
            max_entries = 1
        elif check_id.startswith("sys.accounts.") or check_id == "sys.unsafe_permissions":
            (root / "etc/passwd").unlink()
        elif check_id.startswith("sys.kernel.") and check_id not in ("sys.kernel.mac_enforcement", "sys.kernel.auditd"):
            rule = next(rule for rule in all_rules("deep") if rule.check_id == check_id)
            (root / "proc/sys" / rule.subject.replace(".", "/")).unlink()
        elif check_id.startswith("sys.mount."):
            (root / "proc/mounts").unlink()
        elif check_id == "sys.kernel.mac_enforcement":
            runner.disabled.update(("aa-status", "getenforce"))
        elif check_id == "sys.system.automatic_updates":
            runner.disabled.add("apt-config")
        elif check_id == "sys.package_updates":
            runner.disabled.add("apt")
        else:
            raise AssertionError(check_id)
    elif state == "fail":
        ssh = {
            "sys.ssh.permit_root_login": ("permitrootlogin", "yes"),
            "sys.ssh.password_authentication": ("passwordauthentication", "yes"),
            "sys.ssh.empty_passwords": ("permitemptypasswords", "yes"),
            "sys.ssh.x11_forwarding": ("x11forwarding", "yes"),
            "sys.ssh.max_auth_tries": ("maxauthtries", "8"),
            "sys.ssh.weak_algorithms": ("ciphers", "aes128-cbc"),
        }
        if check_id in ssh:
            key, value = ssh[check_id]
            runner.ssh[key] = value
        elif check_id == "sys.ssh.directory_permissions":
            (root / "etc/ssh").chmod(0o777)
        elif check_id == "sys.ssh.host_key_permissions":
            (root / "etc/ssh/ssh_host_rsa_key").chmod(0o644)
        elif check_id == "sys.files.cron_permissions":
            (root / "etc/crontab").chmod(0o666)
        elif check_id == "sys.accounts.uid_zero":
            with (root / "etc/passwd").open("a") as stream:
                stream.write("other:x:0:0::/:/bin/bash\n")
        elif check_id == "sys.accounts.empty_passwords":
            with (root / "etc/shadow").open("a") as stream:
                stream.write("other::1:0:99999:7:::\n")
        elif check_id == "sys.accounts.service_shells":
            with (root / "etc/passwd").open("a") as stream:
                stream.write("service:x:23:23::/:/bin/bash\n")
        elif check_id == "sys.accounts.sudo_nopasswd":
            (root / "etc/sudoers").chmod(0o600)
            (root / "etc/sudoers").write_text("user ALL=(ALL) NOPASSWD: ALL\n")
        elif check_id == "sys.network.exposed_listeners":
            runner.ss += 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=4,fd=3))\n'
        elif check_id == "sys.network.firewall":
            runner.ufw = "Status: inactive\n"
        elif check_id.startswith("sys.kernel.") and check_id not in ("sys.kernel.mac_enforcement", "sys.kernel.auditd"):
            rule = next(rule for rule in all_rules("deep") if rule.check_id == check_id)
            put(root, "/proc/sys/" + rule.subject.replace(".", "/"), "1" if rule.subject == "fs.suid_dumpable" else "0")
        elif check_id.startswith("sys.mount."):
            put(root, "/proc/mounts", "/dev/sda / ext4 rw 0 0\n")
        elif check_id == "sys.kernel.mac_enforcement":
            runner.disabled.add("aa-status")
            runner.mac = "Permissive\n"
        elif check_id == "sys.kernel.auditd":
            runner.audit = "enabled 0\n"
        elif check_id == "sys.system.automatic_updates":
            runner.updates = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "0";\n'
        elif check_id == "sys.files.unexpected_suid_sgid":
            put(root, "/usr/bin/unexpected", "fixture", 0o4755)
        elif check_id == "sys.files.world_writable_directories":
            bad = root / "home/open"
            bad.mkdir()
            bad.chmod(0o777)
        elif check_id == "sys.unsafe_permissions":
            (root / subject.lstrip("/")).chmod(0o666 if subject == "/etc/passwd" else 0o607)
        elif check_id == "sys.package_updates":
            runner.apt = "Listing...\npackage/stable 1.0 amd64 [upgradable]\n"
        else:
            raise AssertionError(check_id)
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=privileged,
                                        max_entries=max_entries, max_seconds=10)
    results = inspector.scan("localhost")
    if state == "fail" and check_id in GRANULAR_CHECK_IDS:
        # Granular checks report each offender under its own subject.
        item = next(result for result in results if result.check_id == check_id)
    else:
        item = next(result for result in results if result.check_id == check_id and result.subject == subject)
    assert item.status == state, (check_id, state, item.detail)
    assert item.evidence and item.remediation and item.verify and item.references
    assert item.confidence in ("high", "medium", "low")
    assert item.severity.value in ("informational", "low", "medium", "high", "critical")
    assert all(timeout > 0 for _, timeout in runner.calls)


@pytest.mark.parametrize("raw", ["no-numérico", "99"])
def test_readable_invalid_sysctl_is_failure_not_unknown(lab, raw):
    root, runner = lab
    put(root, "/proc/sys/kernel/randomize_va_space", raw)
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=False).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.kernel.kernel_randomize_va_space")
    assert item.status == "fail" and "sysctl" in item.evidence.lower()


def test_profiles_only_run_requested_checks(lab):
    root, runner = lab
    basic = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    ids = {item.check_id for item in basic}
    assert "sys.ssh.permit_root_login" in ids and "sys.accounts.uid_zero" in ids
    assert "sys.kernel.kernel_randomize_va_space" in ids
    assert "sys.network.firewall" not in ids and "sys.files.unexpected_suid_sgid" not in ids
    standard = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    ids = {item.check_id for item in standard}
    assert "sys.network.firewall" in ids and "sys.mount.tmp" in ids
    assert "sys.files.unexpected_suid_sgid" in ids
    deep = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True).scan("localhost")
    assert "sys.files.unexpected_suid_sgid" in {item.check_id for item in deep}


def test_shadow_metadata_requires_no_root_and_reports_inaccessible_path(lab):
    root, runner = lab
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=False)
    def result():
        return next(item for item in inspector.scan("localhost")
                    if item.check_id == "sys.unsafe_permissions" and item.subject == "/etc/shadow")
    assert result().status == "pass"
    (root / "etc/shadow").chmod(0o607)
    assert result().status == "fail"
    original = inspector._path
    def denied(path):
        if path == "/etc/shadow":
            raise PermissionError("metadatos inaccesibles")
        return original(path)
    inspector._path = denied
    assert result().status == "unknown" and "metadatos inaccesibles" in result().evidence


def test_no_privileges_skip_privileged_commands(lab):
    root, runner = lab
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=False).scan("localhost")
    privileged = {rule.check_id for rule in all_rules("deep") if rule.privileged}
    assert all(item.status == "unknown" and "root" in item.detail.lower() for item in results if item.check_id in privileged)
    assert not {args[0] for args, _ in runner.calls}.intersection({"sshd", "nft", "ufw", "iptables", "auditctl", "sysctl"})
    shadow = next(item for item in results if item.check_id == "sys.unsafe_permissions" and item.subject == "/etc/shadow")
    assert shadow.status == "pass" and "0640" in shadow.detail


def test_ssh_unknown_when_algorithm_origin_include_is_unreadable(lab, monkeypatch):
    root, runner = lab
    runner.ssh["macs"] = "hmac-sha1,hmac-sha2-256"
    put(root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    directory = root / "etc/ssh/sshd_config.d"
    directory.mkdir()
    original = os.scandir
    def denied(path):
        if Path(path) == directory:
            raise PermissionError("inclusión SSH no legible")
        return original(path)
    monkeypatch.setattr(os, "scandir", denied)
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.weak_algorithms")
    assert item.status == "unknown" and "inclusión SSH no legible" in item.evidence


def test_sshd_fallback_parses_includes_with_medium_confidence(lab):
    root, runner = lab
    runner.disabled.add("sshd")
    put(root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n")
    put(root, "/etc/ssh/sshd_config.d/10-test.conf", 'PermitRootLogin="no" # comentario\nPasswordAuthentication =no\n')
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.permit_root_login")
    assert item.status == "pass" and item.confidence == "medium"
    conditional = put(root, "/etc/ssh/sshd_config.d/20-match.conf", "Match User test\nPermitRootLogin yes\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.permit_root_login")
    assert item.status == "unknown"
    conditional.unlink()


def test_walk_limits_allowlist_and_symlinks(lab, tmp_path):
    root, runner = lab
    put(root, "/usr/bin/custom", "fixture", 0o4755)
    (root / "usr/bin/outside").symlink_to(tmp_path / "outside")
    allowlist = tmp_path / "allowed.txt"
    allowlist.write_text("/usr/bin/custom\n")
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True,
                                        suid_allowlist=allowlist)
    items = {item.check_id: item for item in inspector.scan("localhost")}
    assert items["sys.files.unexpected_suid_sgid"].status == "pass"
    limited = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True,
                                      max_entries=1).scan("localhost")
    assert all(item.status == "unknown" and "limit reached" in item.detail.lower() for item in limited
               if item.check_id in ("sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories"))
    missing = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True,
                                      suid_allowlist=tmp_path / "missing").scan("localhost")
    assert next(item for item in missing if item.check_id == "sys.files.unexpected_suid_sgid").status == "unknown"


def test_walk_excludes_network_mounts(lab):
    root, runner = lab
    put(root, "/home/network/unexpected", "fixture", 0o4755)
    put(root, "/proc/mounts", "/dev/sda / ext4 rw,nodev,nosuid,noexec 0 0\nserver:/x /home/network nfs rw 0 0\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.files.unexpected_suid_sgid").status == "pass"


def test_scan_metadata_is_persisted(lab, tmp_path):
    from teskat.core.engine import AuditEngine
    from teskat.core.storage import connect, save_run

    root, runner = lab
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True)
    engine = AuditEngine()
    engine.register(inspector)
    result = engine.run(f"test-root:{inspector.root}")
    dbpath = tmp_path / "checks.db"
    run_id = save_run(result, dbpath)
    db = connect(dbpath)
    try:
        import json
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        row = db.execute("SELECT metadata FROM check_results WHERE run_id=? AND check_id=?", (run_id, "sys.ssh.permit_root_login")).fetchone()
        metadata = json.loads(row[0])
        assert metadata["severity"] == "high" and metadata["confidence"] == "high"
        assert metadata["evidence"] and metadata["remediation"] and metadata["verify"] and metadata["references"]
        for row in db.execute("SELECT metadata FROM check_results WHERE run_id=?", (run_id,)):
            metadata = json.loads(row[0])
            assert metadata["severity"] and metadata["confidence"] and metadata["evidence"]
            assert metadata["remediation"] and metadata["verify"] and metadata["references"]
    finally:
        db.close()


def test_walk_does_not_cross_devices(lab, monkeypatch):
    root, runner = lab
    put(root, "/home/other-device/unexpected", "fixture", 0o4755)
    _mock_direntry_device(monkeypatch, lambda path: path == root / "home/other-device")
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.files.unexpected_suid_sgid").status == "pass"


def test_walk_timeout_marks_both_checks_unknown(lab):
    root, runner = lab
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=True,
                                      max_seconds=1e-12).scan("localhost")
    statuses = [item.status for item in results if item.check_id in
                ("sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories")]
    assert statuses == ["unknown", "unknown"]


def test_firewall_checks_nft_when_ufw_is_inactive(lab):
    root, runner = lab
    runner.ufw = "Status: inactive\n"
    base_which, base_run = runner.which, runner.run
    runner.which = lambda name: "nft" if name == "nft" else base_which(name)
    runner.run = lambda args, *, timeout: (subprocess.CompletedProcess(args, 0, "chain input { type filter hook input priority 0; policy drop; }", "")
                                          if args[0] == "nft" else base_run(args, timeout=timeout))
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.network.firewall").status == "pass"


def test_ss_without_process_details_is_reported(lab):
    root, runner = lab
    runner.ss += "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.network.exposed_listeners")
    assert item.status == "fail" and "process unavailable" in item.detail


def test_unknown_apparmor_does_not_claim_selinux_disabled_means_no_mac(lab):
    root, runner = lab
    runner.mac = "Disabled\n"
    # The fake aa-status output is intentionally unreadable.
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.kernel.mac_enforcement")
    assert item.status == "unknown" and "AppArmor" in item.detail


def test_sshd_fallback_does_not_follow_fixture_include_symlink(lab, tmp_path):
    root, runner = lab
    runner.disabled.add("sshd")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "10.conf").write_text("PermitRootLogin no\n")
    (root / "etc/ssh/sshd_config.d").symlink_to(outside, target_is_directory=True)
    put(root, "/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.permit_root_login")
    assert item.status == "unknown" and item.confidence == "medium"


def test_sshd_fallback_relative_algorithms_are_unknown(lab):
    root, runner = lab
    runner.disabled.add("sshd")
    put(root, "/etc/ssh/sshd_config", "Ciphers -aes128-cbc\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.weak_algorithms")
    assert item.status == "unknown" and item.confidence == "medium"


def test_profile_cli_uses_standard_by_default(lab):
    import json
    from typer.testing import CliRunner
    from teskat.cli.main import app

    root, _runner = lab
    cli = CliRunner()
    standard = cli.invoke(app, ["system", "--root", str(root), "--format", "json", "--quiet"])
    assert standard.exit_code == 0, standard.output
    ids = {item["check_id"] for item in json.loads(standard.stdout)["check_results"]}
    assert "sys.network.firewall" in ids and "sys.files.unexpected_suid_sgid" in ids
    basic = cli.invoke(app, ["system", "--root", str(root), "--profile", "basic", "--format", "json", "--quiet"])
    assert "sys.network.firewall" not in {item["check_id"] for item in json.loads(basic.stdout)["check_results"]}
    assert cli.invoke(app, ["system", "--profile", "unsupported"]).exit_code == 2


def test_auditd_requires_a_registered_daemon(lab):
    root, runner = lab
    runner.audit = "enabled 1\npid 0\n"
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.kernel.auditd").status == "fail"
    runner.audit = "enabled 1\n"
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.kernel.auditd").status == "unknown"


def test_firewall_inactive_frontend_without_backends_is_unknown(lab):
    root, runner = lab
    runner.ufw = "Status: inactive\n"
    runner.disabled.update(("nft", "iptables"))
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.network.firewall")
    assert item.status == "unknown" and "backends" in item.detail


def test_sysctl_permission_error_is_unknown_without_subprocess(lab, monkeypatch):
    root, runner = lab
    path = root / "proc/sys/kernel/randomize_va_space"
    original = Path.open

    def denied(item, *args, **kwargs):
        if item == path:
            raise PermissionError("acceso denegado al fixture")
        return original(item, *args, **kwargs)

    monkeypatch.setattr(Path, "open", denied)
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=False).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.kernel.kernel_randomize_va_space")
    assert item.status == "unknown" and "acceso denegado" in item.evidence
    assert not any(args[0] == "sysctl" for args, _ in runner.calls)


def test_partial_walk_retains_findings_after_permission_failure(lab, monkeypatch):
    from contextlib import contextmanager

    root, runner = lab
    directory = root / "var/tmp"
    blocked = directory / "a-blocked"
    blocked.mkdir(parents=True)
    bad = directory / "z-bad"
    bad.mkdir()
    bad.chmod(0o777)
    put(root, "/var/tmp/z-bad/unsafe", "fixture", 0o4755)
    original = os.scandir

    @contextmanager
    def deterministic(path):
        if Path(path) == blocked:
            raise PermissionError("directorio no legible")
        with original(path) as entries:
            yield iter(sorted(entries, key=lambda item: item.name))

    monkeypatch.setattr(os, "scandir", deterministic)
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=False).scan("localhost")
    for check_id in ("sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories"):
        item = next(result for result in results if result.check_id == check_id)
        assert item.status == "fail" and "directorio no legible" in item.finding.note


def test_missing_audit_and_updates_are_fail_with_explanation(lab):
    root, runner = lab
    runner.disabled.update(("auditctl", "unattended-upgrade"))
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    items = {item.check_id: item for item in results}
    for ident in ("sys.kernel.auditd", "sys.system.automatic_updates"):
        assert items[ident].status == "fail" and "not installed" in items[ident].evidence


def test_audit_permission_failure_stays_unknown(lab):
    root, runner = lab
    original = runner.run
    def denied(args, *, timeout):
        if args[0] == "auditctl":
            raise PermissionError("sin capacidad de auditoría")
        return original(args, timeout=timeout)
    runner.run = denied
    item = next(item for item in SystemSecurityInspector(root=root, runner=runner, privileged=True).scan("localhost")
                if item.check_id == "sys.kernel.auditd")
    assert item.status == "unknown" and "sin capacidad de auditoría" in item.evidence


def test_system_command_discovery_uses_execution_path(monkeypatch):
    from teskat.modules.system_inspector.scanner import LocalCommandRunner, SYSTEM_PATH
    seen = []
    monkeypatch.setattr(shutil, "which", lambda name, path: seen.append((name, path)) or "/usr/sbin/auditctl")
    assert LocalCommandRunner().which("auditctl") == "/usr/sbin/auditctl"
    assert seen == [("auditctl", SYSTEM_PATH)]


def test_fixture_runner_does_not_infer_missing_packages(lab):
    root, _runner = lab
    results = SystemSecurityInspector(root=root, profile="standard", privileged=True).scan("localhost")
    for ident in ("sys.kernel.auditd", "sys.system.automatic_updates"):
        item = next(item for item in results if item.check_id == ident)
        assert item.status == "unknown" and "disabled" in item.evidence


def test_service_account_exceptions_default_override_and_error(lab, tmp_path):
    root, runner = lab
    with (root / "etc/passwd").open("a") as stream:
        stream.write("postgres:x:110:110:database:/var/lib/postgresql:/bin/bash\n")
    def result(path=None):
        checks = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=False,
                                         service_allowlist=path).scan("localhost")
        return next(item for item in checks if item.check_id == "sys.accounts.service_shells")
    assert result().status == "pass" and "postgres" in result().evidence
    allowlist = tmp_path / "service-accounts.txt"
    allowlist.write_text("# sin excepciones\n")
    assert result(allowlist).status == "fail" and "postgres" in result(allowlist).evidence
    assert result(tmp_path / "missing").status == "unknown"


def test_mount_noexec_and_inherited_var_tmp_are_explicit(lab):
    root, runner = lab
    put(root, "/proc/mounts", "/dev/sda / ext4 rw,nodev,nosuid 0 0\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    items = {item.check_id: item for item in results}
    assert all(items[name].severity.value == "low" for name in ("sys.mount.tmp", "sys.mount.var_tmp", "sys.mount.dev_shm"))
    assert "only noexec is missing" in items["sys.mount.tmp"].evidence
    var_tmp = items["sys.mount.var_tmp"]
    assert var_tmp.status == "fail" and "is not a separate mount" in var_tmp.evidence
    assert "mount --bind" in var_tmp.remediation and "partition" in var_tmp.remediation


def test_standard_walk_excludes_user_roots_but_deep_includes_them(lab):
    root, runner = lab
    put(root, "/home/user/unexpected", "fixture", 0o4755)
    standard = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    deep = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=False).scan("localhost")
    def item(results):
        return next(check for check in results if check.check_id == "sys.files.unexpected_suid_sgid")
    assert item(standard).status == "pass"
    assert item(deep).status == "fail" and "/home/user/unexpected" in item(deep).evidence


@pytest.mark.parametrize("name", [".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", ".cargo", "target"])
def test_walk_prunes_build_and_cache_directories(lab, name):
    root, runner = lab
    put(root, f"/usr/{name}/unwanted", "fixture", 0o4755)
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    item = next(check for check in results if check.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "pass" and f"/usr/{name}/unwanted" not in item.evidence


def test_walk_custom_exclusion_and_limit_names_root(lab):
    root, runner = lab
    put(root, "/opt/kernel-build/unexpected", "fixture", 0o4755)
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                        exclude_paths=(Path("/opt/kernel-build"),))
    result = next(item for item in inspector.scan("localhost") if item.check_id == "sys.files.unexpected_suid_sgid")
    assert result.status == "pass"
    limited = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                      max_entries=1).scan("localhost")
    item = next(item for item in limited if item.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "unknown" and "limit reached" in item.evidence.lower() and "/usr" in item.evidence


def test_walk_options_validate_and_exclude(lab):
    import json
    from typer.testing import CliRunner
    from teskat.cli.main import app

    root, _runner = lab
    put(root, "/opt/kernel-build/unexpected", "fixture", 0o4755)
    args = ["system", "--root", str(root), "--profile", "standard", "--format", "json", "--quiet",
            "--exclude-path", "/opt/kernel-build", "--walk-max-entries", "1000", "--walk-timeout", "2"]
    output = CliRunner().invoke(app, args)
    assert output.exit_code == 0, output.output
    check = next(item for item in json.loads(output.stdout)["check_results"] if item["check_id"] == "sys.files.unexpected_suid_sgid")
    assert check["status"] == "pass"
    assert CliRunner().invoke(app, args + ["--exclude-path", "relative"]).exit_code == 2
    assert CliRunner().invoke(app, args + ["--walk-max-entries", "0"]).exit_code == 2


def test_deep_walk_scans_separately_mounted_starting_root(lab, monkeypatch):
    root, runner = lab
    put(root, "/home/user/unexpected", "fixture", 0o4755)
    home = root / "home"
    previous_stat = Path.stat

    def separate_device(path, *args, **kwargs):
        info = previous_stat(path, *args, **kwargs)
        if path == home or path.is_relative_to(home):
            fields = list(info)
            fields[2] = info.st_dev + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(Path, "stat", separate_device)
    _mock_direntry_device(monkeypatch, lambda path: path == home or path.is_relative_to(home))
    results = SystemSecurityInspector(root=root, runner=runner, profile="deep", privileged=False).scan("localhost")
    item = next(check for check in results if check.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "fail" and "/home/user/unexpected" in item.evidence


@pytest.mark.parametrize("value", ["no", "without-password", "prohibit-password", "forced-commands-only"])
def test_ssh_root_login_restricted_modes_pass(lab, value):
    root, runner = lab
    runner.ssh["permitrootlogin"] = value
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    assert next(item for item in results if item.check_id == "sys.ssh.permit_root_login").status == "pass"


def test_ssh_algorithm_severity_depends_on_origin(lab):
    root, runner = lab
    runner.ssh["macs"] = "hmac-sha1,hmac-sha2-256"
    def scan():
        items = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
        return next(item for item in items if item.check_id == "sys.ssh.weak_algorithms")
    default = scan()
    assert default.status == "fail" and default.severity.value == "low"
    assert "hmac-sha1" in default.evidence and "default setting" in default.evidence
    put(root, "/etc/ssh/sshd_config", "MACs hmac-sha1,hmac-sha2-256\n")
    explicit = scan()
    assert explicit.status == "fail" and explicit.severity.value == "high" and explicit.finding.severity.value == "high"
    runner.ssh["kexalgorithms"] = "diffie-hellman-group14-sha1"
    (root / "etc/ssh/sshd_config").unlink()
    broken = scan()
    assert broken.status == "fail" and broken.severity.value == "high" and "group14-sha1" in broken.evidence
    runner.ssh["kexalgorithms"] = "curve25519-sha256"
    unknown = scan()
    assert unknown.status == "unknown" and "provenance" in unknown.evidence


def test_ssh_max_auth_tries_low_severity(lab):
    root, runner = lab
    runner.ssh["maxauthtries"] = "6"
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=True).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.ssh.max_auth_tries")
    assert item.status == "fail" and item.severity.value == "low" and "4" in item.remediation


def test_apparmor_counts_enforcing_and_non_enforcing_profiles(lab):
    root, runner = lab
    original = runner.run
    payload = '{"profiles":{"enforced":"enforce","audit":"complain","open":"unconfined"}}'
    def apparmor(args, *, timeout):
        if args[0] == "aa-status":
            return subprocess.CompletedProcess(args, 0, payload, "")
        return original(args, timeout=timeout)
    runner.run = apparmor
    runner.disabled.add("getenforce")
    def status():
        items = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
        return next(item for item in items if item.check_id == "sys.kernel.mac_enforcement")
    enabled = status()
    assert enabled.status == "pass" and "enforce=1" in enabled.evidence
    assert "complain=1" in enabled.evidence and "unconfined=1" in enabled.evidence
    payload = '{"profiles":{"audit":"complain","open":"unconfined"}}'
    disabled = status()
    assert disabled.status == "fail" and "enforce=0" in disabled.evidence
    payload = "invalid json"
    assert status().status == "unknown"


@pytest.mark.parametrize("key,word", [
    ("kernel.kptr_restrict", "diagnostics"),
    ("kernel.yama.ptrace_scope", "debuggers"),
    ("net.ipv4.conf.all.rp_filter", "asymmetric"),
    ("fs.suid_dumpable", "systemd-coredump"),
])
def test_kernel_low_severity_includes_tradeoff(lab, key, word):
    root, runner = lab
    value = "1" if key == "fs.suid_dumpable" else "0"
    put(root, "/proc/sys/" + key.replace(".", "/"), value)
    results = SystemSecurityInspector(root=root, runner=runner, profile="basic", privileged=False).scan("localhost")
    item = next(item for item in results if item.subject == key)
    assert item.status == "fail" and item.severity.value == "low" and word in item.remediation


@pytest.mark.parametrize("missing", ["auditd", "auditctl"])
@pytest.mark.parametrize("privileged", [False, True])
def test_missing_audit_component_is_low_failure(lab, missing, privileged):
    root, runner = lab
    runner.disabled.add(missing)
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=privileged).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.kernel.auditd")
    assert item.status == "fail" and item.severity.value == "low" and missing in item.evidence


def test_automatic_updates_missing_invalid_and_present_settings(lab):
    root, runner = lab
    def check():
        results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
        return next(item for item in results if item.check_id == "sys.system.automatic_updates")
    assert check().status == "pass"
    runner.updates = 'APT::Periodic::Update-Package-Lists "1";\n'
    result = check()
    assert result.status == "fail" and "unattended-upgrade" in result.evidence
    runner.updates = 'APT::Periodic::Update-Package-Lists "invalido";\n'
    assert check().status == "unknown"


def test_listener_severity_and_readable_evidence(lab):
    root, runner = lab
    runner.ss += ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=8,fd=1))\n'
                  'LISTEN 0 128 [::]:5432 [::]:* users:(("postgres",pid=9,fd=2))\n')
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    items = _by_subject(results, "sys.network.exposed_listeners")
    assert set(items) == {"tcp:0.0.0.0:8080", "tcp:[::]:5432"}
    assert items["tcp:0.0.0.0:8080"].severity.value == "low" and items["tcp:0.0.0.0:8080"].evidence == "0.0.0.0:8080 nginx"
    assert items["tcp:[::]:5432"].severity.value == "medium" and items["tcp:[::]:5432"].evidence == "[::]:5432 postgres"
    assert all(item.status == "fail" and "LISTEN" not in item.evidence and "pid=" not in item.evidence
               for item in items.values())
    runner.ss = 'State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=8,fd=1))\n'
    items = _by_subject(SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost"),
                        "sys.network.exposed_listeners")
    assert list(items) == ["tcp:0.0.0.0:8080"] and items["tcp:0.0.0.0:8080"].severity.value == "low"


@pytest.mark.parametrize("port", [22, 23, 3389, 5432, 3306, 6379, 27017, 5901])
def test_sensitive_listener_ports_are_medium_without_process(lab, port):
    root, runner = lab
    runner.ss += f"LISTEN 0 128 0.0.0.0:{port} 0.0.0.0:*\n"
    item = next(item for item in SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
                if item.check_id == "sys.network.exposed_listeners")
    assert item.status == "fail" and item.severity.value == "medium"
    assert f"0.0.0.0:{port} process unavailable" in item.evidence and item.confidence == "medium"
    assert [args for args, _ in runner.calls if args[0] == "ss"] == [["ss", "-tln"], ["ss", "-tlnp"]]


def test_listener_allowlist_ports_processes_and_invalid_file(lab, tmp_path):
    root, runner = lab
    runner.ss += ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=1))\n'
                  'LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=9,fd=2))\n')
    allowlist = tmp_path / "listeners.txt"
    allowlist.write_text("port:22\nprocess:nginx\n")
    def item():
        results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                          listener_allowlist=allowlist).scan("localhost")
        return next(check for check in results if check.check_id == "sys.network.exposed_listeners")
    assert item().status == "pass"
    allowlist.write_text("port:22\n")
    result = item()
    assert result.status == "fail" and result.severity.value == "low" and "nginx" in result.evidence
    allowlist.write_text("port:99999\n")
    assert item().status == "unknown" and "line 1" in item().evidence
    allowlist.unlink()
    assert item().status == "unknown" and "listener allowlist" in item().evidence


def test_process_allowlist_never_hides_unidentified_listener(lab, tmp_path):
    root, runner = lab
    runner.ss += "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n"
    path = tmp_path / "listeners.txt"
    path.write_text("process:nginx\n")
    item = next(item for item in SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                                          listener_allowlist=path).scan("localhost")
                if item.check_id == "sys.network.exposed_listeners")
    assert item.status == "fail" and "process unavailable" in item.evidence


def test_process_allowlist_does_not_hide_partially_unknown_processes(lab, tmp_path):
    root, runner = lab
    header = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
    original = runner.run
    def partial(args, *, timeout):
        if args == ["ss", "-tln"]:
            return subprocess.CompletedProcess(args, 0, header + "LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n", "")
        if args == ["ss", "-tlnp"]:
            text = header + ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("nginx",pid=9,fd=2))\n'
                             'LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n')
            return subprocess.CompletedProcess(args, 0, text, "")
        return original(args, timeout=timeout)
    runner.run = partial
    path = tmp_path / "listeners.txt"
    path.write_text("process:nginx\n")
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                      listener_allowlist=path).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.network.exposed_listeners")
    assert item.status == "fail" and "other processes unavailable" in item.evidence


def test_system_messages_are_in_english(lab):
    root, runner = lab
    runner.ssh["permitrootlogin"] = "yes"
    runner.disabled.add("ss")
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    items = {item.check_id: item for item in results}
    failed = items["sys.ssh.permit_root_login"]
    assert failed.status == "fail" and failed.finding.title == "SSH permits direct root login"
    assert "Set PermitRootLogin no" in failed.remediation
    unknown = items["sys.network.exposed_listeners"]
    assert unknown.status == "unknown" and "Tool unavailable" in unknown.evidence
    assert items["sys.accounts.uid_zero"].status == "pass" and "UID 0:" in items["sys.accounts.uid_zero"].evidence


def test_aliased_and_nested_roots_are_scanned_once(lab, monkeypatch):
    from contextlib import contextmanager

    root, runner = lab
    (root / "bin").symlink_to("usr/bin", target_is_directory=True)
    (root / "sbin").symlink_to("/usr/bin", target_is_directory=True)
    (root / "lib").symlink_to("/usr/bin", target_is_directory=True)
    calls = []
    original = os.scandir
    @contextmanager
    def counted(path):
        calls.append(str(path))
        with original(path) as entries:
            yield entries
    monkeypatch.setattr(os, "scandir", counted)
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    item = next(item for item in results if item.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "pass"
    assert calls.count(str(root / "usr/bin")) == 1


def test_small_root_completes_when_another_reaches_its_budget(lab):
    root, runner = lab
    for number in range(8):
        put(root, f"/usr/many/file{number}", "fixture")
    directory = root / "opt/tiny"
    directory.mkdir(parents=True)
    directory.chmod(0o777)
    put(root, "/opt/tiny/unsafe", "fixture", 0o4755)
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False,
                                      max_entries=4, max_seconds=10).scan("localhost")
    for check_id in ("sys.files.unexpected_suid_sgid", "sys.files.world_writable_directories"):
        item = next(check for check in results if check.check_id == check_id)
        assert item.status == "fail" and "/opt/tiny" in item.evidence
        assert "Entry limit reached for root /usr" in item.finding.note
        assert "Entry limit reached for root /opt" not in item.finding.note


def test_suid_package_provenance_and_baseline(lab):
    root, runner = lab
    baseline = put(root, "/usr/bin/pkexec", "fixture", 0o4755)
    owned = put(root, "/usr/bin/custom-owned", "fixture", 0o4755)
    unowned = put(root, "/usr/bin/custom-unowned", "fixture", 0o4755)
    metadata = put(root, "/var/lib/dpkg/info/custom-package.list", "/usr/bin/custom-owned\n")
    def scan():
        checks = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
        return _by_subject(checks, "sys.files.unexpected_suid_sgid")
    items = scan()
    assert set(items) == {"/usr/bin/custom-owned", "/usr/bin/custom-unowned"}
    high = items["/usr/bin/custom-unowned"]
    assert high.status == "fail" and high.severity.value == "high" and high.confidence == "high"
    assert high.evidence == "/usr/bin/custom-unowned (no owning package)"
    owned_item = items["/usr/bin/custom-owned"]
    assert owned_item.severity.value == "low" and owned_item.confidence == "high"
    assert owned_item.evidence == "/usr/bin/custom-owned (package: custom-package)"
    unowned.unlink()
    low = scan()["/usr/bin/custom-owned"]
    assert low.status == "fail" and low.severity.value == "low" and "custom-package" in low.evidence
    metadata.unlink()
    unknown_origin = scan()["/usr/bin/custom-owned"]
    assert unknown_origin.status == "fail" and unknown_origin.severity.value == "medium" and unknown_origin.confidence == "low"
    assert "package origin unknown" in unknown_origin.evidence
    owned.unlink()
    assert baseline.exists() and [item.status for item in scan().values()] == ["pass"]


def test_suid_package_metadata_recognizes_merged_usr_alias(lab):
    root, runner = lab
    (root / "bin").symlink_to("usr/bin", target_is_directory=True)
    put(root, "/usr/bin/aliased", "fixture", 0o4755)
    put(root, "/var/lib/dpkg/info/alias-package.list", "/bin/aliased\n")
    checks = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    item = next(result for result in checks if result.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "fail" and item.severity.value == "low" and "alias-package" in item.evidence


def test_incomplete_package_index_never_claims_unowned(lab, monkeypatch):
    root, runner = lab
    put(root, "/usr/bin/custom", "fixture", 0o4755)
    blocked = put(root, "/var/lib/dpkg/info/blocked.list", "/usr/bin/custom\n")
    original = open
    def denied(file, *args, **kwargs):
        if Path(file) == blocked:
            raise PermissionError("fixture package list denied")
        return original(file, *args, **kwargs)
    monkeypatch.setattr("builtins.open", denied)
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False).scan("localhost")
    item = next(check for check in results if check.check_id == "sys.files.unexpected_suid_sgid")
    assert item.status == "fail" and item.severity.value == "medium" and item.confidence == "low"
    assert "fixture package list denied" in item.finding.note and "no owning package" not in item.evidence


@pytest.mark.parametrize("kind", ["ssh", "cron", "suid", "world"])
def test_one_result_per_offender_and_pass_summary(lab, monkeypatch, kind):
    root, runner = lab
    bad = []
    safe = None
    if kind == "ssh":
        directory = root / "etc/ssh"
        ident = "sys.ssh.host_key_permissions"
        for number in range(25):
            bad.append(put(root, f"/etc/ssh/ssh_host_bad{number:02d}_key", "fixture", 0o644))
        safe = put(root, "/etc/ssh/ssh_host_good_key", "fixture", 0o600)
        safe_mode = 0o600
    elif kind == "cron":
        directory = root / "etc/cron.d"
        directory.mkdir()
        directory.chmod(0o755)
        ident = "sys.files.cron_permissions"
        for number in range(25):
            bad.append(put(root, f"/etc/cron.d/bad{number:02d}", "fixture", 0o666))
        safe = put(root, "/etc/cron.d/good", "fixture", 0o644)
        safe_mode = 0o644
    elif kind == "suid":
        directory = root / "usr/bin"
        ident = "sys.files.unexpected_suid_sgid"
        for number in range(25):
            bad.append(put(root, f"/usr/bin/bad{number:02d}", "fixture", 0o4755))
        safe = root / "usr/bin/normal"
        safe_mode = 0o755
    else:
        directory = root / "usr"
        ident = "sys.files.world_writable_directories"
        for number in range(25):
            item = directory / f"bad{number:02d}"
            item.mkdir()
            item.chmod(0o777)
            bad.append(item)
        safe = root / "usr/bin"
        safe_mode = 0o755
    original_stat = Path.stat
    def owner(path, *args, **kwargs):
        info = original_stat(path, *args, **kwargs)
        if kind in ("ssh", "cron") and (path == directory or path.parent == directory):
            fields = list(info)
            fields[4] = 0
            return os.stat_result(fields)
        return info
    monkeypatch.setattr(Path, "stat", owner)
    def scan():
        results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
        return [item for item in results if item.check_id == ident]
    failures = scan()
    logical = sorted("/" + str(path.relative_to(root)) for path in bad)
    assert sorted(item.subject for item in failures) == logical
    assert all(item.status == "fail" and len(item.evidence.splitlines()) == 1 for item in failures)
    assert all(item.evidence.startswith(item.subject) for item in failures)
    assert not any(safe.name in item.evidence for item in failures)
    for path in bad:
        path.chmod(safe_mode)
    results = scan()
    assert len(results) == 1
    passed = results[0]
    rule = next(rule for rule in all_rules("deep") if rule.check_id == ident)
    assert passed.status == "pass" and passed.subject == rule.subject and "Inspected " in passed.evidence
    assert "none" in passed.evidence or "no unsafe" in passed.evidence
    assert safe.name not in passed.evidence


def test_incomplete_failure_note_survives_output_and_storage(lab, monkeypatch, tmp_path):
    import json
    from contextlib import contextmanager
    from teskat.core.engine import AuditEngine
    from teskat.core.output import render
    from teskat.core.storage import connect, save_run

    root, runner = lab
    blocked = root / "opt/a-blocked"
    blocked.mkdir(parents=True)
    put(root, "/opt/z-bad/unsafe", "fixture", 0o4755)
    original = os.scandir
    @contextmanager
    def scan(path):
        if Path(path) == blocked:
            raise PermissionError("fixture blocked")
        with original(path) as entries:
            yield iter(sorted(entries, key=lambda item: item.name))
    monkeypatch.setattr(os, "scandir", scan)
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=False)
    engine = AuditEngine()
    engine.register(inspector)
    audit = engine.run(f"test-root:{inspector.root}")
    item = next(item for item in audit.findings if item.check_id == "sys.files.unexpected_suid_sgid")
    assert "fixture blocked" in item.note and "fixture blocked" not in item.evidence
    for fmt in ("text", "json", "jsonl", "md", "sarif"):
        assert "fixture blocked" in render(audit, fmt)
    path = tmp_path / "history.db"
    run_id = save_run(audit, path)
    db = connect(path)
    try:
        data = db.execute("SELECT data FROM findings WHERE run_id=? AND check_id=?", (run_id, item.check_id)).fetchone()[0]
        assert "fixture blocked" in json.loads(data)["note"]
    finally:
        db.close()


def _listener_result(root, runner):
    from types import SimpleNamespace
    from teskat.core.models import Severity
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    items = [item for item in results if item.check_id == "sys.network.exposed_listeners"]
    if len(items) == 1 and items[0].status != "fail":
        item = items[0]
        return SimpleNamespace(status=item.status, severity=item.severity, evidence=item.evidence, detail=item.detail, note="")
    order = [s.value for s in Severity]
    worst = max(items, key=lambda it: order.index(it.severity.value))
    ev_lines = []
    notes = [it.finding.note for it in items if it.finding and it.finding.note]
    for it in items:
        ev_lines.append(it.evidence)
    ev_lines.extend(dict.fromkeys(notes))
    return SimpleNamespace(status=worst.status, severity=worst.severity,
                           evidence="\n".join(ev_lines),
                           detail="\n".join(it.detail for it in items),
                           note="; ".join(dict.fromkeys(notes)))


def test_firewall_deny_lowers_unallowed_listener_severity(lab):
    root, runner = lab
    runner.ss += 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=1))\n'
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "low"
    assert "0.0.0.0:22 sshd — listening but not reachable from the network by default" in result.evidence
    assert sum(args == ["ufw", "status", "verbose"] for args, _ in runner.calls) == 1


def test_firewall_explicit_allow_preserves_sensitive_severity(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=yes\n")
    runner.ss += ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=1))\n'
                  'LISTEN 0 128 [::]:5432 [::]:* users:(("postgres",pid=9,fd=2))\n')
    runner.ufw += "\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    Anywhere\n"
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "medium"
    lines = result.evidence.splitlines()
    assert any("[::]:5432 postgres — listening but not reachable" in line for line in lines)
    assert any("0.0.0.0:22 sshd" in line and "not reachable" not in line for line in lines)


def test_firewall_does_not_assume_ipv6_coverage(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=no\n")
    runner.ss += "LISTEN 0 128 [::]:22 [::]:*\n"
    result = _listener_result(root, runner)
    assert result.severity.value == "medium"
    assert "IPv6 firewall coverage could not be verified" in result.evidence
    assert "not reachable" not in result.evidence


def test_firewall_inactive_does_not_lower_listener_severity(lab):
    root, runner = lab
    runner.ufw = "Status: inactive\n"
    runner.ss += "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    result = _listener_result(root, runner)
    assert result.severity.value == "medium" and "UFW inbound policy: inactive" in result.evidence
    assert "not reachable" not in result.evidence


def test_unreadable_firewall_does_not_lower_listener_severity(lab):
    root, runner = lab
    runner.ss += "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    original = runner.run
    def inaccessible(args, *, timeout):
        if args[0] == "ufw":
            raise PermissionError("fixture firewall denied")
        return original(args, timeout=timeout)
    runner.run = inaccessible
    result = _listener_result(root, runner)
    assert result.severity.value == "medium" and "fixture firewall denied" in result.evidence
    assert "not reachable" not in result.evidence


def test_unmappable_ufw_allow_rule_does_not_assume_block(lab):
    root, runner = lab
    runner.ss += "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
    runner.ufw += "\nOpenSSH                    ALLOW IN    Anywhere\n"
    result = _listener_result(root, runner)
    assert result.severity.value == "medium" and "Cannot map UFW allow rule" in result.evidence
    assert "not reachable" not in result.evidence


def test_ufw_parser_supports_multiport_ranges_protocols_and_v6(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=yes\n")
    runner.ss += (
        'LISTEN 0 128 0.0.0.0:139 0.0.0.0:* users:(("smbd",pid=10,fd=1))\n'
        'LISTEN 0 128 0.0.0.0:1720 0.0.0.0:* users:(("kdeconnectd",pid=11,fd=2))\n'
        'LISTEN 0 128 0.0.0.0:53 0.0.0.0:* users:(("dnsmasq",pid=12,fd=3))\n'
        'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=13,fd=4))\n'
        'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=14,fd=5))\n'
    )
    runner.ufw += (
        "\nTo                         Action      From\n"
        "--                         ------      ----\n"
        "137,139,445/tcp            ALLOW IN    Anywhere\n"
        "1714:1764/tcp              ALLOW IN    Anywhere\n"
        "53/udp                     ALLOW IN    Anywhere\n"
        "22/tcp (v6)                ALLOW IN    Anywhere (v6)\n"
    )
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "medium"
    lines = result.evidence.splitlines()
    assert any("0.0.0.0:139 smbd" in line and "not reachable" not in line for line in lines)
    assert any("0.0.0.0:1720 kdeconnectd" in line and "not reachable" not in line for line in lines)
    assert any("0.0.0.0:53 dnsmasq — listening but not reachable" in line for line in lines)
    assert any("[::]:22 sshd" in line and "not reachable" not in line for line in lines)
    assert any("0.0.0.0:5432 postgres — listening but not reachable" in line for line in lines)


def test_ufw_restricted_source_does_not_open_to_anywhere(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=yes\n")
    runner.ss += (
        'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=9,fd=2))\n'
        'LISTEN 0 128 0.0.0.0:139 0.0.0.0:* users:(("smbd",pid=10,fd=3))\n'
    )
    runner.ufw += (
        "\nTo                         Action      From\n"
        "--                         ------      ----\n"
        "5432/tcp                   ALLOW IN    10.0.0.5\n"
        "137,139,445/tcp            ALLOW IN    192.168.1.0/24\n"
    )
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "low"
    lines = result.evidence.splitlines()
    assert any("0.0.0.0:5432 postgres — restricted to 10.0.0.5" in line for line in lines)
    assert any("0.0.0.0:139 smbd — restricted to 192.168.1.0/24" in line for line in lines)


def test_ufw_application_profiles_resolve_from_applications_d(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=yes\n")
    put(root, "/etc/ufw/applications.d/openssh-server", "[OpenSSH]\ntitle=SSH\nports=22/tcp\n")
    put(root, "/etc/ufw/applications.d/samba", "[Samba]\ntitle=Samba\nports=137,138/udp|139,445/tcp\n")
    runner.ss += (
        'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=1))\n'
        'LISTEN 0 128 0.0.0.0:445 0.0.0.0:* users:(("smbd",pid=9,fd=2))\n'
        'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=10,fd=3))\n'
    )
    runner.ufw += (
        "\nTo                         Action      From\n"
        "--                         ------      ----\n"
        "OpenSSH                    ALLOW IN    Anywhere\n"
        "Samba                      ALLOW IN    192.168.1.0/24\n"
    )
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "medium"
    lines = result.evidence.splitlines()
    assert any("0.0.0.0:22 sshd" in line and "not reachable" not in line and "restricted" not in line for line in lines)
    assert any("0.0.0.0:445 smbd — restricted to 192.168.1.0/24" in line for line in lines)
    assert any("0.0.0.0:5432 postgres — listening but not reachable" in line for line in lines)
    assert "Cannot map UFW allow rule" not in result.evidence


def test_ufw_unreadable_profile_keeps_rest_of_rules_valid(lab):
    root, runner = lab
    put(root, "/etc/default/ufw", "IPV6=yes\n")
    runner.ss += (
        'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=8,fd=1))\n'
        'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=9,fd=2))\n'
    )
    runner.ufw += (
        "\nTo                         Action      From\n"
        "--                         ------      ----\n"
        "UnknownApp                 ALLOW IN    Anywhere\n"
        "5432/tcp                   ALLOW IN    10.0.0.5\n"
    )
    result = _listener_result(root, runner)
    assert result.status == "fail" and result.severity.value == "medium"
    lines = result.evidence.splitlines()
    assert any("Cannot map UFW allow rule to a TCP port: UnknownApp" in line for line in lines)
    assert any("0.0.0.0:5432 postgres — restricted to 10.0.0.5" in line for line in lines)
    assert any("0.0.0.0:22 sshd" in line and "not reachable" not in line for line in lines)


def _firewall_result(root, runner):
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True).scan("localhost")
    return next(item for item in results if item.check_id == "sys.network.firewall")


@pytest.mark.parametrize("rule", [
    "137,139,445/tcp            ALLOW IN    Anywhere",
    "1714:1764/tcp              ALLOW IN    Anywhere",
    "5432/tcp                   ALLOW IN    192.168.1.0/24",
])
def test_firewall_ufw_active_deny_passes_with_complex_rules(lab, rule):
    root, runner = lab
    runner.ufw += f"\nTo                         Action      From\n--                         ------      ----\n{rule}\n"
    result = _firewall_result(root, runner)
    assert result.status == "pass" and result.severity.value == "medium"


@pytest.mark.parametrize(("listener", "expected_severity"), [
    ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=10,fd=1))\n', "medium"),
    ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=11,fd=2))\n', "high"),
    ('LISTEN 0 128 [::]:5432 [::]:* users:(("postgres",pid=12,fd=3))\n', "high"),
    ('LISTEN 0 128 0.0.0.0:5901 0.0.0.0:* users:(("xtigervnc",pid=13,fd=4))\n', "high"),
])
def test_firewall_inactive_severity_depends_on_sensitive_listeners(lab, listener, expected_severity):
    root, runner = lab
    runner.ufw = "Status: inactive\n"
    runner.ss += listener
    original = runner.run

    def inactive_backends(args, *, timeout):
        if args[0] == "nft":
            return subprocess.CompletedProcess(args, 0, "", "")
        if args[0] == "iptables":
            return subprocess.CompletedProcess(args, 0, "-P INPUT ACCEPT\n", "")
        return original(args, timeout=timeout)

    runner.run = inactive_backends
    result = _firewall_result(root, runner)
    assert result.status == "fail" and result.severity.value == expected_severity


@pytest.mark.parametrize(("listener", "expected_severity"), [
    ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("python3",pid=10,fd=1))\n', "medium"),
    ('LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=14,fd=5))\n', "high"),
])
def test_firewall_ufw_allow_severity_depends_on_sensitive_listeners(lab, listener, expected_severity):
    root, runner = lab
    runner.ufw = "Status: active\nDefault: allow (incoming), allow (outgoing)\n"
    runner.ss += listener
    result = _firewall_result(root, runner)
    assert result.status == "fail" and result.severity.value == expected_severity


def test_iptables_drop_recognizes_explicit_allow(lab):
    root, runner = lab
    runner.disabled.update(("ufw", "nft"))
    runner.ss += ('LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n'
                  'LISTEN 0 128 0.0.0.0:5432 0.0.0.0:*\n')
    original = runner.run
    def iptables(args, *, timeout):
        if args[0] == "iptables":
            return subprocess.CompletedProcess(args, 0, "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n", "")
        return original(args, timeout=timeout)
    runner.run = iptables
    result = _listener_result(root, runner)
    assert result.severity.value == "medium"
    assert any("5432" in line and "not reachable" in line for line in result.evidence.splitlines())
    assert any(":22 " in line and "not reachable" not in line for line in result.evidence.splitlines())


@pytest.mark.parametrize(("privileged", "profiles", "expected"), [
    (False, '{"profiles": {"profile": "enforce"}}', "unknown"),
    (True, '{"profiles": {"profile": "enforce"}}', "pass"),
    (True, '{"profiles": {"profile": "complain"}}', "fail"),
])
def test_apparmor_enabled_profile_access(lab, privileged, profiles, expected):
    root, runner = lab
    put(root, "/sys/module/apparmor/parameters/enabled", "Y\n")
    runner.disabled.add("getenforce")
    original = runner.run
    def apparmor(args, *, timeout):
        if args[0] == "aa-status":
            runner.calls.append((args, timeout))
            return subprocess.CompletedProcess(args, 0, profiles, "")
        return original(args, timeout=timeout)
    runner.run = apparmor
    results = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=privileged).scan("localhost")
    result = next(item for item in results if item.check_id == "sys.kernel.mac_enforcement")
    assert result.status == expected
    if not privileged:
        assert result.evidence == "AppArmor enabled; profile modes require root"
        assert not any(args[0] == "aa-status" for args, _ in runner.calls)


def _audit(root, runner, **kwargs):
    from teskat.core.engine import AuditEngine
    inspector = SystemSecurityInspector(root=root, runner=runner, profile="standard", privileged=True, **kwargs)
    engine = AuditEngine()
    engine.register(inspector)
    return engine.run(f"test-root:{inspector.root}")


def test_granular_results_cap_and_summarize_the_rest():
    from teskat.modules.system_inspector.hardening import MAX_GRANULAR_RESULTS, granular_results
    rule = next(rule for rule in all_rules("deep") if rule.check_id == "sys.files.world_writable_directories")
    offenders = [(f"/srv/dir{number:03d}", f"/srv/dir{number:03d}", {}) for number in range(MAX_GRANULAR_RESULTS + 50)]
    offenders[-1] = (offenders[-1][0], offenders[-1][1], {"severity": "critical"})
    results = granular_results(rule, "localhost", offenders, "world-writable directories")
    assert len(results) == MAX_GRANULAR_RESULTS + 1
    assert [item.subject for item in results[:-1]] == [subject for subject, _e, _x in offenders[:MAX_GRANULAR_RESULTS]]
    summary = results[-1]
    assert summary.subject == "world-writable:overflow" and summary.status == "fail"
    assert summary.severity.value == "critical"
    lines = summary.evidence.splitlines()
    assert lines[0] == "and 50 more world-writable directories beyond the 200-result limit:"
    assert lines[1] == "/srv/dir200" and lines[-1] == "and 30 more"


def test_service_shells_and_cron_report_one_result_per_subject(lab):
    root, runner = lab
    put(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n"
                             "svc-a:x:120:120::/:/bin/bash\nsvc-b:x:121:121::/:/bin/sh\n"
                             "postgres:x:122:122::/:/bin/bash\ndaemon:x:1:1::/:/usr/sbin/nologin\n")
    (root / "etc/crontab").chmod(0o666)
    results = _audit(root, runner).check_results
    shells = _by_subject(results, "sys.accounts.service_shells")
    assert set(shells) == {"svc-a", "svc-b"}
    assert shells["svc-a"].evidence == "svc-a (uid=120) has interactive shell /bin/bash"
    cron = _by_subject(results, "sys.files.cron_permissions")
    assert list(cron) == ["/etc/crontab"] and cron["/etc/crontab"].status == "fail"


def test_allowlists_match_subjects_with_globs(lab, tmp_path):
    root, runner = lab
    put(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsvc-a:x:120:120::/:/bin/bash\n"
                             "svc-b:x:121:121::/:/bin/bash\nweb1:x:130:130::/:/bin/bash\n")
    put(root, "/opt/vendor/bin/helper", "fixture", 0o4755)
    put(root, "/opt/tools/runner", "fixture", 0o4755)
    put(root, "/usr/bin/unexpected", "fixture", 0o4755)
    runner.ss += ('LISTEN 0 128 [::]:8080 [::]:* users:(("app",pid=8,fd=1))\n'
                  'LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:(("app",pid=9,fd=1))\n')
    suid_file = tmp_path / "suid.txt"
    suid_file.write_text("/opt/vendor/bin/*\n", encoding="utf-8")
    service_file = tmp_path / "services.txt"
    service_file.write_text("svc-*\n", encoding="utf-8")
    listener_file = tmp_path / "listeners.txt"
    listener_file.write_text("subject:tcp:[[]::]:*\n", encoding="utf-8")
    results = _audit(root, runner, suid_allowlist=suid_file, service_allowlist=service_file,
                     listener_allowlist=listener_file, suid_baseline=("/opt/tools/*",),
                     service_exceptions=("web?",)).check_results
    assert list(_by_subject(results, "sys.files.unexpected_suid_sgid")) == ["/usr/bin/unexpected"]
    assert [item.status for item in _by_subject(results, "sys.accounts.service_shells").values()] == ["pass"]
    assert list(_by_subject(results, "sys.network.exposed_listeners")) == ["tcp:0.0.0.0:9000"]


def test_suppressions_match_granular_subjects_with_globs(lab):
    from datetime import date, timedelta
    from teskat.core.suppressions import Suppression, partition_findings
    root, runner = lab
    runner.ss += ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("app",pid=8,fd=1))\n'
                  'LISTEN 0 128 0.0.0.0:9000 0.0.0.0:* users:(("app",pid=9,fd=1))\n')
    result = _audit(root, runner)
    entry = Suppression(check_id="sys.network.exposed_listeners", subject="tcp:0.0.0.0:80*", reason="dev server",
                        expires=date.today() + timedelta(days=30), created=date.today())
    active, suppressed = partition_findings([f for f in result.findings if f.check_id == entry.check_id], [entry])
    assert [item.subject for item, _ in suppressed] == ["tcp:0.0.0.0:8080"]
    assert [item.subject for item in active] == ["tcp:0.0.0.0:9000"]


def test_granular_fingerprints_let_diff_detect_new_and_resolved_subjects(lab, tmp_path):
    from teskat.core.comparison import compare
    from teskat.core.models import fingerprint
    from teskat.core.storage import save_run
    root, runner = lab
    db = tmp_path / "history.db"
    base_ss = runner.ss
    runner.ss = base_ss + ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("app",pid=8,fd=1))\n'
                           'LISTEN 0 128 0.0.0.0:9090 0.0.0.0:* users:(("app",pid=9,fd=1))\n')
    first = _audit(root, runner)
    listeners = [f for f in first.findings if f.check_id == "sys.network.exposed_listeners"]
    assert len({fingerprint(f) for f in listeners}) == 2
    save_run(first, db)
    runner.ss = base_ss + ('LISTEN 0 128 0.0.0.0:8080 0.0.0.0:* users:(("app",pid=8,fd=1))\n'
                           'LISTEN 0 128 0.0.0.0:7070 0.0.0.0:* users:(("app",pid=7,fd=1))\n')
    save_run(_audit(root, runner), db)
    changes = {(c["before_check"] or c["after_check"])["subject"]: c["status"] for c in compare(db)["changes"]
               if (c["before_check"] or c["after_check"])["check_id"] == "sys.network.exposed_listeners"}
    assert changes == {"tcp:0.0.0.0:8080": "persistent", "tcp:0.0.0.0:9090": "resolved", "tcp:0.0.0.0:7070": "new"}

    runner.disabled.add("ss")
    save_run(_audit(root, runner), db)
    unknown = {(c["before_check"] or c["after_check"])["subject"]: c["status"] for c in compare(db)["changes"]
               if (c["before_check"] or c["after_check"])["check_id"] == "sys.network.exposed_listeners"}
    assert unknown == {"tcp:0.0.0.0:8080": "unknown", "tcp:0.0.0.0:7070": "unknown"}


def test_diff_does_not_resolve_subjects_hidden_in_overflow_summary(tmp_path):
    from teskat.core.checks import check
    from teskat.core.comparison import compare
    from teskat.core.models import AuditResult
    from teskat.core.storage import save_run
    db = tmp_path / "history.db"
    ident = "sys.files.world_writable_directories"

    def run(subjects):
        checks = [check("system_inspector", "localhost", ident, subject, "fail", title="t", description="d",
                        severity="high") for subject in subjects]
        return AuditResult(target="localhost", check_results=checks, findings=[c.finding for c in checks])

    save_run(run(["/srv/a", "/srv/b"]), db)
    save_run(run(["/srv/b", "world-writable:overflow"]), db)
    statuses = {c["before_check"]["subject"]: c["status"] for c in compare(db)["changes"] if c["before_check"]}
    assert statuses["/srv/a"] == "unknown" and statuses["/srv/b"] == "persistent"


def test_cli_passes_config_baselines_to_the_system_inspector(monkeypatch, tmp_path):
    from typer.testing import CliRunner
    from teskat.cli import main as cli_main
    captured = {}

    class Recorder(SystemSecurityInspector):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

        def scan(self, target):
            return []

    config = tmp_path / "config.toml"
    config.write_text('suid_baseline = ["/opt/vendor/*"]\nservice_shell_exceptions = ["svc-*"]\n', encoding="utf-8")
    config.chmod(0o600)
    fixture = tmp_path / "root"
    fixture.mkdir()
    monkeypatch.setattr(cli_main, "SystemSecurityInspector", Recorder)
    result = CliRunner().invoke(cli_main.app, ["system", "--root", str(fixture), "--config", str(config), "--quiet"])
    assert result.exit_code == 0, result.output
    assert captured["suid_baseline"] == ("/opt/vendor/*",)
    assert captured["service_exceptions"] == ("svc-*",)


def test_listener_port_ranges_from_config_and_allowlist_file(lab, tmp_path, monkeypatch):
    from typer.testing import CliRunner
    from teskat.cli import main as cli_main
    root, runner = lab
    runner.ss += ('LISTEN 0 128 0.0.0.0:1714 0.0.0.0:* users:(("kdeconnectd",pid=8,fd=1))\n'
                  'LISTEN 0 128 0.0.0.0:1764 0.0.0.0:* users:(("kdeconnectd",pid=8,fd=2))\n'
                  'LISTEN 0 128 0.0.0.0:1765 0.0.0.0:* users:(("other",pid=9,fd=1))\n'
                  'LISTEN 0 128 0.0.0.0:3000 0.0.0.0:* users:(("node",pid=10,fd=1))\n')

    def listeners(**kwargs):
        return list(_by_subject(_audit(root, runner, **kwargs).check_results, "sys.network.exposed_listeners"))

    assert listeners(listener_ports=tuple(range(1714, 1765)), listener_processes=("node",)) == ["tcp:0.0.0.0:1765"]
    allowlist = tmp_path / "listeners.txt"
    allowlist.write_text("port:1714-1764\nport:3000\n", encoding="utf-8")
    assert listeners(listener_allowlist=allowlist) == ["tcp:0.0.0.0:1765"]
    for bad in ("port:1764-1714", "port:0-10", "port:1-70000", "port:10-"):
        allowlist.write_text(bad + "\n", encoding="utf-8")
        items = _by_subject(_audit(root, runner, listener_allowlist=allowlist).check_results,
                            "sys.network.exposed_listeners")
        assert [item.status for item in items.values()] == ["unknown"], bad

    captured = {}

    class Recorder(SystemSecurityInspector):
        def __init__(self, **kwargs):
            captured.update(kwargs)
            super().__init__(**kwargs)

        def scan(self, target):
            return []

    config = tmp_path / "config.toml"
    config.write_text('allowed_listener_ports = [22, "1714-1716"]\nallowed_listener_processes = ["nginx"]\n',
                      encoding="utf-8")
    config.chmod(0o600)
    monkeypatch.setattr(cli_main, "SystemSecurityInspector", Recorder)
    result = CliRunner().invoke(cli_main.app, ["system", "--root", str(root), "--config", str(config), "--quiet"])
    assert result.exit_code == 0, result.output
    assert captured["listener_ports"] == (22, 1714, 1715, 1716)
    assert captured["listener_processes"] == ("nginx",)


def test_walk_pruned_names_from_config_skip_directories(lab):
    root, runner = lab
    put(root, "/opt/app/vendor-cache/tool", "fixture", 0o4755)
    flagged = _by_subject(_audit(root, runner).check_results, "sys.files.unexpected_suid_sgid")
    assert "/opt/app/vendor-cache/tool" in flagged
    pruned = _by_subject(_audit(root, runner, pruned_names=("vendor-cache",)).check_results,
                         "sys.files.unexpected_suid_sgid")
    assert [item.status for item in pruned.values()] == ["pass"]
    with pytest.raises(ValueError, match="single path components"):
        SystemSecurityInspector(root=root, runner=runner, pruned_names=("a/b",))


def test_packaged_suid_helpers_join_the_default_baseline_only_when_dpkg_owns_them(lab, tmp_path):
    root, runner = lab
    packaged = ["/opt/google/chrome/chrome-sandbox", "/usr/share/code/chrome-sandbox", "/usr/bin/nvidia-modprobe",
                "/usr/libexec/spice-client-glib-usb-acl-helper"]
    for path in packaged:
        put(root, path, "fixture", 0o4755)
    put(root, "/opt/vendor/chrome-sandbox", "fixture", 0o4755)          # same name, no package
    put(root, "/usr/lib/virtualbox/VBoxHeadless", "fixture", 0o4755)    # packaged, not in the baseline
    put(root, "/var/lib/dpkg/info/helpers.list", "\n".join(packaged) + "\n")
    put(root, "/var/lib/dpkg/info/virtualbox.list", "/usr/lib/virtualbox/VBoxHeadless\n")

    items = _by_subject(_audit(root, runner).check_results, "sys.files.unexpected_suid_sgid")
    assert set(items) == {"/opt/vendor/chrome-sandbox", "/usr/lib/virtualbox/VBoxHeadless"}
    assert items["/opt/vendor/chrome-sandbox"].severity.value == "high"
    assert items["/usr/lib/virtualbox/VBoxHeadless"].severity.value == "low"
    assert "package: virtualbox" in items["/usr/lib/virtualbox/VBoxHeadless"].evidence

    (root / "opt/vendor/chrome-sandbox").unlink()
    (root / "usr/lib/virtualbox/VBoxHeadless").unlink()
    passed = list(_by_subject(_audit(root, runner).check_results, "sys.files.unexpected_suid_sgid").values())
    assert [item.status for item in passed] == ["pass"]
    assert "4 packaged baseline file(s) accepted" in passed[0].evidence

    # A custom allowlist replaces the whole default baseline, including the packaged helpers.
    allowlist = tmp_path / "suid.txt"
    allowlist.write_text("/usr/bin/passwd\n", encoding="utf-8")
    custom = _by_subject(_audit(root, runner, suid_allowlist=allowlist).check_results, "sys.files.unexpected_suid_sgid")
    assert set(custom) == set(packaged)
    assert all(item.severity.value == "low" for item in custom.values())


def test_packaged_baseline_does_not_hide_files_with_unknown_origin(lab, monkeypatch):
    root, runner = lab
    put(root, "/usr/bin/nvidia-modprobe", "fixture", 0o4755)
    blocked = put(root, "/var/lib/dpkg/info/nvidia.list", "/usr/bin/nvidia-modprobe\n")
    original = open

    def denied(file, *args, **kwargs):
        if Path(file) == blocked:
            raise PermissionError("fixture package list denied")
        return original(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", denied)
    items = _by_subject(_audit(root, runner).check_results, "sys.files.unexpected_suid_sgid")
    assert items["/usr/bin/nvidia-modprobe"].severity.value == "medium"
