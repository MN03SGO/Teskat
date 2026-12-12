import pytest

from teskat.core.models import AuditResult, Finding, fingerprint, normalize_target


@pytest.mark.parametrize(("raw", "expected"), [
    ("HTTP://EXAMPLE.COM:80/", "http://example.com"),
    ("https://EXAMPLE.COM:443/Path/", "https://example.com/Path"),
    ("https://EXAMPLE.COM:8443/A/", "https://example.com:8443/A"),
    ("http://[::1]:80/", "http://[::1]"),
    ("LOCALHOST", "localhost"),
])
def test_normalize_target(raw, expected):
    assert normalize_target(raw) == expected


def test_normalize_rejects_url_credentials():
    with pytest.raises(ValueError):
        normalize_target("https://user@example.com/")


def test_fingerprint_tracks_identity_not_details():
    finding = Finding(module="web", check_id="web.example", subject="header", target="https://EXAMPLE.com/",
                      title="Title", description="Description", severity="low", evidence="initial")
    value = fingerprint(finding)
    assert fingerprint(finding) == value
    assert fingerprint(finding.model_copy(update={"target": "https://example.com:443"})) == value
    assert fingerprint(finding.model_copy(update={"severity": "high", "evidence": "changed"})) == value
    for field, changed in (("module", "other"), ("check_id", "web.other"),
                           ("target", "https://other.example"), ("subject", "other")):
        assert fingerprint(finding.model_copy(update={field: changed})) != value
    assert finding.schema_version == AuditResult(target="localhost").schema_version == 1
