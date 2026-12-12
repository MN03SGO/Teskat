"""Passive checks for one explicitly authorized HTTP(S) URL."""
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
import re
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx

from cybermirror import __version__
from cybermirror.core.checks import CheckSpec, check
from cybermirror.core.models import CheckResult, ModuleIssue, ModuleMetadata
from cybermirror.core.output import sanitize_text
from cybermirror.core.scope import ScopeError, check_scope

MODULE = "web_inspector"
TIMEOUT = 5.0
MAX_URL_LENGTH = 2048
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB
MAX_REDIRECTS = 5
MAX_EVIDENCE_VALUE = 120
MAX_EVIDENCE_CHARS = 600
MIN_HSTS_MAX_AGE = 31536000
HSTS_MAX_AGE_FLOOR = 15552000  # Lowest configurable threshold (180 days).
CRAWL_DEFAULT_MAX_DEPTH = 2
CRAWL_DEFAULT_MAX_REQUESTS = 10
CRAWL_MIN_DELAY_SECONDS = 0.25
USER_AGENT = f"CyberMirror/{__version__}"

HSTS_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc6797",
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html",
)
CSP_REFS = (
    "https://www.w3.org/TR/CSP3/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
)
PERMISSIONS_REFS = (
    "https://www.w3.org/TR/permissions-policy-1/",
    "https://owasp.org/www-project-secure-headers/",
)
REFERRER_REFS = (
    "https://www.w3.org/TR/referrer-policy/",
    "https://owasp.org/www-project-secure-headers/",
)
XCTO_REFS = (
    "https://fetch.spec.whatwg.org/#x-content-type-options-header",
    "https://owasp.org/www-project-secure-headers/",
)
FRAMING_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc7034",
    "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
)
COOKIE_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc6265",
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
)
CACHE_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc9111#section-5.2",
    "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
)
CORS_REFS = (
    "https://fetch.spec.whatwg.org/#http-cors-protocol",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing",
)
DISCLOSURE_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc9110#section-10.2.4",
    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
)
TLS_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc8446",
    "https://datatracker.ietf.org/doc/html/rfc8996",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)
REDIRECT_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc9110#section-15.4",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)
HTTP_REFS = (
    "https://datatracker.ietf.org/doc/html/rfc9110",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
)

SAFE_REFERRER_POLICIES = frozenset({
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
})
KNOWN_REFERRER_POLICIES = SAFE_REFERRER_POLICIES | frozenset({
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "unsafe-url",
})
WEAK_CIPHER_TOKENS = ("NULL", "EXPORT", "RC4", "DES", "3DES", "MD5", "ANON", "ADH", "AECDH", "IDEA", "SEED")
VERSION_RE = re.compile(r"(?:/|\s)\d+(?:\.\d+)+|/\d+")
DIRECTIVE_WILDCARDS = frozenset({"*", "http:", "https:", "ws:", "wss:", "data:"})


def _join_evidence_items(items: list[str], limit: int = 5, sep: str = "; ",
                         max_chars: int = MAX_EVIDENCE_CHARS) -> str:
    """Join whole items only; anything that does not fit is counted in "and N more"."""
    shown: list[str] = []
    used = 0
    for item in items[:limit]:
        cost = len(item) + (len(sep) if shown else 0)
        if shown and used + cost > max_chars:
            break
        shown.append(item)
        used += cost
    remaining = len(items) - len(shown)
    text = sep.join(shown)
    if remaining > 0:
        text += f"{sep}and {remaining} more"
    return text


def _inline(value: str) -> str:
    """Neutralize control characters and line breaks without shortening the value."""
    return sanitize_text(value).replace("\r", " ").replace("\n", " ").strip()


def _safe_clip(value: str, limit: int = MAX_EVIDENCE_VALUE) -> str:
    cleaned = sanitize_text(value).replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > limit:
        return cleaned[: limit - 3] + "..."
    return cleaned


def _display_url(url: str, limit: int = MAX_URL_LENGTH) -> str:
    """Show a URL without its query or fragment, which can carry tokens (e.g. OAuth codes)."""
    parts = urlsplit(url)
    shown = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    if parts.query:
        shown += "?[redacted]"
    return _safe_clip(shown, limit)


def validate_url(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > MAX_URL_LENGTH:
        raise ValueError("URL must contain 1 to 2048 characters")
    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise ValueError("URL must not contain spaces or control characters")
    try:
        parts = urlsplit(value)
        port = parts.port  # Also checks invalid and out-of-range ports.
        host = parts.hostname
    except ValueError as exc:
        raise ValueError("Invalid URL or port") from exc
    if parts.scheme.lower() not in ("http", "https") or not host:
        raise ValueError("URL must be an absolute HTTP or HTTPS URL with a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Credentials in URLs are not allowed")
    if parts.query or parts.fragment:
        raise ValueError("Query strings and fragments are not supported")
    try:
        host.encode("idna")
    except UnicodeError as exc:
        raise ValueError("Invalid hostname") from exc
    if "\\" in parts.netloc or "%" in parts.netloc:
        raise ValueError("Invalid hostname")
    del port
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", "", ""))


def _origin(url: str) -> tuple[str, str, int]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower().rstrip(".")
    port = parts.port if parts.port is not None else (443 if scheme == "https" else 80)
    return scheme, host, port


def _is_html_content_type(headers: httpx.Headers) -> tuple[bool, str]:
    raw = headers.get("content-type", "").strip()
    if not raw:
        return True, ""
    media_type = raw.split(";", 1)[0].strip().lower()
    if media_type in ("text/html", "application/xhtml+xml"):
        return True, media_type
    return False, media_type
def _parse_csp(value: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw in value.split(";"):
        tokens = raw.strip().split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name not in directives:
            directives[name] = tokens[1:]
    return directives


def _evaluate_hsts(target: str, headers: httpx.Headers | None, response_url: str | None = None,
                   min_max_age: int = MIN_HSTS_MAX_AGE) -> CheckResult:
    verify = f"curl -sI {target} | grep -i strict-transport-security"
    if urlsplit(response_url or target).scheme != "https":
        return check(MODULE, target, "web.strict_transport_security_missing", "strict-transport-security", "unknown",
                     title="Weak or missing HSTS", severity="medium", confidence="high",
                     detail="not applicable over HTTP", verify=verify, references=HSTS_REFS)
    if headers is None:
        return check(MODULE, target, "web.strict_transport_security_missing", "strict-transport-security", "unknown",
                     title="Weak or missing HSTS", severity="medium", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=HSTS_REFS)
    raw = headers.get("strict-transport-security", "").strip()
    if not raw:
        return check(MODULE, target, "web.strict_transport_security_missing", "strict-transport-security", "fail",
                     title="Weak or missing HSTS",
                     description="The HTTPS response does not enforce HTTP Strict Transport Security.",
                     severity="medium", confidence="high",
                     evidence="Strict-Transport-Security absent or empty",
                     remediation="Start with Strict-Transport-Security: max-age=300 and increase gradually to 31536000; add includeSubDomains only after confirming every subdomain supports HTTPS.",
                     verify=verify, references=HSTS_REFS)
    max_age_match = re.search(r"(?i)(?:^|;)\s*max-age\s*=\s*(\d+)(?:\s*;|$)", raw)
    issue = None
    if not max_age_match:
        issue = "missing or invalid max-age"
    elif int(max_age_match.group(1)) < min_max_age:
        issue = f"max-age={max_age_match.group(1)} is below {min_max_age}"
    note = ""
    if not re.search(r"(?i)(?:^|;)\s*includeSubDomains(?:\s*;|$)", raw):
        # Not a failure: includeSubDomains breaks subdomains that do not support HTTPS.
        note = "Note: includeSubDomains is not set; add it only after confirming every subdomain supports HTTPS"
    if issue:
        return check(MODULE, target, "web.strict_transport_security_missing", "strict-transport-security", "fail",
                     title="Weak or missing HSTS",
                     description="Strict-Transport-Security does not meet the minimum max-age.",
                     severity="medium", confidence="high",
                     evidence=f"Value: {_safe_clip(raw)} ({issue})" + (f"\n{note}" if note else ""),
                     remediation=f"Start with Strict-Transport-Security: max-age=300 and increase gradually to at least {min_max_age}; add includeSubDomains only after confirming every subdomain supports HTTPS.",
                     verify=verify, references=HSTS_REFS)
    evidence = f"HSTS policy valid: {_safe_clip(raw)}" + (f"\n{note}" if note else "")
    return check(MODULE, target, "web.strict_transport_security_missing", "strict-transport-security", "pass",
                 title="Weak or missing HSTS", severity="medium", confidence="high",
                 evidence=evidence, detail=evidence, verify=verify, references=HSTS_REFS)


def _evaluate_csp(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -i content-security-policy"
    if headers is None:
        return check(MODULE, target, "web.content_security_policy_missing", "content-security-policy", "unknown",
                     title="Weak or missing Content-Security-Policy", severity="medium", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=CSP_REFS)
    is_html, ctype = _is_html_content_type(headers)
    if not is_html:
        return check(MODULE, target, "web.content_security_policy_missing", "content-security-policy", "unknown",
                     title="Weak or missing Content-Security-Policy", severity="medium", confidence="high",
                     detail=f"not applicable to {_safe_clip(ctype, 60)}", verify=verify, references=CSP_REFS)
    raw = headers.get("content-security-policy", "").strip()
    if not raw:
        return check(MODULE, target, "web.content_security_policy_missing", "content-security-policy", "fail",
                     title="Weak or missing Content-Security-Policy",
                     description="The response does not include a Content-Security-Policy header.",
                     severity="medium", confidence="high",
                     evidence="Content-Security-Policy absent or empty",
                     remediation="Test a policy first using Content-Security-Policy-Report-Only (e.g. default-src 'self'; object-src 'none'; frame-ancestors 'none') before enforcing it.",
                     verify=verify, references=CSP_REFS)
    directives = _parse_csp(raw)
    issues = []
    for name, values in directives.items():
        lowered = [v.lower() for v in values]
        if "'unsafe-inline'" in lowered:
            issues.append(f"{name} allows 'unsafe-inline'")
        if "'unsafe-eval'" in lowered:
            issues.append(f"{name} allows 'unsafe-eval'")
        wildcards = [v for v in lowered if v in DIRECTIVE_WILDCARDS or (v.startswith("*.") and name != "report-to")]
        if wildcards:
            issues.append(f"{name} uses wildcard ({', '.join(wildcards)})")
    if "frame-ancestors" not in directives or not directives["frame-ancestors"]:
        issues.append("missing frame-ancestors directive")
    if "object-src" not in directives or not directives["object-src"]:
        issues.append("missing object-src directive")
    if issues:
        return check(MODULE, target, "web.content_security_policy_missing", "content-security-policy", "fail",
                     title="Weak or missing Content-Security-Policy",
                     description="Content-Security-Policy contains unsafe sources or omits required directives.",
                     severity="medium", confidence="high",
                     evidence=_join_evidence_items(issues),
                     remediation="Test changes first with Content-Security-Policy-Report-Only; remove 'unsafe-inline', 'unsafe-eval', and wildcards, and include object-src 'none' and frame-ancestors 'none' (or 'self').",
                     verify=verify, references=CSP_REFS)
    return check(MODULE, target, "web.content_security_policy_missing", "content-security-policy", "pass",
                 title="Weak or missing Content-Security-Policy", severity="medium", confidence="high",
                 detail="CSP directives passed baseline validation", verify=verify, references=CSP_REFS)


def _evaluate_permissions_policy(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -i permissions-policy"
    if headers is None:
        return check(MODULE, target, "web.permissions_policy_missing", "permissions-policy", "unknown",
                     title="Weak or missing Permissions-Policy", severity="low", confidence="medium",
                     detail="HTTP response unavailable", verify=verify, references=PERMISSIONS_REFS)
    is_html, ctype = _is_html_content_type(headers)
    if not is_html:
        return check(MODULE, target, "web.permissions_policy_missing", "permissions-policy", "unknown",
                     title="Weak or missing Permissions-Policy", severity="low", confidence="medium",
                     detail=f"not applicable to {_safe_clip(ctype, 60)}", verify=verify, references=PERMISSIONS_REFS)
    raw = headers.get("permissions-policy", "").strip()
    if not raw or not re.search(r"[a-zA-Z0-9-]+\s*=\s*\([^)]*\)", raw):
        return check(MODULE, target, "web.permissions_policy_missing", "permissions-policy", "fail",
                     title="Weak or missing Permissions-Policy",
                     description="Permissions-Policy is absent or does not define valid feature allowlists.",
                     severity="low", confidence="medium",
                     evidence="Permissions-Policy absent or empty" if not raw else f"Invalid value: {_safe_clip(raw)}",
                     remediation="Set header: Permissions-Policy: camera=(), microphone=(), geolocation=()",
                     verify=verify, references=PERMISSIONS_REFS)
    return check(MODULE, target, "web.permissions_policy_missing", "permissions-policy", "pass",
                 title="Weak or missing Permissions-Policy", severity="low", confidence="medium",
                 detail=f"Permissions-Policy: {_safe_clip(raw)}", verify=verify, references=PERMISSIONS_REFS)


def _evaluate_referrer_policy(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -i referrer-policy"
    if headers is None:
        return check(MODULE, target, "web.referrer_policy_missing", "referrer-policy", "unknown",
                     title="Weak or missing Referrer-Policy", severity="low", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=REFERRER_REFS)
    raw = headers.get("referrer-policy", "").strip()
    if not raw:
        return check(MODULE, target, "web.referrer_policy_missing", "referrer-policy", "fail",
                     title="Weak or missing Referrer-Policy",
                     description="The response does not specify a Referrer-Policy header.",
                     severity="low", confidence="high",
                     evidence="Referrer-Policy absent or empty",
                     remediation="Set header: Referrer-Policy: strict-origin-when-cross-origin",
                     verify=verify, references=REFERRER_REFS)
    tokens = [token.strip().lower() for token in raw.split(",") if token.strip()]
    recognized = [token for token in tokens if token in KNOWN_REFERRER_POLICIES]
    effective = recognized[-1] if recognized else None
    if effective not in SAFE_REFERRER_POLICIES:
        return check(MODULE, target, "web.referrer_policy_missing", "referrer-policy", "fail",
                     title="Weak or missing Referrer-Policy",
                     description="The effective Referrer-Policy value may leak URL or origin information.",
                     severity="low", confidence="high",
                     evidence=f"Value: {_safe_clip(raw)}",
                     remediation="Set header: Referrer-Policy: strict-origin-when-cross-origin (or no-referrer / same-origin)",
                     verify=verify, references=REFERRER_REFS)
    return check(MODULE, target, "web.referrer_policy_missing", "referrer-policy", "pass",
                 title="Weak or missing Referrer-Policy", severity="low", confidence="high",
                 detail=f"Effective Referrer-Policy: {effective}", verify=verify, references=REFERRER_REFS)


def _evaluate_xcto(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -i x-content-type-options"
    if headers is None:
        return check(MODULE, target, "web.x_content_type_options_missing", "x-content-type-options", "unknown",
                     title="Invalid or missing X-Content-Type-Options", severity="low", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=XCTO_REFS)
    raw = headers.get("x-content-type-options", "").strip()
    if raw.lower() != "nosniff":
        evidence = "X-Content-Type-Options absent or empty" if not raw else f"Value: {_safe_clip(raw)}"
        return check(MODULE, target, "web.x_content_type_options_missing", "x-content-type-options", "fail",
                     title="Invalid or missing X-Content-Type-Options",
                     description="X-Content-Type-Options is not set to 'nosniff', allowing MIME-type sniffing.",
                     severity="low", confidence="high", evidence=evidence,
                     remediation="Set header: X-Content-Type-Options: nosniff",
                     verify=verify, references=XCTO_REFS)
    return check(MODULE, target, "web.x_content_type_options_missing", "x-content-type-options", "pass",
                 title="Invalid or missing X-Content-Type-Options", severity="low", confidence="high",
                 detail="X-Content-Type-Options: nosniff", verify=verify, references=XCTO_REFS)


def _evaluate_framing(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -iE 'x-frame-options|content-security-policy'"
    if headers is None:
        return check(MODULE, target, "web.framing_missing", "framing", "unknown",
                     title="Weak or missing framing protection", severity="medium", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=FRAMING_REFS)
    is_html, ctype = _is_html_content_type(headers)
    if not is_html:
        return check(MODULE, target, "web.framing_missing", "framing", "unknown",
                     title="Weak or missing framing protection", severity="medium", confidence="high",
                     detail=f"not applicable to {_safe_clip(ctype, 60)}", verify=verify, references=FRAMING_REFS)
    xfo = headers.get("x-frame-options", "").strip()
    xfo_valid = xfo.upper() in ("DENY", "SAMEORIGIN")
    csp = headers.get("content-security-policy", "")
    directives = _parse_csp(csp)
    ancestors = [v.lower() for v in directives.get("frame-ancestors", [])]
    fa_valid = bool(ancestors) and not any(v in DIRECTIVE_WILDCARDS for v in ancestors)
    if xfo_valid or fa_valid:
        detail = f"X-Frame-Options: {_safe_clip(xfo)}" if xfo_valid else f"CSP frame-ancestors: {_safe_clip(' '.join(ancestors))}"
        return check(MODULE, target, "web.framing_missing", "framing", "pass",
                     title="Weak or missing framing protection", severity="medium", confidence="high",
                     detail=detail, verify=verify, references=FRAMING_REFS)
    parts = []
    if xfo:
        parts.append(f"X-Frame-Options={_safe_clip(xfo)}")
    if ancestors:
        parts.append(f"frame-ancestors={_safe_clip(' '.join(ancestors))}")
    evidence = "; ".join(parts) if parts else "No valid X-Frame-Options or CSP frame-ancestors"
    return check(MODULE, target, "web.framing_missing", "framing", "fail",
                 title="Weak or missing framing protection",
                 description="Neither a valid X-Frame-Options (DENY/SAMEORIGIN) nor a restrictive CSP frame-ancestors directive was found.",
                 severity="medium", confidence="high", evidence=evidence,
                 remediation="Set CSP frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY",
                 verify=verify, references=FRAMING_REFS)


def _evaluate_cookies(target: str, headers: httpx.Headers | None) -> list[CheckResult]:
    cookie_verify = f"curl -sI {target} | grep -i set-cookie"
    cache_verify = f"curl -sI {target} | grep -iE 'set-cookie|cache-control'"
    if headers is None:
        return [
            check(MODULE, target, "web.cookies_insecure", "set-cookie", "unknown",
                  title="Cookies missing security attributes", severity="medium", confidence="high",
                  detail="HTTP response unavailable", verify=cookie_verify, references=COOKIE_REFS),
            check(MODULE, target, "web.cookies_cache_control", "cache-control", "unknown",
                  title="Missing Cache-Control on Set-Cookie response", severity="low", confidence="high",
                  detail="HTTP response unavailable", verify=cache_verify, references=CACHE_REFS),
        ]
    set_cookies = headers.get_list("set-cookie")
    if not set_cookies:
        return [
            check(MODULE, target, "web.cookies_insecure", "set-cookie", "pass",
                  title="Cookies missing security attributes", severity="medium", confidence="high",
                  detail="No Set-Cookie headers returned", verify=cookie_verify, references=COOKIE_REFS),
            check(MODULE, target, "web.cookies_cache_control", "cache-control", "pass",
                  title="Missing Cache-Control on Set-Cookie response", severity="low", confidence="high",
                  detail="No Set-Cookie headers returned", verify=cache_verify, references=CACHE_REFS),
        ]
    cookie_issues = []
    for raw_cookie in set_cookies:
        segments = [seg.strip() for seg in raw_cookie.split(";") if seg.strip()]
        if not segments:
            continue
        name = _inline(segments[0].split("=", 1)[0].strip()) or "<unnamed>"
        attrs = {}
        for seg in segments[1:]:
            key, sep, val = seg.partition("=")
            attrs[key.strip().lower()] = val.strip().lower() if sep else ""
        missing = []
        if "secure" not in attrs:
            missing.append("Secure")
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        samesite = attrs.get("samesite")
        if samesite not in ("strict", "lax"):
            missing.append("SameSite=Lax/Strict" if samesite is None else f"SameSite={_safe_clip(samesite, 16)}")
        if missing:
            cookie_issues.append(f"{name}: missing {', '.join(missing)}")
    if cookie_issues:
        cookie_result = check(MODULE, target, "web.cookies_insecure", "set-cookie", "fail",
                              title="Cookies missing security attributes",
                              description="One or more Set-Cookie headers omit required security attributes.",
                              severity="medium", confidence="high",
                              evidence=_join_evidence_items(cookie_issues),
                              remediation="Add Secure, HttpOnly, and SameSite=Lax (or SameSite=Strict) to every Set-Cookie header.",
                              verify=cookie_verify, references=COOKIE_REFS)
    else:
        cookie_result = check(MODULE, target, "web.cookies_insecure", "set-cookie", "pass",
                              title="Cookies missing security attributes", severity="medium", confidence="high",
                              detail=f"{len(set_cookies)} cookie(s) set Secure, HttpOnly, and SameSite",
                              verify=cookie_verify, references=COOKIE_REFS)

    cache_control = headers.get("cache-control", "").strip()
    directives = {token.strip().lower().split("=", 1)[0] for token in cache_control.split(",") if token.strip()}
    if "no-store" in directives:
        cache_result = check(MODULE, target, "web.cookies_cache_control", "cache-control", "pass",
                             title="Missing Cache-Control on Set-Cookie response", severity="low", confidence="high",
                             detail=f"Cache-Control: {_safe_clip(cache_control)}",
                             verify=cache_verify, references=CACHE_REFS)
    else:
        evidence = "Cache-Control absent or empty" if not cache_control else f"Cache-Control: {_safe_clip(cache_control)}"
        cache_result = check(MODULE, target, "web.cookies_cache_control", "cache-control", "fail",
                             title="Missing Cache-Control on Set-Cookie response",
                             description="Responses setting cookies may be cached if Cache-Control: no-store is missing.",
                             severity="low", confidence="high", evidence=evidence,
                             remediation="Prefer not issuing cookies on public pages; set Cache-Control: no-store only on authenticated/session responses.",
                             verify=cache_verify, references=CACHE_REFS)
    return [cookie_result, cache_result]


def _evaluate_cors(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -i access-control-allow"
    if headers is None:
        return check(MODULE, target, "web.cors_permissive", "access-control-allow-origin", "unknown",
                     title="Permissive CORS policy", severity="high", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=CORS_REFS)
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        return check(MODULE, target, "web.cors_permissive", "access-control-allow-origin", "fail",
                     title="Permissive CORS policy with credentials",
                     description="Access-Control-Allow-Origin is '*' alongside Access-Control-Allow-Credentials: true.",
                     severity="high", confidence="high",
                     evidence="Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
                     remediation="Return an explicit allowlisted origin instead of '*' when Access-Control-Allow-Credentials is true.",
                     verify=verify, references=CORS_REFS)
    if acao == "*":
        return check(MODULE, target, "web.cors_permissive", "access-control-allow-origin", "fail",
                     title="Wildcard CORS policy",
                     description="Access-Control-Allow-Origin is '*' without credentials; review whether public access is intended.",
                     severity="low", confidence="high",
                     evidence="Access-Control-Allow-Origin: *",
                     remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins if the resource is not intentionally public.",
                     verify=verify, references=CORS_REFS)
    if acao and acac == "true":
        return check(MODULE, target, "web.cors_permissive", "access-control-allow-origin", "fail",
                     title="CORS policy allows credentials with origin reflection risk",
                     description="Access-Control-Allow-Credentials is true alongside a specific Access-Control-Allow-Origin header; verify it is strictly allowlisted.",
                     severity="high", confidence="medium",
                     evidence=f"Access-Control-Allow-Origin: {_safe_clip(acao, 60)}; Access-Control-Allow-Credentials: true",
                     remediation="Verify Access-Control-Allow-Origin is matched against a strict server-side allowlist and include Vary: Origin.",
                     verify=verify, references=CORS_REFS)
    detail = f"ACAO: {_safe_clip(acao)}" if acao else "No permissive CORS headers returned"
    return check(MODULE, target, "web.cors_permissive", "access-control-allow-origin", "pass",
                 title="Permissive CORS policy", severity="high", confidence="high",
                 detail=detail, verify=verify, references=CORS_REFS)


def _evaluate_disclosure(target: str, headers: httpx.Headers | None) -> CheckResult:
    verify = f"curl -sI {target} | grep -iE '^(server|x-powered-by):'"
    if headers is None:
        return check(MODULE, target, "web.server_disclosure", "server", "unknown",
                     title="Server or framework version disclosed", severity="low", confidence="high",
                     detail="HTTP response unavailable", verify=verify, references=DISCLOSURE_REFS)
    leaked = []
    for name in ("server", "x-powered-by"):
        value = headers.get(name, "").strip()
        if value and VERSION_RE.search(value):
            leaked.append(f"{name}: {_safe_clip(value, 60)}")
    if leaked:
        return check(MODULE, target, "web.server_disclosure", "server", "fail",
                     title="Server or framework version disclosed",
                     description="Response headers expose software version numbers useful for fingerprinting.",
                     severity="low", confidence="high",
                     evidence=_join_evidence_items(leaked),
                     remediation="Configure the server/framework to omit version numbers from Server and X-Powered-By headers.",
                     verify=verify, references=DISCLOSURE_REFS)
    return check(MODULE, target, "web.server_disclosure", "server", "pass",
                 title="Server or framework version disclosed", severity="low", confidence="high",
                 detail="No version numbers disclosed in Server or X-Powered-By",
                 verify=verify, references=DISCLOSURE_REFS)


def inspect_headers(target: str, headers: httpx.Headers | None, *, status_code: int | None = None,
                    follow_redirects: bool = False, response_url: str | None = None,
                    unavailable_detail: str | None = None,
                    hsts_min_max_age: int = MIN_HSTS_MAX_AGE) -> list[CheckResult]:
    """Evaluate the final response; a 3xx (unfollowed or a stopped chain) skips page-level checks."""
    del follow_redirects  # A followed chain never ends on a 3xx unless it was stopped.
    if headers is None and unavailable_detail:
        return [item.model_copy(update={"detail": unavailable_detail}) if item.status == "unknown" else item
                for item in inspect_headers(target, None)]
    hsts_url = response_url or target
    is_redirect_response = headers is not None and status_code in (301, 302, 303, 307, 308)
    if is_redirect_response:
        def redirect_unknown(ident, subject, title, severity, verify, refs):
            return check(MODULE, target, ident, subject, "unknown", title=title,
                         severity=severity, confidence="high",
                         detail="redirect response", verify=verify, references=refs)

        results = [
            _evaluate_hsts(target, headers, hsts_url, hsts_min_max_age),
            redirect_unknown("web.content_security_policy_missing", "content-security-policy",
                             "Weak or missing Content-Security-Policy", "medium",
                             f"curl -sI {target} | grep -i content-security-policy", CSP_REFS),
            redirect_unknown("web.permissions_policy_missing", "permissions-policy",
                             "Weak or missing Permissions-Policy", "low",
                             f"curl -sI {target} | grep -i permissions-policy", PERMISSIONS_REFS),
            _evaluate_referrer_policy(target, headers),
            _evaluate_xcto(target, headers),
            redirect_unknown("web.framing_missing", "framing",
                             "Weak or missing framing protection", "medium",
                             f"curl -sI {target} | grep -iE 'x-frame-options|content-security-policy'", FRAMING_REFS),
            _evaluate_cookies(target, headers)[0],
            redirect_unknown("web.cookies_cache_control", "cache-control",
                             "Missing Cache-Control on Set-Cookie response", "low",
                             f"curl -sI {target} | grep -iE 'set-cookie|cache-control'", CACHE_REFS),
            _evaluate_cors(target, headers),
            _evaluate_disclosure(target, headers),
        ]
        return results
    results = [
        _evaluate_hsts(target, headers, hsts_url, hsts_min_max_age),
        _evaluate_csp(target, headers),
        _evaluate_permissions_policy(target, headers),
        _evaluate_referrer_policy(target, headers),
        _evaluate_xcto(target, headers),
        _evaluate_framing(target, headers),
    ]
    results.extend(_evaluate_cookies(target, headers))
    results.append(_evaluate_cors(target, headers))
    results.append(_evaluate_disclosure(target, headers))
    return results


def _tls_unknown_results(target: str, detail: str, deep: bool) -> list[CheckResult]:
    verify = f"openssl s_client -connect {urlsplit(target).hostname}:{urlsplit(target).port or 443} -servername {urlsplit(target).hostname} </dev/null"
    ids = ["web.tls_invalid", "web.tls_expiring", "web.tls_version", "web.tls_cipher"]
    subjects = ["certificate", "certificate", "tls", "tls"]
    if deep:
        ids.append("web.tls_legacy_protocols")
        subjects.append("tls")
    return [check(MODULE, target, ident, subj, "unknown", detail=_safe_clip(detail), verify=verify, references=TLS_REFS)
            for ident, subj in zip(ids, subjects)]


def _probe_legacy_tls(target: str, timeout: float) -> CheckResult:
    parts = urlsplit(target)
    host = parts.hostname or ""
    port = parts.port or 443
    verify = f"openssl s_client -tls1_1 -connect {host}:{port} -servername {host} </dev/null"
    accepted = []
    errors = []
    for label, version in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host):
                    accepted.append(label)
        except ssl.SSLError:
            continue
        except (OSError, ValueError) as exc:
            errors.append(f"{label}: {type(exc).__name__}")
    if accepted:
        return check(MODULE, target, "web.tls_legacy_protocols", "tls", "fail",
                     title="Legacy TLS protocols accepted",
                     description="The server accepts deprecated TLS 1.0 or TLS 1.1 connections.",
                     severity="high", confidence="high",
                     evidence=f"Accepted: {', '.join(accepted)}",
                     remediation="Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.",
                     verify=verify, references=TLS_REFS)
    if errors:
        return check(MODULE, target, "web.tls_legacy_protocols", "tls", "unknown",
                     title="Legacy TLS protocols accepted", severity="high", confidence="high",
                     detail=f"Could not complete legacy TLS probes ({', '.join(errors)})",
                     verify=verify, references=TLS_REFS)
    return check(MODULE, target, "web.tls_legacy_protocols", "tls", "pass",
                 title="Legacy TLS protocols accepted", severity="high", confidence="high",
                 detail="TLS 1.0 and TLS 1.1 were rejected", verify=verify, references=TLS_REFS)


def _format_issuer(cert: dict) -> str:
    parts = []
    for rdn in cert.get("issuer", ()):
        for key, value in rdn:
            if key in ("commonName", "organizationName") and value:
                parts.append(f"{'CN' if key == 'commonName' else 'O'}={_safe_clip(str(value), 40)}")
    return ", ".join(parts) if parts else "unknown"


def inspect_tls(target: str, timeout: float = TIMEOUT, deep: bool = False,
                warn_days: int = 14, critical_days: int = 7) -> list[CheckResult]:
    parts = urlsplit(target)
    host = parts.hostname or ""
    port = parts.port or 443
    verify = f"openssl s_client -connect {host}:{port} -servername {host} </dev/null"
    try:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert()
                version = tls.version() or "unknown"
                cipher_info = tls.cipher()
        cipher_name = cipher_info[0] if cipher_info else "unknown"
        issuer_text = _format_issuer(cert)
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
        remaining = (expires - datetime.now(timezone.utc)).total_seconds() / 86400
        if remaining < critical_days:
            exp_status, exp_severity = "fail", "high"
            exp_desc = f"The verified TLS certificate is expired or expires in less than {critical_days} days."
        elif remaining < warn_days:
            exp_status, exp_severity = "fail", "low"
            exp_desc = f"The verified TLS certificate expires in less than {warn_days} days."
        else:
            exp_status, exp_severity = "pass", "low"
            exp_desc = f"The verified TLS certificate expires in {warn_days} days or more."

        version_ok = version in ("TLSv1.2", "TLSv1.3")
        cipher_upper = cipher_name.upper()
        weak_tokens = [tok for tok in WEAK_CIPHER_TOKENS if tok in cipher_upper]

        results = [
            check(MODULE, target, "web.tls_invalid", "certificate", "pass",
                  title="TLS certificate verification failed", severity="high", confidence="high",
                  detail=f"Certificate chain and hostname verified (issuer: {issuer_text})",
                  verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_expiring", "certificate", exp_status,
                  title="TLS certificate expires soon", description=exp_desc,
                  severity=exp_severity, confidence="high",
                  evidence=f"Expires: {expires.isoformat()} ({int(remaining)}d remaining); issuer: {issuer_text}",
                  remediation="Renew and install a valid TLS certificate before it expires.",
                  verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_version", "tls", "pass" if version_ok else "fail",
                  title="Deprecated TLS protocol negotiated",
                  description="The connection negotiated a TLS version older than TLS 1.2.",
                  severity="high", confidence="high",
                  evidence=f"Negotiated: {_safe_clip(version)}",
                  remediation="Disable TLS 1.0/1.1 and configure the server for TLS 1.2 and TLS 1.3.",
                  verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_cipher", "tls", "fail" if weak_tokens else "pass",
                  title="Weak TLS cipher negotiated",
                  description="The negotiated cipher suite uses weak or deprecated algorithms.",
                  severity="medium", confidence="medium",
                  evidence=f"Cipher: {_safe_clip(cipher_name)}" + (f" (weak: {', '.join(weak_tokens)})" if weak_tokens else ""),
                  remediation="Configure strong AEAD cipher suites (ECDHE with AES-GCM or ChaCha20-Poly1305).",
                  verify=verify, references=TLS_REFS),
        ]
        if deep:
            results.append(_probe_legacy_tls(target, timeout))
        return results
    except ssl.SSLCertVerificationError as exc:
        verify_msg = _safe_clip(getattr(exc, "verify_message", "certificate verification failed"))
        results = [
            check(MODULE, target, "web.tls_invalid", "certificate", "fail",
                  title="TLS certificate verification failed",
                  description="The certificate chain, hostname, or validity period could not be verified.",
                  severity="high", confidence="high",
                  evidence=f"Verification error: {verify_msg}",
                  remediation="Install a valid certificate trusted by clients for this hostname.",
                  verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_expiring", "certificate", "unknown",
                  detail="Certificate could not be verified", verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_version", "tls", "unknown",
                  detail="Certificate could not be verified", verify=verify, references=TLS_REFS),
            check(MODULE, target, "web.tls_cipher", "tls", "unknown",
                  detail="Certificate could not be verified", verify=verify, references=TLS_REFS),
        ]
        if deep:
            results.append(check(MODULE, target, "web.tls_legacy_protocols", "tls", "unknown",
                                 detail="Certificate could not be verified", verify=verify, references=TLS_REFS))
        return results
    except (OSError, ssl.SSLError, ValueError, KeyError) as exc:
        return _tls_unknown_results(target, f"TLS check failed ({type(exc).__name__})", deep=deep)


def _read_bounded_body(response: httpx.Response, max_bytes: int = MAX_RESPONSE_BYTES) -> tuple[bytes, bool]:
    chunks = []
    total = 0
    truncated = False
    for chunk in response.iter_bytes():
        remaining = max_bytes - total
        if remaining <= 0:
            truncated = True
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def _normalize_hop_url(current_url: str, location: str) -> str:
    joined = urljoin(current_url, location.strip())
    if any(ord(c) <= 32 or ord(c) == 127 for c in joined):
        raise ValueError("Redirect URL contains spaces or control characters")
    parts = urlsplit(joined)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported redirect scheme: {parts.scheme or 'none'}")
    if not parts.hostname:
        raise ValueError("Redirect URL has no hostname")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Redirect URL contains credentials")
    if "\\" in parts.netloc or "%" in parts.netloc:
        raise ValueError("Redirect URL has invalid hostname")
    _ = parts.port  # validate port range
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))


class _ClosingStream:
    """Close a streamed response entered manually so connection errors can be told apart."""

    def __init__(self, stream) -> None:
        self.stream = stream

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return self.stream.__exit__(*exc_info)


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(value.strip())


def _crawl_same_origin(
    client: httpx.Client,
    start_url: str,
    initial_body: bytes,
    initial_content_type: str,
    scope: Path | None,
    max_depth: int,
    max_requests: int,
    min_delay: float,
) -> ModuleMetadata:
    origin = _origin(start_url)
    visited = {start_url}
    queue: deque[tuple[str, int]] = deque()
    skipped_scope = 0
    skipped_origin = 0
    requests_made = 1

    def enqueue_links(base_url: str, body: bytes, content_type: str, depth: int) -> None:
        nonlocal skipped_scope, skipped_origin
        if depth >= max_depth or "html" not in content_type.lower():
            return
        parser = _LinkExtractor()
        try:
            parser.feed(body.decode("utf-8", errors="ignore"))
        except Exception:
            return
        for href in parser.links:
            if href.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
                continue
            try:
                candidate = _normalize_hop_url(base_url, href)
            except ValueError:
                continue
            if _origin(candidate) != origin:
                skipped_origin += 1
                continue
            scope_target = urlunsplit((*urlsplit(candidate)[:3], "", ""))
            try:
                check_scope(scope_target, scope)
            except ScopeError:
                skipped_scope += 1
                continue
            if candidate not in visited:
                visited.add(candidate)
                queue.append((candidate, depth + 1))

    enqueue_links(start_url, initial_body, initial_content_type, 0)
    errors = 0
    while queue and requests_made < max_requests:
        next_url, depth = queue.popleft()
        if min_delay > 0:
            time.sleep(min_delay)
        try:
            with client.stream("GET", next_url) as resp:
                body, _truncated = _read_bounded_body(resp)
                ctype = resp.headers.get("content-type", "")
                requests_made += 1
                enqueue_links(next_url, body, ctype, depth)
        except httpx.HTTPError:
            requests_made += 1
            errors += 1

    return ModuleMetadata(key="crawl", value={
        "status": "completed",
        "pages_requested": requests_made,
        "max_requests": max_requests,
        "max_depth": max_depth,
        "skipped_cross_origin": skipped_origin,
        "skipped_out_of_scope": skipped_scope,
        "errors": errors,
    })


class WebSecurityInspector:
    name = MODULE

    def __init__(
        self,
        timeout: float = TIMEOUT,
        profile: str = "standard",
        follow_redirects: bool = False,
        crawl: bool = False,
        scope: Path | None = None,
        crawl_max_depth: int = CRAWL_DEFAULT_MAX_DEPTH,
        crawl_max_requests: int = CRAWL_DEFAULT_MAX_REQUESTS,
        crawl_delay: float = CRAWL_MIN_DELAY_SECONDS,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        cert_warn_days: int = 14,
        cert_critical_days: int = 7,
        hsts_min_max_age: int = MIN_HSTS_MAX_AGE,
    ) -> None:
        from cybermirror.core.config import WebSettings
        self.timeout = WebSettings(timeout_seconds=timeout).timeout_seconds
        if profile not in ("basic", "standard", "deep"):
            raise ValueError("Web profile must be basic, standard, or deep")
        if crawl and profile != "deep":
            raise ValueError("--crawl requires --profile deep")
        if crawl_max_depth < 1 or crawl_max_requests < 1 or crawl_delay < 0:
            raise ValueError("Invalid crawl limits")
        self.profile = profile
        self.follow_redirects = follow_redirects
        self.crawl = crawl
        self.scope = scope
        self.crawl_max_depth = crawl_max_depth
        self.crawl_max_requests = crawl_max_requests
        self.crawl_delay = crawl_delay
        self.max_response_bytes = max_response_bytes
        self.cert_warn_days = cert_warn_days
        self.cert_critical_days = cert_critical_days
        if hsts_min_max_age < HSTS_MAX_AGE_FLOOR:
            raise ValueError(f"hsts_min_max_age must be at least {HSTS_MAX_AGE_FLOOR}")
        self.hsts_min_max_age = hsts_min_max_age

    def _http_timeout(self) -> httpx.Timeout:
        return httpx.Timeout(connect=self.timeout, read=self.timeout, write=self.timeout, pool=self.timeout)

    def _final_url_tls(self, final_url: str) -> list[CheckResult]:
        """TLS checks for the HTTPS URL an HTTP target redirected to, only if it is in scope."""
        parts = urlsplit(final_url)
        try:
            check_scope(urlunsplit((parts.scheme, parts.netloc, parts.path, "", "")), self.scope)
        except ScopeError:
            return []
        note = f"Checked on the redirect target {_display_url(final_url, 200)}"
        annotated = []
        for item in inspect_tls(final_url, self.timeout, deep=self.profile == "deep",
                                warn_days=self.cert_warn_days, critical_days=self.cert_critical_days):
            detail = f"{item.detail}; {note}" if item.detail else note
            update = {"detail": detail}
            if item.finding is not None:
                update["finding"] = item.finding.model_copy(update={"note": note})
            annotated.append(item.model_copy(update=update))
        return annotated

    def scan(self, target: str) -> list[CheckResult | ModuleIssue | ModuleMetadata]:
        target = validate_url(target)
        is_http = urlsplit(target).scheme == "http"
        is_deep = self.profile == "deep"
        results: list[CheckResult | ModuleIssue | ModuleMetadata] = []
        if not is_http:
            results.extend(inspect_tls(target, self.timeout, deep=is_deep,
                                       warn_days=self.cert_warn_days, critical_days=self.cert_critical_days))

        current_url = target
        redirect_chain: list[str] = [target]
        permanent_https_redirect = False
        all_hops_permanent = True
        final_response_headers: httpx.Headers | None = None
        final_status: int | None = None
        final_http_version: str | None = None
        final_body = b""
        final_content_type = ""
        final_truncated = False
        redirect_check: CheckResult | None = None
        request_failed = False

        try:
            with httpx.Client(
                timeout=self._http_timeout(),
                follow_redirects=False,
                trust_env=False,
                verify=True,
                headers={"User-Agent": USER_AGENT},
            ) as client:
                visited = {current_url}
                hops = 0
                final_unavailable = None
                while True:
                    try:
                        stream = client.stream("GET", current_url)
                        response = stream.__enter__()
                    except httpx.HTTPError as exc:
                        if hops == 0:
                            raise
                        # The original response was obtained; only the final hop is missing.
                        final_unavailable = f"final response unavailable ({type(exc).__name__})"
                        final_response_headers = None
                        final_status = None
                        break
                    with _ClosingStream(stream):
                        final_response_headers = response.headers
                        final_status = response.status_code
                        final_http_version = response.http_version
                        final_content_type = response.headers.get("content-type", "")
                        if not self.follow_redirects or response.status_code not in (301, 302, 303, 307, 308):
                            final_body, final_truncated = _read_bounded_body(response, self.max_response_bytes)
                            break
                        location = response.headers.get("location", "").strip()
                        if not location:
                            break
                        if hops >= MAX_REDIRECTS:
                            if is_http:
                                redirect_check = check(
                                    MODULE, target, "web.http_to_https_redirect", "redirect", "fail",
                                    title="HTTP does not redirect to HTTPS",
                                    description=f"Exceeded maximum of {MAX_REDIRECTS} redirects without reaching HTTPS.",
                                    severity="medium", confidence="high",
                                    evidence=f"Exceeded {MAX_REDIRECTS} redirect hops",
                                    remediation="Redirect HTTP requests directly to HTTPS with a 301/308 response.",
                                    verify=f"curl -sIL --max-redirs 5 {target}", references=REDIRECT_REFS,
                                )
                            break
                        try:
                            next_url = _normalize_hop_url(current_url, location)
                        except ValueError as exc:
                            reason = _safe_clip(str(exc))
                            redirect_check = check(
                                MODULE, target, "web.http_to_https_redirect", "redirect", "unknown",
                                title="HTTP does not redirect to HTTPS", severity="medium", confidence="high",
                                detail=f"Redirect stopped: {reason}",
                                verify=f"curl -sI {target}", references=REDIRECT_REFS,
                            )
                            break
                        scope_url = urlunsplit((*urlsplit(next_url)[:3], "", ""))
                        try:
                            check_scope(scope_url, self.scope)
                        except ScopeError as exc:
                            reason = _safe_clip(str(exc))
                            redirect_check = check(
                                MODULE, target, "web.http_to_https_redirect", "redirect", "unknown",
                                title="HTTP does not redirect to HTTPS", severity="medium", confidence="high",
                                detail=f"Redirect blocked (out of scope): {reason}",
                                verify=f"curl -sI {target}", references=REDIRECT_REFS,
                            )
                            break
                        if next_url in visited:
                            redirect_check = check(
                                MODULE, target, "web.http_to_https_redirect", "redirect", "fail",
                                title="HTTP does not redirect to HTTPS",
                                description="A redirect loop was detected before reaching HTTPS.",
                                severity="medium", confidence="high",
                                evidence=f"Redirect loop at {_display_url(next_url)}",
                                remediation="Fix redirect configuration to point directly to HTTPS.",
                                verify=f"curl -sI {target}", references=REDIRECT_REFS,
                            )
                            break
                        visited.add(next_url)
                        redirect_chain.append(next_url)
                        # Only a chain made entirely of 301/308 hops is a permanent redirect.
                        all_hops_permanent &= response.status_code in (301, 308)
                        current_url = next_url
                        hops += 1
                        if urlsplit(current_url).scheme == "https" and is_http and redirect_check is None:
                            permanent_https_redirect = all_hops_permanent
                            redirect_check = check(
                                MODULE, target, "web.http_to_https_redirect", "redirect", "pass",
                                title="HTTP does not redirect to HTTPS", severity="medium", confidence="high",
                                detail=f"Redirected to HTTPS in {hops} hop(s): {' -> '.join(_display_url(u, 80) for u in redirect_chain)}",
                                verify=f"curl -sIL --max-redirs 5 {target}", references=REDIRECT_REFS,
                            )

                http_sev = "low" if (is_http and permanent_https_redirect) else "medium"
                http_ev = "redirects to HTTPS" if (is_http and permanent_https_redirect) else "Scheme: http"
                results.insert(0, check(
                    MODULE, target, "web.http_unencrypted", "scheme", "fail" if is_http else "pass",
                    title="HTTP is not encrypted",
                    description="The requested URL uses HTTP, so traffic can be read or modified in transit.",
                    severity=http_sev, confidence="high",
                    evidence=http_ev,
                    remediation="Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
                    verify=f"curl -sI {target}", references=HTTP_REFS,
                ))

                if is_http and self.follow_redirects and redirect_check is None:
                    redirect_check = check(
                        MODULE, target, "web.http_to_https_redirect", "redirect", "fail",
                        title="HTTP does not redirect to HTTPS",
                        description="The HTTP URL did not redirect to HTTPS.",
                        severity="medium", confidence="high",
                        evidence=f"Final status {final_status} on HTTP",
                        remediation="Configure HTTP to redirect to HTTPS with a 301/308 status code.",
                        verify=f"curl -sIL --max-redirs 5 {target}", references=REDIRECT_REFS,
                    )

                detail = f"Status: {final_status if final_status is not None else 'unavailable'}; HTTP version: {final_http_version}"
                if len(redirect_chain) > 1:
                    detail += f"; final URL: {_display_url(current_url, 120)}; chain: {' -> '.join(_display_url(u, 80) for u in redirect_chain)}"
                if final_unavailable:
                    detail += f"; {final_unavailable}"
                if final_truncated:
                    detail += f"; response truncated at {self.max_response_bytes} bytes"
                results.append(check(MODULE, target, "web.http_response", "response", "pass",
                                     detail=detail, verify=f"curl -sI {target}", references=HTTP_REFS))
                results.append(ModuleMetadata(key="redirects", value={
                    "chain": [_display_url(url) for url in redirect_chain],
                    "final_url": _display_url(current_url),
                    "final_status": final_status,
                    "followed": self.follow_redirects,
                    **({"final_response": final_unavailable} if final_unavailable else {}),
                }))
                if redirect_check is not None:
                    results.append(redirect_check)
                if is_http and self.follow_redirects and urlsplit(current_url).scheme == "https":
                    results.extend(self._final_url_tls(current_url))
                results.extend(inspect_headers(target, final_response_headers, status_code=final_status,
                                               response_url=current_url, unavailable_detail=final_unavailable,
                                               hsts_min_max_age=self.hsts_min_max_age))

                if self.crawl and final_response_headers is not None:
                    results.append(_crawl_same_origin(
                        client=client,
                        start_url=current_url,
                        initial_body=final_body,
                        initial_content_type=final_content_type,
                        scope=self.scope,
                        max_depth=self.crawl_max_depth,
                        max_requests=self.crawl_max_requests,
                        min_delay=self.crawl_delay,
                    ))
                elif self.crawl:
                    results.append(ModuleMetadata(key="crawl", value={"status": "not run",
                                                                      "reason": final_unavailable}))
        except httpx.HTTPError as exc:
            request_failed = True
            results.insert(0, check(
                MODULE, target, "web.http_unencrypted", "scheme", "fail" if is_http else "pass",
                title="HTTP is not encrypted",
                description="The requested URL uses HTTP, so traffic can be read or modified in transit.",
                severity="medium", confidence="high",
                evidence="Scheme: http",
                remediation="Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
                verify=f"curl -sI {target}", references=HTTP_REFS,
            ))
            detail = f"HTTP request failed ({type(exc).__name__}); header checks were skipped"
            results.append(ModuleIssue(message=detail))
            results.append(check(MODULE, target, "web.http_response", "response", "unknown",
                                 detail="HTTP response unavailable", verify=f"curl -sI {target}", references=HTTP_REFS))
            if is_http and self.follow_redirects:
                results.append(check(MODULE, target, "web.http_to_https_redirect", "redirect", "unknown",
                                     detail="HTTP response unavailable", verify=f"curl -sI {target}", references=REDIRECT_REFS))
            results.extend(inspect_headers(target, None))
            if self.crawl:
                results.append(ModuleMetadata(key="crawl", value={"status": "not run",
                                                                  "reason": "HTTP response unavailable"}))
        del request_failed
        return results


def _web_spec(check_id, subject, title, severity, confidence, enabled_by, verify, remediation, references,
              severities=()):
    return CheckSpec(check_id=check_id, module=MODULE, title=title, severity=severity, confidence=confidence,
                     requires_root=False, enabled_by=enabled_by, verify=verify, remediation=remediation,
                     references=references, severities=severities, subject=subject)


_TLS_VERIFY = "openssl s_client -connect <HOST>:<PORT> -servername <HOST> </dev/null"
# Static catalog of every check this module can report; scan-time results may refine remediation text.
WEB_CHECKS = (
    _web_spec("web.http_unencrypted", "scheme", "HTTP is not encrypted", "medium", "high", "always",
              "curl -sI <URL>", "Serve the application over HTTPS and redirect HTTP requests to HTTPS.",
              HTTP_REFS, ("low", "medium")),
    _web_spec("web.http_response", "response", "HTTP response obtained", "informational", "medium", "always",
              "curl -sI <URL>", "Confirm the URL is reachable from this host and authorized for scanning.", HTTP_REFS),
    _web_spec("web.http_to_https_redirect", "redirect", "HTTP does not redirect to HTTPS", "medium", "high",
              "HTTP URL with --follow-redirects", "curl -sIL --max-redirs 5 <URL>",
              "Redirect HTTP requests directly to HTTPS with a 301/308 response.", REDIRECT_REFS),
    _web_spec("web.strict_transport_security_missing", "strict-transport-security", "Weak or missing HSTS",
              "medium", "high", "HTTPS response", "curl -sI <URL> | grep -i strict-transport-security",
              "Start with Strict-Transport-Security: max-age=300 and increase gradually to 31536000; add "
              "includeSubDomains only after confirming every subdomain supports HTTPS.", HSTS_REFS),
    _web_spec("web.content_security_policy_missing", "content-security-policy",
              "Weak or missing Content-Security-Policy", "medium", "high", "HTML response",
              "curl -sI <URL> | grep -i content-security-policy",
              "Test a policy first using Content-Security-Policy-Report-Only before enforcing it.", CSP_REFS),
    _web_spec("web.permissions_policy_missing", "permissions-policy", "Weak or missing Permissions-Policy", "low",
              "medium", "HTML response", "curl -sI <URL> | grep -i permissions-policy",
              "Set header: Permissions-Policy: camera=(), microphone=(), geolocation=()", PERMISSIONS_REFS),
    _web_spec("web.referrer_policy_missing", "referrer-policy", "Weak or missing Referrer-Policy", "low", "high",
              "always", "curl -sI <URL> | grep -i referrer-policy",
              "Set header: Referrer-Policy: strict-origin-when-cross-origin", REFERRER_REFS),
    _web_spec("web.x_content_type_options_missing", "x-content-type-options",
              "Invalid or missing X-Content-Type-Options", "low", "high", "always",
              "curl -sI <URL> | grep -i x-content-type-options", "Set header: X-Content-Type-Options: nosniff",
              XCTO_REFS),
    _web_spec("web.framing_missing", "framing", "Weak or missing framing protection", "medium", "high",
              "HTML response", "curl -sI <URL> | grep -iE 'x-frame-options|content-security-policy'",
              "Set CSP frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY", FRAMING_REFS),
    _web_spec("web.cookies_insecure", "set-cookie", "Cookies missing security attributes", "medium", "high",
              "always", "curl -sI <URL> | grep -i set-cookie",
              "Add Secure, HttpOnly, and SameSite=Lax (or SameSite=Strict) to every Set-Cookie header.", COOKIE_REFS),
    _web_spec("web.cookies_cache_control", "cache-control", "Missing Cache-Control on Set-Cookie response", "low",
              "high", "always", "curl -sI <URL> | grep -iE 'set-cookie|cache-control'",
              "Prefer not issuing cookies on public pages; set Cache-Control: no-store only on "
              "authenticated/session responses.", CACHE_REFS),
    _web_spec("web.cors_permissive", "access-control-allow-origin", "Permissive CORS policy", "high", "high",
              "always", "curl -sI <URL> | grep -i access-control-allow",
              "Return an explicit allowlisted origin and never combine '*' with credentials.", CORS_REFS,
              ("low", "high")),
    _web_spec("web.server_disclosure", "server", "Server or framework version disclosed", "low", "high", "always",
              "curl -sI <URL> | grep -iE '^(server|x-powered-by):'",
              "Configure the server/framework to omit version numbers from Server and X-Powered-By headers.",
              DISCLOSURE_REFS),
    _web_spec("web.tls_invalid", "certificate", "TLS certificate verification failed", "high", "high", "HTTPS URL or in-scope HTTPS final URL (--follow-redirects)",
              _TLS_VERIFY, "Install a valid certificate trusted by clients for this hostname.", TLS_REFS),
    _web_spec("web.tls_expiring", "certificate", "TLS certificate expires soon", "low", "high", "HTTPS URL or in-scope HTTPS final URL (--follow-redirects)",
              _TLS_VERIFY, "Renew and install a valid TLS certificate before it expires.", TLS_REFS, ("low", "high")),
    _web_spec("web.tls_version", "tls", "Deprecated TLS protocol negotiated", "high", "high", "HTTPS URL or in-scope HTTPS final URL (--follow-redirects)",
              _TLS_VERIFY, "Disable TLS 1.0/1.1 and configure the server for TLS 1.2 and TLS 1.3.", TLS_REFS),
    _web_spec("web.tls_cipher", "tls", "Weak TLS cipher negotiated", "medium", "medium", "HTTPS URL or in-scope HTTPS final URL (--follow-redirects)", _TLS_VERIFY,
              "Configure strong AEAD cipher suites (ECDHE with AES-GCM or ChaCha20-Poly1305).", TLS_REFS),
    _web_spec("web.tls_legacy_protocols", "tls", "Legacy TLS protocols accepted", "high", "high",
              "HTTPS URL or in-scope HTTPS final URL, with --profile deep", "openssl s_client -tls1_1 -connect <HOST>:<PORT> -servername <HOST> </dev/null",
              "Disable TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.", TLS_REFS),
)
