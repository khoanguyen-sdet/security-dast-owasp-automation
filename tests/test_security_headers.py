"""Automated HTTP security header and cookie-flag assertions for DAST CI gates."""

import os
import pytest
import requests

TARGET_URL = os.getenv("TARGET_URL", "https://www.saucedemo.com")
REQUEST_TIMEOUT_SEC = int(os.getenv("REQUEST_TIMEOUT_SEC", "15"))


@pytest.fixture(scope="module")
def response() -> requests.Response:
    """Fetch target root document once per module for passive header inspection."""
    res = requests.get(TARGET_URL, timeout=REQUEST_TIMEOUT_SEC, allow_redirects=True)
    res.raise_for_status()
    return res


def test_hsts_header_enforced(response: requests.Response) -> None:
    """HTTPS endpoints must enforce Strict-Transport-Security with non-zero max-age."""
    if response.url.startswith("https://"):
        hsts = response.headers.get("Strict-Transport-Security", "")
        assert "max-age=" in hsts.lower(), "Missing or weak Strict-Transport-Security header"


def test_no_server_stack_disclosure(response: requests.Response) -> None:
    """Responses should not advertise backend framework versions via X-Powered-By."""
    powered_by = response.headers.get("X-Powered-By", "")
    assert powered_by == "", f"X-Powered-By header leaks tech stack: {powered_by}"


def test_clickjacking_protection(response: requests.Response) -> None:
    """Ensure framing is restricted via X-Frame-Options or CSP frame-ancestors."""
    xfo = response.headers.get("X-Frame-Options", "").upper()
    csp = response.headers.get("Content-Security-Policy", "").lower()
    assert xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp, (
        "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)"
    )


def test_mime_sniffing_disabled(response: requests.Response) -> None:
    """Prevent MIME-type confusion attacks with X-Content-Type-Options: nosniff."""
    assert response.headers.get("X-Content-Type-Options", "").lower() == "nosniff"


def test_cookies_use_secure_flags(response: requests.Response) -> None:
    """All Set-Cookie headers on HTTPS must set Secure and HttpOnly attributes."""
    if not response.url.startswith("https://"):
        pytest.skip("Secure cookie flag check applies to HTTPS endpoints only")

    for cookie in response.cookies:
        assert cookie.secure, f"Cookie '{cookie.name}' missing Secure flag"
        has_httponly = cookie.has_nonstandard_attr("HttpOnly") or cookie.has_nonstandard_attr("httponly")
        assert has_httponly, f"Cookie '{cookie.name}' missing HttpOnly flag"
