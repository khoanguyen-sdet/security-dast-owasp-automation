import os
import pytest
import requests

TARGET_URL = os.getenv("TARGET_URL", "https://example.com")


@pytest.fixture(scope="module")
def response() -> requests.Response:
    return requests.get(TARGET_URL, timeout=15)


def test_hsts_header_present(response: requests.Response) -> None:
    if TARGET_URL.startswith("https://"):
        hsts = response.headers.get("Strict-Transport-Security", "")
        assert "max-age=" in hsts.lower(), "Missing or weak HSTS header"


def test_no_server_version_leak(response: requests.Response) -> None:
    powered_by = response.headers.get("X-Powered-By", "")
    assert powered_by == "", f"X-Powered-By header leaks tech stack: {powered_by}"


def test_clickjacking_protection(response: requests.Response) -> None:
    xfo = response.headers.get("X-Frame-Options", "").upper()
    csp = response.headers.get("Content-Security-Policy", "").lower()
    assert xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp, (
        "Missing clickjacking protection (X-Frame-Options or CSP frame-ancestors)"
    )


def test_mime_sniffing_disabled(response: requests.Response) -> None:
    assert response.headers.get("X-Content-Type-Options", "").lower() == "nosniff"
