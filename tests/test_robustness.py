"""Retries and diagnostics that keep sign-in working through edge 5xx answers and flaky transports."""

import requests
import pytest

from icp.auth import gsa, icloud
from icp.auth.gsa import GSAClient, GSAError, GSAServiceError
from icp.cli import app


class _Device:
    def meta_headers(self):
        return {}


class _Anisette:
    client_info = "<TestDevice> <testOS;1.0> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    user_agent = "test/1.0"

    def headers(self):
        return {"X-Apple-I-MD": "otp", "X-Apple-I-MD-M": "machine"}


def test_trigger_sms_factor_explains_403(monkeypatch):
    class _Forbidden:
        status_code = 403

    monkeypatch.setattr(gsa.apple_tls, "put", lambda *a, **k: _Forbidden())
    client = GSAClient(_Device(), _Anisette())

    with pytest.raises(GSAError, match="SMS verification code"):
        client.trigger_sms_factor("123", "token")


def test_gsa_login_retries_once_after_service_error(monkeypatch):
    attempts = []

    def fake_authenticate(client, username, password, twofa, *, interactive=True):
        attempts.append(interactive)
        if len(attempts) == 1:
            raise GSAServiceError("GSA init returned HTTP 503")
        return {"ok": True}

    monkeypatch.setattr(app, "GSAClient", lambda *a, **k: object())
    monkeypatch.setattr(app.auth, "authenticate", fake_authenticate)
    monkeypatch.setattr(app.time, "sleep", lambda seconds: None)

    _, spd = app._gsa_login(None, None, "u", "p", lambda kind: "", interactive=False)

    assert attempts == [False, False]
    assert spd == {"ok": True}


def test_gsa_login_gives_up_after_one_retry(monkeypatch):
    attempts = []

    def fake_authenticate(*args, **kwargs):
        attempts.append(1)
        raise GSAServiceError("GSA init returned HTTP 503")

    monkeypatch.setattr(app, "GSAClient", lambda *a, **k: object())
    monkeypatch.setattr(app.auth, "authenticate", fake_authenticate)
    monkeypatch.setattr(app.time, "sleep", lambda seconds: None)

    with pytest.raises(GSAServiceError):
        app._gsa_login(None, None, "u", "p", lambda kind: "", interactive=False)

    assert len(attempts) == 2


def test_post_retry_retries_transient_errors(monkeypatch):
    calls = []

    class _Ok:
        status_code = 200

    def fake_post(url, **kwargs):
        calls.append(url)
        if len(calls) < 3:
            raise requests.ConnectionError("stalled")
        return _Ok()

    monkeypatch.setattr(icloud.requests, "post", fake_post)
    monkeypatch.setattr(icloud.time, "sleep", lambda seconds: None)

    assert isinstance(icloud._post_retry("https://example.invalid", timeout=1), _Ok)
    assert len(calls) == 3


def test_post_retry_reraises_the_last_error(monkeypatch):
    def fake_post(url, **kwargs):
        raise requests.Timeout("still down")

    monkeypatch.setattr(icloud.requests, "post", fake_post)
    monkeypatch.setattr(icloud.time, "sleep", lambda seconds: None)

    with pytest.raises(requests.Timeout):
        icloud._post_retry("https://example.invalid", attempts=2, timeout=1)
