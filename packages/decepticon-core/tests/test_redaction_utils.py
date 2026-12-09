"""Tests for decepticon_core.utils.redaction."""

from __future__ import annotations

import json

from decepticon_core.utils.redaction import Redactor, redact_headers, redact_text


def test_bearer_and_basic_tokens():
    assert redact_text("Authorization: Bearer abc.def-123") == ("Authorization: Bearer [REDACTED]")
    assert redact_text("Authorization: Basic dXNlcjpwYXNz") == ("Authorization: Basic [REDACTED]")


def test_jwt_and_pem_and_cloud_keys():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    redacted = redact_text(f"token={jwt}")
    assert "eyJ" not in redacted and "[REDACTED" in redacted
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    assert redact_text(pem) == "[REDACTED_PRIVATE_KEY]"
    assert "AKIAIOSFODNN7EXAMPLE" not in redact_text("aws AKIAIOSFODNN7EXAMPLE")
    assert "AIza" not in redact_text("g AIzaSyA1234567890abcdefghijklmnopqrstuv")


def test_kv_and_cookie_forms():
    assert "hunter2" not in redact_text('password="hunter2"')
    assert "abc123" not in redact_text("session_id=abc123; theme=dark")
    assert "theme=dark" in redact_text("session_id=abc123; theme=dark")


def test_headers_structural_redaction():
    clean = redact_headers(
        {
            "Authorization": "Bearer topsecret",
            "Cookie": "sid=abc; csrf=def",
            "X-Api-Key": "k",
            "User-Agent": "curl/8",
        }
    )
    assert clean["Authorization"] == "Bearer [REDACTED]"
    assert "abc" not in clean["Cookie"]
    assert clean["X-Api-Key"] == "[REDACTED]"
    assert clean["User-Agent"] == "curl/8"


def test_dict_recursion_and_non_string_values():
    r = Redactor()
    clean = r.redact_dict(
        {
            "nested": {"access_token": "abc", "keep": "Bearer xyz"},
            "items": [{"client_secret": "s"}, "Bearer qqq"],
            "count": 3,
        }
    )
    assert clean["nested"]["access_token"] == "[REDACTED]"
    assert clean["nested"]["keep"] == "Bearer [REDACTED]"
    assert clean["items"][0]["client_secret"] == "[REDACTED]"
    assert clean["items"][1] == "Bearer [REDACTED]"
    assert clean["count"] == 3


def test_json_or_text_structural():
    r = Redactor()
    payload = json.dumps({"password": "p", "note": "Bearer abc"})
    out = json.loads(r.redact_json_or_text(payload))
    assert out == {"password": "[REDACTED]", "note": "Bearer [REDACTED]"}


def test_custom_patterns_and_disabled():
    r = Redactor(custom_patterns=[r"internal-\d+"])
    assert r.redact_text("id internal-42") == "id [REDACTED]"
    disabled = Redactor(enabled=False)
    assert disabled.redact_text("Bearer abc") == "Bearer abc"
