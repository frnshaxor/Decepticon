"""Tests for evidence-backed cURL PoC generation."""

from __future__ import annotations

import json

from decepticon.tools.reporting.poc_builder import (
    NOT_PROVIDED,
    append_query,
    build_curl_command,
    summarize_request,
)


def test_append_query_preserves_existing():
    assert append_query("https://x/a?z=1", {"a": "2", "b": ["3", "4"]}) == (
        "https://x/a?z=1&a=2&b=3&b=4"
    )
    assert append_query("https://x/a", None) == "https://x/a"


def test_build_curl_quotes_shell_metacharacters():
    command = build_curl_command(
        "post",
        "https://x/api?q=1",
        {"Content-Type": "application/json", "X-Note": "a b; rm -rf /"},
        '{"a": "b c"}',
    )
    assert command.startswith("curl -sS -i -X POST")
    assert "'X-Note: a b; rm -rf /'" in command
    assert "--data-raw" in command
    assert '\'{"a": "b c"}\'' in command


def test_build_curl_requires_url():
    try:
        build_curl_command("GET", "")
    except ValueError as exc:
        assert "url" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


def test_summarize_request_nested_and_string_headers():
    nested = summarize_request(
        {
            "title": "t",
            "request": {
                "method": "put",
                "url": "https://x/a",
                "headers": '{"X-A": "1"}',
                "body": {"k": "v"},
            },
        }
    )
    assert nested["method"] == "PUT"
    assert nested["headers"] == {"X-A": "1"}
    assert json.loads(nested["body"]) == {"k": "v"}


def test_generate_curl_poc_tool_errors_and_success():
    from decepticon.tools.reporting.poc_builder import generate_curl_poc

    bad = json.loads(
        generate_curl_poc.invoke({"method": "GET", "url": "https://x", "headers_json": "{"})
    )
    assert "error" in bad

    ok = json.loads(
        generate_curl_poc.invoke(
            {"method": "GET", "url": "https://x/a", "query_json": '{"page": 2}'}
        )
    )
    assert "page=2" in ok["curl"]


def test_generate_finding_poc_marks_missing_url():
    from decepticon.tools.reporting.poc_builder import generate_finding_poc

    data = json.loads(generate_finding_poc.invoke({"finding_json": json.dumps({"title": "t"})}))
    assert data["url"] == NOT_PROVIDED
    assert data["curl"] == NOT_PROVIDED
    assert data["severity"] == NOT_PROVIDED
