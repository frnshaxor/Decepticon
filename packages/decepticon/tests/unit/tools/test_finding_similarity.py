"""Tests for weighted finding similarity and gap dimensions."""

from __future__ import annotations

import json

from decepticon.tools.reporting.finding_dedupe import (
    character_similarity,
    token_similarity,
    weighted_similarity,
)
from decepticon.tools.research.coverage_ledger import finding_quality_gaps


def test_token_and_character_similarity():
    assert token_similarity("sql injection login", "login sql injection") == 1.0
    assert token_similarity("", "x") == 0.0
    assert character_similarity("abc", "abc") == 1.0
    assert 0.0 <= character_similarity("abc", "abd") < 1.0


def test_weighted_similarity_components():
    same = weighted_similarity(
        "SQL injection in login",
        "SQL injection in login",
        category_a="sqli",
        category_b="sqli",
        endpoint_a="https://x/login",
        endpoint_b="https://x/login",
    )
    assert same["score"] == 1.0
    assert same["category_match"] and same["endpoint_match"]

    title_only = weighted_similarity("SQL injection in login", "SQL injection in login")
    assert title_only["score"] == 0.5

    unrelated = weighted_similarity(
        "SQL injection", "Open redirect", category_a="sqli", category_b="redirect"
    )
    assert unrelated["score"] < 0.2


def test_find_similar_findings_ranks(tmp_path, monkeypatch):
    monkeypatch.setenv("DECEPTICON_WORKSPACE_PATH", str(tmp_path))
    findings = tmp_path / "findings"
    findings.mkdir()
    (findings / "vuln-1.json").write_text(
        json.dumps(
            {
                "id": "FIND-01",
                "title": "SQL injection in login form",
                "category": "sqli",
                "severity": "high",
                "endpoint_id": "https://x/login",
            }
        )
    )
    (findings / "vuln-2.json").write_text(
        json.dumps({"id": "FIND-02", "title": "Open redirect", "category": "redirect"})
    )

    from decepticon.tools.reporting.finding_dedupe import find_similar_findings

    data = json.loads(
        find_similar_findings.invoke(
            {
                "title": "SQL injection on login",
                "category": "sqli",
                "endpoint_id": "https://x/login",
                "threshold": 0.4,
            }
        )
    )
    assert [m["finding_id"] for m in data["matches"]] == ["FIND-01"]
    assert data["matches"][0]["score"] > 0.4


def test_finding_quality_gaps_dimensions():
    findings = [
        {
            "id": "F1",
            "title": "XSS",
            "status": "maybe",
            "severity": "medium",
        },
        {
            "id": "F2",
            "title": "IDOR",
            "status": "confirmed",
            "request": {"method": "GET", "url": "https://x"},
            "reproduction_steps": "1. do it",
            "impact": "read other users' data",
            "severity_reason": "cross-tenant",
        },
    ]
    coverage = [
        {"surface": "https://x/login", "risk_area": "authentication"},
        {"surface": "https://x/login", "risk_area": "authorization"},
    ]
    report = finding_quality_gaps(
        findings, coverage, expected_risk_areas=("authentication", "authorization", "ssrf")
    )

    assert report["findings_total"] == 2
    assert [f["id"] for f in report["findings_missing_evidence"]] == ["F1"]
    assert [f["id"] for f in report["findings_missing_reproduction"]] == ["F1"]
    assert [f["id"] for f in report["findings_missing_impact"]] == ["F1"]
    assert [f["id"] for f in report["findings_missing_severity_reason"]] == ["F1"]
    assert [f["id"] for f in report["maybe_findings"]] == ["F1"]
    assert report["risk_areas_never_recorded"] == ["ssrf"]
    assert report["untested_risk_areas_by_surface"] == {"https://x/login": ["ssrf"]}
