"""LLM-judge finding deduplication.

Compares new findings against existing reports using both deterministic
(CVE×package identity) and LLM-judged (root-cause equivalence) methods.
"""

from __future__ import annotations

import difflib
import json
import os
import re
from pathlib import Path
from typing import Any

from langchain_core.tools import tool


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)


def _tokens(text: str) -> set[str]:
    return set(re.findall(r"\w+", (text or "").lower()))


def token_similarity(left: str, right: str) -> float:
    """Jaccard similarity over lowercase word tokens."""
    a, b = _tokens(left), _tokens(right)
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def character_similarity(left: str, right: str) -> float:
    """SequenceMatcher ratio over lowercased strings."""
    return difflib.SequenceMatcher(None, (left or "").lower(), (right or "").lower()).ratio()


def weighted_similarity(
    title_a: str,
    title_b: str,
    *,
    category_a: str = "",
    category_b: str = "",
    endpoint_a: str = "",
    endpoint_b: str = "",
) -> dict[str, Any]:
    """Multi-factor finding similarity: title 50%, category 30%, endpoint 20%."""
    char = character_similarity(title_a, title_b)
    token = token_similarity(title_a, title_b)
    title_score = 0.5 * char + 0.5 * token
    category_score = (
        1.0
        if category_a and category_b and category_a.strip().lower() == category_b.strip().lower()
        else 0.0
    )
    endpoint_score = (
        1.0 if endpoint_a and endpoint_b and endpoint_a.strip() == endpoint_b.strip() else 0.0
    )
    overall = 0.5 * title_score + 0.3 * category_score + 0.2 * endpoint_score

    factors: list[str] = []
    if title_score > 0.4:
        factors.append(f"title similarity {int(title_score * 100)}%")
    if category_score:
        factors.append("identical category")
    if endpoint_score:
        factors.append("same endpoint")
    return {
        "score": round(overall, 4),
        "percentage": round(overall * 100, 1),
        "title_score": round(title_score, 4),
        "category_match": bool(category_score),
        "endpoint_match": bool(endpoint_score),
        "factors": factors,
    }


def _workspace() -> Path:
    return Path(os.environ.get("DECEPTICON_WORKSPACE_PATH", "/workspace"))


def _findings_path() -> Path:
    return _workspace() / "findings"


def _load_findings() -> list[dict]:
    d = _findings_path()
    if not d.exists():
        return []
    findings = []
    for p in sorted(d.glob("vuln-*.json")):
        try:
            f = json.loads(p.read_text("utf-8"))
            if not f.get("deleted"):
                findings.append(f)
        except Exception:
            pass
    return findings


@tool
def check_duplicate(
    title: str,
    description: str,
    cve_ids: str = "",
    finding_class: str = "dynamic",
    target_surface: str = "",
    category: str = "",
) -> str:
    """Check if a finding is likely a duplicate of an existing one.

    WHEN TO USE: Before filing a new finding, check if it duplicates one
    already filed. Uses deterministic matching for dependency CVEs and
    heuristic root-cause matching for dynamic findings.

    Args:
        title: The finding title
        description: The finding description
        cve_ids: Comma-separated CVE IDs
        finding_class: dynamic or dependency_cve
        target_surface: The endpoint/surface being tested
        category: Vulnerability category (e.g. sqli, xss, idor) used by the
            weighted similarity score.
    """
    existing = _load_findings()
    if not existing:
        return _json({"is_duplicate": False, "reason": "no existing findings"})

    cve_list = [c.strip() for c in cve_ids.split(",") if c.strip()] if cve_ids else []

    # Deterministic: CVE×finding_class identity for dependency findings
    if finding_class == "dependency_cve" and cve_list:
        for f in existing:
            if f.get("finding_class") == "dependency_cve":
                existing_cves = set(f.get("cve_ids", []))
                if set(cve_list) & existing_cves:
                    return _json(
                        {
                            "is_duplicate": True,
                            "duplicate_of": f["id"],
                            "match_type": "cve_identity",
                            "matched_cves": list(set(cve_list) & existing_cves),
                            "recommendation": f"Use update_finding('{f['id']}', ...) to add new information",
                        }
                    )

    # Heuristic: title/description similarity for dynamic findings
    title_lower = title.lower()
    desc_words = set(description.lower().split())

    for f in existing:
        # Exact title match
        if f.get("title", "").lower() == title_lower:
            return _json(
                {
                    "is_duplicate": True,
                    "duplicate_of": f["id"],
                    "match_type": "exact_title",
                    "recommendation": f"Use update_finding('{f['id']}', ...) instead of filing a new finding",
                }
            )

        # Weighted multi-factor similarity: title 50%, category 30%, endpoint 20%.
        weighted = weighted_similarity(
            title,
            f.get("title", ""),
            category_a=category,
            category_b=f.get("category", ""),
            endpoint_a=target_surface,
            endpoint_b=f.get("endpoint_id") or f.get("target_surface", ""),
        )
        if weighted["score"] >= 0.85:
            return _json(
                {
                    "is_duplicate": True,
                    "duplicate_of": f["id"],
                    "match_type": "weighted_similarity",
                    "similarity": weighted,
                    "recommendation": f"Use update_finding('{f['id']}', ...) instead of filing a new finding",
                }
            )

        # High word overlap in description
        existing_words = set(f.get("description", "").lower().split())
        if existing_words and desc_words:
            overlap = len(desc_words & existing_words) / max(len(desc_words), 1)
            if overlap > 0.7:
                return _json(
                    {
                        "is_duplicate": True,
                        "duplicate_of": f["id"],
                        "match_type": "description_similarity",
                        "overlap": round(overlap, 2),
                        "recommendation": f"Review finding '{f['id']}' — descriptions are {int(overlap * 100)}% similar",
                    }
                )

        # Same endpoint/surface + same CWE pattern
        if target_surface and target_surface in f.get("description", ""):
            return _json(
                {
                    "is_duplicate": False,
                    "potential_related": f["id"],
                    "match_type": "same_surface",
                    "note": "Same surface but possibly different root cause — review before filing",
                }
            )

    return _json(
        {"is_duplicate": False, "reason": "no matches found", "existing_count": len(existing)}
    )


@tool
def dedupe_all_findings() -> str:
    """Scan all findings for potential duplicates.

    WHEN TO USE: Before finishing an engagement, scan for duplicates
    that may have been filed by parallel agents.
    """
    findings = _load_findings()
    potential_dupes = []

    for i, f1 in enumerate(findings):
        for f2 in findings[i + 1 :]:
            # CVE overlap
            cves1 = set(f1.get("cve_ids", []))
            cves2 = set(f2.get("cve_ids", []))
            if cves1 and cves2 and cves1 & cves2:
                potential_dupes.append(
                    {
                        "finding_a": f1["id"],
                        "finding_b": f2["id"],
                        "match_type": "shared_cves",
                        "shared": list(cves1 & cves2),
                    }
                )
                continue

            # Title similarity
            if f1.get("title", "").lower() == f2.get("title", "").lower():
                potential_dupes.append(
                    {
                        "finding_a": f1["id"],
                        "finding_b": f2["id"],
                        "match_type": "exact_title",
                    }
                )

    return _json(
        {
            "total_findings": len(findings),
            "potential_duplicates": len(potential_dupes),
            "pairs": potential_dupes,
        }
    )


@tool
def find_similar_findings(
    title: str,
    category: str = "",
    endpoint_id: str = "",
    threshold: float = 0.5,
) -> str:
    """Rank existing findings by multi-factor similarity to a candidate.

    WHEN TO USE: Before filing a finding, to review near-duplicates that
    are too weak to auto-reject but worth merging. Scores combine title
    (character + token), category and endpoint matches.

    Args:
        title: Candidate finding title.
        category: Candidate vulnerability category.
        endpoint_id: Candidate endpoint/surface identifier.
        threshold: Minimum score (0-1) to include, default 0.5.
    """
    existing = _load_findings()
    scored = []
    for f in existing:
        weighted = weighted_similarity(
            title,
            f.get("title", ""),
            category_a=category,
            category_b=f.get("category", ""),
            endpoint_a=endpoint_id,
            endpoint_b=f.get("endpoint_id") or f.get("target_surface", ""),
        )
        if weighted["score"] >= threshold:
            scored.append(
                {
                    "finding_id": f["id"],
                    "title": f.get("title", ""),
                    "category": f.get("category", ""),
                    "severity": f.get("severity", ""),
                    **weighted,
                }
            )
    scored.sort(key=lambda item: item["score"], reverse=True)
    return _json({"candidate": title, "threshold": threshold, "matches": scored})


FINDING_DEDUPE_TOOLS = [check_duplicate, dedupe_all_findings, find_similar_findings]
