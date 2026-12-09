"""URL normalization and endpoint-path canonicalization.

Pure stdlib helpers shared by recon tooling, the endpoint catalog and
duplicate-detection logic. Nothing here performs network I/O or consults
engagement scope: callers decide what to do with the result.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Iterable

__all__ = [
    "extract_canonical_pattern",
    "normalize_path",
    "normalize_url",
    "parse_url_components",
]

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
NUMERIC_RE = re.compile(r"^\d+$")
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{24,64}$")
OPAQUE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._~-]+$")
SLUG_PART_RE = re.compile(r"^[a-z][a-z0-9]*$")

# Version/route prefixes that are words, never opaque identifiers.
DEFAULT_STATIC_SEGMENTS: frozenset[str] = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "v4",
        "auth",
        "admin",
        "oauth",
        "graphql",
        "rest",
        "public",
        "internal",
        "static",
        "assets",
        "login",
        "logout",
        "token",
        "user",
        "users",
        "account",
        "health",
    }
)


def normalize_path(path: str) -> str:
    """Collapse duplicate slashes, resolve ``.``/``..`` and drop a trailing slash.

    The path is treated as case-sensitive (RFC 3986) and is *not*
    percent-decoded: decoding is lossy for ``%2F`` and would merge
    distinct endpoints.
    """
    raw = path or "/"
    if not raw.startswith("/"):
        raw = "/" + raw

    segments: list[str] = []
    for seg in raw.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)

    return "/" + "/".join(segments)


def _looks_like_human_slug(segment: str) -> bool:
    """Heuristic: ``quarterly-summary-2025`` is a slug, not an opaque token.

    Slugs are hyphen-separated lowercase words, optionally ending in a
    four-digit year. Opaque identifiers such as ``a1b2c3d4e5f6...`` or
    ``507f1f77bcf86cd799439011`` do not satisfy this.
    """
    if "-" not in segment:
        return False
    parts = segment.split("-")
    if not parts:
        return False
    if len(parts[-1]) == 4 and parts[-1].isdigit():
        parts = parts[:-1]
    return bool(parts) and all(SLUG_PART_RE.match(p) for p in parts)


def extract_canonical_pattern(
    path: str,
    *,
    token_min_length: int = 20,
    static_segments: Iterable[str] = DEFAULT_STATIC_SEGMENTS,
    tokenize_opaque_segments: bool = True,
) -> str:
    """Parameterize a path into a stable endpoint template.

    Examples::

        /api/users/123                 -> /api/users/{id}
        /api/v1/users/456              -> /api/v1/users/{id}
        /orders/507f1f77bcf86cd799439011 -> /orders/{id}
        /files/e9a2b8e0-...-9e32a67e8891 -> /files/{uuid}
        /reports/quarterly-summary-2025 -> /reports/quarterly-summary-2025

    ``static_segments`` names path words that must never be treated as
    opaque identifiers. ``tokenize_opaque_segments=False`` disables the
    long-random-segment heuristic entirely (only numeric/UUID/hex are
    parameterized).
    """
    static = {s.lower() for s in static_segments}
    canonical: list[str] = []

    for seg in normalize_path(path).split("/"):
        if not seg:
            continue
        if NUMERIC_RE.match(seg):
            canonical.append("{id}")
        elif UUID_RE.match(seg):
            canonical.append("{uuid}")
        elif HEX_ID_RE.match(seg):
            canonical.append("{id}")
        elif (
            tokenize_opaque_segments
            and len(seg) >= token_min_length
            and OPAQUE_SEGMENT_RE.match(seg)
            and seg.lower() not in static
            and not _looks_like_human_slug(seg)
        ):
            canonical.append("{token}")
        else:
            canonical.append(seg)

    return "/" + "/".join(canonical)


def parse_url_components(url: str) -> tuple[str, str, str, dict[str, list[str]]]:
    """Split a URL into ``(scheme, host, normalized_path, query_dict)``.

    A missing scheme defaults to ``https``. Host is lowercased and
    default ports are stripped. Query values are kept verbatim.
    """
    raw = (url or "").strip()
    if not raw:
        return "https", "", "/", {}
    if not raw.lower().startswith(("http://", "https://")):
        raw = "https://" + raw

    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    host = parsed.netloc.lower()
    if scheme == "http" and host.endswith(":80"):
        host = host[:-3]
    elif scheme == "https" and host.endswith(":443"):
        host = host[:-4]

    path = normalize_path(parsed.path)
    query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
    return scheme, host, path, query


def normalize_url(url: str) -> str:
    """Return a canonical URL spelling with deterministically sorted query keys."""
    scheme, host, path, query = parse_url_components(url)
    if not host:
        return ""

    pairs: list[tuple[str, str]] = []
    for key in sorted(query):
        for value in sorted(query[key]):
            pairs.append((key, value))

    target = f"{scheme}://{host}{path}"
    if pairs:
        target += "?" + urllib.parse.urlencode(pairs, doseq=True)
    return target
