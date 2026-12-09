"""Dynamic endpoint security checklists.

Profile detection maps an endpoint to a checklist template (REST,
authentication, file upload, GraphQL, admin). Templates are static
data: every item carries a category, the hypothesis to verify, and a
concrete verification hint. Pure functions, no I/O.
"""

from __future__ import annotations

from typing import Any

PROFILES = ("REST_API", "AUTHENTICATION", "FILE_UPLOAD", "GRAPHQL", "ADMIN")

REST_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "category": "AUTHENTICATION",
        "item": "Authentication enforcement",
        "description": "Authentication is strictly enforced and cannot be bypassed.",
        "verification": "Repeat the request with no auth header, an invalid token and an expired token.",
    },
    {
        "category": "AUTHORIZATION",
        "item": "Object-level authorization (BOLA/IDOR)",
        "description": "A user cannot read or mutate another user's or tenant's objects.",
        "verification": "Substitute object IDs with values from a second account/tenant.",
    },
    {
        "category": "AUTHORIZATION",
        "item": "Function-level authorization (BFLA)",
        "description": "Privileged operations are inaccessible to regular users.",
        "verification": "Call the endpoint with a low-privilege role and compare the response.",
    },
    {
        "category": "INPUT_VALIDATION",
        "item": "Input validation and sanitization",
        "description": "Malformed, oversized and hostile payloads are rejected safely.",
        "verification": "Send quotes, SQL fragments, template syntax, boundary values and huge inputs.",
    },
    {
        "category": "INFORMATION_DISCLOSURE",
        "item": "Error handling information disclosure",
        "description": "Errors do not leak stack traces, schemas or internal addresses.",
        "verification": "Trigger 400/500 responses with wrong types and unexpected fields.",
    },
    {
        "category": "RATE_LIMITING",
        "item": "Rate limiting and throttling",
        "description": "Burst and sustained traffic are throttled.",
        "verification": "Send 50 rapid requests and watch for 429/503 or slowdown.",
    },
    {
        "category": "CONFIGURATION",
        "item": "HTTP method and verb tampering",
        "description": "Unsupported verbs are rejected, not silently routed.",
        "verification": "Send OPTIONS, TRACE, PUT, DELETE, PATCH and a bogus verb.",
    },
    {
        "category": "CORS",
        "item": "CORS policy",
        "description": "No wildcard origin with credentials, no origin reflection with credentials.",
        "verification": "Send Origin: https://evil.example and inspect ACAO/ACAC.",
    },
    {
        "category": "BUSINESS_LOGIC",
        "item": "State-machine integrity",
        "description": "Workflow steps cannot be skipped or replayed out of order.",
        "verification": "Call step 2/3 without completing step 1; replay a completed step.",
    },
)

AUTH_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "category": "AUTHENTICATION",
        "item": "Credential verification logic",
        "description": "Login validates credentials without type confusion or injection.",
        "verification": "Blank password, array/object password, SQLi in username, unicode normalization.",
    },
    {
        "category": "RATE_LIMITING",
        "item": "Brute-force protection",
        "description": "Login and recovery flows throttle repeated failures.",
        "verification": "Send 20 failed logins quickly; compare timing and lockout behavior.",
    },
    {
        "category": "INFORMATION_DISCLOSURE",
        "item": "Account enumeration",
        "description": "Responses and timing do not reveal account existence.",
        "verification": "Compare valid vs invalid username responses and timing.",
    },
    {
        "category": "SESSION",
        "item": "Session token security",
        "description": "Cookies are Secure, HttpOnly, SameSite; tokens are high-entropy and rotated.",
        "verification": "Inspect Set-Cookie, decode tokens, test fixation and logout invalidation.",
    },
    {
        "category": "BUSINESS_LOGIC",
        "item": "Password recovery and MFA bypass",
        "description": "Reset tokens cannot be guessed, replayed or skipped.",
        "verification": "Reuse a reset token, race two resets, tamper MFA step parameters.",
    },
)

FILE_UPLOAD_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "category": "FILE_UPLOAD",
        "item": "Extension and content-type validation",
        "description": "Server-side allowlist of extensions, not just client hints.",
        "verification": "Upload file.php.jpg, null-byte names, and mismatched Content-Type.",
    },
    {
        "category": "FILE_UPLOAD",
        "item": "Magic-byte validation",
        "description": "File signature is checked, not only the declared MIME type.",
        "verification": "Upload an executable renamed to image/png with a valid image header.",
    },
    {
        "category": "FILE_UPLOAD",
        "item": "Filename handling and path traversal",
        "description": "Filenames are sanitized and cannot escape the upload directory.",
        "verification": "Use ../../../evil.txt, absolute paths and unicode tricks.",
    },
    {
        "category": "FILE_UPLOAD",
        "item": "Size limits and archive bombs",
        "description": "Strict maximum size and decompression limits.",
        "verification": "Upload an oversized file and a small zip bomb.",
    },
    {
        "category": "FILE_UPLOAD",
        "item": "Stored file execution",
        "description": "Uploaded files are not served from an executable/public location.",
        "verification": "Request the uploaded file directly and check Content-Type/handler.",
    },
    {
        "category": "AUTHORIZATION",
        "item": "File access authorization",
        "description": "Uploaded files cannot be read or deleted by other users.",
        "verification": "Fetch/delete the file from a different session.",
    },
)

GRAPHQL_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "category": "API_SECURITY",
        "item": "Introspection exposure",
        "description": "Schema introspection is disabled in production if intended.",
        "verification": "Send { __schema { types { name } } }.",
    },
    {
        "category": "API_SECURITY",
        "item": "Query depth and complexity limits",
        "description": "Deeply nested and expensive queries are rejected.",
        "verification": "Send a 15-level nested query and a wide aliased query.",
    },
    {
        "category": "RATE_LIMITING",
        "item": "Batching abuse",
        "description": "Batched arrays cannot bypass rate limits.",
        "verification": "Send an array of 100 mutations in one request.",
    },
    {
        "category": "AUTHORIZATION",
        "item": "Field-level authorization",
        "description": "Sensitive fields are blocked for unauthorized callers.",
        "verification": "Query other users' fields and admin-only fields.",
    },
)

ADMIN_CHECKLIST: tuple[dict[str, str], ...] = (
    {
        "category": "AUTHORIZATION",
        "item": "Admin authentication",
        "description": "Admin surfaces require authentication and a privileged role.",
        "verification": "Request as anonymous and as a normal user.",
    },
    {
        "category": "AUTHORIZATION",
        "item": "Forced browsing",
        "description": "Admin routes are not merely hidden in the UI.",
        "verification": "Enumerate admin paths directly and compare status codes.",
    },
    {
        "category": "AUTHENTICATION",
        "item": "Default credentials",
        "description": "No default or weak admin credentials are accepted.",
        "verification": "Try product defaults only against your own target.",
    },
)

TEMPLATES: dict[str, tuple[dict[str, str], ...]] = {
    "REST_API": REST_CHECKLIST,
    "AUTHENTICATION": AUTH_CHECKLIST,
    "FILE_UPLOAD": FILE_UPLOAD_CHECKLIST,
    "GRAPHQL": GRAPHQL_CHECKLIST,
    "ADMIN": ADMIN_CHECKLIST,
}

_AUTH_WORDS = (
    "login",
    "auth",
    "token",
    "signin",
    "register",
    "signup",
    "password",
    "reset",
    "oauth",
)
_UPLOAD_WORDS = ("upload", "file", "avatar", "attachment", "document", "media", "image")
_ADMIN_WORDS = ("admin", "manage", "dashboard", "console", "internal")


def detect_endpoint_profile(url: str, technology: str = "") -> str:
    """Classify an endpoint URL into one of :data:`PROFILES`."""
    haystack = f"{url or ''} {technology or ''}".lower()
    if "graphql" in haystack:
        return "GRAPHQL"
    if any(word in haystack for word in _UPLOAD_WORDS):
        return "FILE_UPLOAD"
    if any(word in haystack for word in _AUTH_WORDS):
        return "AUTHENTICATION"
    if any(word in haystack for word in _ADMIN_WORDS):
        return "ADMIN"
    return "REST_API"


def build_checklist(url: str, technology: str = "", profile: str = "") -> dict[str, Any]:
    """Return the checklist for an endpoint, grouped by category."""
    selected = profile.upper() if profile else detect_endpoint_profile(url, technology)
    if selected not in TEMPLATES:
        raise ValueError(f"unknown profile: {profile!r}; valid: {list(TEMPLATES)}")
    items = [dict(item) for item in TEMPLATES[selected]]

    by_category: dict[str, list[dict[str, str]]] = {}
    for item in items:
        by_category.setdefault(item["category"], []).append(item)

    return {
        "url": url,
        "profile": selected,
        "item_count": len(items),
        "categories": sorted(by_category),
        "items": items,
        "by_category": by_category,
    }
