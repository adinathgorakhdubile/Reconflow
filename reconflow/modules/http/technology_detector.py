"""Evidence-backed passive HTTP technology fingerprinting."""

from __future__ import annotations

import re
from typing import Mapping

from reconflow.modules.http.models import TechnologyCategory, TechnologyEvidence

_SERVER_VERSION_PATTERNS: tuple[tuple[re.Pattern[str], str, TechnologyCategory], ...] = (
    (re.compile(r"\bnginx(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "nginx", "web_server"),
    (re.compile(r"\bApache(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "Apache HTTP Server", "web_server"),
    (re.compile(r"\bMicrosoft-IIS(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "Microsoft IIS", "web_server"),
    (re.compile(r"\bCaddy(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "Caddy", "web_server"),
    (re.compile(r"\bLiteSpeed\b", re.IGNORECASE), "LiteSpeed", "web_server"),
    (re.compile(r"\bcloudflare\b", re.IGNORECASE), "Cloudflare", "cdn"),
    (re.compile(r"\bAmazonS3\b", re.IGNORECASE), "Amazon S3", "cloud"),
    (re.compile(r"\bCloudFront\b", re.IGNORECASE), "AWS CloudFront", "cdn"),
    (re.compile(r"\benvoy\b", re.IGNORECASE), "Envoy", "reverse_proxy"),
    (re.compile(r"\bopenresty(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "OpenResty", "reverse_proxy"),
    (re.compile(r"\bVarnish\b", re.IGNORECASE), "Varnish", "reverse_proxy"),
)

_POWERED_BY_PATTERNS: tuple[tuple[re.Pattern[str], str, TechnologyCategory], ...] = (
    (re.compile(r"\bPHP(?:/([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "PHP", "framework"),
    (re.compile(r"\bExpress\b", re.IGNORECASE), "Express", "framework"),
    (re.compile(r"\bASP\.NET\b", re.IGNORECASE), "ASP.NET", "framework"),
    (re.compile(r"\bNext\.js(?:\s+([0-9]+(?:\.[0-9]+)*))?", re.IGNORECASE), "Next.js", "js_framework"),
    (re.compile(r"\bNuxt(?:\.js)?\b", re.IGNORECASE), "Nuxt.js", "js_framework"),
)

_HEADER_PRESENCE_RULES: tuple[tuple[str, str, TechnologyCategory, str], ...] = (
    ("cf-ray", "Cloudflare", "cdn", "Header cf-ray present"),
    ("x-amz-cf-id", "AWS CloudFront", "cdn", "Header x-amz-cf-id present"),
    ("x-amz-request-id", "AWS S3 / AWS", "cloud", "Header x-amz-request-id present"),
    ("x-fastly-request-id", "Fastly", "cdn", "Header x-fastly-request-id present"),
    ("x-vercel-id", "Vercel", "cloud", "Header x-vercel-id present"),
    ("x-nf-request-id", "Netlify", "cloud", "Header x-nf-request-id present"),
    ("x-akamai-transformed", "Akamai", "cdn", "Header x-akamai-transformed present"),
)

_BODY_PATTERNS: tuple[tuple[re.Pattern[str], str, TechnologyCategory, str], ...] = (
    (
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress(?:\s+([0-9]+(?:\.[0-9]+)*))?["\']', re.IGNORECASE),
        "WordPress",
        "cms",
        "Meta generator tag",
    ),
    (
        re.compile(r"/wp-content/|/wp-includes/", re.IGNORECASE),
        "WordPress",
        "cms",
        "WordPress asset path in HTML",
    ),
    (
        re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']Drupal(?:\s+([0-9]+(?:\.[0-9]+)*))?["\']', re.IGNORECASE),
        "Drupal",
        "cms",
        "Meta generator tag",
    ),
    (
        re.compile(r"/_next/static/", re.IGNORECASE),
        "Next.js",
        "js_framework",
        "Next.js _next/static asset path",
    ),
    (
        re.compile(r'data-reactroot|__REACT_DEVTOOLS_GLOBAL_HOOK__|react(?:\.production\.min)?\.js', re.IGNORECASE),
        "React",
        "js_framework",
        "React marker in HTML",
    ),
    (
        re.compile(r'ng-version=["\']([0-9]+(?:\.[0-9]+)*)["\']', re.IGNORECASE),
        "Angular",
        "js_framework",
        "Angular ng-version attribute",
    ),
    (
        re.compile(r"csrfmiddlewaretoken", re.IGNORECASE),
        "Django",
        "framework",
        "Django csrfmiddlewaretoken marker",
    ),
)

_COOKIE_PREFIX_RULES: tuple[tuple[str, str, TechnologyCategory], ...] = (
    ("phpsessid", "PHP", "framework"),
    ("jsessionid", "Java Servlet / Spring", "framework"),
    ("asp.net_sessionid", "ASP.NET", "framework"),
    ("csrftoken", "Django", "framework"),
    ("laravel_session", "Laravel", "framework"),
)

_EXTERNAL_TECH_CATEGORIES: dict[str, TechnologyCategory] = {
    "nginx": "web_server",
    "apache": "web_server",
    "apache http server": "web_server",
    "iis": "web_server",
    "microsoft iis": "web_server",
    "caddy": "web_server",
    "cloudflare": "cdn",
    "cloudfront": "cdn",
    "aws cloudfront": "cdn",
    "fastly": "cdn",
    "akamai": "cdn",
    "varnish": "reverse_proxy",
    "envoy": "reverse_proxy",
    "wordpress": "cms",
    "drupal": "cms",
    "react": "js_framework",
    "next.js": "js_framework",
    "vue.js": "js_framework",
    "angular": "js_framework",
    "django": "framework",
    "laravel": "framework",
    "express": "framework",
    "php": "framework",
    "asp.net": "framework",
    "vercel": "cloud",
    "netlify": "cloud",
    "amazon s3": "cloud",
}


class TechnologyDetector:
    """Identifies observable technologies from HTTP headers, cookies, HTML, and httpx tech."""

    def detect(
        self,
        *,
        headers: Mapping[str, str],
        raw_set_cookies: str | None = None,
        body: str = "",
        external_techs: list[str] | None = None,
    ) -> list[TechnologyEvidence]:
        """Extract deduplicated TechnologyEvidence entries without guessing versions."""
        normalized_headers = {k.strip().lower(): v.strip() for k, v in headers.items()}
        detected: dict[tuple[str, TechnologyCategory], TechnologyEvidence] = {}

        def _add(item: TechnologyEvidence) -> None:
            key = (item.name.lower(), item.category)
            existing = detected.get(key)
            if existing is None:
                detected[key] = item
                return
            # Prefer versioned / higher-confidence evidence if discovered
            if existing.version is None and item.version is not None:
                detected[key] = item

        server_val = normalized_headers.get("server", "")
        if server_val:
            for pattern, tech_name, cat in _SERVER_VERSION_PATTERNS:
                match = pattern.search(server_val)
                if match:
                    version = match.group(1) if match.lastindex else None
                    _add(
                        TechnologyEvidence(
                            name=tech_name,
                            category=cat,
                            version=version,
                            confidence="high",
                            evidence=f"Header Server: {server_val}",
                        )
                    )

        powered_by = normalized_headers.get("x-powered-by", "")
        if powered_by:
            for pattern, tech_name, cat in _POWERED_BY_PATTERNS:
                match = pattern.search(powered_by)
                if match:
                    version = match.group(1) if match.lastindex else None
                    _add(
                        TechnologyEvidence(
                            name=tech_name,
                            category=cat,
                            version=version,
                            confidence="high",
                            evidence=f"Header X-Powered-By: {powered_by}",
                        )
                    )

        via_val = normalized_headers.get("via", "")
        if via_val and "varnish" in via_val.lower():
            _add(
                TechnologyEvidence(
                    name="Varnish",
                    category="reverse_proxy",
                    version=None,
                    confidence="medium",
                    evidence=f"Header Via: {via_val}",
                )
            )

        for hdr_name, tech_name, cat, desc in _HEADER_PRESENCE_RULES:
            if hdr_name in normalized_headers:
                _add(
                    TechnologyEvidence(
                        name=tech_name,
                        category=cat,
                        version=None,
                        confidence="high",
                        evidence=desc,
                    )
                )

        if raw_set_cookies:
            low_cookie = raw_set_cookies.lower()
            for cookie_name, tech_name, cat in _COOKIE_PREFIX_RULES:
                if f"{cookie_name}=" in low_cookie:
                    _add(
                        TechnologyEvidence(
                            name=tech_name,
                            category=cat,
                            version=None,
                            confidence="medium",
                            evidence=f"Cookie name '{cookie_name}' observed",
                        )
                    )

        if body:
            snippet = body[:131072]
            for pattern, tech_name, cat, desc in _BODY_PATTERNS:
                match = pattern.search(snippet)
                if match:
                    version = match.group(1) if match.lastindex else None
                    _add(
                        TechnologyEvidence(
                            name=tech_name,
                            category=cat,
                            version=version,
                            confidence="medium" if version is None else "high",
                            evidence=desc,
                        )
                    )

        for raw_tech in external_techs or []:
            cleaned = raw_tech.strip()
            if not cleaned:
                continue
            name_part = cleaned
            version_part: str | None = None
            if ":" in cleaned:
                # ProjectDiscovery httpx sometimes formats tech as 'Name:Version'
                left, right = cleaned.split(":", 1)
                name_part = left.strip()
                if right.strip() and re.match(r"^[0-9]+(?:\.[0-9]+)*$", right.strip()):
                    version_part = right.strip()
            cat = _EXTERNAL_TECH_CATEGORIES.get(name_part.lower(), "framework")
            _add(
                TechnologyEvidence(
                    name=name_part,
                    category=cat,
                    version=version_part,
                    confidence="medium",
                    evidence=f"ProjectDiscovery httpx tech-detect: {cleaned}",
                )
            )

        return sorted(detected.values(), key=lambda t: (t.category, t.name.lower()))

