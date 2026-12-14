"""CNAME chain inspection, third-party service attribution, and dangling indicators."""

from __future__ import annotations

from reconflow.modules.dns.models import CnameAnalysisResult, DnsHostResolution
from reconflow.scope.scope_manager import ScopeManager

# Suffix-to-provider mapping for third-party infrastructure classification.
THIRD_PARTY_CNAME_PROVIDERS: tuple[tuple[tuple[str, ...], str], ...] = (
    ((".cloudfront.net",), "AWS CloudFront"),
    ((".s3.amazonaws.com", ".s3-website-", ".amazonaws.com"), "AWS"),
    ((".elb.amazonaws.com",), "AWS ELB"),
    ((".cloudflare.net", ".cloudflare.com", ".cdn.cloudflare.net"), "Cloudflare"),
    ((".fastly.net", ".fastlylb.net"), "Fastly"),
    ((".akamaiedge.net", ".akamai.net", ".edgekey.net", ".edgesuite.net"), "Akamai"),
    ((".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net", ".azureedge.net"), "Microsoft Azure"),
    ((".github.io",), "GitHub Pages"),
    ((".herokuapp.com", ".herokudns.com"), "Heroku"),
    ((".netlify.app", ".netlify.com"), "Netlify"),
    ((".vercel.app", ".vercel-dns.com"), "Vercel"),
    ((".myshopify.com", ".shopify.com"), "Shopify"),
    ((".zendesk.com",), "Zendesk"),
    ((".hubspot.net", ".hs-sites.com"), "HubSpot"),
    ((".wpengine.com", ".wordpress.com"), "WordPress / WP Engine"),
    ((".squarespace.com", ".squarespace-dns.com"), "Squarespace"),
    ((".wixsite.com", ".wixdns.net"), "Wix"),
    ((".ghost.io",), "Ghost"),
    ((".readthedocs.io",), "Read the Docs"),
    ((".pantheonsite.io",), "Pantheon"),
)


def identify_third_party_provider(hostname: str) -> str | None:
    """Identify a known third-party hosting/CDN/SaaS provider from a CNAME target."""
    norm = hostname.strip().rstrip(".").lower()
    for suffixes, provider in THIRD_PARTY_CNAME_PROVIDERS:
        if any(norm == suffix.lstrip(".") or norm.endswith(suffix) for suffix in suffixes):
            return provider
    return None


class CnameAnalyzer:
    """Analyzes CNAME chains for external targets and potential dangling DNS indicators."""

    def __init__(self, scope_manager: ScopeManager) -> None:
        self._scope_manager = scope_manager

    def analyze(self, resolution: DnsHostResolution) -> CnameAnalysisResult:
        """Inspect a host's CNAME chain and resolution status."""
        chain = list(resolution.cname_chain)
        for target in resolution.cname_records:
            if target not in chain:
                chain.insert(0, target)

        if not chain:
            return CnameAnalysisResult(hostname=resolution.hostname)

        final_target = chain[-1]
        provider: str | None = None
        for hop in chain:
            matched = identify_third_party_provider(hop)
            if matched:
                provider = matched

        dest_decision = self._scope_manager.authorize_host(
            final_target,
            is_third_party=provider is not None,
            third_party_provider=provider,
        )
        is_external = not dest_decision.allowed or provider is not None

        has_ip_answers = bool(resolution.a_records or resolution.aaaa_records)
        ip_err_a = resolution.record_errors.get("A")
        ip_err_aaaa = resolution.record_errors.get("AAAA")
        non_transient_ip_miss = any(
            err in {"NXDOMAIN", "NoAnswer"} for err in (ip_err_a, ip_err_aaaa)
        )
        transient_ip_err = any(
            err in {"Timeout", "NoNameservers", "DNSException"}
            for err in (ip_err_a, ip_err_aaaa)
        )
        dangling_indicator = bool(
            is_external
            and not has_ip_answers
            and not transient_ip_err
            and (non_transient_ip_miss or resolution.status in {"nxdomain", "no_answer"})
        )
        takeover_note: str | None = None
        if dangling_indicator:
            takeover_note = (
                "Potential dangling DNS indicator (external CNAME without A/AAAA resolution). "
                "Manual verification required; a CNAME record alone does not prove subdomain takeover."
            )

        return CnameAnalysisResult(
            hostname=resolution.hostname,
            cname_chain=chain,
            final_target=final_target,
            is_external=is_external,
            third_party_provider=provider,
            dangling_indicator=dangling_indicator,
            takeover_note=takeover_note,
        )

