"""Scope-enforced DNS resolver using dnspython."""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from reconflow.core.task_manager import CancellationToken, RateLimiter
from reconflow.modules.dns.models import DnsHostResolution, DnsResolutionStatus
from reconflow.scope.scope_manager import ScopeManager

SUPPORTED_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


def _extract_cname_chain_from_response(answer: Any, origin_host: str) -> list[str]:
    """Extract ordered CNAME targets from a dnspython Answer's response section."""
    chain: list[str] = []
    response = getattr(answer, "response", None)
    if response is None:
        return chain

    rrsets = getattr(response, "answer", []) or []
    cname_map: dict[str, str] = {}
    for rrset in rrsets:
        rtype = getattr(rrset, "rdtype", None)
        if str(rtype) == "5" or getattr(dns.rdatatype, "to_text", lambda x: "")(rtype) == "CNAME":
            owner = str(rrset.name).rstrip(".").lower()
            for rdata in rrset:
                target = str(getattr(rdata, "target", rdata)).rstrip(".").lower()
                if owner and target:
                    cname_map[owner] = target

    current = origin_host.rstrip(".").lower()
    seen: set[str] = {current}
    for _ in range(10):
        nxt = cname_map.get(current)
        if not nxt or nxt in seen:
            break
        chain.append(nxt)
        seen.add(nxt)
        current = nxt
    return chain


class DnsResolver:
    """Performs scope-gated multi-record DNS lookups via dnspython."""

    def __init__(
        self,
        scope_manager: ScopeManager,
        *,
        resolver: dns.resolver.Resolver | None = None,
        timeout_seconds: float = 5.0,
        rate_limiter: RateLimiter | None = None,
        cancellation: CancellationToken | None = None,
    ) -> None:
        self._scope_manager = scope_manager
        self._rate_limiter = rate_limiter
        self._cancellation = cancellation
        if resolver is not None:
            self._resolver = resolver
        else:
            self._resolver = dns.resolver.Resolver()
            self._resolver.timeout = timeout_seconds
            self._resolver.lifetime = timeout_seconds

    def _query_single(
        self,
        hostname: str,
        rdtype: str,
    ) -> tuple[list[str], int | None, list[str], str | None, str | None]:
        """Execute one DNS query and classify errors cleanly."""
        if self._cancellation is not None:
            self._cancellation.raise_if_cancelled()
        if self._rate_limiter is not None:
            self._rate_limiter.acquire(self._cancellation)

        try:
            answer = self._resolver.resolve(hostname, rdtype)
        except dns.resolver.NXDOMAIN as exc:
            return [], None, [], "NXDOMAIN", str(exc)
        except dns.resolver.NoAnswer as exc:
            return [], None, [], "NoAnswer", str(exc)
        except dns.exception.Timeout as exc:
            return [], None, [], "Timeout", str(exc)
        except dns.resolver.NoNameservers as exc:
            err_kind = "SERVFAIL" if "servfail" in str(exc).lower() else "NoNameservers"
            return [], None, [], err_kind, str(exc)
        except dns.exception.DNSException as exc:
            return [], None, [], "DNSException", str(exc)

        ttl = getattr(getattr(answer, "rrset", None), "ttl", None)
        values: list[str] = []
        for rdata in answer:
            if rdtype == "CNAME":
                values.append(str(getattr(rdata, "target", rdata)).rstrip(".").lower())
            elif rdtype == "MX":
                exchange = str(getattr(rdata, "exchange", rdata)).rstrip(".").lower()
                pref = getattr(rdata, "preference", "")
                values.append(f"{pref} {exchange}".strip())
            elif rdtype == "NS":
                values.append(str(getattr(rdata, "target", rdata)).rstrip(".").lower())
            elif rdtype == "TXT":
                strings = getattr(rdata, "strings", None)
                if strings:
                    decoded = "".join(
                        s.decode("utf-8", errors="replace") if isinstance(s, bytes) else str(s)
                        for s in strings
                    )
                    values.append(decoded)
                else:
                    values.append(str(rdata).strip('"'))
            else:
                values.append(str(rdata).strip())

        chain = _extract_cname_chain_from_response(answer, hostname)
        return values, ttl, chain, None, None

    def resolve_host(
        self,
        hostname: str,
        *,
        record_types: tuple[str, ...] = SUPPORTED_RECORD_TYPES,
    ) -> DnsHostResolution:
        """Resolve requested DNS record types for an authorized hostname."""
        decision = self._scope_manager.authorize_host(hostname)
        if not decision.allowed or decision.normalized_target is None:
            return DnsHostResolution(
                hostname=hostname,
                status="skipped_out_of_scope",
                error_type="ScopeViolation",
                error_message=decision.reason,
            )

        norm_host = decision.normalized_target
        records_by_type: dict[str, list[str]] = {rt: [] for rt in SUPPORTED_RECORD_TYPES}
        ttls: dict[str, int] = {}
        cname_chain: list[str] = []
        errors: list[tuple[str, str]] = []
        record_errors: dict[str, str] = {}
        any_resolved = False

        for rdtype in record_types:
            values, ttl, resp_chain, err_type, err_msg = self._query_single(norm_host, rdtype)
            if values:
                any_resolved = True
                records_by_type[rdtype] = sorted(set(values)) if rdtype != "CNAME" else values
                if ttl is not None:
                    ttls[rdtype] = ttl
            for hop in resp_chain:
                if hop not in cname_chain:
                    cname_chain.append(hop)
            if err_type:
                errors.append((err_type, err_msg or err_type))
                record_errors[rdtype] = err_type

        for cname_val in records_by_type["CNAME"]:
            if cname_val not in cname_chain:
                cname_chain.insert(0, cname_val)

        status: DnsResolutionStatus
        primary_err_type: str | None = None
        primary_err_msg: str | None = None

        if any_resolved:
            status = "resolved"
        else:
            err_types = {e[0] for e in errors}
            if "NXDOMAIN" in err_types:
                status = "nxdomain"
                primary_err_type = "NXDOMAIN"
            elif "Timeout" in err_types:
                status = "timeout"
                primary_err_type = "Timeout"
            elif "SERVFAIL" in err_types or "NoNameservers" in err_types or "DNSException" in err_types:
                status = "dns_error"
                primary_err_type = next(
                    e[0]
                    for e in errors
                    if e[0] in {"SERVFAIL", "NoNameservers", "DNSException"}
                )
            elif "NoAnswer" in err_types:
                status = "no_answer"
                primary_err_type = "NoAnswer"
            else:
                status = "dns_error"
                primary_err_type = errors[0][0] if errors else "UnknownError"
            primary_err_msg = next(
                (e[1] for e in errors if e[0] == primary_err_type),
                None,
            )

        return DnsHostResolution(
            hostname=norm_host,
            status=status,
            error_type=primary_err_type,
            error_message=primary_err_msg,
            a_records=records_by_type["A"],
            aaaa_records=records_by_type["AAAA"],
            cname_records=records_by_type["CNAME"],
            mx_records=records_by_type["MX"],
            ns_records=records_by_type["NS"],
            txt_records=records_by_type["TXT"],
            ttls=ttls,
            cname_chain=cname_chain,
            record_errors=record_errors,
        )

