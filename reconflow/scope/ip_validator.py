"""IPv4/IPv6 CIDR authorization and shared/non-public infrastructure checks."""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from reconflow.core.config_loader import NetworkScanningConfig

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_ip(raw_ip: str) -> IPAddress:
    """Parse an IPv4 or IPv6 literal (stripping optional URL brackets)."""
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        raise ValueError(f"Scoped/zone-ID IP addresses are not permitted: {raw_ip!r}")
    return ipaddress.ip_address(cleaned)


def is_non_public_ip(addr: IPAddress) -> bool:
    """Return True if an IP is private, loopback, link-local, multicast, reserved, or unspecified."""
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None and is_non_public_ip(mapped):
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


class IPValidator:
    """Validates IPv4 and IPv6 addresses against authorized CIDRs and infrastructure policy."""

    def __init__(
        self,
        network_config: NetworkScanningConfig,
        *,
        scan_third_party_infrastructure: bool = False,
        authorized_ip_cidrs: list[str] | None = None,
    ) -> None:
        self._network_config = network_config
        self._scan_third_party = scan_third_party_infrastructure
        self._authorized_network_cidrs: list[IPNetwork] = [
            ipaddress.ip_network(cidr, strict=False)
            for cidr in network_config.authorized_cidrs
        ]
        self._authorized_http_cidrs: list[IPNetwork] = [
            ipaddress.ip_network(cidr, strict=False)
            for cidr in (authorized_ip_cidrs or [])
        ]

    @staticmethod
    def _find_matching_cidr(addr: IPAddress, networks: list[IPNetwork]) -> IPNetwork | None:
        for net in networks:
            if addr.version == net.version and addr in net:
                return net
        return None

    def matching_cidr(self, addr: IPAddress) -> IPNetwork | None:
        """Return the matching authorized network-scanning CIDR if present, else None."""
        return self._find_matching_cidr(addr, self._authorized_network_cidrs)

    def matching_http_cidr(self, addr: IPAddress) -> IPNetwork | None:
        """Return the matching authorized HTTP IP CIDR if present, else None."""
        return self._find_matching_cidr(addr, self._authorized_http_cidrs)

    def is_port_allowed_for_network(self, port: int, protocol: str = "tcp") -> tuple[bool, str]:
        """Verify whether a port/protocol is permitted for network scanning."""
        if not self._network_config.enabled:
            return False, "Network scanning is disabled in scope configuration."
        proto = protocol.strip().lower()
        if proto == "udp" and not self._network_config.allow_udp:
            return False, "UDP scanning is disabled unless explicitly authorized."
        if proto not in {"tcp", "udp"}:
            return False, f"Unsupported network scan protocol: {protocol!r}"
        if port < 1 or port > 65535:
            return False, f"Invalid port number: {port}"
        if not self._network_config.allowed_ports:
            return False, "No allowed_ports configured for network scanning."
        if port not in self._network_config.allowed_ports:
            return False, f"Port {port}/{proto} is not in network_scanning.allowed_ports."
        return True, f"network_port:{port}/{proto}"

    def validate_ip(
        self,
        raw_ip: str,
        *,
        for_network_scan: bool = False,
        is_shared_infra: bool = False,
    ) -> tuple[bool, str | None, str, str | None]:
        """Evaluate whether an IP address is authorized.

        Network scanning checks network_scanning.authorized_cidrs (only when enabled).
        Direct HTTP/host IP literals require restrictions.authorized_ip_cidrs.
        """
        try:
            addr = parse_ip(raw_ip)
        except ValueError as exc:
            return False, None, f"Invalid IP address {raw_ip!r}: {exc}", None

        normalized = str(addr)

        if is_shared_infra and not self._scan_third_party:
            return (
                False,
                normalized,
                "Shared or third-party infrastructure IP rejected by policy.",
                None,
            )

        if for_network_scan:
            if not self._network_config.enabled:
                return (
                    False,
                    normalized,
                    "Network scanning is disabled in scope configuration.",
                    None,
                )
            matched_net = self._find_matching_cidr(addr, self._authorized_network_cidrs)
            if matched_net is not None:
                return True, normalized, "IP matched authorized CIDR.", f"cidr:{matched_net}"
            if is_non_public_ip(addr):
                return (
                    False,
                    normalized,
                    "Non-public/special-use IP is not in authorized_cidrs.",
                    None,
                )
            return (
                False,
                normalized,
                "IP address is not covered by any authorized_cidrs rule.",
                None,
            )

        # Direct HTTP/host IP authorization requires explicit restrictions.authorized_ip_cidrs
        matched_http = self._find_matching_cidr(addr, self._authorized_http_cidrs)
        if matched_http is not None:
            return (
                True,
                normalized,
                "IP matched authorized HTTP IP CIDR.",
                f"http_cidr:{matched_http}",
            )

        if is_non_public_ip(addr):
            return (
                False,
                normalized,
                "Non-public/special-use IP is not in authorized_ip_cidrs.",
                None,
            )

        return (
            False,
            normalized,
            "IP address is not covered by any authorized_ip_cidrs rule.",
            None,
        )

    def validate_resolved_socket_ip(
        self,
        raw_ip: str,
        *,
        is_shared_infra: bool = False,
    ) -> tuple[bool, str | None, str]:
        """Validate an IP returned at connection time for an already-authorized hostname."""
        try:
            addr = parse_ip(raw_ip)
        except ValueError as exc:
            return False, None, f"Invalid resolved IP {raw_ip!r}: {exc}"

        normalized = str(addr)
        if is_shared_infra and not self._scan_third_party:
            return False, normalized, "Resolved IP belongs to third-party infrastructure."

        if is_non_public_ip(addr):
            if self._find_matching_cidr(addr, self._authorized_http_cidrs) is not None:
                return True, normalized, "Resolved non-public IP explicitly permitted."
            if (
                self._network_config.enabled
                and self._find_matching_cidr(addr, self._authorized_network_cidrs) is not None
            ):
                return True, normalized, "Resolved non-public IP permitted by network CIDR."
            return (
                False,
                normalized,
                f"Blocked SSRF/DNS-rebinding connection to non-public IP {normalized}.",
            )

        return True, normalized, "Resolved public IP permitted for authorized hostname."
