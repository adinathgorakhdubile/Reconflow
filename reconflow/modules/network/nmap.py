"""Scope-enforced Nmap scanner wrapper and strict XML-to-JSON parser."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import defusedxml.ElementTree as DefusedET
from defusedxml.common import DefusedXmlException

from reconflow.core.config_loader import resolve_safe_path
from reconflow.core.exceptions import ToolExecutionError, ToolMissingError, ValidationError
from reconflow.core.executor import SubprocessExecutor
from reconflow.core.models import ExecutionStatus, ModuleResult, utc_now
from reconflow.modules.base import BaseModule
from reconflow.modules.dns.cname_analyzer import CnameAnalyzer
from reconflow.modules.dns.resolver import DnsResolver
from reconflow.modules.network.models import (
    NmapHostResult,
    NmapPortResult,
    NmapScanReport,
)
from reconflow.modules.network.os_detection import os_detection_args, parse_os_element
from reconflow.modules.network.service_detection import (
    parse_port_element,
    service_detection_args,
)
from reconflow.scope.ip_validator import is_non_public_ip, parse_ip
from reconflow.scope.scope_manager import ScopeManager

_FORBIDDEN_NMAP_FLAGS = frozenset(
    {"--script", "-sC", "-A", "-T4", "-T5", "-p-", "--top-ports"}
)
_XML_UNSAFE_DTD_RE = re.compile(r"<!\s*ENTITY\b|<!\s*DOCTYPE\b[^>]*\[", re.IGNORECASE)


@dataclass(frozen=True)
class NetworkScanTarget:
    """Normalized network scan target with explicit resolved IP and third-party status."""

    ip_address: str
    hostname: str | None = None
    is_third_party: bool = False
    third_party_provider: str | None = None


class NmapXmlParser:
    """Parses Nmap XML output safely with XXE and truncation checks."""

    @staticmethod
    def parse(
        xml_text: str,
        *,
        program: str,
        scan_arguments: list[str] | None = None,
        os_detection_enabled: bool = False,
        xml_path: Path | None = None,
        json_path: Path | None = None,
    ) -> NmapScanReport:
        """Parse Nmap XML into a structured NmapScanReport."""
        if not xml_text or not xml_text.strip():
            raise ToolExecutionError("Nmap XML output is empty.")
        if _XML_UNSAFE_DTD_RE.search(xml_text):
            raise ToolExecutionError(
                "Nmap XML contains prohibited DOCTYPE subset or ENTITY declarations."
            )

        try:
            root = DefusedET.fromstring(
                xml_text,
                forbid_dtd=False,
                forbid_entities=True,
                forbid_external=True,
            )
        except (ET.ParseError, DefusedXmlException) as exc:
            raise ToolExecutionError(f"Corrupted or unsafe Nmap XML: {exc}") from exc

        if root.tag != "nmaprun":
            raise ToolExecutionError(f"Unexpected Nmap XML root tag: {root.tag!r}")

        hosts: list[NmapHostResult] = []
        for host_elem in root.findall("host"):
            ip_addr: str | None = None
            for addr_elem in host_elem.findall("address"):
                addr_type = (addr_elem.get("addrtype") or "").lower()
                if addr_type in {"ipv4", "ipv6"}:
                    ip_addr = addr_elem.get("addr")
                    break
            if not ip_addr:
                continue

            hostname: str | None = None
            hn_elem = host_elem.find("hostnames/hostname")
            if hn_elem is not None:
                hostname = hn_elem.get("name")

            status_elem = host_elem.find("status")
            host_state = status_elem.get("state", "unknown") if status_elem is not None else "unknown"

            ports: list[NmapPortResult] = []
            ports_elem = host_elem.find("ports")
            if ports_elem is not None:
                for p_elem in ports_elem.findall("port"):
                    parsed_port = parse_port_element(p_elem)
                    if parsed_port is not None:
                        ports.append(parsed_port)

            os_res = None
            if os_detection_enabled or host_elem.find("os") is not None:
                os_res = parse_os_element(host_elem)

            hosts.append(
                NmapHostResult(
                    ip_address=ip_addr,
                    hostname=hostname,
                    state=host_state,
                    ports=ports,
                    os_detection=os_res,
                )
            )

        return NmapScanReport(
            program=program,
            scan_arguments=scan_arguments or [],
            nmap_version=root.get("version"),
            hosts=hosts,
            xml_path=str(xml_path) if xml_path else None,
            json_path=str(json_path) if json_path else None,
        )


class NmapScannerModule(BaseModule):
    """Disabled-by-default Nmap TCP/service/OS intelligence wrapper."""

    name = "nmap"

    def __init__(
        self,
        *,
        scope_manager: ScopeManager,
        output_dir: Path,
        executor: SubprocessExecutor,
        nmap_binary: str = "nmap",
        timeout_seconds: int = 300,
        max_rate_per_second: float = 5.0,
        dns_resolver: DnsResolver | None = None,
    ) -> None:
        super().__init__(scope_manager=scope_manager, output_dir=output_dir)
        self._executor = executor
        self._nmap_binary = nmap_binary
        self._timeout_seconds = timeout_seconds
        effective_rps = min(
            max_rate_per_second,
            scope_manager.restrictions.max_requests_per_second,
        )
        self._effective_rps = max(0.05, effective_rps)
        self._max_rate = int(self._effective_rps) if self._effective_rps >= 1.0 else None
        self._scan_delay_ms = (
            max(1000, int((1.0 / self._effective_rps) * 1000))
            if self._effective_rps < 1.0
            else None
        )
        self._dns_resolver = dns_resolver or DnsResolver(scope_manager)
        self._cname_analyzer = CnameAnalyzer(scope_manager)

    @staticmethod
    def validate_scan_args(args: Sequence[str]) -> list[str]:
        """Reject vulnerability scripts, aggressive timing, and unbounded port scans."""
        validated = SubprocessExecutor.validate_args(args)
        for token in validated:
            flag_head = token.split("=", 1)[0]
            if flag_head in _FORBIDDEN_NMAP_FLAGS or token.startswith("--script"):
                raise ValidationError(
                    f"Prohibited Nmap flag {token!r}; vulnerability/exploit/aggressive flags are forbidden."
                )
        return validated

    def _build_command(
        self,
        *,
        resolved_bin: str,
        authorized_ips: list[str],
        ports: list[int],
        protocol: str,
        service_detection: bool,
        os_detection: bool,
        xml_path: Path,
    ) -> list[str]:
        scan_flag = "-sU" if protocol == "udp" else "-sT"
        port_spec = ",".join(str(p) for p in sorted(set(ports)))
        cmd: list[str] = [
            resolved_bin,
            scan_flag,
            "-T2",
        ]
        if self._max_rate is not None:
            cmd.extend(["--max-rate", str(self._max_rate)])
        elif self._scan_delay_ms is not None:
            cmd.extend(["--scan-delay", f"{self._scan_delay_ms}ms"])
        cmd.extend(["-p", port_spec])
        cmd.extend(service_detection_args(enabled=service_detection))
        cmd.extend(os_detection_args(enabled=os_detection))
        cmd.extend(["-oX", str(xml_path), "--noninteractive", *authorized_ips])
        return self.validate_scan_args(cmd)

    def _resolve_and_authorize_targets(
        self,
        targets: Sequence[NetworkScanTarget | str],
    ) -> tuple[list[NetworkScanTarget], list[str]]:
        """Resolve hostnames and strictly validate every target IP against ScopeManager."""
        approved: list[NetworkScanTarget] = []
        seen_ips: set[str] = set()
        rejections: list[str] = []

        for item in targets:
            if isinstance(item, NetworkScanTarget):
                if item.hostname:
                    h_dec = self.scope_manager.authorize_host(
                        item.hostname,
                        is_third_party=item.is_third_party,
                        third_party_provider=item.third_party_provider,
                    )
                    if not h_dec.allowed:
                        rejections.append(f"{item.hostname}: {h_dec.reason}")
                        continue
                ip_dec = self.scope_manager.authorize_ip(
                    item.ip_address,
                    for_network_scan=True,
                    is_shared_infra=item.is_third_party,
                    third_party_provider=item.third_party_provider,
                )
                if not ip_dec.allowed or ip_dec.normalized_target is None:
                    rejections.append(f"{item.ip_address}: {ip_dec.reason}")
                    continue
                if ip_dec.normalized_target not in seen_ips:
                    seen_ips.add(ip_dec.normalized_target)
                    approved.append(
                        NetworkScanTarget(
                            ip_address=ip_dec.normalized_target,
                            hostname=item.hostname,
                            is_third_party=item.is_third_party,
                            third_party_provider=item.third_party_provider,
                        )
                    )
                continue

            # String input: either IP literal or hostname requiring resolution
            raw = item.strip()
            if not raw:
                continue
            try:
                parse_ip(raw)
                is_ip = True
            except ValueError:
                is_ip = False

            if is_ip:
                ip_dec = self.scope_manager.authorize_ip(raw, for_network_scan=True)
                if not ip_dec.allowed or ip_dec.normalized_target is None:
                    rejections.append(f"{raw}: {ip_dec.reason}")
                    continue
                if ip_dec.normalized_target not in seen_ips:
                    seen_ips.add(ip_dec.normalized_target)
                    approved.append(NetworkScanTarget(ip_address=ip_dec.normalized_target))
                continue

            host_dec = self.scope_manager.authorize_host(raw)
            if not host_dec.allowed or host_dec.normalized_target is None:
                rejections.append(f"{raw}: {host_dec.reason}")
                continue

            dns_res = self._dns_resolver.resolve_host(
                host_dec.normalized_target, record_types=("A", "AAAA", "CNAME")
            )
            cname_info = self._cname_analyzer.analyze(dns_res)
            is_third_party = bool(cname_info.is_external and cname_info.third_party_provider)
            resolved_ips = dns_res.a_records + dns_res.aaaa_records
            if not resolved_ips:
                rejections.append(f"{raw}: Hostname did not resolve to any IP address.")
                continue

            for ip_str in resolved_ips:
                try:
                    parsed = parse_ip(ip_str)
                    non_public = is_non_public_ip(parsed)
                except ValueError:
                    continue
                ip_dec = self.scope_manager.authorize_ip(
                    ip_str,
                    for_network_scan=True,
                    is_shared_infra=is_third_party,
                    third_party_provider=cname_info.third_party_provider,
                )
                if not ip_dec.allowed or ip_dec.normalized_target is None:
                    extra = " (non-public IP)" if non_public else ""
                    rejections.append(f"{raw} -> {ip_str}{extra}: {ip_dec.reason}")
                    continue
                if ip_dec.normalized_target not in seen_ips:
                    seen_ips.add(ip_dec.normalized_target)
                    approved.append(
                        NetworkScanTarget(
                            ip_address=ip_dec.normalized_target,
                            hostname=host_dec.normalized_target,
                            is_third_party=is_third_party,
                            third_party_provider=cname_info.third_party_provider,
                        )
                    )

        return approved, rejections

    def run(
        self,
        targets: Sequence[NetworkScanTarget | str],
        *,
        ports: list[int] | None = None,
        protocol: str = "tcp",
        service_detection: bool = True,
        os_detection: bool = False,
    ) -> ModuleResult:
        """Execute an authorized, conservative Nmap scan and emit XML + JSON artifacts."""
        started_at = utc_now()
        proto = protocol.strip().lower()

        if not self.scope_manager.network_scanning_enabled:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(targets) or 1,
                errors=["Network scanning is disabled by scope policy (network_scanning.enabled=false)."],
            )

        if os_detection and not self.scope_manager.allow_network_os_detection:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(targets) or 1,
                errors=["OS detection is not authorized in scope (allow_os_detection=false)."],
            )

        requested_ports = (
            list(ports) if ports is not None else self.scope_manager.allowed_network_ports
        )
        if not requested_ports:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(targets) or 1,
                errors=["No allowed ports configured for bounded network scanning."],
            )

        for port in requested_ports:
            p_dec = self.scope_manager.authorize_port(
                port, protocol=proto, for_network_scan=True
            )
            if not p_dec.allowed:
                return self._build_result(
                    status=ExecutionStatus.FAILED,
                    started_at=started_at,
                    input_count=len(targets),
                    success_count=0,
                    failure_count=len(targets) or 1,
                    errors=[p_dec.reason],
                )

        approved_targets, rejections = self._resolve_and_authorize_targets(targets)
        if not approved_targets:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(rejections) or 1,
                errors=rejections or ["No authorized IP targets available for Nmap scanning."],
            )

        try:
            resolved_nmap = str(self._executor.resolve_binary(self._nmap_binary))
        except ToolMissingError as exc:
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(approved_targets) + len(rejections),
                errors=[str(exc), *rejections],
            )

        raw_dir = resolve_safe_path(self.output_dir, "raw")
        raw_dir.mkdir(parents=True, exist_ok=True)
        xml_path = resolve_safe_path(raw_dir, "nmap_scan.xml")
        json_path = resolve_safe_path(self.output_dir, "network_scan.json")

        authorized_ips = [t.ip_address for t in approved_targets]
        cmd = self._build_command(
            resolved_bin=resolved_nmap,
            authorized_ips=authorized_ips,
            ports=requested_ports,
            protocol=proto,
            service_detection=service_detection,
            os_detection=os_detection,
            xml_path=xml_path,
        )

        # Log exact scan parameters prior to running active network scan.
        self.logger.info(
            "Starting authorized Nmap scan: program=%s ips=%s ports=%s protocol=%s service_detection=%s os_detection=%s max_rate=%s",
            self.scope_manager.program_name,
            authorized_ips,
            requested_ports,
            proto,
            service_detection,
            os_detection,
            self._max_rate,
        )

        exec_res = self._executor.run(cmd, timeout=self._timeout_seconds)
        if exec_res.stderr.strip():
            err_log = resolve_safe_path(raw_dir, "nmap.stderr.log")
            err_log.write_text(exec_res.stderr, encoding="utf-8")

        errors = list(rejections)
        if exec_res.timed_out:
            errors.append(f"Nmap scan timed out after {self._timeout_seconds}s")
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(approved_targets) + len(rejections),
                errors=errors,
                output_location=xml_path if xml_path.is_file() else None,
            )

        if exec_res.exit_code != 0:
            errors.append(
                f"Nmap exited with code {exec_res.exit_code}: {exec_res.stderr.strip()}"
            )

        # Prefer XML written to xml_path; fallback to stdout if Nmap emitted XML there in mocks
        xml_content = ""
        if xml_path.is_file():
            xml_content = xml_path.read_text(encoding="utf-8")
        elif exec_res.stdout.lstrip().startswith("<?xml") or "<nmaprun" in exec_res.stdout:
            xml_content = exec_res.stdout
            xml_path.write_text(xml_content, encoding="utf-8")

        try:
            report = NmapXmlParser.parse(
                xml_content,
                program=self.scope_manager.program_name,
                scan_arguments=cmd,
                os_detection_enabled=os_detection,
                xml_path=xml_path,
                json_path=json_path,
            )
        except ToolExecutionError as exc:
            errors.append(str(exc))
            return self._build_result(
                status=ExecutionStatus.FAILED,
                started_at=started_at,
                input_count=len(targets),
                success_count=0,
                failure_count=len(approved_targets) + len(rejections),
                errors=errors,
                output_location=xml_path if xml_path.is_file() else None,
            )

        # Attach known hostname context from our pre-scan resolution where XML lacked it
        ip_to_host = {t.ip_address: t.hostname for t in approved_targets if t.hostname}
        for host in report.hosts:
            if not host.hostname and host.ip_address in ip_to_host:
                host.hostname = ip_to_host[host.ip_address]

        json_path.write_text(
            json.dumps(report.model_dump(mode="json"), indent=2),
            encoding="utf-8",
        )

        if exec_res.exit_code != 0 or rejections:
            status = ExecutionStatus.PARTIAL if report.hosts else ExecutionStatus.FAILED
        else:
            status = ExecutionStatus.SUCCESS

        return self._build_result(
            status=status,
            started_at=started_at,
            input_count=len(targets),
            success_count=len(report.hosts),
            failure_count=len(rejections) + (1 if exec_res.exit_code != 0 else 0),
            errors=errors,
            output_location=json_path,
            metadata={
                "xml_path": str(xml_path),
                "json_path": str(json_path),
                "scan_arguments": cmd,
                "report": report.model_dump(mode="json"),
            },
        )

