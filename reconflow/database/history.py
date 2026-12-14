"""Historical asset change detection and session comparison."""

from __future__ import annotations

import json
from typing import Any, Callable

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError

from reconflow.core.exceptions import DatabaseError
from reconflow.database.models import AssetChangeRecord
from reconflow.database.repository import ReconRepository


def _diff_mappings(
    changes: list[AssetChangeItem],
    *,
    asset_type: str,
    old_map: dict[Any, Any],
    new_map: dict[Any, Any],
    key_formatter: Callable[[Any], str] = str,
) -> None:
    """Append added, removed, and changed diff entries for two comparable maps."""
    for key in sorted(set(old_map) | set(new_map)):
        in_old = key in old_map
        in_new = key in new_map
        fmt_key = key_formatter(key)
        if not in_old and in_new:
            changes.append(
                AssetChangeItem(
                    change_type="added",
                    asset_type=asset_type,
                    asset_key=fmt_key,
                    new_value=new_map[key],
                )
            )
        elif in_old and not in_new:
            changes.append(
                AssetChangeItem(
                    change_type="removed",
                    asset_type=asset_type,
                    asset_key=fmt_key,
                    old_value=old_map[key],
                )
            )
        elif old_map[key] != new_map[key]:
            changes.append(
                AssetChangeItem(
                    change_type="changed",
                    asset_type=asset_type,
                    asset_key=fmt_key,
                    old_value=old_map[key],
                    new_value=new_map[key],
                )
            )


class AssetChangeItem(BaseModel):
    """Single detected difference between an older and newer scan session."""

    model_config = ConfigDict(extra="forbid")

    change_type: str  # added | removed | changed
    asset_type: str   # hostname | dns | http | technology | port
    asset_key: str
    old_value: Any = None
    new_value: Any = None


class SessionDiff(BaseModel):
    """Structured comparison between two reconnaissance sessions."""

    model_config = ConfigDict(extra="forbid")

    old_session_id: str
    new_session_id: str
    program: str
    changes: list[AssetChangeItem] = Field(default_factory=list)

    @property
    def added_count(self) -> int:
        return sum(1 for c in self.changes if c.change_type == "added")

    @property
    def removed_count(self) -> int:
        return sum(1 for c in self.changes if c.change_type == "removed")

    @property
    def changed_count(self) -> int:
        return sum(1 for c in self.changes if c.change_type == "changed")


class AssetChangeDetector:
    """Compares two ScanSessions and persists detected asset changes."""

    def __init__(self, repository: ReconRepository) -> None:
        self._repo = repository

    def compare_sessions(
        self,
        old_session_id: str,
        new_session_id: str,
        *,
        persist: bool = True,
    ) -> SessionDiff:
        """Compute added, removed, and modified assets between old and new sessions."""
        old_snap = self._repo.get_session_snapshot(old_session_id)
        new_snap = self._repo.get_session_snapshot(new_session_id)
        program_name = str(new_snap["session"]["program"])
        program_id = int(new_snap["session"]["program_id"])

        changes: list[AssetChangeItem] = []

        # 1. Hostnames
        old_hosts = {s["hostname"]: s["scope_status"] for s in old_snap["subdomains"]}
        new_hosts = {s["hostname"]: s["scope_status"] for s in new_snap["subdomains"]}
        _diff_mappings(changes, asset_type="hostname", old_map=old_hosts, new_map=new_hosts)

        # 2. DNS record sets per (hostname, record_type)
        old_dns = _group_dns(old_snap["dns_records"])
        new_dns = _group_dns(new_snap["dns_records"])
        _diff_mappings(
            changes,
            asset_type="dns",
            old_map=old_dns,
            new_map=new_dns,
            key_formatter=lambda k: f"{k[0]}:{k[1]}",
        )

        # 3. HTTP endpoints
        old_http = {
            e["url"]: {"http_status": e["http_status"], "http_available": e["http_available"], "title": e["title"]}
            for e in old_snap["http_endpoints"]
        }
        new_http = {
            e["url"]: {"http_status": e["http_status"], "http_available": e["http_available"], "title": e["title"]}
            for e in new_snap["http_endpoints"]
        }
        _diff_mappings(changes, asset_type="http", old_map=old_http, new_map=new_http)

        # 4. Technologies per URL
        old_techs = _group_techs(old_snap["technologies"])
        new_techs = _group_techs(new_snap["technologies"])
        _diff_mappings(
            changes,
            asset_type="technology",
            old_map=old_techs,
            new_map=new_techs,
            key_formatter=lambda k: f"{k[0]}::{k[1]}",
        )

        # 5. Network ports
        old_ports = _group_ports(old_snap["nmap_results"])
        new_ports = _group_ports(new_snap["nmap_results"])
        _diff_mappings(changes, asset_type="port", old_map=old_ports, new_map=new_ports)

        if persist:
            try:
                with self._repo.session_factory() as db:
                    db.execute(
                        delete(AssetChangeRecord).where(
                            AssetChangeRecord.old_session_id == old_session_id,
                            AssetChangeRecord.new_session_id == new_session_id,
                        )
                    )
                    for ch in changes:
                        db.add(
                            AssetChangeRecord(
                                program_id=program_id,
                                old_session_id=old_session_id,
                                new_session_id=new_session_id,
                                change_type=ch.change_type,
                                asset_type=ch.asset_type,
                                asset_key=ch.asset_key,
                                old_value_json=(
                                    json.dumps(ch.old_value) if ch.old_value is not None else None
                                ),
                                new_value_json=(
                                    json.dumps(ch.new_value) if ch.new_value is not None else None
                                ),
                            )
                        )
                    db.commit()
            except SQLAlchemyError as exc:
                raise DatabaseError(f"Failed to persist session comparison: {exc}") from exc

        return SessionDiff(
            old_session_id=old_session_id,
            new_session_id=new_session_id,
            program=program_name,
            changes=changes,
        )


def _group_dns(rows: list[dict[str, Any]]) -> dict[tuple[str, str], list[str]]:
    grouped: dict[tuple[str, str], set[str]] = {}
    for row in rows:
        if row["record_type"] == "STATUS":
            continue
        key = (str(row["hostname"]), str(row["record_type"]))
        grouped.setdefault(key, set()).add(str(row["record_value"]))
    return {k: sorted(v) for k, v in grouped.items()}


def _group_techs(rows: list[dict[str, Any]]) -> dict[tuple[str, str], str | None]:
    return {(str(r["url"]), str(r["name"])): r.get("version") for r in rows}


def _group_ports(rows: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row.get("port") is None:
            continue
        key = f"{row['ip_address']}:{row['port']}/{row.get('protocol') or 'tcp'}"
        grouped[key] = {
            "state": row.get("port_state"),
            "service": row.get("service_name"),
            "product": row.get("product"),
            "version": row.get("version"),
        }
    return grouped

