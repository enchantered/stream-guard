"""Core HLS manifest auditor, CDN edge-header compliance checker, SHA-256 verifier, and SQLite log."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

_EXTINF_RE = re.compile(r"^#EXTINF:([0-9.]+)")
_SEQ_RE = re.compile(r"^#EXT-X-MEDIA-SEQUENCE:(\d+)")
_TDUR_RE = re.compile(r"^#EXT-X-TARGETDURATION:(\d+)")
_NUM_RE = re.compile(r"(\d+)\.(?:ts|m4s|aac|mp4)$", re.I)


def audit_hls_manifest(text: str, *, asset: str = "stream.m3u8") -> dict[str, Any]:
    """Check HLS playlist validity, target duration, segment sequence gaps, and endlist state."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    issues: list[str] = []
    if not lines or lines[0] != "#EXTM3U":
        return {
            "asset": asset,
            "check": "hls_manifest",
            "status": "CRITICAL_OUTAGE",
            "issues": ["missing_extm3u_header"],
            "segments": 0,
            "runbook": "Check encoder/packager output; switch edge origin to healthy backup",
        }

    media_seq: int | None = None
    target_dur: int | None = None
    seg_durations: list[float] = []
    seg_uris: list[str] = []
    has_endlist = False

    for ln in lines:
        if ln == "#EXT-X-ENDLIST":
            has_endlist = True
        elif (m := _SEQ_RE.match(ln)):
            media_seq = int(m.group(1))
        elif (m := _TDUR_RE.match(ln)):
            target_dur = int(m.group(1))
        elif (m := _EXTINF_RE.match(ln)):
            seg_durations.append(float(m.group(1)))
        elif not ln.startswith("#"):
            seg_uris.append(ln)

    if not seg_uris:
        issues.append("no_media_segments")
    if target_dur is not None and any(d > target_dur + 0.5 for d in seg_durations):
        issues.append("segment_exceeds_target_duration")
    if media_seq is None:
        issues.append("missing_media_sequence")

    nums = [int(m.group(1)) for u in seg_uris if (m := _NUM_RE.search(u))]
    for prev, cur in zip(nums, nums[1:]):
        if cur != prev + 1:
            issues.append(f"seq_gap:{prev}->{cur}")

    if "no_media_segments" in issues:
        status = "CRITICAL_OUTAGE"
        runbook = "Restart packager or fail over immediately to secondary origin"
    elif any(i.startswith("seq_gap:") for i in issues):
        status = "FALLBACK_ORIGIN"
        runbook = "Inspect encoder dropped frames; fail over playlist to backup origin"
    elif issues:
        status = "CDN_PURGE_RETRY"
        runbook = "Validate packager config, purge stale edge manifest, and re-check"
    else:
        status = "HEALTHY"
        runbook = "none"

    return {
        "asset": asset,
        "check": "hls_manifest",
        "status": status,
        "issues": issues,
        "segments": len(seg_uris),
        "has_endlist": has_endlist,
        "media_sequence": media_seq,
        "target_duration": target_dur,
        "runbook": runbook,
    }


def audit_edge_headers(headers: dict[str, str], *, asset: str = "artifact") -> dict[str, Any]:
    """Audit HTTP CDN headers for resumable downloads, caching safety, and content typing."""
    norm = {k.strip().lower(): str(v).strip() for k, v in (headers or {}).items()}
    issues: list[str] = []

    if not norm.get("content-type"):
        issues.append("missing_content_type")
    cache = norm.get("cache-control", "").lower()
    if not cache:
        issues.append("missing_cache_control")
    elif "no-store" in cache or "private" in cache:
        issues.append("cache_no_store_or_private")
    if norm.get("accept-ranges", "").lower() != "bytes":
        issues.append("missing_accept_ranges")
    if not norm.get("etag"):
        issues.append("missing_etag")

    status = "HEALTHY" if not issues else "CDN_PURGE_RETRY"
    runbook = "none" if not issues else "Fix origin/CDN edge header rules (Cache-Control, Accept-Ranges, ETag) and purge stale copy"
    return {
        "asset": asset,
        "check": "edge_headers",
        "status": status,
        "issues": issues,
        "runbook": runbook,
    }


def verify_artifact_sha256(data: bytes, expected_hex: str, *, asset: str = "artifact") -> dict[str, Any]:
    """Verify SHA-256 digest of a public-facing artifact."""
    actual = hashlib.sha256(data).hexdigest()
    exp = (expected_hex or "").strip().lower()
    ok = actual == exp
    return {
        "asset": asset,
        "check": "sha256",
        "status": "HEALTHY" if ok else "CRITICAL_OUTAGE",
        "issues": [] if ok else ["digest_mismatch"],
        "actual_sha256": actual,
        "expected_sha256": exp,
        "runbook": "none" if ok else "Quarantine artifact at edge, re-upload verified build, purge CDN cache",
    }


class StreamIncidentStore:
    """SQLite WAL incident store for shift handover and OpenTelemetry export."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.conn = sqlite3.connect(str(db_path), timeout=15.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS stream_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset TEXT NOT NULL,
                check_name TEXT NOT NULL,
                status TEXT NOT NULL,
                issues_json TEXT NOT NULL,
                runbook TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            """
        )
        self.conn.commit()

    def record(self, result: dict[str, Any]) -> None:
        if result.get("status") == "HEALTHY":
            return
        self.conn.execute(
            """
            INSERT INTO stream_incidents (asset, check_name, status, issues_json, runbook)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                result["asset"],
                result["check"],
                result["status"],
                json.dumps(result["issues"]),
                result["runbook"],
            ),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


def to_otel_jsonl(results: list[dict[str, Any]]) -> str:
    """Render streaming/artifact checks as OpenTelemetry-compatible JSONL."""
    sev_map = {"CRITICAL_OUTAGE": "ERROR", "FALLBACK_ORIGIN": "WARN", "CDN_PURGE_RETRY": "WARN", "HEALTHY": "INFO"}
    out: list[str] = []
    for r in results:
        out.append(
            json.dumps(
                {
                    "severityText": sev_map.get(r["status"], "INFO"),
                    "body": f"{r['status']}:{r['asset']}",
                    "attributes": {
                        "asset.name": r["asset"],
                        "check.name": r["check"],
                        "stream.issues": r["issues"],
                    },
                },
                sort_keys=True,
            )
        )
    return "\n".join(out)
