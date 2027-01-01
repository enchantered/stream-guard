"""CLI and stdio MCP JSON-RPC entrypoint for stream-guard."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from .core import (
    StreamIncidentStore,
    audit_edge_headers,
    audit_hls_manifest,
    to_otel_jsonl,
    verify_artifact_sha256,
)


def _demo_results() -> list[dict[str, Any]]:
    manifest = "\n".join(
        [
            "#EXTM3U",
            "#EXT-X-VERSION:3",
            "#EXT-X-TARGETDURATION:6",
            "#EXT-X-MEDIA-SEQUENCE:101",
            "#EXTINF:5.0,",
            "seg_101.ts",
            "#EXTINF:5.0,",
            "seg_102.ts",
            "#EXTINF:5.0,",
            "seg_104.ts",
        ]
    )
    bad_headers = {"Content-Type": "application/pdf", "Cache-Control": "no-store"}
    sample_bytes = b"public-release-artifact-v1"
    digest = hashlib.sha256(sample_bytes).hexdigest()
    return [
        audit_hls_manifest(manifest, asset="live-news-720p.m3u8"),
        audit_edge_headers(bad_headers, asset="gov-portal-guide.pdf"),
        verify_artifact_sha256(sample_bytes, digest, asset="release-pkg.tar.gz"),
    ]


def _run_demo() -> int:
    results = _demo_results()
    store = StreamIncidentStore(":memory:")
    try:
        for r in results:
            store.record(r)
    finally:
        store.close()

    print("=== stream-guard: Public Streaming & Artifact Ops Demo ===")
    print(f"{'ASSET':<22} {'CHECK':<14} {'STATUS':<17} DETAIL")
    print("-" * 78)
    for r in results:
        detail = ",".join(r["issues"]) if r["issues"] else "digest_match"
        print(f"{r['asset']:<22} {r['check']:<14} {r['status']:<17} {detail}")
    return 0


def _handle_mcp_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    req_id = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "stream-guard", "version": "0.1.0"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": "audit_hls_manifest",
                        "description": "Audit an HLS .m3u8 manifest for sequence gaps, target duration, and segment errors.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"manifest": {"type": "string"}, "asset": {"type": "string"}},
                            "required": ["manifest"],
                        },
                    },
                    {
                        "name": "audit_edge_headers",
                        "description": "Audit HTTP CDN headers for Accept-Ranges, Cache-Control, ETag, and Content-Type.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"headers": {"type": "object"}, "asset": {"type": "string"}},
                            "required": ["headers"],
                        },
                    },
                ]
            },
        }
    if method == "tools/call":
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "audit_hls_manifest":
            out = audit_hls_manifest(str(args.get("manifest") or ""), asset=str(args.get("asset") or "stream.m3u8"))
        elif name == "audit_edge_headers":
            out = audit_edge_headers(args.get("headers") or {}, asset=str(args.get("asset") or "artifact"))
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}
        return {"jsonrpc": "2.0", "id": req_id, "result": {"content": [{"type": "text", "text": json.dumps(out)}]}}
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}


def _run_mcp() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = _handle_mcp_request(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="stream-guard", description="Public-facing artifact & streaming ops auditor.")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="Run the 1-command streaming ops demo.")
    sub.add_parser("mcp", help="Run stdio MCP JSON-RPC server.")

    mf = sub.add_parser("manifest", help="Audit an HLS .m3u8 file.")
    mf.add_argument("path")
    mf.add_argument("--otel", action="store_true")

    hd = sub.add_parser("headers", help="Audit an HTTP headers JSON file.")
    hd.add_argument("path")
    hd.add_argument("--asset", default="artifact")

    vr = sub.add_parser("verify", help="Verify SHA-256 digest of a file.")
    vr.add_argument("path")
    vr.add_argument("--sha256", required=True)

    args = p.parse_args(argv)
    if args.cmd == "demo":
        return _run_demo()
    if args.cmd == "mcp":
        return _run_mcp()
    if args.cmd == "manifest":
        text = Path(args.path).read_text(encoding="utf-8")
        res = audit_hls_manifest(text, asset=Path(args.path).name)
        print(to_otel_jsonl([res]) if args.otel else json.dumps(res, indent=2))
        return 0 if res["status"] == "HEALTHY" else 1
    if args.cmd == "headers":
        headers = json.loads(Path(args.path).read_text(encoding="utf-8"))
        res = audit_edge_headers(headers, asset=args.asset)
        print(json.dumps(res, indent=2))
        return 0 if res["status"] == "HEALTHY" else 1
    data = Path(args.path).read_bytes()
    res = verify_artifact_sha256(data, args.sha256, asset=Path(args.path).name)
    print(json.dumps(res, indent=2))
    return 0 if res["status"] == "HEALTHY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
