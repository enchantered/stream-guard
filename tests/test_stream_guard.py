"""Unit tests for stream-guard (stdlib unittest, zero network calls)."""

from __future__ import annotations

import hashlib
import json
import unittest

from stream_guard.__main__ import _demo_results, _handle_mcp_request
from stream_guard.core import (
    StreamIncidentStore,
    audit_edge_headers,
    audit_hls_manifest,
    to_otel_jsonl,
    verify_artifact_sha256,
)


class StreamGuardTests(unittest.TestCase):
    def test_hls_manifest_checks(self) -> None:
        good = "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:1\n#EXTINF:5.0,\nseg_1.ts\n#EXTINF:5.0,\nseg_2.ts\n"
        self.assertEqual(audit_hls_manifest(good)["status"], "HEALTHY")

        gap = "#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:1\n#EXTINF:5.0,\nseg_1.ts\n#EXTINF:5.0,\nseg_3.ts\n"
        res = audit_hls_manifest(gap)
        self.assertEqual(res["status"], "FALLBACK_ORIGIN")
        self.assertIn("seq_gap:1->3", res["issues"])

        self.assertEqual(audit_hls_manifest("not a playlist")["status"], "CRITICAL_OUTAGE")

    def test_edge_headers_audit(self) -> None:
        ok = {
            "Content-Type": "application/vnd.apple.mpegurl",
            "Cache-Control": "public, max-age=30",
            "Accept-Ranges": "bytes",
            "ETag": '"abc123"',
        }
        self.assertEqual(audit_edge_headers(ok)["status"], "HEALTHY")
        bad = audit_edge_headers({"Content-Type": "application/pdf", "Cache-Control": "no-store"})
        self.assertEqual(bad["status"], "CDN_PURGE_RETRY")
        self.assertIn("missing_accept_ranges", bad["issues"])
        self.assertIn("cache_no_store_or_private", bad["issues"])

    def test_sha256_verify_and_store(self) -> None:
        raw = b"artifact-content"
        digest = hashlib.sha256(raw).hexdigest()
        self.assertEqual(verify_artifact_sha256(raw, digest)["status"], "HEALTHY")
        self.assertEqual(verify_artifact_sha256(raw, "0" * 64)["status"], "CRITICAL_OUTAGE")

        store = StreamIncidentStore(":memory:")
        try:
            results = _demo_results()
            for r in results:
                store.record(r)
            cnt = store.conn.execute("SELECT COUNT(*) FROM stream_incidents").fetchone()[0]
            self.assertEqual(cnt, 2)
        finally:
            store.close()
        self.assertEqual(len(to_otel_jsonl(results).splitlines()), 3)

    def test_mcp_tools(self) -> None:
        tl = _handle_mcp_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertEqual([t["name"] for t in tl["result"]["tools"]], ["audit_hls_manifest", "audit_edge_headers"])
        tc = _handle_mcp_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "audit_edge_headers", "arguments": {"headers": {}, "asset": "doc.pdf"}},
            }
        )
        payload = json.loads(tc["result"]["content"][0]["text"])
        self.assertEqual(payload["status"], "CDN_PURGE_RETRY")


if __name__ == "__main__":
    unittest.main()
