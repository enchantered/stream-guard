# stream-guard

A zero-dependency, local-first Apache-2.0 Python 3.11+ CLI and stdio MCP server for auditing public-facing artifact and media streaming infrastructure (HLS `.m3u8` manifests, CDN edge headers, byte-range delivery, SHA-256 artifact integrity, and regional failover triage).

## Why It Exists

Public-facing private and government streaming platforms in India (video/OTT, audio, open datasets, education portals, and software/firmware mirrors) face recurring last-mile operational gaps:

1. **Stale or broken HLS playlists**: Dropped sequence numbers, missing `#EXT-X-ENDLIST` or stalled `EXT-X-MEDIA-SEQUENCE` counters silently freeze live playback.
2. **Broken CDN / HTTP delivery headers**: Misconfigured `Cache-Control`, missing `Accept-Ranges: bytes` (needed for resume on shaky mobile links), or wrong `Content-Type` break downloads and waste origin bandwidth.
3. **Artifact integrity drift**: Tampered or truncated public PDFs, media chunks, or release bundles need fast offline SHA-256 verification before distribution.

`stream-guard` checks all three deterministically using Python 3.11+ stdlib only, logs incidents in SQLite WAL, exports OpenTelemetry JSONL, and exposes agent tools over stdio MCP.

## Architecture

```mermaid
flowchart LR
    A["HLS .m3u8 Manifest"] --> B["Manifest Auditor (Sequence Gaps + Target Duration + Bitrate)"]
    C["CDN Response Headers & Artifact"] --> D["Edge Delivery & SHA-256 Integrity Checker"]
    B --> E["Failover & Runbook Gate (HEALTHY / CDN_PURGE / FALLBACK_ORIGIN / OUTAGE)"]
    D --> E
    E --> F["SQLite WAL Incident Log"]
    E --> G["ASCII Ops Summary (Human Shift View)"]
    E --> H["stdio MCP Server (Agent Ops Tools)"]
    F --> I["OpenTelemetry JSONL Export"]
```

## Quick Start (1-Command Demo)

```bash
python3 -m stream_guard demo
```

## Sample Terminal Output

```text
=== stream-guard: Public Streaming & Artifact Ops Demo ===
ASSET                 CHECK         STATUS           DETAIL
--------------------------------------------------------------------------
live-news-720p.m3u8   hls_manifest  FALLBACK_ORIGIN  seq_gap:102->104
gov-portal-guide.pdf  edge_headers  CDN_PURGE_RETRY  missing_accept_ranges,cache_no_store
release-pkg.tar.gz    sha256        HEALTHY          digest_match
```

## CLI Usage

```bash
# Audit a local HLS .m3u8 playlist
python3 -m stream_guard manifest stream.m3u8 --json

# Audit HTTP response headers JSON for CDN/resume/caching compliance
python3 -m stream_guard headers edge_headers.json --asset guide.pdf

# Verify SHA-256 integrity of a public-facing artifact
python3 -m stream_guard verify release.bin --sha256 <expected-hex>

# Start stdio MCP JSON-RPC server (tools: audit_hls_manifest, audit_edge_headers)
python3 -m stream_guard mcp
```

## Run Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

Apache-2.0
