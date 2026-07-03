#!/usr/bin/env python3
"""HTTP API wrapper for the OCI EU compliance readiness scanner."""

from __future__ import annotations

import argparse
import fnmatch
import hmac
import json
import os
import threading
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

from scanner import OCIClient, EUComplianceScanner, FRAMEWORK_CATALOG, OCI_CAPABILITY_MAP, VERSION

_latest_results: dict | None = None
_scan_running = False
_scan_lock = threading.Lock()
_client: OCIClient | None = None
_results_dir = Path("/tmp/eu-compliance-results")
_scan_history: list[dict] = []
MAX_HISTORY = 30
DEFAULT_ALLOWED_ORIGINS = (
    "https://cp.octodemo.cloud,"
    "https://cp.*,"
    "http://localhost:*,"
    "http://127.0.0.1:*"
)
_allowed_origins: list[str] = []
_api_token = ""


def parse_allowed_origins(value: str) -> list[str]:
    raw = value or os.environ.get("EU_COMPLIANCE_ALLOWED_ORIGINS", "") or DEFAULT_ALLOWED_ORIGINS
    return [item.strip().rstrip("/") for item in raw.split(",") if item.strip()]


def is_origin_allowed(origin: str, allowed_origins: list[str]) -> bool:
    if not origin:
        return True
    normalized = origin.rstrip("/")
    return any(fnmatch.fnmatchcase(normalized, pattern) for pattern in allowed_origins)


def is_authorized(headers, api_token: str) -> bool:
    if not api_token:
        return True
    auth = headers.get("Authorization", "")
    header_token = headers.get("X-API-Token", "")
    bearer = auth.removeprefix("Bearer ").strip() if auth.startswith("Bearer ") else ""
    return hmac.compare_digest(bearer, api_token) or hmac.compare_digest(header_token, api_token)


def _load_latest_from_disk() -> dict | None:
    latest = _results_dir / "latest.json"
    if latest.exists():
        return json.loads(latest.read_text(encoding="utf-8"))
    return None


def _save_results(results: dict) -> None:
    _results_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_dir = _results_dir / ts
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (_results_dir / "latest.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


def _record_history(results: dict) -> None:
    _scan_history.append(
        {
            "scan_date": results.get("scan_date"),
            "score": results.get("score"),
            "passed": results.get("passed"),
            "total": results.get("total")
        }
    )
    if len(_scan_history) > MAX_HISTORY:
        del _scan_history[0]


def run_scan() -> dict:
    assert _client is not None
    scanner = EUComplianceScanner(_client)
    results = scanner.run()
    _save_results(results)
    _record_history(results)
    return results


def _scan_thread() -> None:
    global _latest_results, _scan_running
    try:
        _latest_results = run_scan()
    finally:
        _scan_running = False


def trigger_scan() -> dict:
    global _scan_running
    with _scan_lock:
        if _scan_running:
            return {"message": "Scan already running", "running": True}
        _scan_running = True
        thread = threading.Thread(target=_scan_thread, daemon=True)
        thread.start()
        return {"message": "EU compliance scan started", "running": True, "estimated_time": "30-90 seconds"}


def _framework_rows(results: dict) -> str:
    rows = []
    for framework_id, score in results.get("framework_scores", {}).items():
        refs = ", ".join(score.get("refs", []))
        rows.append(
            "<tr>"
            f"<td>{escape(score.get('title', framework_id))}</td>"
            f"<td>{score.get('score', 0)}%</td>"
            f"<td>{score.get('passed', 0)}/{score.get('total', 0)}</td>"
            f"<td>{escape(refs)}</td>"
            "</tr>"
        )
    return "".join(rows)


def _finding_rows(results: dict) -> str:
    rows = []
    for finding in results.get("top_findings", []):
        frameworks = []
        for fw_id, refs in finding.get("frameworks", {}).items():
            title = FRAMEWORK_CATALOG["frameworks"].get(fw_id, {}).get("title", fw_id)
            frameworks.append(f"{title}: {', '.join(refs)}")
        rows.append(
            "<tr>"
            f"<td>{escape(finding.get('check_id', ''))}</td>"
            f"<td>{escape(finding.get('title', ''))}</td>"
            f"<td>{escape(finding.get('severity', '').upper())}</td>"
            f"<td>{escape(finding.get('detail', ''))}</td>"
            f"<td>{escape('; '.join(frameworks))}</td>"
            "</tr>"
        )
    return "".join(rows)


def _delta_rows() -> str:
    rows = []
    for item in FRAMEWORK_CATALOG["nis_delta"]:
        rows.append(
            "<tr>"
            f"<td>{escape(item['topic'])}</td>"
            f"<td>{escape(item['nis'])}</td>"
            f"<td>{escape(item['nis2'])}</td>"
            "</tr>"
        )
    return "".join(rows)


def _reporting_rows(results: dict) -> str:
    rows = []
    for item in results.get("reporting_obligations", []):
        timing = item.get("reporting_window") or {}
        timing_text = ", ".join(f"{key.replace('_', ' ')}: {value}" for key, value in timing.items())
        rows.append(
            "<tr>"
            f"<td>{escape(item.get('framework_title', ''))}</td>"
            f"<td>{escape(item.get('ref', ''))}</td>"
            f"<td>{escape(item.get('title', ''))}</td>"
            f"<td>{escape(timing_text)}</td>"
            "</tr>"
        )
    return "".join(rows)


def _supporting_frameworks() -> str:
    blocks = []
    for family in ("eu", "us"):
        items = FRAMEWORK_CATALOG["supporting_frameworks"][family]
        lis = "".join(
            f"<li><strong>{escape(item['title'])}</strong>: {escape(item['value'])}</li>"
            for item in items
        )
        blocks.append(f"<h3>{family.upper()} supporting frameworks</h3><ul>{lis}</ul>")
    return "".join(blocks)


def _oci_map() -> str:
    cards = []
    for item in OCI_CAPABILITY_MAP["domains"]:
        cards.append(
            "<div class='cap-card'>"
            f"<h3>{escape(item['domain'])}</h3>"
            f"<p>{escape(item['why'])}</p>"
            f"<p><strong>OCI:</strong> {escape(', '.join(item['oci_services']))}</p>"
            f"<p><strong>Supports:</strong> {escape(', '.join(item['supports']))}</p>"
            "</div>"
        )
    return "".join(cards)


def render_report(results: dict) -> str:
    sovereignty = results.get("sovereignty", {})
    eu_regions = ", ".join(sovereignty.get("european_region_subscriptions", [])) or "none detected"
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OCI EU Compliance Readiness Report</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #f5f7fa; color: #16202b; }}
    .wrap {{ max-width: 1200px; margin: 0 auto; padding: 32px; }}
    .hero {{ background: linear-gradient(135deg, #0d3955, #1a6d8a); color: white; padding: 28px; border-radius: 18px; }}
    .hero h1 {{ margin: 0 0 10px; font-size: 32px; }}
    .hero p {{ margin: 6px 0; opacity: 0.92; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin: 24px 0; }}
    .card {{ background: white; border-radius: 16px; padding: 20px; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08); }}
    .score {{ font-size: 34px; font-weight: 700; color: #0b6e4f; }}
    table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 16px; overflow: hidden; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08); }}
    th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid #e7edf3; vertical-align: top; }}
    th {{ background: #eef4f8; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; }}
    h2 {{ margin-top: 32px; }}
    .cap-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }}
    .cap-card {{ background: white; border-radius: 16px; padding: 18px; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08); }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    .note {{ font-size: 13px; color: #445163; }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <h1>OCI EU Compliance Readiness</h1>
      <p>Scanner: {escape(results.get('scanner', ''))} v{escape(results.get('version', ''))}</p>
      <p>Scan date: <span class="mono">{escape(results.get('scan_date', ''))}</span></p>
      <p>Current region: <span class="mono">{escape(sovereignty.get('current_region', 'unknown'))}</span></p>
      <p>European subscriptions: <span class="mono">{escape(eu_regions)}</span></p>
    </section>

    <section class="grid">
      <div class="card"><div class="score">{results.get('score', 0)}%</div><div>Overall readiness</div></div>
      <div class="card"><div class="score">{results.get('passed', 0)}</div><div>Checks passed</div></div>
      <div class="card"><div class="score">{results.get('failed', 0)}</div><div>Checks open</div></div>
      <div class="card"><div class="score">{len(results.get('framework_scores', {}))}</div><div>Primary frameworks mapped</div></div>
    </section>

    <h2>Framework Scorecard</h2>
    <table>
      <thead><tr><th>Framework</th><th>Score</th><th>Passed</th><th>Primary references</th></tr></thead>
      <tbody>{_framework_rows(results)}</tbody>
    </table>

    <h2>NIS vs NIS2</h2>
    <table>
      <thead><tr><th>Topic</th><th>NIS</th><th>NIS2</th></tr></thead>
      <tbody>{_delta_rows()}</tbody>
    </table>

    <h2>Reporting Clock</h2>
    <table>
      <thead><tr><th>Framework</th><th>Reference</th><th>Requirement</th><th>Operational timing</th></tr></thead>
      <tbody>{_reporting_rows(results)}</tbody>
    </table>

    <h2>Top Findings</h2>
    <table>
      <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Detail</th><th>Framework mapping</th></tr></thead>
      <tbody>{_finding_rows(results)}</tbody>
    </table>

    <h2>OCI Capability Map</h2>
    <div class="cap-grid">{_oci_map()}</div>

    <h2>Supporting Frameworks</h2>
    <div class="card">{_supporting_frameworks()}</div>

    <p class="note">{escape(results.get('disclaimer', ''))}</p>
  </div>
</body>
</html>"""


def render_homepage(results: dict | None = None) -> str:
    report_link = "<a class='primary' href='/api/eu/report'>Open EU compliance report</a>" if results else ""
    latest_status = (
        f"<p><strong>Latest score:</strong> {escape(str(results.get('score', 'n/a')))}%"
        f" | <strong>Framework:</strong> {escape(str(results.get('framework', 'EU_REGULATORY_READINESS')))}</p>"
        if results
        else "<p>No scan results are available yet. Trigger a scan first.</p>"
    )
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OCI EU Compliance Scanner</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; background: #f5f7fa; color: #16202b; }}
    .wrap {{ max-width: 960px; margin: 0 auto; padding: 40px 24px; }}
    .hero {{ background: linear-gradient(135deg, #0d3955, #1a6d8a); color: white; padding: 28px; border-radius: 18px; }}
    .hero h1 {{ margin: 0 0 10px; font-size: 32px; }}
    .hero p {{ margin: 8px 0; opacity: 0.94; }}
    .actions {{ margin-top: 18px; display: flex; gap: 12px; flex-wrap: wrap; }}
    a {{ text-decoration: none; }}
    a.primary, a.secondary {{ display: inline-block; padding: 12px 16px; border-radius: 999px; font-weight: 600; }}
    a.primary {{ background: white; color: #0d3955; }}
    a.secondary {{ border: 1px solid rgba(255,255,255,0.35); color: white; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-top: 24px; }}
    .card {{ background: white; border-radius: 16px; padding: 18px; box-shadow: 0 10px 25px rgba(15, 23, 42, 0.08); }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    ul {{ margin: 10px 0 0; padding-left: 18px; }}
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <h1>OCI EU Compliance Scanner</h1>
      <p>Frameworks: GDPR, NIS, NIS2, DORA, EU AI Act.</p>
      {latest_status}
      <div class="actions">
        {report_link}
        <a class="secondary" href="/health">Health endpoint</a>
        <a class="secondary" href="/api/eu/frameworks">Framework catalog</a>
      </div>
    </section>

    <section class="grid">
      <div class="card">
        <h2>Browser</h2>
        <ul>
          <li><a href="/api/eu/report">/api/eu/report</a></li>
          <li><a href="/api/eu/summary">/api/eu/summary</a></li>
          <li><a href="/api/eu/nis-delta">/api/eu/nis-delta</a></li>
        </ul>
      </div>
      <div class="card">
        <h2>API</h2>
        <ul>
          <li><code>GET /health</code></li>
          <li><code>GET /api/eu/frameworks</code></li>
          <li><code>POST /api/eu/scan</code></li>
        </ul>
      </div>
    </section>
  </div>
</body>
</html>"""


class Handler(BaseHTTPRequestHandler):
    def _cors(self) -> None:
        origin = self.headers.get("Origin", "")
        if is_origin_allowed(origin, _allowed_origins):
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Vary", "Origin")
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Token")

    def _json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def _html(self, body: str, status: int = 200) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self._cors()
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args) -> None:
        return

    def _public_path(self, path: str) -> bool:
        return path in {"/", "/index.html", "/health"}

    def _authorized(self, path: str) -> bool:
        if self._public_path(path) or is_authorized(self.headers, _api_token):
            return True
        self._json({"error": "Unauthorized"}, status=401)
        return False

    def do_OPTIONS(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin and not is_origin_allowed(origin, _allowed_origins):
            self._json({"error": "Origin not allowed"}, status=403)
            return
        self._json({})

    def do_GET(self) -> None:
        global _latest_results
        parsed = urlparse(self.path)
        path = parsed.path
        if not self._authorized(path):
            return
        if path == "/health":
            self._json(
                {
                    "status": "ok",
                    "scanner": VERSION,
                    "has_results": _latest_results is not None,
                    "scan_running": _scan_running,
                    "auth_required": bool(_api_token),
                    "allowed_origins": _allowed_origins,
                }
            )
            return

        if _latest_results is None:
            _latest_results = _load_latest_from_disk()

        if path in {"/", "/index.html"}:
            if _latest_results is not None:
                self._html(render_report(_latest_results))
                return
            self._html(render_homepage(_latest_results))
            return

        if path == "/api/eu/summary":
            if _latest_results is None:
                self._json({"error": "No scan results available. Run a scan first."}, status=404)
                return
            self._json(_latest_results)
            return

        if path == "/api/eu/frameworks":
            self._json(
                {
                    "frameworks": FRAMEWORK_CATALOG["frameworks"],
                    "supporting_frameworks": FRAMEWORK_CATALOG["supporting_frameworks"],
                    "oci_capability_map": OCI_CAPABILITY_MAP["domains"]
                }
            )
            return

        if path == "/api/eu/articles":
            if _latest_results is None:
                self._json({"error": "No scan results available. Run a scan first."}, status=404)
                return
            self._json({"article_coverage": _latest_results.get("article_coverage", {})})
            return

        if path == "/api/eu/capabilities":
            if _latest_results is None:
                self._json({"error": "No scan results available. Run a scan first."}, status=404)
                return
            self._json(
                {
                    "service_detail_map": _latest_results.get("service_detail_map", []),
                    "oci_capability_map": _latest_results.get("oci_capability_map", []),
                }
            )
            return

        if path == "/api/eu/reporting":
            if _latest_results is None:
                self._json({"error": "No scan results available. Run a scan first."}, status=404)
                return
            self._json({"reporting_obligations": _latest_results.get("reporting_obligations", [])})
            return

        if path == "/api/eu/visibility":
            if _latest_results is None:
                self._json(
                    {
                        "has_results": False,
                        "scan_running": _scan_running,
                        "message": "No scan results available. Run a scan first.",
                    },
                    status=404,
                )
                return
            self._json(
                {
                    "has_results": True,
                    "scan_scope": _latest_results.get("scan_scope", {}),
                    "domain_scores": _latest_results.get("domain_scores", {}),
                    "framework_scores": _latest_results.get("framework_scores", {}),
                }
            )
            return

        if path == "/api/eu/nis-delta":
            self._json({"differences": FRAMEWORK_CATALOG["nis_delta"]})
            return

        if path == "/api/eu/history":
            self._json({"scans": _scan_history})
            return

        if path == "/api/eu/scan/status":
            self._json({"running": _scan_running})
            return

        if path == "/api/eu/report":
            if _latest_results is None:
                self._html("<h1>No scan results available</h1>", status=404)
                return
            self._html(render_report(_latest_results))
            return

        self._json({"error": "Not found"}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if not self._authorized(parsed.path):
            return
        if self.path == "/api/eu/scan":
            self._json(trigger_scan())
            return
        self._json({"error": "Not found"}, status=404)


def main() -> None:
    global _client, _latest_results, _allowed_origins, _api_token
    parser = argparse.ArgumentParser(description="OCI EU compliance scanner API")
    parser.add_argument("--auth", default="config", choices=["config", "instance_principal"])
    parser.add_argument("--profile", default="DEFAULT")
    parser.add_argument("--tenancy", required=True)
    parser.add_argument("--region", default="")
    parser.add_argument("--region-scope", default=os.environ.get("EU_COMPLIANCE_REGION_SCOPE", "subscribed"),
                        choices=["current", "subscribed"])
    parser.add_argument("--max-compartments", type=int,
                        default=int(os.environ.get("EU_COMPLIANCE_MAX_COMPARTMENTS", "0")))
    parser.add_argument("--port", default=8080, type=int)
    parser.add_argument("--allowed-origins", default=os.environ.get("EU_COMPLIANCE_ALLOWED_ORIGINS", ""))
    parser.add_argument("--api-token-env", default="EU_COMPLIANCE_API_TOKEN")
    parser.add_argument("--scan-on-start", action="store_true")
    args = parser.parse_args()

    _allowed_origins = parse_allowed_origins(args.allowed_origins)
    _api_token = os.environ.get(args.api_token_env, "")

    _client = OCIClient(
        auth=args.auth,
        profile=args.profile,
        tenancy=args.tenancy,
        region=args.region,
        region_scope=args.region_scope,
        max_compartments=args.max_compartments,
    )
    _latest_results = _load_latest_from_disk()
    server = HTTPServer(("0.0.0.0", args.port), Handler)
    print(f"OCI EU compliance scanner listening on :{args.port}")
    if args.scan_on_start:
        trigger_scan()
    server.serve_forever()


if __name__ == "__main__":
    main()
