#!/usr/bin/env python3
"""Characterize one full site fetch in Safari and correlate it with Blockhead's query log.

Requires once on macOS:
    sudo safaridriver --enable

Usage:
    ./scripts/site-probe.py https://example.com
    ./scripts/site-probe.py https://example.com --client 192.0.2.1 --save ~/.local/share/blockhead/site-probes.jsonl
    ./scripts/site-probe.py --log-window 60 --client 192.0.2.1
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_BIN = Path.home() / ".local/share/blockhead/bin/blockhead"
DEFAULT_LOG = Path.home() / ".local/share/blockhead/query.log"
MAX_SAVED_ROWS = 200

LOG_RE = re.compile(
    r"^(?P<md>\d{2}-\d{2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<client>\S+)\s+(?P<qtype>\S+)\s+(?P<name>\S+)\s+(?P<rest>.*)$"
)
MS_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*ms")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wd_req(base: str, method: str, path: str, body: dict[str, Any] | None = None, timeout: float = 30.0) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        f"{base}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode())


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"safaridriver did not start on port {port}")


TIMING_JS = r"""
const nav = performance.getEntriesByType('navigation')[0];
const res = performance.getEntriesByType('resource');
const round = (v) => Math.round((v || 0) * 100) / 100;
const navSummary = nav ? {
  redirect_ms: round(nav.redirectEnd - nav.redirectStart),
  dns_ms: round(nav.domainLookupEnd - nav.domainLookupStart),
  tcp_ms: round(nav.connectEnd - nav.connectStart),
  tls_ms: nav.secureConnectionStart > 0 ? round(nav.connectEnd - nav.secureConnectionStart) : 0,
  ttfb_ms: round(nav.responseStart - nav.requestStart),
  download_ms: round(nav.responseEnd - nav.responseStart),
  dom_content_loaded_ms: round(nav.domContentLoadedEventEnd),
  load_ms: round(nav.loadEventEnd),
  transfer_bytes: nav.transferSize || 0,
  encoded_bytes: nav.encodedBodySize || 0,
  protocol: nav.nextHopProtocol || '',
} : null;

const hosts = new Map();
let totalTransfer = 0;
let zeroTransfer = 0;
const items = [];
for (const r of res) {
  let host = '';
  try { host = new URL(r.name).host; } catch {}
  const dns = Math.max(0, (r.domainLookupEnd || 0) - (r.domainLookupStart || 0));
  const tcp = Math.max(0, (r.connectEnd || 0) - (r.connectStart || 0));
  const ttfb = Math.max(0, (r.responseStart || 0) - (r.requestStart || 0));
  const dur = Math.max(0, r.duration || 0);
  totalTransfer += r.transferSize || 0;
  if ((r.transferSize || 0) === 0 && (r.responseEnd || 0) === 0) zeroTransfer++;
  const h = hosts.get(host) || { count: 0, dns_ms: 0, dur_ms: 0, bytes: 0 };
  h.count++;
  h.dns_ms += dns;
  h.dur_ms += dur;
  h.bytes += r.transferSize || 0;
  hosts.set(host, h);
  items.push({ name: r.name.slice(0, 120), host, dns_ms: round(dns), tcp_ms: round(tcp), ttfb_ms: round(ttfb), dur_ms: round(dur), bytes: r.transferSize || 0 });
}
items.sort((a, b) => b.dur_ms - a.dur_ms);
const hostList = [...hosts.entries()]
  .map(([host, v]) => ({ host, count: v.count, dns_ms: round(v.dns_ms), dur_ms: round(v.dur_ms), bytes: v.bytes }))
  .sort((a, b) => b.dur_ms - a.dur_ms);

return {
  url: location.href,
  ready_state: document.readyState,
  navigation: navSummary,
  resources: {
    count: res.length,
    unique_hosts: hosts.size,
    transfer_bytes: totalTransfer,
    zero_transfer_or_blocked: zeroTransfer,
    slowest_resources: items.slice(0, 8),
    slowest_hosts: hostList.slice(0, 10),
  }
};
"""


def fetch_in_safari(url: str, timeout: float = 30.0) -> tuple[dict[str, Any], float, float]:
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        ["safaridriver", "-p", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    session_id = ""
    try:
        wait_port(port)
        resp = wd_req(base, "POST", "/session", {"capabilities": {"alwaysMatch": {"browserName": "safari"}}}, timeout)
        session_id = resp["value"]["sessionId"]
        t_start = time.time()
        wd_req(base, "POST", f"/session/{session_id}/url", {"url": url}, timeout)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            state = wd_req(base, "POST", f"/session/{session_id}/execute/sync", {"script": "return document.readyState", "args": []})
            if state.get("value") == "complete":
                break
            time.sleep(0.1)
        time.sleep(0.25)  # allow late resource timing entries to settle
        t_end = time.time()
        data = wd_req(base, "POST", f"/session/{session_id}/execute/sync", {"script": TIMING_JS, "args": []})["value"]
        return data, t_start, t_end
    except urllib.error.HTTPError as e:
        detail = e.read().decode(errors="replace")
        raise RuntimeError(f"safaridriver HTTP {e.code}: {detail}") from e
    finally:
        if session_id:
            try:
                wd_req(base, "DELETE", f"/session/{session_id}", timeout=5.0)
            except Exception:
                pass
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def parse_log_window(
    bh_bin: Path,
    log_path: Path,
    t_start: float,
    t_end: float,
    client_filter: str | None = None,
    limit: int = 2000,
) -> dict[str, Any]:
    out = subprocess.check_output(
        [str(bh_bin), "log", str(log_path), "-n", str(limit)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    year = dt.datetime.fromtimestamp(t_end).year
    rows: list[dict[str, Any]] = []
    # Allow 1 s slack on both sides because query.log stores whole seconds.
    lo = int(t_start) - 1
    hi = int(t_end) + 1
    for line in out.splitlines():
        m = LOG_RE.match(line.strip())
        if not m:
            continue
        if client_filter and m.group("client") != client_filter:
            continue
        stamp = dt.datetime.strptime(f"{year}-{m.group('md')} {m.group('hms')}", "%Y-%m-%d %H:%M:%S").timestamp()
        if stamp < lo:
            break
        if stamp > hi:
            continue
        rest = m.group("rest")
        kind = "other"
        ms = None
        if rest.startswith("upstream"):
            kind = "upstream"
            mm = MS_RE.search(rest)
            if mm:
                ms = float(mm.group(1))
        elif rest.startswith("cached"):
            kind = "cached"
        elif rest.lower().startswith("blocked"):
            kind = "blocked"
        elif rest.startswith("rewritten"):
            kind = "rewritten"
        elif rest.startswith("local"):
            kind = "local"
        elif rest.startswith("refused"):
            kind = "refused"
        elif rest.startswith("failed"):
            kind = "failed"
        rows.append({
            "time": m.group("hms"),
            "client": m.group("client"),
            "type": m.group("qtype"),
            "name": m.group("name"),
            "kind": kind,
            "ms": ms,
            "detail": rest,
        })

    counts: dict[str, int] = {}
    up_ms: list[float] = []
    for r in rows:
        counts[r["kind"]] = counts.get(r["kind"], 0) + 1
        if r["ms"] is not None:
            up_ms.append(r["ms"])
    up_ms.sort()

    def pct(p: float) -> float:
        if not up_ms:
            return 0.0
        idx = min(len(up_ms) - 1, int(round((len(up_ms) - 1) * p)))
        return round(up_ms[idx], 2)

    slowest = sorted([r for r in rows if r["ms"] is not None], key=lambda r: r["ms"], reverse=True)[:10]
    return {
        "queries": len(rows),
        "counts": counts,
        "upstream_ms": {
            "sum": round(sum(up_ms), 2),
            "avg": round(sum(up_ms) / len(up_ms), 2) if up_ms else 0.0,
            "p50": pct(0.50),
            "p99": pct(0.99),
            "max": round(up_ms[-1], 2) if up_ms else 0.0,
        },
        "slowest_dns": slowest,
    }


def save_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    if path.exists():
        lines = path.read_text().splitlines()
    lines.append(json.dumps(record, separators=(",", ":")))
    lines = lines[-MAX_SAVED_ROWS:]
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n")
    os.replace(tmp, path)


def main() -> int:
    ap = argparse.ArgumentParser(description="Safari site fetch + Blockhead query.log timing probe")
    ap.add_argument("url", nargs="?", help="URL to fetch in Safari")
    ap.add_argument("--client", help="Filter query.log to one client IP (default: all)")
    ap.add_argument("--log", type=Path, default=DEFAULT_LOG)
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--log-window", type=int, help="Skip Safari; summarize last N seconds of query.log")
    ap.add_argument("--safari-only", action="store_true", help="Only run Safari fetch and emit JSON timings")
    ap.add_argument("--remote", help="Run Safari fetch over SSH (e.g. user@host.local) and correlate local log")
    ap.add_argument("--save", type=Path, help="Append JSONL record (bounded to 200 rows)")
    ap.add_argument("--json", action="store_true", help="Print JSON instead of text summary")
    args = ap.parse_args()

    if args.safari_only:
        if not args.url:
            ap.error("URL required with --safari-only")
        browser, t_start, t_end = fetch_in_safari(args.url, args.timeout)
        print(json.dumps({"t_start": t_start, "t_end": t_end, "browser": browser}))
        return 0

    if args.log_window is not None:
        now = time.time()
        dns = parse_log_window(args.bin, args.log, now - args.log_window, now, args.client)
        result = {"window_s": args.log_window, "client": args.client, "dns": dns}
    else:
        if not args.url:
            ap.error("URL required (or pass --log-window)")
        if args.remote:
            src = Path(__file__).read_text()
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", args.remote, "python3", "-", "--safari-only", "--timeout", str(args.timeout), args.url],
                input=src,
                text=True,
                capture_output=True,
            )
            if proc.returncode != 0:
                sys.stderr.write(proc.stderr)
                return proc.returncode
            remote_data = json.loads(proc.stdout)
            browser = remote_data["browser"]
            t_start = float(remote_data["t_start"])
            t_end = float(remote_data["t_end"])
        else:
            browser, t_start, t_end = fetch_in_safari(args.url, args.timeout)
        time.sleep(1.2)  # let Blockhead's 1 s query.log flusher drain
        dns = parse_log_window(args.bin, args.log, t_start, t_end, args.client)
        result = {
            "ts": int(t_start),
            "time": dt.datetime.fromtimestamp(t_start).isoformat(timespec="seconds"),
            "url": args.url,
            "wall_ms": round((t_end - t_start) * 1000, 1),
            "client": args.client,
            "remote": args.remote,
            "browser": browser,
            "dns": dns,
        }

    if args.save:
        save_jsonl(args.save, result)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    if "browser" in result:
        nav = result["browser"]["navigation"] or {}
        res = result["browser"]["resources"]
        print(f"{result['url']} ({result['wall_ms']} ms wall, {nav.get('protocol', '')})")
        print(
            f"  nav: redirect {nav.get('redirect_ms', 0)}  dns {nav.get('dns_ms', 0)}  "
            f"tcp {nav.get('tcp_ms', 0)}  tls {nav.get('tls_ms', 0)}  "
            f"ttfb {nav.get('ttfb_ms', 0)}  dl {nav.get('download_ms', 0)}  "
            f"dcl {nav.get('dom_content_loaded_ms', 0)}  load {nav.get('load_ms', 0)} ms"
        )
        print(
            f"  res: {res['count']} reqs, {res['unique_hosts']} hosts, "
            f"{res['transfer_bytes'] / 1024:.1f} KB, {res['zero_transfer_or_blocked']} zero/blocked"
        )
    dns = result["dns"]
    u = dns["upstream_ms"]
    print(f"  dns: {dns['queries']} queries {dns['counts']}")
    print(f"  upstream ms: sum {u['sum']}  avg {u['avg']}  p50 {u['p50']}  p99 {u['p99']}  max {u['max']}")
    for r in dns["slowest_dns"][:5]:
        print(f"    {r['ms']:5.1f} ms  {r['type']:5s}  {r['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
