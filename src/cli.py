"""CLI entrypoint (`http-decoy`) for HTTP admin/API deception honeypot."""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

from src import __version__
from src.decoy.server import HttpDecoyServer
from src.engine.analyzer import HttpProbeAnalyzer


def _run_simulation() -> list[dict[str, object]]:
    srv = HttpDecoyServer(host="127.0.0.1", port=0)
    port = srv.start_background()
    base = f"http://127.0.0.1:{port}"
    requests_to_send = [
        ("GET", "/.env", None, {"User-Agent": "nuclei/3.2"}),
        ("POST", "/api/v1/auth", b"user=admin' OR 1=1--", {"User-Agent": "sqlmap/1.8"}),
        ("GET", "/admin?next=../../etc/passwd", None, {"User-Agent": "Mozilla/5.0"}),
    ]
    try:
        for method, path, body, hdrs in requests_to_send:
            req = urllib.request.Request(base + path, data=body, headers=hdrs, method=method)
            try:
                with urllib.request.urlopen(req, timeout=3) as r:
                    r.read()
            except urllib.error.HTTPError as e:
                e.read()
    finally:
        srv.stop()
    return [e.to_dict() for e in srv.captured_events]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="http-decoy", description="Defensive HTTP Web-Admin & API Login Honeypot")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze captured HTTP honeypot JSONL logs")
    p_an.add_argument("--input", "-i", required=True)
    p_an.add_argument("--format", choices=["table", "json", "cef"], default="table")
    p_an.add_argument("--json", action="store_true")

    p_sim = sub.add_parser("simulate", help="Run self-contained localhost HTTP decoy probe simulation")
    p_sim.add_argument("--json", action="store_true")

    p_srv = sub.add_parser("serve", help="Run localhost-safe HTTP decoy listener")
    p_srv.add_argument("--host", default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8088)
    p_srv.add_argument("--log", default="http_honeypot.jsonl")
    p_srv.add_argument("--duration", type=float, default=0.0)

    args = parser.parse_args(argv)
    if args.command == "analyze":
        events = HttpProbeAnalyzer.load_jsonl(args.input)
        fmt = "json" if args.json else args.format
        if fmt == "cef":
            for ev in events:
                print(ev.to_cef())
            return 0
        rep = HttpProbeAnalyzer.analyze(events)
        if fmt == "json":
            print(json.dumps(rep, indent=2))
        else:
            print(f"HTTP Decoy Threat Report ({args.input} — {rep['total_requests']} probes, {rep['unique_ips']} IPs)")
            for a in rep["actors"]:
                print(f"  [{a['severity']:8s}] {a['source_ip']:15s} max_risk={a['max_risk_score']:3d} reqs={a['request_count']:2d} -> {', '.join(a['observed_tags'])}")
        return 0

    if args.command == "simulate":
        evs = _run_simulation()
        if args.json:
            print(json.dumps({"captured_count": len(evs), "events": evs}, indent=2))
        else:
            print(f"Simulated {len(evs)} localhost HTTP decoy probes:")
            for item in evs:
                print(f"  [{item['severity']}] {item['method']} {item['path']} -> {item['tags']}")
        return 0

    srv = HttpDecoyServer(host=args.host, port=args.port, log_path=args.log)
    port = srv.start_background()
    print(f"HTTP decoy listening safely on http://{args.host}:{port} (logging -> {args.log})")
    try:
        time.sleep(args.duration if args.duration > 0 else 3600)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
