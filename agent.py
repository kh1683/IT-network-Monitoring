#!/usr/bin/env python3
"""Lightweight remote monitoring agent for Windows / Linux / macOS servers.

Install on each server you want to monitor (needs only: pip install psutil):

    python agent.py --generate-token            # prints a random token
    python agent.py --token <TOKEN> --port 9100

or provide the token through the AGENT_TOKEN environment variable.
The central dashboard polls  GET http://<server>:9100/metrics  with the header
"Authorization: Bearer <TOKEN>".

Security: traffic is plain HTTP, so only expose the port on a trusted network /
VPN, restrict it with a firewall, or use --allow to whitelist the dashboard IP.
"""
import argparse
import hmac
import json
import os
import platform
import secrets
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil

VERSION = "1.0"
GB = 1024 ** 3


def collect_metrics():
    memory = psutil.virtual_memory()

    disks = []
    for part in psutil.disk_partitions(all=False):
        if "cdrom" in part.opts or not part.fstype:
            continue
        try:
            usage = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        disks.append({
            "mount": part.mountpoint,
            "percent": usage.percent,
            "used_gb": round(usage.used / GB, 2),
            "total_gb": round(usage.total / GB, 2),
        })

    stats = psutil.net_if_stats()
    interfaces = []
    for name, counters in psutil.net_io_counters(pernic=True).items():
        info = stats.get(name)
        interfaces.append({
            "name": name,
            "is_up": bool(info.isup) if info else False,
            "speed_mbps": info.speed if info else 0,
            "bytes_sent": counters.bytes_sent,
            "bytes_recv": counters.bytes_recv,
            "errors_in": counters.errin,
            "errors_out": counters.errout,
        })

    try:
        load_avg = [round(x, 2) for x in os.getloadavg()]
    except (AttributeError, OSError):               # Windows
        load_avg = None

    boot_time = psutil.boot_time()
    return {
        "agent_version": VERSION,
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "timestamp": time.time(),
        "boot_time": boot_time,
        "uptime_seconds": int(time.time() - boot_time),
        "cpu_percent": psutil.cpu_percent(interval=0.3),
        "cpu_count": psutil.cpu_count(),
        "load_avg": load_avg,
        "ram_percent": memory.percent,
        "ram_used_gb": round(memory.used / GB, 2),
        "ram_total_gb": round(memory.total / GB, 2),
        "disks": disks,
        "interfaces": interfaces,
    }


def make_handler(token, allowed_ips):
    class Handler(BaseHTTPRequestHandler):
        server_version = "NetMonAgent/" + VERSION

        def _send(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if allowed_ips and self.client_address[0] not in allowed_ips:
                return self._send(403, {"error": "forbidden"})
            header = self.headers.get("Authorization", "")
            supplied = header[7:] if header.startswith("Bearer ") else ""
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                return self._send(401, {"error": "unauthorized"})
            if self.path == "/metrics":
                try:
                    return self._send(200, collect_metrics())
                except Exception as exc:
                    return self._send(500, {"error": str(exc)})
            if self.path == "/health":
                return self._send(200, {"status": "ok"})
            return self._send(404, {"error": "not found"})

        def log_message(self, fmt, *args):
            sys.stderr.write("%s - %s\n" % (self.client_address[0], fmt % args))

    return Handler


def main():
    parser = argparse.ArgumentParser(description="Network monitor remote agent")
    parser.add_argument("--bind", default="0.0.0.0", help="address to listen on")
    parser.add_argument("--port", type=int, default=9100)
    parser.add_argument("--token", default=os.environ.get("AGENT_TOKEN", ""))
    parser.add_argument("--allow", default="", help="comma separated client IPs allowed to connect")
    parser.add_argument("--generate-token", action="store_true")
    args = parser.parse_args()

    if args.generate_token:
        print(secrets.token_urlsafe(32))
        return
    if len(args.token) < 16:
        sys.exit("Provide a secret token of at least 16 characters (--token or AGENT_TOKEN). "
                 "Use --generate-token to create one.")

    allowed = {ip.strip() for ip in args.allow.split(",") if ip.strip()}
    psutil.cpu_percent(None)
    server = ThreadingHTTPServer((args.bind, args.port), make_handler(args.token, allowed))
    print(f"Agent {VERSION} listening on {args.bind}:{args.port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping agent")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
