"""Input validation and all monitoring checks (ICMP, TCP, agent, SNMP)."""
import ipaddress
import json
import platform
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from statistics import mean
from urllib.parse import urlparse

PING_COUNT = 4
MAX_PORTS = 20

# ====================================================================
# Validation
# ====================================================================
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_COMMUNITY_RE = re.compile(r"^[A-Za-z0-9_.@!#$%^&*()+=:;,/-]{1,64}$")


def validate_address(addr):
    """Accept an IPv4/IPv6 address or an RFC 1123 hostname. Returns (ok, error)."""
    addr = (addr or "").strip()
    if not addr:
        return False, "Address is required."
    try:
        ipaddress.ip_address(addr)
        return True, ""
    except ValueError:
        pass
    if re.fullmatch(r"[\d.]+", addr):
        return False, f"'{addr}' is not a valid IPv4 address."
    if _HOSTNAME_RE.match(addr):
        return True, ""
    return False, f"'{addr}' is not a valid IP address or hostname."


def parse_ports(text):
    """'22, 80 443' -> ([22, 80, 443], ''). Returns (ports, error)."""
    ports = []
    for token in re.split(r"[,\s;]+", (text or "").strip()):
        if not token:
            continue
        if not token.isdigit() or not 1 <= int(token) <= 65535:
            return [], f"Invalid TCP port '{token}' (use 1-65535)."
        if int(token) not in ports:
            ports.append(int(token))
    if len(ports) > MAX_PORTS:
        return [], f"At most {MAX_PORTS} TCP ports per device."
    return ports, ""


def validate_agent_url(url):
    url = (url or "").strip()
    if not url:
        return True, ""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, "Agent URL must look like http://192.168.1.10:9100"
    ok, _ = validate_address(parsed.hostname)
    if not ok:
        return False, "Agent URL contains an invalid host."
    try:
        parsed.port  # raises ValueError for an invalid port
    except ValueError:
        return False, "Agent URL contains an invalid port."
    return True, ""


def validate_community(value):
    if _COMMUNITY_RE.match(value or ""):
        return True, ""
    return False, "SNMP community must be 1-64 printable characters without spaces."


# ====================================================================
# ICMP ping: 4 requests -> loss, min/avg/max latency and jitter
# ====================================================================
_REPLY_TIME_RE = re.compile(r"[=<]\s*([\d.,]+)\s*ms", re.IGNORECASE)
_SUMMARY_MARKERS = ("minimum", "maximum", "min/avg", "rtt", "round-trip", "round trip")


def _ping_command(host, count):
    system = platform.system()
    if system == "Windows":
        return ["ping", "-n", str(count), "-w", "1000", host]
    if system == "Darwin":                      # macOS: -W is in milliseconds
        return ["ping", "-c", str(count), "-W", "1000", host]
    return ["ping", "-c", str(count), "-W", "1", "-i", "0.3", host]


def parse_ping_output(output):
    """Return the per-reply round-trip times (ms) found in ping output."""
    times = []
    for line in output.splitlines():
        low = line.lower()
        if any(marker in low for marker in _SUMMARY_MARKERS):
            continue
        found = _REPLY_TIME_RE.findall(line)
        if found:
            try:
                times.append(float(found[-1].replace(",", ".")))
            except ValueError:
                pass
    return times


def ping_host(host, count=PING_COUNT):
    stats = {"sent": count, "received": 0, "loss": 100.0, "min_ms": None,
             "avg_ms": None, "max_ms": None, "jitter_ms": None, "error": ""}
    try:
        proc = subprocess.run(
            _ping_command(host, count), capture_output=True, text=True,
            errors="replace", timeout=count * 2 + 8,
        )
    except FileNotFoundError:
        stats["error"] = "ping command not found on this machine"
        return stats
    except subprocess.TimeoutExpired:
        stats["error"] = "ping timed out"
        return stats
    except Exception as exc:                    # pragma: no cover
        stats["error"] = f"ping failed: {exc}"[:200]
        return stats

    times = parse_ping_output(proc.stdout)[:count]
    if not times:
        message = (proc.stderr or proc.stdout or "").strip().splitlines()
        stats["error"] = (message[-1] if message else "no reply")[:200]
        return stats

    stats["received"] = len(times)
    stats["loss"] = round((count - len(times)) / count * 100, 1)
    stats["min_ms"] = round(min(times), 2)
    stats["avg_ms"] = round(mean(times), 2)
    stats["max_ms"] = round(max(times), 2)
    # Jitter = mean absolute difference between consecutive round-trip times.
    diffs = [abs(b - a) for a, b in zip(times, times[1:])]
    stats["jitter_ms"] = round(mean(diffs), 2) if diffs else 0.0
    return stats


# ====================================================================
# TCP port availability (completely separate from ICMP)
# ====================================================================
def tcp_check(host, port, timeout=2.0):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
        return {"port": port, "ok": True, "error": "",
                "latency_ms": round((time.perf_counter() - start) * 1000, 2)}
    except socket.timeout:
        error = "timeout"
    except ConnectionRefusedError:
        error = "connection refused"
    except socket.gaierror:
        error = "DNS lookup failed"
    except OSError as exc:
        error = str(exc)[:100]
    return {"port": port, "ok": False, "latency_ms": None, "error": error}


# ====================================================================
# Remote monitoring agent (pull model over HTTP)
# ====================================================================
def poll_agent(url, token, timeout=4):
    request = urllib.request.Request(
        url.rstrip("/") + "/metrics",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read(2_000_000))
        return {"ok": True, "data": data}
    except urllib.error.HTTPError as exc:
        reason = "authentication failed (check the token)" if exc.code in (401, 403) else f"HTTP {exc.code}"
        return {"ok": False, "error": reason}
    except urllib.error.URLError as exc:
        return {"ok": False, "error": f"cannot connect: {exc.reason}"[:200]}
    except (socket.timeout, TimeoutError):
        return {"ok": False, "error": "timeout"}
    except ValueError:
        return {"ok": False, "error": "agent returned invalid JSON"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}


# ====================================================================
# SNMP v2c through the Net-SNMP command line tools (snmpget / snmpwalk)
# ====================================================================
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSUPTIME = "1.3.6.1.2.1.1.3.0"
OID_SYSNAME = "1.3.6.1.2.1.1.5.0"
OID_IFDESCR = "1.3.6.1.2.1.2.2.1.2"
OID_IFOPER = "1.3.6.1.2.1.2.2.1.8"
OID_IFIN = "1.3.6.1.2.1.2.2.1.10"
OID_IFOUT = "1.3.6.1.2.1.2.2.1.16"
OID_IFNAME = "1.3.6.1.2.1.31.1.1.1.1"
OID_IFHCIN = "1.3.6.1.2.1.31.1.1.1.6"
OID_IFHCOUT = "1.3.6.1.2.1.31.1.1.1.10"
OID_IFHIGHSPEED = "1.3.6.1.2.1.31.1.1.1.15"


def _run_snmp(tool, host, community, oids, timeout=2, retries=1):
    exe = shutil.which(tool)
    if not exe:
        raise RuntimeError("Net-SNMP tools are not installed (Linux: apt install snmp)")
    cmd = [exe, "-v2c", "-c", community, "-t", str(timeout), "-r", str(retries),
           "-Oqnt", host, *oids]
    proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                          timeout=timeout * (retries + 1) + 10)
    if proc.returncode != 0:
        raise RuntimeError((proc.stderr or proc.stdout).strip()[:200] or "SNMP request failed")
    rows = {}
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or parts[1].startswith(("No Such", "No more")):
            continue
        rows[parts[0].lstrip(".")] = parts[1].strip().strip('"')
    return rows


def _walk(host, community, oid):
    rows = _run_snmp("snmpwalk", host, community, [oid])
    return {key.rsplit(".", 1)[1]: value for key, value in rows.items()}


def _to_int(value):
    try:
        return int(str(value).split()[0])
    except (ValueError, IndexError):
        return None


def snmp_collect(host, community):
    try:
        scalars = _run_snmp("snmpget", host, community, [OID_SYSDESCR, OID_SYSUPTIME, OID_SYSNAME])
        names = _walk(host, community, OID_IFNAME) or _walk(host, community, OID_IFDESCR)
        oper = _walk(host, community, OID_IFOPER)
        octets_in = _walk(host, community, OID_IFHCIN) or _walk(host, community, OID_IFIN)
        octets_out = _walk(host, community, OID_IFHCOUT) or _walk(host, community, OID_IFOUT)
        speed = _walk(host, community, OID_IFHIGHSPEED)
    except Exception as exc:
        return {"ok": False, "error": str(exc)[:200]}

    uptime_ticks = _to_int(scalars.get(OID_SYSUPTIME))
    interfaces = []
    for index in sorted(names, key=lambda i: _to_int(i) or 0):
        sent, received = _to_int(octets_out.get(index)), _to_int(octets_in.get(index))
        if sent is None and received is None:
            continue
        interfaces.append({
            "name": names[index],
            "is_up": oper.get(index, "").lower().startswith(("1", "up")),
            "speed_mbps": _to_int(speed.get(index)) or 0,
            "bytes_sent": sent or 0,       # ifOutOctets
            "bytes_recv": received or 0,   # ifInOctets
        })
    return {"ok": True, "data": {
        "sys_name": scalars.get(OID_SYSNAME, ""),
        "sys_descr": scalars.get(OID_SYSDESCR, ""),
        "uptime_seconds": uptime_ticks / 100 if uptime_ticks is not None else None,
        "interfaces": interfaces,
    }}


# ====================================================================
# One monitoring pass for a device + status evaluation
# ====================================================================
def check_device(device, settings):
    host = device["address"]
    result = {"icmp": None, "tcp": [], "agent": None, "snmp": None}

    if not validate_address(host)[0]:
        result["icmp"] = {"sent": 0, "received": 0, "loss": 100.0, "min_ms": None,
                          "avg_ms": None, "max_ms": None, "jitter_ms": None,
                          "error": "invalid address"}
        return result

    if device["ping_enabled"]:
        result["icmp"] = ping_host(host)

    ports = parse_ports(device["tcp_ports"])[0]
    if ports:
        with ThreadPoolExecutor(max_workers=min(8, len(ports))) as pool:
            result["tcp"] = list(pool.map(lambda p: tcp_check(host, p), ports))

    if device["agent_url"]:
        result["agent"] = poll_agent(device["agent_url"], device["agent_token"])

    if device["snmp_enabled"]:
        result["snmp"] = snmp_collect(host, device["snmp_community"])

    return result


def evaluate_status(icmp, tcp, settings, aux=None):
    """Return (status, reason). Status: Online / Degraded / Offline / Unknown."""
    reasons = []
    icmp_state = None

    if icmp is not None:
        if icmp["received"] == 0:
            icmp_state = "Offline"
            reasons.append(icmp.get("error") or "no ping replies (100% loss)")
        else:
            icmp_state = "Online"
            if icmp["loss"] >= settings["loss_warn_pct"]:
                icmp_state = "Degraded"
                reasons.append(f"{icmp['loss']:.0f}% packet loss")
            if icmp["avg_ms"] > settings["latency_warn_ms"]:
                icmp_state = "Degraded"
                reasons.append(f"high latency ({icmp['avg_ms']:.0f} ms)")
            if icmp["jitter_ms"] > settings["jitter_warn_ms"]:
                icmp_state = "Degraded"
                reasons.append(f"high jitter ({icmp['jitter_ms']:.0f} ms)")

    down_ports = [str(r["port"]) for r in tcp if not r["ok"]]
    if down_ports:
        reasons.append("TCP port(s) not reachable: " + ", ".join(down_ports))

    if icmp_state == "Offline":
        status = "Offline"
    elif icmp_state is None:
        if tcp:
            status = ("Offline" if len(down_ports) == len(tcp)
                      else "Degraded" if down_ports else "Online")
        elif aux:
            status = "Online" if any(aux) else "Offline"
            if status == "Offline":
                reasons.append("agent / SNMP not responding")
        else:
            status = "Unknown"
    else:
        status = "Degraded" if (icmp_state == "Degraded" or down_ports) else "Online"

    return status, "; ".join(reasons)
