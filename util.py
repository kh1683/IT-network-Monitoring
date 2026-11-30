"""Shared helpers: traffic-rate maths, formatting and interface labelling."""
import math
import re
from datetime import datetime

import pandas as pd

ALL_IFACES = "All interfaces"
LOCAL_TZ = datetime.now().astimezone().tzinfo


def to_local_time(seconds):
    return pd.to_datetime(seconds, unit="s", utc=True).dt.tz_convert(LOCAL_TZ)


def fmt_ts(ts):
    if not ts:
        return "—"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def fmt_duration(seconds):
    if seconds is None:
        return "—"
    seconds = int(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h {minutes}m"
    return f"{hours}h {minutes}m"


def downsample(items, max_points=1500):
    if len(items) <= max_points:
        return items
    step = math.ceil(len(items) / max_points)
    return items[::step]


def interface_kind(name):
    low = name.lower()
    if re.search(r"wi-?fi|wlan|wlp|wireless|airport", low):
        return "Wi-Fi"
    if re.search(r"eth|enp|eno|ens|^en\d", low):
        return "Ethernet"
    if re.search(r"^lo|loopback", low):
        return "Loopback"
    return ""


def interface_label(name):
    if name == ALL_IFACES:
        return name
    kind = interface_kind(name)
    return f"{name} ({kind})" if kind else name


# ---------------------------------------------------------------- traffic
def samples_from_payloads(history):
    """[{'ts', 'data': {'interfaces': [...]}}] -> [(ts, {name: (sent, recv)})]."""
    samples = []
    for item in history:
        counters = {}
        for iface in item["data"].get("interfaces", []):
            if iface.get("bytes_sent") is not None and iface.get("bytes_recv") is not None:
                counters[iface["name"]] = (iface["bytes_sent"], iface["bytes_recv"])
        samples.append((item["ts"], counters))
    return samples


def _counter(counters, name):
    if name == ALL_IFACES:
        if not counters:
            return None
        return (sum(v[0] for v in counters.values()), sum(v[1] for v in counters.values()))
    return counters.get(name)


def iface_series(samples, name):
    """Upload/download rate in Mbps between consecutive samples of one interface."""
    rows, prev = [], None
    for ts, counters in samples:
        current = _counter(counters, name)
        if current is None:
            prev = None
            continue
        if prev is not None:
            dt = ts - prev[0]
            d_up, d_down = current[0] - prev[1][0], current[1] - prev[1][1]
            # Negative delta = counter reset / wrap: skip that interval.
            if dt > 0 and d_up >= 0 and d_down >= 0:
                rows.append((ts, d_up * 8 / dt / 1e6, d_down * 8 / dt / 1e6))
        prev = (ts, current)
    df = pd.DataFrame(rows, columns=["ts", "Upload (Mbps)", "Download (Mbps)"])
    if not df.empty:
        df["Time"] = to_local_time(df["ts"])
        df = df.set_index("Time").drop(columns="ts")
    return df


def latest_rates(samples):
    """Current Mbps per interface, from the last two samples."""
    if len(samples) < 2:
        return {}
    (t0, c0), (t1, c1) = samples[-2], samples[-1]
    dt = t1 - t0
    rates = {}
    for name, (sent, recv) in c1.items():
        if name in c0 and dt > 0:
            d_up, d_down = sent - c0[name][0], recv - c0[name][1]
            if d_up >= 0 and d_down >= 0:
                rates[name] = (d_up * 8 / dt / 1e6, d_down * 8 / dt / 1e6)
    return rates
