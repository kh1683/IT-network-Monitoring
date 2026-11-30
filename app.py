"""IT Network Monitoring Dashboard v3.0  —  run with:  streamlit run app.py

Requires Streamlit >= 1.37 (st.fragment with run_every for non-blocking refresh).
"""
import socket
import sqlite3
import time
from collections import Counter

import pandas as pd
import psutil
import streamlit as st

import auth
import checks
import db
import notifier
from collector import Collector
from util import (ALL_IFACES, downsample, fmt_duration, fmt_ts, iface_series,
                  interface_label, latest_rates, samples_from_payloads, to_local_time)

st.set_page_config(page_title="IT Network Monitoring", page_icon="🌐", layout="wide")


def _stretch_kwargs():
    """Newer Streamlit replaced use_container_width=True with width='stretch'."""
    try:
        major, minor = (int(x) for x in st.__version__.split(".")[:2])
    except ValueError:
        return {"use_container_width": True}
    return {"width": "stretch"} if (major, minor) >= (1, 50) else {"use_container_width": True}


STRETCH = _stretch_kwargs()

DEVICE_TYPES = ["Router", "Switch", "Firewall", "Server", "PC", "Access Point", "Printer", "Other"]
STATUS_ICON = {"Online": "🟢 Online", "Degraded": "🟠 Degraded", "Offline": "🔴 Offline",
               "Unknown": "⚪ Unknown"}
LEVEL_ICON = {"critical": "🔴 critical", "warning": "🟠 warning", "info": "🔵 info"}
WINDOWS = {"15 minutes": 900, "1 hour": 3600, "6 hours": 21600, "24 hours": 86400, "7 days": 604800}


# ===================================================================== bootstrap
@st.cache_resource
def bootstrap():
    """Create the database and start the background collector exactly once."""
    db.init_db()
    collector = Collector()
    collector.start()
    return collector


bootstrap()


# ======================================================================= login
def login_gate():
    if db.user_count() == 0:
        st.title("🔐 Create the administrator account")
        st.caption("First start: choose the credentials used to sign in to this dashboard.")
        with st.form("setup"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            confirm = st.text_input("Confirm password", type="password")
            go = st.form_submit_button("Create account", type="primary")
        if go:
            if password != confirm:
                st.error("Passwords do not match.")
            else:
                ok, message = auth.create_user(username, password)
                if ok:
                    st.session_state["user"] = username.strip()
                    st.rerun()
                st.error(message)
        st.stop()

    if not st.session_state.get("user"):
        st.title("🔐 IT Network Monitoring — Sign in")
        with st.form("login"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            go = st.form_submit_button("Sign in", type="primary")
        if go:
            ok, message = auth.authenticate(username, password)
            if ok:
                st.session_state["user"] = username.strip()
                st.rerun()
            st.error(message)
        st.stop()


login_gate()

# ====================================================================== sidebar
with st.sidebar:
    st.title("🌐 Network Monitor")
    st.caption(f"Signed in as **{st.session_state['user']}**")
    if st.button("Log out", **STRETCH):
        st.session_state.pop("user", None)
        st.rerun()
    st.divider()
    live_on = st.toggle("Live refresh", value=True,
                        help="Refreshes the monitoring views without blocking the app.")
    refresh_s = st.slider("Refresh every (seconds)", 2, 60, 10, disabled=not live_on)
    st.caption("Checks run in the background; the views only read stored results.")


def live(func):
    """Wrap a view so it re-renders on its own (non-blocking auto refresh)."""
    return st.fragment(run_every=refresh_s if live_on else None)(func)


# ===================================================================== helpers
def render_traffic(samples, key, include_all=True):
    names = sorted({name for _, counters in samples for name in counters})
    if not names:
        st.info("No interface counters collected yet.")
        return
    options = ([ALL_IFACES] if include_all else []) + names
    iface = st.selectbox("Network interface", options, format_func=interface_label, key=key)
    series = iface_series(downsample(samples), iface)
    if series.empty:
        st.info("At least two samples are needed to calculate traffic.")
        return
    now = series.iloc[-1]
    c1, c2 = st.columns(2)
    c1.metric("Upload / Out", f"{now['Upload (Mbps)']:.3f} Mbps")
    c2.metric("Download / In", f"{now['Download (Mbps)']:.3f} Mbps")
    st.line_chart(series)


def interface_table(interfaces, rates):
    rows = []
    for item in interfaces:
        up, down = rates.get(item["name"], (None, None))
        rows.append({
            "Interface": interface_label(item["name"]),
            "Status": "🟢 Up" if item.get("is_up") else "🔴 Down",
            "Speed (Mbps)": item.get("speed_mbps") or None,
            "Upload (Mbps)": None if up is None else round(up, 3),
            "Download (Mbps)": None if down is None else round(down, 3),
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, **STRETCH)


def device_picker(devices, key):
    labels = {d["id"]: f"{d['name']} ({d['address']})" for d in devices}
    chosen = st.selectbox("Device", list(labels), format_func=labels.get, key=key)
    return next(d for d in devices if d["id"] == chosen)


# =================================================================== overview
def view_overview():
    devices = db.list_devices()
    if not devices:
        st.info("No devices configured yet. Open the **Devices** tab to add your first device.")
        return

    groups = sorted({d["device_type"] for d in devices})
    selected = st.multiselect("Filter by group", groups, default=groups, key="ov_groups")
    shown = [d for d in devices if d["device_type"] in selected]

    icmp, tcp = db.latest_icmp(), db.latest_tcp()
    uptime = db.availability(time.time() - 86400)

    counts = Counter(d["last_status"] for d in shown if d["enabled"])
    cols = st.columns(5)
    cols[0].metric("Devices", len(shown))
    cols[1].metric("🟢 Online", counts["Online"])
    cols[2].metric("🟠 Degraded", counts["Degraded"])
    cols[3].metric("🔴 Offline", counts["Offline"])
    cols[4].metric("⚪ Unknown", counts["Unknown"])

    rows = []
    for d in shown:
        ping, ports = icmp.get(d["id"]), tcp.get(d["id"], [])
        rows.append({
            "Device": d["name"],
            "Address": d["address"],
            "Group": d["device_type"],
            "Status": "⏸ Disabled" if not d["enabled"] else STATUS_ICON.get(d["last_status"], d["last_status"]),
            "Min (ms)": ping["min_ms"] if ping else None,
            "Avg (ms)": ping["avg_ms"] if ping else None,
            "Max (ms)": ping["max_ms"] if ping else None,
            "Jitter (ms)": ping["jitter_ms"] if ping else None,
            "Packet loss (%)": ping["loss"] if ping else None,
            "TCP ports": " ".join(f"{p['port']}{'✅' if p['ok'] else '❌'}" for p in ports) or "—",
            "Uptime 24h (%)": round(uptime[d["id"]], 2) if d["id"] in uptime else None,
            "Status since": fmt_ts(d["last_change"]),
        })
    st.dataframe(pd.DataFrame(rows), hide_index=True, **STRETCH)

    st.subheader("🚨 Active alerts")
    alerts = 0
    for d in shown:
        if not d["enabled"]:
            continue
        if d["last_status"] == "Offline":
            st.error(f"**{d['name']}** ({d['address']}) is OFFLINE — {d['last_reason'] or 'no response'}")
            alerts += 1
        elif d["last_status"] == "Degraded":
            st.warning(f"**{d['name']}** ({d['address']}) is degraded — {d['last_reason']}")
            alerts += 1
    if not alerts:
        st.success("All monitored devices are healthy.")

    st.subheader("🕒 Recent events")
    events = db.list_events(limit=8)
    if events:
        st.dataframe(pd.DataFrame([{"Time": fmt_ts(e["ts"]), "Severity": LEVEL_ICON.get(e["level"], e["level"]),
                                    "Message": e["message"]} for e in events]),
                     hide_index=True, **STRETCH)
    else:
        st.caption("No events recorded yet.")


# ============================================================ latency / loss / ports
def view_performance():
    devices = db.list_devices()
    if not devices:
        st.info("Add a device first.")
        return
    c1, c2 = st.columns([2, 1])
    with c1:
        dev = device_picker(devices, "perf_dev")
    window = c2.selectbox("Time range", list(WINDOWS), index=1, key="perf_win")
    since = time.time() - WINDOWS[window]

    cols = st.columns(4)
    for col, (label, seconds) in zip(cols, (("1 hour", 3600), ("24 hours", 86400),
                                            ("7 days", 604800), ("30 days", 2592000))):
        value = db.availability(time.time() - seconds).get(dev["id"])
        col.metric(f"Uptime {label}", "—" if value is None else f"{value:.2f}%")

    st.markdown("#### 📡 ICMP ping — latency, jitter and packet loss")
    if not dev["ping_enabled"]:
        st.info("Ping monitoring is disabled for this device.")
    else:
        history = db.icmp_history(dev["id"], since)
        if not history:
            st.info("No ping data in this time range yet.")
        else:
            df = pd.DataFrame(history)
            answered = df[df["received"] > 0]
            m = st.columns(5)
            m[0].metric("Min", f"{answered['min_ms'].min():.1f} ms" if len(answered) else "—")
            m[1].metric("Average", f"{answered['avg_ms'].mean():.1f} ms" if len(answered) else "—")
            m[2].metric("Max", f"{answered['max_ms'].max():.1f} ms" if len(answered) else "—")
            m[3].metric("Avg jitter", f"{answered['jitter_ms'].mean():.1f} ms" if len(answered) else "—")
            m[4].metric("Avg packet loss", f"{df['loss'].mean():.1f}%")

            chart = df.iloc[::max(1, len(df) // 1500 + 1)].copy()
            chart["Time"] = to_local_time(chart["ts"])
            chart = chart.set_index("Time")
            st.markdown("**Latency (ms)**")
            st.line_chart(chart[["min_ms", "avg_ms", "max_ms"]].rename(
                columns={"min_ms": "Min", "avg_ms": "Average", "max_ms": "Max"}))
            left, right = st.columns(2)
            with left:
                st.markdown("**Jitter (ms)**")
                st.line_chart(chart[["jitter_ms"]].rename(columns={"jitter_ms": "Jitter"}))
            with right:
                st.markdown("**Packet loss (%)**")
                st.bar_chart(chart[["loss"]].rename(columns={"loss": "Packet loss"}))

    st.markdown("#### 🔌 TCP port availability (independent of ping)")
    ports = checks.parse_ports(dev["tcp_ports"])[0]
    if not ports:
        st.info("No TCP ports configured for this device.")
        return
    history = db.tcp_history(dev["id"], since)
    if not history:
        st.info("No TCP data in this time range yet.")
        return
    tdf = pd.DataFrame(history)
    summary = tdf.groupby("port").agg(
        Availability=("ok", lambda s: round(float(s.mean()) * 100, 2)),
        Checks=("ok", "size"),
        AvgLatency=("latency_ms", "mean"),
        Last=("ok", "last"),
        LastError=("error", "last"),
    ).reset_index()
    summary["Last"] = summary["Last"].map(lambda v: "🟢 Open" if v else "🔴 Closed")
    summary["AvgLatency"] = summary["AvgLatency"].round(2)
    summary = summary.rename(columns={"port": "Port", "Availability": "Availability (%)",
                                      "AvgLatency": "Avg latency (ms)", "Last": "Current",
                                      "LastError": "Last error"})
    st.dataframe(summary, hide_index=True, **STRETCH)
    tdf["Time"] = to_local_time(tdf["ts"])
    pivot = tdf.pivot_table(index="Time", columns="port", values="latency_ms")
    pivot.columns = [f"port {c}" for c in pivot.columns]
    if not pivot.empty:
        st.markdown("**TCP connect latency (ms)**")
        st.line_chart(pivot)


# ======================================================================= topology
SHAPES = {"Router": "hexagon", "Switch": "box", "Firewall": "octagon", "Server": "box3d",
          "PC": "ellipse", "Access Point": "egg", "Printer": "note", "Other": "box"}
FILL = {"Online": "#c8e6c9", "Degraded": "#ffe0b2", "Offline": "#ffcdd2", "Unknown": "#e0e0e0"}


def _esc(text):
    return str(text).replace("\\", "\\\\").replace('"', '\\"')


def build_topology_dot(devices):
    ids = {d["id"] for d in devices}
    lines = ["digraph G {", "rankdir=TB;", 'bgcolor="transparent";',
             'node [style=filled, fontname="Helvetica", fontsize=11, fontcolor="#1a1a1a", penwidth=1.2];',
             'edge [color="#78909c"];']
    for d in devices:
        status = d["last_status"] if d["enabled"] else "Unknown"
        label = f"{_esc(d['name'])}\\n{_esc(d['address'])}\\n{_esc(status)}"
        lines.append(f'n{d["id"]} [label="{label}", shape={SHAPES.get(d["device_type"], "box")}, '
                     f'fillcolor="{FILL.get(status, "#e0e0e0")}"];')
    for d in devices:
        if d["parent_id"] in ids:
            lines.append(f'n{d["parent_id"]} -> n{d["id"]};')
    lines.append("}")
    return "\n".join(lines)


def view_topology():
    devices = db.list_devices()
    if not devices:
        st.info("Add devices and set **Connected to** on each one to build the topology.")
        return
    if not any(d["parent_id"] for d in devices):
        st.info("No connections defined yet. Edit a device and choose what it is connected to.")
    st.graphviz_chart(build_topology_dot(devices))
    st.caption("🟢 online · 🟠 degraded · 🔴 offline · ⚪ unknown/disabled. "
               "Shapes: router = hexagon, switch = box, firewall = octagon, server = 3D box, PC = ellipse.")


# ============================================================== servers / SNMP
def render_agent(dev, since):
    if not dev["agent_url"]:
        st.info("No agent URL is configured for this device (Devices tab).")
        return
    latest = db.latest_telemetry(dev["id"], "agent")
    if latest is None:
        st.info("Waiting for the first agent poll...")
        return
    if not latest["ok"]:
        st.error(f"Agent unreachable: {latest['data'].get('error', 'unknown error')}")
    history = db.telemetry_history(dev["id"], "agent", since)
    if not history:
        return
    last = history[-1]
    data = last["data"]
    if not latest["ok"]:
        st.caption(f"Showing last known data from {fmt_ts(last['ts'])}")

    c = st.columns(5)
    c[0].metric("Host", data.get("hostname", "—"))
    c[1].metric("Operating system", data.get("os", "—"))
    c[2].metric("Uptime", fmt_duration(data.get("uptime_seconds")))
    c[3].metric("CPU", f"{data.get('cpu_percent', 0):.0f}%", help=f"{data.get('cpu_count', '?')} logical CPUs")
    c[4].metric("RAM", f"{data.get('ram_percent', 0):.0f}%",
                help=f"{data.get('ram_used_gb', 0)} / {data.get('ram_total_gb', 0)} GB")

    if data.get("disks"):
        st.markdown("**Disks**")
        st.dataframe(pd.DataFrame(data["disks"]).rename(columns={
            "mount": "Mount", "percent": "Used (%)", "used_gb": "Used (GB)", "total_gb": "Total (GB)"}),
            hide_index=True, **STRETCH)

    sampled = downsample(history)
    df = pd.DataFrame({
        "Time": to_local_time(pd.Series([h["ts"] for h in sampled])),
        "CPU (%)": [h["data"].get("cpu_percent") for h in sampled],
        "RAM (%)": [h["data"].get("ram_percent") for h in sampled],
    }).set_index("Time")
    st.markdown("**CPU and RAM history**")
    st.line_chart(df)

    st.markdown("**Network interfaces**")
    samples = samples_from_payloads(history)
    interface_table(data.get("interfaces", []), latest_rates(samples[-2:]))
    render_traffic(samples, key=f"agent_if_{dev['id']}")


def render_snmp(dev, since):
    if not dev["snmp_enabled"]:
        st.info("SNMP is not enabled for this device (Devices tab).")
        return
    latest = db.latest_telemetry(dev["id"], "snmp")
    if latest is None:
        st.info("Waiting for the first SNMP poll...")
        return
    if not latest["ok"]:
        st.error(f"SNMP failed: {latest['data'].get('error', 'unknown error')}")
    history = db.telemetry_history(dev["id"], "snmp", since)
    if not history:
        return
    last = history[-1]
    data = last["data"]
    if not latest["ok"]:
        st.caption(f"Showing last known data from {fmt_ts(last['ts'])}")

    c = st.columns(3)
    c[0].metric("sysName", data.get("sys_name") or "—")
    c[1].metric("Uptime", fmt_duration(data.get("uptime_seconds")))
    c[2].metric("Interfaces", len(data.get("interfaces", [])))
    if data.get("sys_descr"):
        st.caption(data["sys_descr"][:300])

    samples = samples_from_payloads(history)
    st.markdown("**Interfaces**")
    interface_table(data.get("interfaces", []), latest_rates(samples[-2:]))
    render_traffic(samples, key=f"snmp_if_{dev['id']}", include_all=False)


def view_servers():
    devices = [d for d in db.list_devices() if d["agent_url"] or d["snmp_enabled"]]
    if not devices:
        st.info("No device uses a remote agent or SNMP yet. Configure one in the **Devices** tab.")
        return
    c1, c2 = st.columns([2, 1])
    with c1:
        dev = device_picker(devices, "srv_dev")
    window = c2.selectbox("Time range", list(WINDOWS), index=1, key="srv_win")
    since = time.time() - WINDOWS[window]
    tab_agent, tab_snmp = st.tabs(["🖥️ Remote agent (servers)", "🔀 SNMP (routers / switches)"])
    with tab_agent:
        render_agent(dev, since)
    with tab_snmp:
        render_snmp(dev, since)


# ============================================================== local system
def view_local():
    window = st.selectbox("Time range", list(WINDOWS), index=1, key="local_win")
    rows = db.local_history(time.time() - WINDOWS[window])
    if not rows:
        st.info("The background sampler is warming up; data will appear in a few seconds.")
        return
    last = rows[-1]
    memory = psutil.virtual_memory()
    c = st.columns(4)
    c[0].metric("CPU", f"{last['cpu']:.0f}%")
    c[1].metric("RAM", f"{last['ram']:.0f}%", help=f"{memory.used / 1024 ** 3:.2f} / {memory.total / 1024 ** 3:.2f} GB")
    c[2].metric("Disk", f"{last['disk']:.0f}%")
    c[3].metric("Uptime", fmt_duration(time.time() - psutil.boot_time()))

    sampled = downsample(rows)
    st.markdown("**CPU / RAM / Disk history**")
    st.line_chart(pd.DataFrame({
        "Time": to_local_time(pd.Series([r["ts"] for r in sampled])),
        "CPU (%)": [r["cpu"] for r in sampled],
        "RAM (%)": [r["ram"] for r in sampled],
        "Disk (%)": [r["disk"] for r in sampled],
    }).set_index("Time"))

    st.markdown("**Network interfaces**")
    samples = [(r["ts"], {k: (v[0], v[1]) for k, v in r["nics"].items()}) for r in rows]
    rates = latest_rates(samples[-2:])
    stats, addrs = psutil.net_if_stats(), psutil.net_if_addrs()
    table = []
    for name in sorted(samples[-1][1]):
        info = stats.get(name)
        ipv4 = next((a.address for a in addrs.get(name, []) if a.family == socket.AF_INET), "")
        up, down = rates.get(name, (None, None))
        table.append({
            "Interface": interface_label(name), "IPv4": ipv4,
            "Status": "🟢 Up" if info and info.isup else "🔴 Down",
            "Speed (Mbps)": info.speed if info and info.speed else None,
            "Upload (Mbps)": None if up is None else round(up, 3),
            "Download (Mbps)": None if down is None else round(down, 3),
        })
    st.dataframe(pd.DataFrame(table), hide_index=True, **STRETCH)
    render_traffic(samples, key="local_iface")


# ================================================================= events
def view_events():
    c1, c2, c3 = st.columns(3)
    levels = c1.multiselect("Severity", list(LEVEL_ICON), default=list(LEVEL_ICON), key="ev_levels")
    names = ["All"] + sorted({d["name"] for d in db.list_devices()})
    device = c2.selectbox("Device", names, key="ev_device")
    window = c3.selectbox("Period", list(WINDOWS), index=3, key="ev_window")
    events = db.list_events(since=time.time() - WINDOWS[window], levels=levels or None,
                            device_name=None if device == "All" else device)
    if not events:
        st.info("No events match the selected filters.")
        return
    df = pd.DataFrame([{"Time": fmt_ts(e["ts"]), "Severity": LEVEL_ICON.get(e["level"], e["level"]),
                        "Device": e["device_name"], "Message": e["message"]} for e in events])
    st.dataframe(df, hide_index=True, **STRETCH)
    st.download_button("⬇️ Export events (CSV)", df.to_csv(index=False),
                       file_name="network_events.csv", mime="text/csv")


# ================================================================= devices
def _delete_device(device_id, name):
    db.delete_device(device_id)
    st.session_state["dev_select"] = 0
    st.session_state["flash"] = f"Deleted device '{name}'."


def view_devices():
    flash = st.session_state.pop("flash", None)
    if flash:
        st.success(flash)

    devices = db.list_devices()
    by_id = {d["id"]: d for d in devices}
    names = {d["id"]: d["name"] for d in devices}

    if devices:
        st.dataframe(pd.DataFrame([{
            "Name": d["name"], "Address": d["address"], "Group": d["device_type"],
            "Connected to": names.get(d["parent_id"], "—"),
            "Ping": "✅" if d["ping_enabled"] else "—",
            "TCP ports": d["tcp_ports"] or "—",
            "Agent": "✅" if d["agent_url"] else "—",
            "SNMP": "✅" if d["snmp_enabled"] else "—",
            "Enabled": "✅" if d["enabled"] else "⏸",
        } for d in devices]), hide_index=True, **STRETCH)

    st.divider()
    options = {0: "➕ Add a new device",
               **{d["id"]: f"{d['name']} ({d['address']})" for d in devices}}
    selected = st.selectbox("Add or edit a device", list(options),
                            format_func=options.get, key="dev_select")
    dev = by_id.get(selected)
    nonce = st.session_state.get("dev_nonce", 0)
    sfx = f"{selected}_{nonce}"
    parents = {0: "— none (top of the network) —",
               **{d["id"]: d["name"] for d in devices if d["id"] != selected}}

    with st.form(f"device_form_{sfx}"):
        c1, c2 = st.columns(2)
        name = c1.text_input("Device name", value=dev["name"] if dev else "", key=f"n_{sfx}")
        address = c2.text_input("IP address / hostname", value=dev["address"] if dev else "",
                                key=f"a_{sfx}")
        c3, c4 = st.columns(2)
        type_index = DEVICE_TYPES.index(dev["device_type"]) if dev and dev["device_type"] in DEVICE_TYPES else 3
        device_type = c3.selectbox("Device type / group", DEVICE_TYPES, index=type_index, key=f"t_{sfx}")
        parent_keys = list(parents)
        parent_index = parent_keys.index(dev["parent_id"] or 0) if dev and (dev["parent_id"] or 0) in parents else 0
        parent = c4.selectbox("Connected to (for topology)", parent_keys, index=parent_index,
                              format_func=parents.get, key=f"p_{sfx}")
        ping = st.checkbox("ICMP ping monitoring (latency, jitter, packet loss)",
                           value=bool(dev["ping_enabled"]) if dev else True, key=f"ping_{sfx}")
        ports = st.text_input("TCP ports to monitor", value=dev["tcp_ports"] if dev else "",
                              placeholder="22, 80, 443", key=f"ports_{sfx}")
        with st.expander("Remote agent (Windows / Linux servers)"):
            agent_url = st.text_input("Agent URL", value=dev["agent_url"] if dev else "",
                                      placeholder="http://192.168.1.20:9100", key=f"au_{sfx}")
            agent_token = st.text_input("Agent token", value=dev["agent_token"] if dev else "",
                                        type="password", key=f"at_{sfx}")
        with st.expander("SNMP (routers / switches)"):
            snmp_on = st.checkbox("Enable SNMP v2c polling",
                                  value=bool(dev["snmp_enabled"]) if dev else False, key=f"so_{sfx}")
            community = st.text_input("SNMP community", value=dev["snmp_community"] if dev else "public",
                                      type="password", key=f"sc_{sfx}")
        enabled = st.checkbox("Monitoring enabled", value=bool(dev["enabled"]) if dev else True,
                              key=f"en_{sfx}")
        submitted = st.form_submit_button("💾 Save device", type="primary")

    if submitted:
        errors = []
        if not name.strip():
            errors.append("Device name is required.")
        ok, message = checks.validate_address(address)
        if not ok:
            errors.append(message)
        port_list, message = checks.parse_ports(ports)
        if message:
            errors.append(message)
        ok, message = checks.validate_agent_url(agent_url)
        if not ok:
            errors.append(message)
        if agent_url.strip() and len(agent_token.strip()) < 16:
            errors.append("Agent token must be at least 16 characters (see agent.py --generate-token).")
        if snmp_on:
            ok, message = checks.validate_community(community)
            if not ok:
                errors.append(message)
        if not (ping or port_list or agent_url.strip() or snmp_on):
            errors.append("Enable at least one check: ping, a TCP port, an agent or SNMP.")

        if errors:
            for error in errors:
                st.error(error)
        else:
            record = {
                "name": name.strip(), "address": address.strip(), "device_type": device_type,
                "parent_id": parent or None, "ping_enabled": int(ping),
                "tcp_ports": ", ".join(map(str, port_list)),
                "agent_url": agent_url.strip(), "agent_token": agent_token.strip(),
                "snmp_enabled": int(snmp_on), "snmp_community": community.strip() or "public",
                "enabled": int(enabled),
            }
            try:
                db.save_device(record, dev["id"] if dev else None)
            except sqlite3.IntegrityError:
                st.error("A device with this name already exists.")
            else:
                st.session_state["dev_nonce"] = nonce + 1
                st.session_state["flash"] = f"Saved device '{record['name']}'."
                st.rerun()

    if dev:
        confirm = st.checkbox("I want to delete this device and all of its history", key=f"del_{sfx}")
        st.button("🗑️ Delete device", disabled=not confirm, on_click=_delete_device,
                  args=(dev["id"], dev["name"]))


# ================================================================= settings
def view_settings():
    s = db.get_settings()
    with st.form("settings_form"):
        st.markdown("##### Monitoring")
        c = st.columns(3)
        check_interval = c[0].number_input("Device check interval (s)", 10, 3600, int(s["check_interval"]), step=5)
        local_interval = c[1].number_input("Local sampling interval (s)", 2, 300, int(s["local_interval"]))
        fail_confirm = c[2].number_input("Failed checks before Offline", 1, 10, int(s["fail_confirm"]),
                                         help="Avoids false alarms from a single lost check.")
        st.markdown("##### Alert thresholds")
        c = st.columns(3)
        latency = c[0].number_input("Latency warning (ms)", 1.0, 5000.0, float(s["latency_warn_ms"]))
        jitter = c[1].number_input("Jitter warning (ms)", 1.0, 5000.0, float(s["jitter_warn_ms"]))
        loss = c[2].number_input("Packet loss warning (%)", 1.0, 100.0, float(s["loss_warn_pct"]))
        c = st.columns(3)
        cpu = c[0].number_input("CPU warning (%)", 1.0, 100.0, float(s["cpu_warn"]))
        ram = c[1].number_input("RAM warning (%)", 1.0, 100.0, float(s["ram_warn"]))
        disk = c[2].number_input("Disk warning (%)", 1.0, 100.0, float(s["disk_warn"]))
        st.markdown("##### Data retention and e-mail")
        c = st.columns(2)
        retention = c[0].number_input("Keep history for (days)", 1, 365, int(s["retention_days"]))
        cooldown = c[1].number_input("Minimum minutes between offline e-mails per device", 1, 1440,
                                     int(s["alert_cooldown_min"]))
        emails = st.text_input("Alert e-mail recipients (comma separated)", value=s["alert_emails"])
        saved = st.form_submit_button("💾 Save settings", type="primary")

    if saved:
        _, invalid = notifier.parse_recipients(emails)
        if invalid:
            st.error("Invalid e-mail address: " + ", ".join(invalid))
        else:
            db.save_settings({
                "check_interval": int(check_interval), "local_interval": int(local_interval),
                "fail_confirm": int(fail_confirm), "latency_warn_ms": latency, "jitter_warn_ms": jitter,
                "loss_warn_pct": loss, "cpu_warn": cpu, "ram_warn": ram, "disk_warn": disk,
                "retention_days": int(retention), "alert_cooldown_min": int(cooldown),
                "alert_emails": emails.strip(),
            })
            st.success("Settings saved.")

    if notifier.smtp_configured():
        st.caption("✅ SMTP is configured through environment variables.")
    else:
        st.caption("⚠️ SMTP is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD "
                   "(and optionally SMTP_FROM, SMTP_SECURITY) before starting the app.")
    if st.button("✉️ Send test e-mail"):
        recipients, _ = notifier.parse_recipients(s["alert_emails"])
        ok, message = notifier.send_email(recipients, "[Network Monitor] Test e-mail",
                                          "Alert e-mail delivery works.")
        (st.success if ok else st.error)(message)

    st.divider()
    st.markdown("### 👤 Administrators")
    st.dataframe(pd.DataFrame([{"Username": u["username"], "Created": fmt_ts(u["created"])}
                               for u in db.list_users()]), hide_index=True, **STRETCH)
    left, right = st.columns(2)
    with left:
        with st.form("add_user", clear_on_submit=True):
            st.markdown("**Add administrator**")
            new_user = st.text_input("Username")
            new_pass = st.text_input("Password", type="password")
            if st.form_submit_button("Add user"):
                ok, message = auth.create_user(new_user, new_pass)
                (st.success if ok else st.error)(message)
    with right:
        with st.form("change_pw", clear_on_submit=True):
            st.markdown("**Change my password**")
            old_pass = st.text_input("Current password", type="password")
            new_pass2 = st.text_input("New password", type="password")
            if st.form_submit_button("Change password"):
                ok, message = auth.change_password(st.session_state["user"], old_pass, new_pass2)
                (st.success if ok else st.error)(message)


# ====================================================================== layout
st.title("🌐 IT Network Monitoring Dashboard")
st.caption("Background monitoring · ICMP & TCP checks · remote agents · SNMP · alerts")

tabs = st.tabs(["📊 Overview", "📡 Latency & Ports", "🗺️ Topology", "🖥️ Servers & SNMP",
                "💻 Local System", "📝 Events", "🧩 Devices", "⚙️ Settings"])
with tabs[0]:
    live(view_overview)()
with tabs[1]:
    live(view_performance)()
with tabs[2]:
    live(view_topology)()
with tabs[3]:
    live(view_servers)()
with tabs[4]:
    live(view_local)()
with tabs[5]:
    live(view_events)()
with tabs[6]:
    view_devices()
with tabs[7]:
    view_settings()
