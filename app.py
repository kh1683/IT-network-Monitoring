import os
import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import pandas as pd
import psutil
import streamlit as st

# ==================================
# 1. PAGE CONFIGURATION
# ==================================

st.set_page_config(
    page_title="IT Network Monitoring",
    page_icon="🌐",
    layout="wide"
)

st.title("🌐 IT Network Monitoring Dashboard")
st.caption("Real-time Network & System Monitoring")

LOG_FILE = "network_events.csv"
HISTORY_LIMIT = 60

# ==================================
# 2. MONITORING FUNCTIONS
# ==================================

def parse_target(entry):
    """
    'host'      -> ping check
    'host:port' -> TCP port check (e.g. 192.168.1.10:443)
    """
    if entry.count(":") == 1:
        host, port = entry.split(":")
        if port.isdigit():
            return host.strip(), int(port)
    return entry, None


def ping_device(host):
    system = platform.system()

    if system == "Windows":
        command = ["ping", "-n", "2", "-w", "1000", host]
    else:
        command = ["ping", "-c", "2", "-W", "1", host]

    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=8
        )

        replies = re.findall(
            r"time[=<]\s*([\d.]+)\s*ms", result.stdout, re.IGNORECASE
        )

        packet_loss = ((2 - len(replies)) / 2) * 100

        if replies:
            latency = sum(float(x) for x in replies) / len(replies)
            return "Online", round(latency, 2), packet_loss

        return "Offline", None, 100.0

    except Exception:
        return "Offline", None, 100.0


def tcp_check(host, port):
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=2):
            latency = (time.perf_counter() - start) * 1000
            return "Online", round(latency, 2), 0.0
    except Exception:
        return "Offline", None, 100.0


def check_device(entry):
    host, port = parse_target(entry)

    if port:
        status, latency, loss = tcp_check(host, port)
        check_type = f"TCP {port}"
    else:
        status, latency, loss = ping_device(host)
        check_type = "Ping"

    return {
        "Device": entry,
        "Check": check_type,
        "Status": status,
        "Latency (ms)": latency,
        "Packet Loss (%)": loss,
    }


def log_event(device, event):
    row = pd.DataFrame([{
        "Time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "Device": device,
        "Event": event,
    }])
    row.to_csv(
        LOG_FILE,
        mode="a",
        header=not os.path.exists(LOG_FILE),
        index=False
    )


# ==================================
# 3. SIDEBAR
# ==================================

st.sidebar.title("⚙️ Settings")

host_input = st.sidebar.text_area(
    "IP Addresses / Hostnames",
    value="127.0.0.1, 8.8.8.8, 1.1.1.1, google.com:443",
    help="Separate with commas or new lines. Use host:port for a TCP port check."
)

hosts = list(dict.fromkeys(
    h.strip() for h in re.split(r"[,\n]", host_input) if h.strip()
))

st.sidebar.divider()
st.sidebar.subheader("Alert Thresholds")

latency_warn = st.sidebar.slider("High latency (ms)", 10, 500, 100)
cpu_warn = st.sidebar.slider("CPU warning (%)", 50, 100, 85)
ram_warn = st.sidebar.slider("RAM warning (%)", 50, 100, 85)

st.sidebar.divider()
st.sidebar.subheader("Refresh")

auto_refresh = st.sidebar.checkbox("Auto refresh", value=False)
interval = st.sidebar.slider("Interval (seconds)", 5, 120, 15)

if st.sidebar.button("🔄 Refresh Now", use_container_width=True):
    st.rerun()

if st.sidebar.button("🗑️ Clear History", use_container_width=True):
    for key in ("history", "latency_history", "last_status"):
        st.session_state.pop(key, None)
    st.rerun()

# ==================================
# 4. LOCAL SYSTEM METRICS
# ==================================

cpu_usage = psutil.cpu_percent(interval=0.5)
memory = psutil.virtual_memory()
ram_usage = memory.percent
ram_used = memory.used / (1024 ** 3)
ram_total = memory.total / (1024 ** 3)

disk = psutil.disk_usage(os.path.abspath(os.sep))

network = psutil.net_io_counters()
current_time = time.time()

if "previous_network" not in st.session_state:
    st.session_state.previous_network = {
        "time": current_time,
        "sent": network.bytes_sent,
        "received": network.bytes_recv,
    }

previous = st.session_state.previous_network
elapsed = max(current_time - previous["time"], 0.001)

upload_speed = (network.bytes_sent - previous["sent"]) / elapsed / 1024
download_speed = (network.bytes_recv - previous["received"]) / elapsed / 1024

st.session_state.previous_network = {
    "time": current_time,
    "sent": network.bytes_sent,
    "received": network.bytes_recv,
}

st.subheader("💻 Local System Overview")

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("CPU Usage", f"{cpu_usage}%")
c2.metric("RAM Usage", f"{ram_usage}%")
c3.metric("Disk Usage", f"{disk.percent}%")
c4.metric("Upload", f"{upload_speed:.2f} KB/s")
c5.metric("Download", f"{download_speed:.2f} KB/s")

st.caption(
    f"RAM: {ram_used:.2f} GB / {ram_total:.2f} GB  |  "
    f"Disk: {disk.used / 1024 ** 3:.1f} GB / {disk.total / 1024 ** 3:.1f} GB"
)

# ==================================
# 5. DEVICE MONITORING (parallel)
# ==================================

st.divider()
st.subheader("🖥️ Network Device Monitoring")

if not hosts:
    st.info("Add at least one device in the sidebar.")
    st.stop()

with st.spinner("Checking devices..."):
    with ThreadPoolExecutor(max_workers=min(len(hosts), 20)) as pool:
        device_data = list(pool.map(check_device, hosts))

device_df = pd.DataFrame(device_data)

# Mark slow / lossy devices as Degraded
def classify(row):
    if row["Status"] == "Offline":
        return "Offline"
    if row["Packet Loss (%)"] > 0 or (row["Latency (ms)"] or 0) > latency_warn:
        return "Degraded"
    return "Online"

device_df["Status"] = device_df.apply(classify, axis=1)

icons = {"Online": "🟢 Online", "Degraded": "🟠 Degraded", "Offline": "🔴 Offline"}

# Log status changes
if "last_status" not in st.session_state:
    st.session_state.last_status = {}

for _, row in device_df.iterrows():
    old = st.session_state.last_status.get(row["Device"])
    if old is not None and old != row["Status"]:
        log_event(row["Device"], f"{old} -> {row['Status']}")
    st.session_state.last_status[row["Device"]] = row["Status"]

online_count = (device_df["Status"] == "Online").sum()
degraded_count = (device_df["Status"] == "Degraded").sum()
offline_count = (device_df["Status"] == "Offline").sum()

m1, m2, m3, m4 = st.columns(4)
m1.metric("Total Devices", len(device_df))
m2.metric("Online", int(online_count))
m3.metric("Degraded", int(degraded_count))
m4.metric("Offline", int(offline_count))

display_df = device_df.copy()
display_df["Status"] = display_df["Status"].map(icons)

st.dataframe(display_df, use_container_width=True, hide_index=True)

st.download_button(
    "⬇️ Export Device Status (CSV)",
    data=device_df.to_csv(index=False),
    file_name=f"device_status_{datetime.now():%Y%m%d_%H%M%S}.csv",
    mime="text/csv",
)

# ==================================
# 6. ALERTS
# ==================================

st.divider()
st.subheader("🚨 System Alerts")

alerts = 0

for _, row in device_df.iterrows():
    if row["Status"] == "Offline":
        st.error(f"Device Offline: {row['Device']}")
        alerts += 1
    elif row["Status"] == "Degraded":
        st.warning(
            f"Device Degraded: {row['Device']} "
            f"(latency {row['Latency (ms)']} ms, loss {row['Packet Loss (%)']}%)"
        )
        alerts += 1

if cpu_usage >= cpu_warn:
    st.warning(f"High CPU usage: {cpu_usage}%")
    alerts += 1
if ram_usage >= ram_warn:
    st.warning(f"High RAM usage: {ram_usage}%")
    alerts += 1
if disk.percent >= 90:
    st.warning(f"Disk almost full: {disk.percent}%")
    alerts += 1

if alerts == 0:
    st.success("All systems normal.")

# ==================================
# 7. HISTORY CHARTS
# ==================================

st.divider()
st.subheader("📊 Performance History")

now_label = datetime.now().strftime("%H:%M:%S")

if "history" not in st.session_state:
    st.session_state.history = []
if "latency_history" not in st.session_state:
    st.session_state.latency_history = []

st.session_state.history.append({
    "Time": now_label,
    "CPU Usage": cpu_usage,
    "RAM Usage": ram_usage,
})
st.session_state.history = st.session_state.history[-HISTORY_LIMIT:]

latency_row = {"Time": now_label}
for _, row in device_df.iterrows():
    latency_row[row["Device"]] = row["Latency (ms)"]
st.session_state.latency_history.append(latency_row)
st.session_state.latency_history = st.session_state.latency_history[-HISTORY_LIMIT:]

left, right = st.columns(2)

with left:
    st.markdown("**CPU & RAM (%)**")
    history_df = pd.DataFrame(st.session_state.history).set_index("Time")
    st.line_chart(history_df)

with right:
    st.markdown("**Device Latency (ms)**")
    latency_df = pd.DataFrame(st.session_state.latency_history).set_index("Time")
    st.line_chart(latency_df)

# ==================================
# 8. EVENT LOG
# ==================================

st.divider()
st.subheader("📝 Event Log")

if os.path.exists(LOG_FILE):
    log_df = pd.read_csv(LOG_FILE).tail(20).iloc[::-1]
    st.dataframe(log_df, use_container_width=True, hide_index=True)
else:
    st.caption("No status changes recorded yet.")

# ==================================
# 9. FOOTER + AUTO REFRESH
# ==================================

st.divider()
st.caption(f"Last Updated: {datetime.now():%Y-%m-%d %H:%M:%S}")
st.caption("IT Network Monitoring Dashboard | Version 2.0")

if auto_refresh:
    time.sleep(interval)
    st.rerun()