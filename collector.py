"""Background monitoring engine.

Runs in daemon threads inside the Streamlit server process, so checks keep
running and history keeps accumulating even when no browser is open. The UI
only reads from SQLite, which is why it can refresh without blocking.
"""
import logging
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import psutil

import checks
import db
import notifier

log = logging.getLogger("netmon")
BREACH_CONFIRM = 3          # consecutive samples above a threshold before alerting


def _is_loopback(name):
    low = name.lower()
    return low == "lo" or low.startswith("loopback")


class Collector:
    def __init__(self):
        self._stop = threading.Event()
        self._fail_counts = {}        # device_id -> consecutive failed cycles
        self._state = {}              # (device_id, key) -> last known "ok" flag
        self._breaches = {}           # (device_id, key) -> consecutive breaches
        self._offline_alerted = set()
        self._last_mail = {}

    # ------------------------------------------------------------ lifecycle
    def start(self):
        for target, name in ((self._local_loop, "netmon-local"),
                             (self._device_loop, "netmon-devices")):
            threading.Thread(target=target, name=name, daemon=True).start()

    def stop(self):
        self._stop.set()

    # ----------------------------------------------------- local system loop
    def _local_loop(self):
        psutil.cpu_percent(None)                      # prime the CPU counter
        next_purge = time.time() + 60
        while not self._stop.is_set():
            try:
                self._sample_local()
                if time.time() >= next_purge:
                    db.purge_old(db.get_settings()["retention_days"])
                    next_purge = time.time() + 3600
            except Exception:
                log.exception("local sampling failed")
            interval = float(db.get_settings()["local_interval"])
            self._stop.wait(max(2.0, interval))

    @staticmethod
    def _sample_local():
        nics = {
            name: [c.bytes_sent, c.bytes_recv]
            for name, c in psutil.net_io_counters(pernic=True).items()
            if not _is_loopback(name)
        }
        db.save_local(
            time.time(),
            psutil.cpu_percent(None),
            psutil.virtual_memory().percent,
            psutil.disk_usage(os.path.abspath(os.sep)).percent,
            nics,
        )

    # ---------------------------------------------------------- device loop
    def _device_loop(self):
        while not self._stop.is_set():
            started = time.time()
            try:
                self._run_cycle()
            except Exception:
                log.exception("device cycle failed")
            interval = float(db.get_settings()["check_interval"])
            self._stop.wait(max(5.0, interval - (time.time() - started)))

    def _run_cycle(self):
        settings = db.get_settings()
        devices = db.list_devices(enabled_only=True)
        if not devices:
            return
        with ThreadPoolExecutor(max_workers=min(32, len(devices))) as pool:
            futures = {pool.submit(checks.check_device, d, settings): d for d in devices}
            for future in as_completed(futures):
                device = futures[future]
                try:
                    self._process(device, future.result(), settings)
                except Exception:
                    log.exception("processing %s failed", device["name"])

    # ------------------------------------------------------ result handling
    def _process(self, dev, res, settings):
        ts = time.time()
        telemetry = []
        for source in ("agent", "snmp"):
            r = res.get(source)
            if r is not None:
                telemetry.append((source, r["ok"], r["data"] if r["ok"] else {"error": r["error"]}))
        db.save_results(dev["id"], ts, res["icmp"], res["tcp"], telemetry)

        aux = [r["ok"] for r in (res["agent"], res["snmp"]) if r is not None]
        raw, reason = checks.evaluate_status(res["icmp"], res["tcp"], settings, aux)
        status = self._confirm(dev, raw, settings)
        changed = status != dev["last_status"]
        if changed:
            self._on_status_change(dev, dev["last_status"], status, reason, settings)
        db.update_status(dev["id"], status, reason, changed)

        for r in res["tcp"]:
            self._track((dev["id"], f"port{r['port']}"), r["ok"], dev,
                        f"TCP port {r['port']} is not reachable ({r['error']})",
                        f"TCP port {r['port']} is reachable again")
        for source, label in (("agent", "Monitoring agent"), ("snmp", "SNMP")):
            r = res.get(source)
            if r is not None:
                self._track((dev["id"], source), r["ok"], dev,
                            f"{label} not responding: {r.get('error', '')}",
                            f"{label} responding again")
        if res["agent"] and res["agent"]["ok"]:
            self._check_resources(dev, res["agent"]["data"], settings)

    def _confirm(self, dev, raw, settings):
        """Require several consecutive failed cycles before declaring Offline."""
        if raw != "Offline":
            self._fail_counts[dev["id"]] = 0
            return raw
        count = self._fail_counts.get(dev["id"], 0) + 1
        self._fail_counts[dev["id"]] = count
        if count >= int(settings["fail_confirm"]):
            return "Offline"
        return dev["last_status"]

    def _on_status_change(self, dev, old, new, reason, settings):
        if old == "Unknown" and new in ("Online", "Unknown"):
            return
        level = {"Offline": "critical", "Degraded": "warning"}.get(new, "info")
        message = f"{dev['name']} ({dev['address']}): {old} → {new}"
        if reason:
            message += f" — {reason}"
        db.add_event(dev["id"], dev["name"], level, message)

        if new == "Offline":
            cooldown = float(settings["alert_cooldown_min"]) * 60
            if time.time() - self._last_mail.get(dev["id"], 0) >= cooldown:
                self._last_mail[dev["id"]] = time.time()
                self._offline_alerted.add(dev["id"])
                self._notify(settings, f"[Network Monitor] OFFLINE: {dev['name']}",
                             f"{message}\n\nTime: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        elif old == "Offline" and dev["id"] in self._offline_alerted:
            self._offline_alerted.discard(dev["id"])
            self._notify(settings, f"[Network Monitor] RECOVERED: {dev['name']}",
                         f"{message}\n\nTime: {time.strftime('%Y-%m-%d %H:%M:%S')}")

    def _track(self, key, ok, dev, down_msg, up_msg):
        previous = self._state.get(key)
        self._state[key] = ok
        if previous is None:
            if not ok:
                db.add_event(dev["id"], dev["name"], "warning", f"{dev['name']}: {down_msg}")
        elif previous and not ok:
            db.add_event(dev["id"], dev["name"], "warning", f"{dev['name']}: {down_msg}")
        elif not previous and ok:
            db.add_event(dev["id"], dev["name"], "info", f"{dev['name']}: {up_msg}")

    def _check_resources(self, dev, data, settings):
        disks = [d.get("percent", 0) for d in data.get("disks", [])]
        readings = (
            ("cpu", data.get("cpu_percent"), settings["cpu_warn"], "CPU usage"),
            ("ram", data.get("ram_percent"), settings["ram_warn"], "RAM usage"),
            ("disk", max(disks) if disks else None, settings["disk_warn"], "Disk usage"),
        )
        for key, value, limit, label in readings:
            if value is None:
                continue
            slot = (dev["id"], key)
            if value >= limit:
                self._breaches[slot] = self._breaches.get(slot, 0) + 1
                if self._breaches[slot] == BREACH_CONFIRM:
                    db.add_event(dev["id"], dev["name"], "warning",
                                 f"{dev['name']}: {label} high ({value:.0f}% ≥ {limit:.0f}%)")
            else:
                if self._breaches.get(slot, 0) >= BREACH_CONFIRM:
                    db.add_event(dev["id"], dev["name"], "info",
                                 f"{dev['name']}: {label} back to normal ({value:.0f}%)")
                self._breaches[slot] = 0

    # --------------------------------------------------------------- e-mail
    @staticmethod
    def _notify(settings, subject, body):
        recipients, _ = notifier.parse_recipients(settings["alert_emails"])
        if not recipients or not notifier.smtp_configured():
            return

        def worker():
            ok, message = notifier.send_email(recipients, subject, body)
            if not ok:
                log.warning("alert e-mail failed: %s", message)
                db.add_event(None, "system", "warning", f"Alert e-mail failed: {message}")

        threading.Thread(target=worker, daemon=True).start()
