# IT Network Monitoring Dashboard v3.0

## Files
| File | Purpose |
|---|---|
| `app.py` | Streamlit dashboard (login, tabs, charts, device management, settings) |
| `collector.py` | Background threads that run checks and store results, so refresh never blocks |
| `checks.py` | Validation, ping (4 requests), TCP checks, agent polling, SNMP, status rules |
| `db.py` | SQLite schema and queries (history, events, users, settings) |
| `auth.py` | Administrator accounts (PBKDF2 hashes, lockout after 5 failures) |
| `notifier.py` | E-mail alerts |
| `util.py` | Mbps maths, formatting, interface labels |
| `agent.py` | Remote agent for Windows / Linux servers |

## Run the dashboard
```
pip install -r requirements.txt
streamlit run app.py
```
On first start you create the administrator account. Then add devices in the **Devices** tab.
Run **one** instance only (each instance starts its own collector).

## E-mail alerts
Set these environment variables before starting the app, then add recipients in **Settings**:
```
SMTP_HOST=smtp.example.com  SMTP_PORT=587  SMTP_USER=...  SMTP_PASSWORD=...
SMTP_FROM=monitor@example.com  SMTP_SECURITY=starttls   # or ssl / none
```
An e-mail is sent when a device goes Offline and when it recovers. Use **Settings > Send test e-mail** to verify.

## Remote server monitoring (agent)
On each Windows / Linux server (needs Python and `pip install psutil`):
```
python agent.py --generate-token          # copy the token
python agent.py --token <TOKEN> --port 9100 --allow <dashboard-ip>
```
In the dashboard edit the device, expand **Remote agent**, enter `http://<server-ip>:9100` and the token.
The agent serves plain HTTP: keep it on a trusted network or VPN and firewall port 9100.
To run it permanently use a systemd service (Linux) or Task Scheduler / NSSM (Windows).

## SNMP (routers / switches)
Requires the Net-SNMP command line tools on the dashboard machine
(`sudo apt install snmp`, or install Net-SNMP on Windows). Enable SNMP v2c on the device,
then tick **Enable SNMP** on the device and enter its community string.

## How device status is decided
* **Offline**: no ping replies (after the configured number of consecutive failed cycles).
* **Degraded**: packet loss, latency or jitter over the thresholds, or a configured TCP port is unreachable.
* ICMP statistics and TCP port availability are stored and charted separately.
* Devices with only TCP ports, an agent or SNMP are judged by those checks.

## Notes
* Data older than the retention period (default 14 days) is deleted automatically.
* Agent tokens and SNMP communities are stored in `monitor.db`; protect that file.
* Streamlit serves HTTP. If the dashboard is reachable beyond localhost, put it behind an HTTPS reverse proxy.
