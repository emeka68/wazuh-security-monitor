# Wazuh Security Monitor

[![CI](https://github.com/emeka68/wazuh-security-monitor/actions/workflows/ci.yml/badge.svg)](https://github.com/emeka68/wazuh-security-monitor/actions/workflows/ci.yml)
[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Automated SIEM alert processing, threat reporting, notifications, and a live dashboard for Wazuh deployments.**

A Python tool that integrates with Wazuh (open-source SIEM/XDR) to fetch
alerts, score their severity, detect common attack patterns, map them to
MITRE ATT&CK, persist history to SQLite, and push notifications to
Telegram, Slack, Email, or a generic webhook — with a Flask dashboard to
browse everything live.

---

## Features

- 🔍 **Fetch & Process** security alerts with severity scoring, retried
  automatically against transient Wazuh API failures
- 🎯 **Identify Threats** using keyword/level pattern matching (SSH brute
  force, privilege escalation, port scans, rootkits, malware, file integrity)
- 🧭 **MITRE ATT&CK Mapping** — tags alerts with tactic categories
- 📊 **Generate Reports** — dark-themed HTML reports and plain-text summaries
- 🗄️ **Persist History** to a SQLite database with fingerprint-based
  deduplication across runs
- 🖥️ **Web Dashboard** — severity counts, 7-day trend, top agents, a
  searchable/paginated alert table, and CSV export
- 🔔 **Send Notifications** via Telegram, Slack, Email (SMTP), or a generic
  webhook (PagerDuty, Microsoft Teams, custom), with per-rule rate limiting
- 🚀 **Run as Daemon** with configurable monitoring intervals, or as a
  one-shot run for cron/CI
- 🐳 **Docker & systemd** deployment files included
- ✅ **Tested** — pytest suite + GitHub Actions CI on Python 3.9–3.12

---

## Use Cases

- **Continuous SOC monitoring** — run as a daemon that polls Wazuh every N
  minutes, generates a report, and pages the on-call channel for
  Critical/High alerts.
- **Scheduled digests** — run via cron or systemd timer to produce a daily/
  hourly HTML summary for a distribution list, without a human watching a
  dashboard.
- **Incident response triage** — pull the live dashboard during an incident
  to search and filter recent alerts by agent, severity, or source IP, and
  export the relevant slice to CSV for a report.
- **Alert-fatigue reduction** — the severity filter and per-rule rate
  limiting cut down repeat pages for the same noisy rule.
- **Lightweight alternative to a full SIEM front-end** — teams that already
  run Wazuh but don't want to stand up a heavier dashboard stack can point
  this at the Wazuh API and get a searchable history with almost no setup.
- **Integration glue** — the generic webhook and JSON API make it easy to
  forward processed, enriched alerts into PagerDuty, Teams, or an internal
  ticketing system.

---

## Installation

### Prerequisites
- Python 3.9 or higher
- Wazuh 4.0+ (manager with REST API enabled) — not required for demo mode
- pip package manager

### Setup

1. **Clone the repository**:
```bash
git clone https://github.com/emeka68/wazuh-security-monitor.git
cd wazuh-security-monitor
```

2. **Install dependencies**:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

3. **Configure environment variables**:
```bash
cp .env.example .env
# Edit .env with your Wazuh API credentials and (optionally) notifier settings
```

4. **Verify installation**:
```bash
python monitor.py --demo --once
```

---

## Configuration

All configuration is via environment variables (`.env`); see `.env.example`
for the full list with comments. Key groups:

```bash
# Wazuh API (required for live mode; not needed with --demo)
WAZUH_HOST=192.168.1.100
WAZUH_PORT=55000
WAZUH_USER=wazuh
WAZUH_PASSWORD=your_password
WAZUH_VERIFY_SSL=True

# Notifications (all optional — configure any combination)
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
SMTP_HOST=smtp.gmail.com
SMTP_USER=you@example.com
SMTP_PASSWORD=...
EMAIL_TO=soc@example.com,oncall@example.com
WEBHOOK_URL=https://example.com/hooks/wazuh

# History database
WAZUH_DB_PATH=wazuh_alerts.db

# Dashboard (recommended if not strictly localhost-only)
DASHBOARD_API_KEY=

# Logging
LOG_LEVEL=INFO
LOG_FILE=   # enables rotating file logs (10MB x 5 files) in addition to stderr
```

Missing `WAZUH_PASSWORD` in live mode fails fast with a clear error at
startup rather than surfacing later mid-run.

---

## Usage

### One-Shot Mode (Demo)

Runs entirely offline against `demo_alerts.json` — no Wazuh server needed:
```bash
python monitor.py --demo --once
```

### One-Shot Mode (Live Wazuh)

```bash
python monitor.py --once
python monitor.py --once --min-severity high      # Only High/Critical
python monitor.py --once --json                    # Also print processed alerts as JSON
```

### Daemon Mode

```bash
python monitor.py                                   # Every 15 min (default)
python monitor.py --interval 30 --min-severity medium
python monitor.py --demo                            # Daemon loop with demo data
```

### All Options

```bash
python monitor.py --help

Options:
  --once                    Run once and exit
  --interval INTEGER        Run interval in minutes (default: 15)
  --min-severity TEXT       Low, Medium, High, or Critical (default: Medium)
  --demo                    Use demo alerts (offline mode)
  --no-verify-ssl           Disable SSL verification
  --no-db                   Disable persisting alerts to the history database
  --db-path TEXT            Path to the SQLite history database
  --report-dir TEXT         Directory to write HTML reports into (default: .)
  --json                    Print processed alerts as JSON to stdout
  --help                    Show this message and exit
```

### Web Dashboard

Every monitoring run stores processed alerts in a local SQLite database
(`wazuh_alerts.db` by default). Launch the dashboard to browse them live:

```bash
python dashboard.py                 # http://127.0.0.1:5000
python dashboard.py --port 8080
python dashboard.py --db-path /path/to/wazuh_alerts.db
```

The dashboard shows severity counts, a 7-day trend, top affected agents, and
a searchable, paginated table of recent alerts with CSV export. It also
exposes a small JSON API:

| Endpoint | Description |
|----------|-------------|
| `GET /` | HTML dashboard (supports `?page=`, `?limit=`, `?severity=`) |
| `GET /api/summary` | Severity counts, trend, and top agents |
| `GET /api/alerts?limit=100&offset=0&severity=High` | Recent alerts as JSON |
| `GET /api/alerts.csv` | Recent alerts as a CSV download |
| `GET /healthz` | Health check with stored-alert count (always open) |

**If `DASHBOARD_API_KEY` is set**, every endpoint except `/healthz` requires
it, either as an `X-API-Key` header or `?api_key=` query parameter. If it's
unset, the dashboard has no authentication — keep it bound to `127.0.0.1` or
a trusted internal network in that case.

### Typical Workflows

**Development/Testing**:
```bash
python monitor.py --demo --once
```

**Production (15-minute checks, page on High+)**:
```bash
python monitor.py --interval 15 --min-severity high
```

**Urgent Response (5-minute checks, critical only)**:
```bash
python monitor.py --interval 5 --min-severity critical
```

---

## Architecture

### Core Modules

| Module | Purpose |
|--------|---------|
| `wazuh_client.py` | REST API client with JWT auth, token refresh, and retry/backoff on transient errors |
| `alert_processor.py` | Alert ingestion, severity scoring, threat detection, grouping |
| `threat_reporter.py` | HTML/text report generation with Jinja2 templates |
| `notifier.py` | Telegram, Slack, Email, and webhook notifications with rate limiting |
| `database.py` | SQLite alert-history store with dedup, trends, and aggregation (WAL mode) |
| `dashboard.py` | Flask web dashboard + JSON/CSV API over the history database |
| `monitor.py` | Main daemon orchestrating all components |

### Data Flow

```
Wazuh API / demo_alerts.json
    ↓
WazuhClient.get_alerts()
    ↓
AlertProcessor.add_alerts()
    ↓
AlertProcessor.process()  (Severity, threats, MITRE)
    ↓
├─→ AlertDatabase.save_alerts()       → wazuh_alerts.db (deduped history)
├─→ ThreatReporter.generate_html_report()  → wazuh_report_*.html
├─→ ThreatReporter.generate_text_summary()
└─→ Notifier.notify_critical_alerts()  → Telegram / Slack / Email / Webhook
```

---

## Threat Detection

### Detection Patterns

| Threat | Keywords | Min Level |
|--------|----------|-----------|
| SSH Brute Force | sshd, failed password, authentication | 5 |
| Privilege Escalation | sudo, sudoers, uid changed | 10 |
| Port Scan | port scan, network scan, nmap | 6 |
| Rootkit | rootkit, kernel, lkm, suspicious driver | 14 |
| File Integrity | file integrity, modified, deleted | 7 |
| Malware | malware, trojan, ransomware | 13 |

### MITRE ATT&CK Mapping

Alerts automatically tagged with tactics:
- **Initial Access** → suspicious entry points
- **Execution** → suspicious process activity
- **Persistence** → rootkit/malware indicators
- **Privilege Escalation** → sudo/uid changes
- **Credential Access** → brute force attempts
- **Command & Control** → unusual network activity

---

## Report Details

### HTML Report Sections

1. **Executive Summary** - Alert counts by severity
2. **Critical Alerts** - Detailed listing with timestamps
3. **High Severity Alerts** - Table view
4. **Top Affected Agents** - Agent with most alerts
5. **Top Rules Triggered** - Frequently triggered rules
6. **MITRE Coverage** - Tactics detected
7. **Recommendations** - Actionable guidance

Reports are written to the current directory by default; use `--report-dir`
to send them elsewhere (e.g. a shared drive or web-served directory).

---

## Notifications

### Telegram

```
🚨 Critical Alert
Rule: [5710] Possible rootkit activity detected
Agent: prod-db-01 | Source: 203.0.113.45
```

### Slack

Rich formatted attachments with color-coded severity.

### Email (SMTP)

Plain-text alerts to one or more recipients via any SMTP server (Gmail,
Office 365, self-hosted). Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`,
`SMTP_PASSWORD`, `EMAIL_FROM`, and a comma-separated `EMAIL_TO`.

### Generic Webhook

POSTs the alert as JSON to any endpoint (`WEBHOOK_URL`) — PagerDuty Events API,
Microsoft Teams, or a custom integration.

### Rate Limiting

- Max 1 notification per rule per hour (configurable via `Notifier(rate_limit_hours=...)`)
- Applied once per alert, before any channel is dispatched — a rate-limited
  alert is skipped on every channel, not resent selectively
- Prevents alert fatigue from noisy, frequently-firing rules

---

## Deployment

### Docker

A `Dockerfile` and `docker-compose.yml` are included, running the monitor
daemon and dashboard as separate services sharing a volume for the SQLite
database:

```bash
cp .env.example .env   # fill in credentials
docker compose up -d
# Dashboard: http://localhost:5000
```

### Systemd (Linux, no Docker)

Unit files are provided under `deploy/`:

```bash
sudo cp deploy/wazuh-monitor.service deploy/wazuh-dashboard.service /etc/systemd/system/
# Edit WorkingDirectory/ExecStart paths to match your install location
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-monitor wazuh-dashboard
sudo systemctl status wazuh-monitor
```

### Cron Job (alternative to daemon mode)

```bash
*/15 * * * * cd /path/to/wazuh-security-monitor && .venv/bin/python monitor.py --once >> /var/log/wazuh-monitor.log 2>&1
```

Or set `LOG_FILE` in `.env` and let the built-in rotating file handler manage
log size instead of shell redirection.

---

## Troubleshooting

### Connection Issues

```bash
python -c "from wazuh_client import WazuhClient; c = WazuhClient(); print(c.is_connected())"
```

### SSL Certificate Errors

For self-signed certificates:
```bash
python monitor.py --once --no-verify-ssl
# Or set WAZUH_VERIFY_SSL=False in .env
```

### Missing Alerts

1. Check Wazuh API has alerts: `curl -u wazuh:password https://manager:55000/alerts`
2. Verify agents are connected: `curl -u wazuh:password https://manager:55000/agents`
3. Check rule levels match your `--min-severity` filter

### No Notifications Sent

1. Confirm at least one channel's credentials are set (Telegram, Slack, SMTP, or webhook)
2. Check alert severity is High or Critical — lower severities are never notified
3. Check the same rule wasn't already notified within the rate-limit window

---

## Security Considerations

- ✅ Credentials live in `.env` (gitignored), never hardcoded
- ✅ Use API tokens/passwords with limited scopes; enable SSL verification in production
- ✅ Run the daemon and dashboard under a dedicated, minimally-privileged user (see `deploy/*.service`)
- ⚠️ **The dashboard has no authentication unless `DASHBOARD_API_KEY` is set.** Bind it to
  `127.0.0.1` behind a reverse proxy, or set the API key, before exposing it beyond localhost.
- ⚠️ Never run `dashboard.py --debug` outside local development — Flask's debugger allows
  arbitrary code execution from the browser.
- ⚠️ `WEBHOOK_URL` is trusted as configured — only point it at endpoints you control or trust,
  since the monitor will POST alert data there on every run.
- ✅ Webhook/Slack URLs (which can embed secrets) are redacted before being written to logs
- ✅ SQLite runs in WAL mode so the daemon (writer) and dashboard (reader) can run concurrently

---

## Performance

- Processes 100 alerts in < 2 seconds
- HTML report generation < 500ms
- Telegram/Slack/Email/webhook notifications < 1 second each
- Lightweight memory footprint (~50MB)

---

## Testing

The project ships with a `pytest` suite covering alert processing, severity
scoring, threat detection, the SQLite history layer, notifier rate limiting,
the Wazuh client's config validation, and the dashboard's auth/pagination/CSV
behavior.

```bash
pip install -r requirements.txt
python -m pytest -q
```

GitHub Actions runs the suite plus a demo smoke test on Python 3.9–3.12 for
every push and pull request (see `.github/workflows/ci.yml`).

---

## Contributing

Pull requests welcome. Please ensure:
- Code follows PEP 8
- All tests pass (`python -m pytest`)
- Documentation is updated

---

## License

MIT License - See LICENSE file for details

---

## Support & Contact

**Author**: Nnaemeka Duru
**Email**: emekaduru09@gmail.com
**GitHub**: [@emeka68](https://github.com/emeka68)

---

## Roadmap

- [x] Database support (SQLite) for alert history
- [x] Web dashboard with live alerts, trends, search, and CSV export
- [x] Email (SMTP) notifications
- [x] Generic webhook channel (PagerDuty / Teams / custom)
- [x] Automated test suite + GitHub Actions CI
- [x] Docker and systemd deployment files
- [x] Retry/backoff on Wazuh API calls, rotating file logs, dashboard auth
- [ ] PostgreSQL backend option for large/multi-process deployments
- [ ] Custom detection rules (user-defined keyword/level patterns via config)
- [ ] Alert correlation engine (link related alerts across agents into one incident)
- [ ] Alert acknowledgment / false-positive marking in the dashboard
- [ ] Python API client package (PyPI)
