# Wazuh Security Monitor

[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Automated SIEM alert processing, threat reporting, and notifications for Wazuh deployments.**

A production-ready Python tool that integrates with Wazuh (open-source SIEM/XDR) REST API to:

- 🔍 **Fetch & Process** security alerts with severity scoring
- 📊 **Generate Reports** with HTML and text summaries
- 🔔 **Send Notifications** via Telegram, Slack, Email, and generic webhooks
- 🎯 **Identify Threats** using pattern matching and MITRE ATT&CK tactics
- 📈 **Track Metrics** across agents, rules, and threat types
- 🗄️ **Persist History** to a SQLite database with cross-run deduplication
- 🖥️ **Web Dashboard** for live alert history, trends, and search
- 🚀 **Run as Daemon** with configurable monitoring intervals

Perfect for security teams, incident responders, and Upwork portfolios.

---

## Features

### Alert Processing
- **Severity Scoring**: Categorizes alerts (Critical, High, Medium, Low)
- **Threat Detection**: Identifies SSH brute force, privilege escalation, port scans, rootkits, malware
- **MITRE ATT&CK Mapping**: Tags alerts with tactic categories
- **Intelligent Grouping**: Alerts grouped by agent, threat type, and source IP

### Report Generation
- **Professional HTML Reports**: Dark theme, executive summary, critical alerts, timelines
- **Text Summaries**: For notifications and quick reviews
- **Historical Data**: Timestamped reports saved locally
- **Top Metrics**: Most affected agents, frequently triggered rules, threat breakdown

### Notifications
- **Telegram Alerts**: Real-time critical/high severity notifications
- **Slack Webhooks**: Enterprise notification support
- **Rate Limiting**: Prevents spam (max 1 notification per rule per hour)
- **Smart Filtering**: Only notifications for severity thresholds

### Monitoring
- **Daemon Mode**: Runs continuously on configurable intervals
- **One-Shot Mode**: Manual execution for testing
- **Demo Mode**: Works offline with sample alerts (no Wazuh server needed)
- **CLI Options**: Full control over intervals and severity filters

---

## Installation

### Prerequisites
- Python 3.8 or higher
- Wazuh 4.0+ (manager with REST API enabled)
- pip package manager

### Setup

1. **Clone the repository**:
```bash
git clone https://github.com/emeka68/wazuh-security-monitor.git
cd wazuh-security-monitor
```

2. **Install dependencies**:
```bash
pip install -r requirements.txt
```

3. **Configure environment variables**:
```bash
cp .env.example .env
# Edit .env with your Wazuh API credentials
nano .env
```

4. **Verify installation**:
```bash
python monitor.py --demo --once
```

---

## Configuration

### Environment Variables

```bash
# Wazuh API (Required)
WAZUH_HOST=192.168.1.100        # Wazuh manager IP/hostname
WAZUH_PORT=55000                # Wazuh API port (default: 55000)
WAZUH_USER=wazuh                # API username
WAZUH_PASSWORD=your_password     # API password
WAZUH_VERIFY_SSL=True            # SSL certificate verification

# Telegram (Optional)
TELEGRAM_BOT_TOKEN=your_token    # Get from @BotFather on Telegram
TELEGRAM_CHAT_ID=your_chat_id    # Your Telegram chat ID

# Slack (Optional)
SLACK_WEBHOOK_URL=https://...    # Incoming webhook URL
```

---

## Usage

### One-Shot Mode (Demo)

Test with sample alerts:
```bash
python monitor.py --demo --once
```

Output: `wazuh_report_2026-03-20_17-45.html`

### One-Shot Mode (Live Wazuh)

Fetch real alerts from Wazuh API:
```bash
python monitor.py --once
python monitor.py --once --min-severity high      # Only High/Critical
python monitor.py --once --min-severity critical  # Only Critical
```

### Daemon Mode

Run continuously:
```bash
# Every 15 minutes (default)
python monitor.py

# Every 30 minutes, only Medium+ alerts
python monitor.py --interval 30 --min-severity medium

# With demo data
python monitor.py --demo
```

### All Options

```bash
python monitor.py --help

Usage: monitor.py [OPTIONS]

Options:
  --once                    Run once and exit
  --interval INTEGER        Run interval in minutes (default: 15)
  --min-severity TEXT       Low, Medium, High, or Critical (default: Medium)
  --demo                    Use demo alerts (offline mode)
  --no-verify-ssl           Disable SSL verification
  --no-db                   Disable persisting alerts to the history database
  --db-path TEXT            Path to the SQLite history database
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

The dashboard shows severity counts, a 7-day trend, top affected agents, and a
searchable table of recent alerts. It also exposes a small JSON API:

| Endpoint | Description |
|----------|-------------|
| `GET /` | HTML dashboard |
| `GET /api/summary` | Severity counts, trend, and top agents |
| `GET /api/alerts?limit=100&severity=High` | Recent alerts as JSON |
| `GET /healthz` | Health check with stored-alert count |

### Typical Workflows

**Development/Testing**:
```bash
python monitor.py --demo --once
```

**Production (15-minute checks)**:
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
| `wazuh_client.py` | REST API client with JWT auth, token refresh, retries |
| `alert_processor.py` | Alert ingestion, severity scoring, threat detection, grouping |
| `threat_reporter.py` | HTML/text report generation with Jinja2 templates |
| `notifier.py` | Telegram, Slack, Email, and webhook notifications with rate limiting |
| `database.py` | SQLite alert-history store with dedup, trends, and aggregation |
| `dashboard.py` | Flask web dashboard + JSON API over the history database |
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
├─→ ThreatReporter.generate_html_report()  → wazuh_report_*.html
├─→ ThreatReporter.generate_text_summary()
└─→ Notifier.notify_critical_alerts()  → Telegram/Slack
```

---

## Examples

### Processing Demo Alerts

```bash
python monitor.py --demo --once
```

Outputs:
- `wazuh_report_2026-03-20_17-45.html` - Full interactive HTML report
- Console logs with statistics

### Integrating with Upwork

This project demonstrates:
- **SIEM/XDR expertise** with Wazuh integration
- **Security analysis** with threat detection
- **Alert fatigue management** via filtering and rate limiting
- **Reporting for executives** with professional HTML templates
- **DevOps/automation** with daemon scheduling
- **Cloud-ready** with environment-based configuration

**Portfolio highlights**:
- Real-world Wazuh API integration
- Production-grade Python code structure
- Error handling and logging
- CLI with Click
- Template rendering with Jinja2
- Webhook integrations (Telegram, Slack)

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

### Sample Output

See `wazuh_report_*.html` after running:
```bash
python monitor.py --demo --once
```

---

## Notifications

### Telegram

```python
Notifier sends:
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

- Max 1 notification per rule per hour (configurable)
- Prevents alert fatigue
- Tracks last notification timestamp per rule

---

## Deployment

### Docker Deployment

See `wazuh_deployment_guide.md` for full Docker setup.

### Systemd Daemon (Linux)

Create `/etc/systemd/system/wazuh-monitor.service`:

```ini
[Unit]
Description=Wazuh Security Monitor
After=network.target

[Service]
Type=simple
User=wazuh-monitor
WorkingDirectory=/opt/wazuh-security-monitor
ExecStart=/usr/bin/python3 /opt/wazuh-security-monitor/monitor.py --interval 15
Restart=always
RestartSec=60

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable wazuh-monitor
sudo systemctl start wazuh-monitor
sudo systemctl status wazuh-monitor
```

### Cron Job

Check alerts every 15 minutes:

```bash
*/15 * * * * /usr/bin/python3 /path/to/monitor.py --once >> /var/log/wazuh-monitor.log 2>&1
```

---

## Troubleshooting

### Connection Issues

```bash
# Test Wazuh API connectivity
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

1. Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`
2. Test: `curl https://api.telegram.org/botYOUR_TOKEN/getMe`
3. Check alert severity is High or Critical

---

## Security Considerations

- ✅ Store credentials in `.env` (not hardcoded)
- ✅ Add `.env` to `.gitignore`
- ✅ Use API tokens/passwords with limited scopes
- ✅ Enable SSL verification in production
- ✅ Run daemon with minimal privileges
- ✅ Rotate Telegram bot tokens regularly
- ✅ Monitor logs for unauthorized access

---

## Performance

- Processes 100 alerts in < 2 seconds
- HTML report generation < 500ms
- Telegram/Slack notifications < 1 second each
- Lightweight memory footprint (~50MB)

---

## Testing

The project ships with a `pytest` suite covering alert processing, severity
scoring, threat detection, the SQLite history layer, and notifier rate limiting.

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
- [x] Web dashboard with live alerts, trends, and search
- [x] Email (SMTP) notifications
- [x] Generic webhook channel (PagerDuty / Teams / custom)
- [x] Automated test suite + GitHub Actions CI
- [ ] PostgreSQL backend option for large deployments
- [ ] Custom detection rules
- [ ] Alert correlation engine
- [ ] Python API client package (PyPI)

---

**Wazuh Security Monitor** — Professional SIEM Integration for Incident Response
