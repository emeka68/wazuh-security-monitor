# Wazuh Deployment Guide

This guide covers installing Wazuh, configuring the REST API, deploying agents, and integrating with Wazuh Security Monitor.

---

## Table of Contents

1. [Wazuh Manager Installation](#wazuh-manager-installation)
2. [REST API Configuration](#rest-api-configuration)
3. [Agent Deployment](#agent-deployment)
4. [Integration with Wazuh Security Monitor](#integration-with-wazuh-security-monitor)
5. [Common Use Cases](#common-use-cases)
6. [Troubleshooting](#troubleshooting)

---

## Wazuh Manager Installation

### Docker (Recommended)

#### Prerequisites
- Docker and Docker Compose
- 4GB RAM, 20GB storage minimum
- Ports 514 (UDP), 1514 (TCP), 55000 (API) open

#### Quick Start

1. **Create docker-compose.yml**:

```yaml
version: '3.8'

services:
  wazuh-manager:
    image: wazuh/wazuh:4.6.0
    container_name: wazuh-manager
    environment:
      - INDEXER_URL=https://wazuh-indexer:9200
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD=SecurePassword123
      - FILEBEAT_SSL_VERIFICATION_MODE=full
      - SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/certs/ca.crt
      - SSL_CERTIFICATE=/etc/ssl/certs/cert.pem
      - SSL_KEY=/etc/ssl/private/key.pem
      - API_USERNAME=wazuh
      - API_PASSWORD=SecurePassword123
    ports:
      - "1514:1514"
      - "514:514/udp"
      - "55000:55000"
    volumes:
      - wazuh-api-certs:/etc/ssl/certs
      - wazuh-api-keys:/etc/ssl/private
      - wazuh-data:/var/ossec/data
      - wazuh-etc:/var/ossec/etc
      - wazuh-logs:/var/ossec/logs
    networks:
      - wazuh-net

  wazuh-indexer:
    image: wazuh/wazuh-indexer:4.6.0
    container_name: wazuh-indexer
    environment:
      - OPENSEARCH_INITIAL_ADMIN_PASSWORD=SecurePassword123
    ports:
      - "9200:9200"
    volumes:
      - indexer-data:/usr/share/opensearch/data
    networks:
      - wazuh-net

  wazuh-dashboard:
    image: wazuh/wazuh-dashboard:4.6.0
    container_name: wazuh-dashboard
    ports:
      - "443:5601"
    environment:
      - OPENSEARCH_HOSTS=https://wazuh-indexer:9200
      - OPENSEARCH_USERNAME=admin
      - OPENSEARCH_PASSWORD=SecurePassword123
    depends_on:
      - wazuh-indexer
    networks:
      - wazuh-net

volumes:
  wazuh-api-certs:
  wazuh-api-keys:
  wazuh-data:
  wazuh-etc:
  wazuh-logs:
  indexer-data:

networks:
  wazuh-net:
    driver: bridge
```

2. **Deploy**:
```bash
docker-compose up -d
```

3. **Access dashboard**: https://localhost (username: admin, password: SecurePassword123)

### Linux (Ubuntu/Debian)

```bash
# Add Wazuh repository
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | apt-key add -
echo "deb https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list

# Install
apt-get update
apt-get install wazuh-manager

# Start service
systemctl enable wazuh-manager
systemctl start wazuh-manager

# Verify
systemctl status wazuh-manager
```

---

## REST API Configuration

### Enable REST API

The REST API is enabled by default in Wazuh 4.0+. Verify configuration:

```bash
# Inside Wazuh manager container or VM
grep -A 10 '<api>' /var/ossec/etc/ossec.conf
```

Expected output:
```xml
<api>
    <enable>yes</enable>
    <bind_addr>0.0.0.0</bind_addr>
    <port>55000</port>
    <https>yes</https>
</api>
```

### Create API User (if needed)

```bash
# Docker
docker exec wazuh-manager /var/ossec/bin/wazuh-control restart

# Inside container/VM
/var/ossec/bin/wazuh-control restart
```

### Test REST API

```bash
# Get auth token
curl -u wazuh:SecurePassword123 \
  -k https://your-wazuh-ip:55000/security/user/authenticate

# Expected response
{
  "data": {
    "token": "eyJ0eXAiOiJKV1QiLCJhbGc..."
  }
}

# Fetch alerts
curl -k -H "Authorization: Bearer YOUR_TOKEN" \
  https://your-wazuh-ip:55000/alerts
```

### Configure for Wazuh Security Monitor

Create `.env` file:

```bash
WAZUH_HOST=your-wazuh-ip
WAZUH_PORT=55000
WAZUH_USER=wazuh
WAZUH_PASSWORD=SecurePassword123
WAZUH_VERIFY_SSL=False  # For self-signed certs in testing
```

For production with self-signed certificates, download and verify:

```bash
# Extract certificate
docker exec wazuh-manager cat /etc/ssl/certs/cert.pem > wazuh-cert.pem

# Update .env
WAZUH_VERIFY_SSL=True
# Optionally: SSL_CERT_FILE=/path/to/wazuh-cert.pem
```

---

## Agent Deployment

### Windows Agent

1. **Download**:
   - Go to Wazuh Dashboard → Tools → Installation assistant
   - Select "Windows"
   - Run installer

2. **Register with manager**:
```powershell
"C:\Program Files (x86)\ossec-agent\agent-auth.exe" -m 192.168.1.100 -P wazuh1234 -A win-endpoint-01
```

3. **Start service**:
```powershell
Start-Service WazuhSvc
```

### Linux Agent

```bash
# Ubuntu/Debian
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | apt-key add -
echo "deb https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list
apt-get update && apt-get install wazuh-agent

# Register with manager
/var/ossec/bin/agent-auth -m 192.168.1.100 -A linux-prod-01

# Start
systemctl enable wazuh-agent
systemctl start wazuh-agent
systemctl status wazuh-agent
```

### macOS Agent

```bash
# Install
curl -s https://packages.wazuh.com/4.x/macos/wazuh-agent-4.6.0.pkg -o wazuh-agent.pkg
sudo installer -pkg wazuh-agent.pkg -target /

# Register
sudo /Library/Ossec/bin/agent-auth -m 192.168.1.100 -A mac-laptop-01

# Start
sudo launchctl start com.wazuh.agent
```

### Verify Agent Connection

In Wazuh Dashboard or API:

```bash
# List agents
curl -k -H "Authorization: Bearer TOKEN" \
  https://192.168.1.100:55000/agents?status=active
```

---

## Integration with Wazuh Security Monitor

### Step 1: Configure Environment

```bash
cd /path/to/wazuh-security-monitor
cp .env.example .env

# Edit with your Wazuh details
nano .env
```

### Step 2: Install Python Requirements

```bash
pip install -r requirements.txt
```

### Step 3: Test Connection

```bash
python monitor.py --once
```

Expected output:
```
INFO - Successfully authenticated with Wazuh API at 192.168.1.100
INFO - Added X alerts, total: X
INFO - Processed X alerts
INFO - Report saved to wazuh_report_2026-03-20_17-45.html
```

### Step 4: Deploy as Systemd Service

Create `/etc/systemd/system/wazuh-monitor.service`:

```ini
[Unit]
Description=Wazuh Security Monitor
After=network.target

[Service]
Type=simple
User=wazuh-monitor
WorkingDirectory=/opt/wazuh-security-monitor
ExecStart=/usr/bin/python3 monitor.py --interval 15 --min-severity high
Restart=always
RestartSec=60
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-monitor
sudo systemctl start wazuh-monitor

# Monitor logs
sudo journalctl -u wazuh-monitor -f
```

### Step 5: Configure Notifications

#### Telegram

1. Create bot via @BotFather on Telegram
2. Get chat ID: Send message to bot, check updates at:
   ```
   https://api.telegram.org/botYOUR_TOKEN/getUpdates
   ```
3. Add to `.env`:
   ```
   TELEGRAM_BOT_TOKEN=123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11
   TELEGRAM_CHAT_ID=987654321
   ```

#### Slack

1. Create incoming webhook at: workspace.slack.com/apps/new
2. Add to `.env`:
   ```
   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T00000000/B00000000/XXXX
   ```

---

## Common Use Cases

### Use Case 1: Monitor SSH Brute Force Attempts

**Goal**: Alert on repeated SSH login failures

**Configuration**:
```bash
# Set minimum severity to catch SSH attempts (level 5+)
python monitor.py --interval 5 --min-severity medium
```

**Expected alerts**:
- Rule 5706: "SSH brute force attack detected"
- Rule 5710: "Multiple authentication failures"

**Action**: Block attacker IP with firewall rule

### Use Case 2: Detect Privilege Escalation

**Goal**: Catch suspicious `sudo` usage

**Configuration**:
```bash
python monitor.py --interval 10 --min-severity high
```

**Expected alerts**:
- Rule 40111: "Sudo command run with privilege escalation"
- Rule 40112: "Privilege escalation via environment variable"

**Action**: Review user activity, revoke sudo if unauthorized

### Use Case 3: Malware Detection

**Goal**: Identify malware on endpoints

**Steps**:
1. Deploy ClamAV on agents:
   ```bash
   apt-get install clamav
   systemctl enable clamav-daemon
   ```

2. Monitor for alerts:
   ```bash
   python monitor.py --interval 15 --min-severity critical
   ```

3. Expected alerts:
   - Rule 5503: "Malware detected by ClamAV"
   - Rule 5704: "Ransomware behavior detected"

4. Action: Isolate infected system, forensic analysis

### Use Case 4: File Integrity Monitoring

**Goal**: Detect unauthorized changes to critical files

**Configure in Wazuh**:
```xml
<!-- In /var/ossec/etc/ossec.conf on agent -->
<integrity_monitoring>
    <directories check_all="yes">/etc</directories>
    <directories check_all="yes">/usr/bin</directories>
    <directories check_all="yes">/usr/sbin</directories>
</integrity_monitoring>
```

**Monitor**:
```bash
python monitor.py --once --min-severity high
```

**Expected**: Rule 20106 "File integrity alert"

---

## Troubleshooting

### Manager not responding

```bash
# Check if service is running
docker ps | grep wazuh-manager

# View logs
docker logs wazuh-manager | tail -50

# Restart
docker restart wazuh-manager
```

### API authentication fails

```bash
# Verify credentials in .env
# Reset API password in manager
docker exec wazuh-manager /var/ossec/bin/wazuh-control restart

# Test auth
curl -u wazuh:password -k https://manager:55000/security/user/authenticate
```

### No alerts appearing

1. Verify agents are connected:
   ```bash
   curl -k -H "Authorization: Bearer TOKEN" \
     https://manager:55000/agents?status=active
   ```

2. Check agent logs:
   ```bash
   tail -f /var/ossec/logs/ossec.log
   ```

3. Ensure rules are enabled:
   ```bash
   curl -k -H "Authorization: Bearer TOKEN" \
     https://manager:55000/rules?pretty=true | grep "disabled"
   ```

### Notification not sending

```bash
# Test Telegram token
curl https://api.telegram.org/botYOUR_TOKEN/getMe

# Test Slack webhook
curl -X POST -d '{"text":"Test"}' SLACK_WEBHOOK_URL
```

---

## Performance Tuning

### Reduce Alert Volume

In Wazuh, increase minimum alert level:

```xml
<ossec_config>
  <alerts>
    <log_alert_level>5</log_alert_level>  <!-- Ignore below level 5 -->
  </alerts>
</ossec_config>
```

### Scale to Many Agents

For 1000+ agents:
- Use separate manager nodes
- Implement alert archival/cleanup
- Deploy Elasticsearch cluster
- Implement load balancing

### Database Optimization

Wazuh uses Elasticsearch. Optimize:

```bash
# In Docker environment
docker exec wazuh-indexer curl -X PUT "localhost:9200/wazuh-alerts-*/_settings" \
  -H 'Content-Type: application/json' \
  -d '{"index":{"number_of_replicas":0}}'
```

---

## References

- **Wazuh Official**: https://documentation.wazuh.com
- **Agent Deployment**: https://documentation.wazuh.com/current/deployment-options/deploying-agents/index.html
- **REST API**: https://documentation.wazuh.com/current/user-manual/api/index.html
- **Rules & Decoders**: https://documentation.wazuh.com/current/user-manual/ruleset/index.html

---

**Ready to monitor?** Start with:

```bash
python monitor.py --demo --once
```

Then configure Wazuh and integrate with real alerts!
