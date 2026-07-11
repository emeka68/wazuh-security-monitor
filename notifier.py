"""
Notifier - Sends alerts via Telegram and Slack

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Sends critical and high severity alerts with rate limiting to prevent spam.
"""

import os
import re
import ssl
import smtplib
import logging
import requests
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from collections import defaultdict

logger = logging.getLogger(__name__)

# Not a full RFC 5322 validator — just enough to catch typos/junk before
# handing addresses to smtplib, where they'd otherwise fail silently per-run.
_EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')


def _redact_url(url: str) -> str:
    """Return a URL with the path/query stripped so webhook secrets never hit logs."""
    if not url:
        return ''
    scheme_end = url.find('://')
    if scheme_end == -1:
        return '<redacted>'
    host_start = scheme_end + 3
    host_end = url.find('/', host_start)
    host = url[host_start:host_end if host_end != -1 else len(url)]
    return f"{url[:scheme_end]}://{host}/<redacted>"


class Notifier:
    """Send notifications to Telegram and Slack."""
    
    def __init__(self, rate_limit_hours: int = 1):
        """
        Initialize notifier.
        
        Args:
            rate_limit_hours: Hours to wait before sending same rule again
        """
        self.telegram_token = os.getenv('TELEGRAM_BOT_TOKEN')
        self.telegram_chat_id = os.getenv('TELEGRAM_CHAT_ID')
        self.slack_webhook = os.getenv('SLACK_WEBHOOK_URL')
        self.generic_webhook = os.getenv('WEBHOOK_URL')

        # Email / SMTP configuration
        self.smtp_host = os.getenv('SMTP_HOST')
        self.smtp_port = int(os.getenv('SMTP_PORT', '587'))
        self.smtp_user = os.getenv('SMTP_USER')
        self.smtp_password = os.getenv('SMTP_PASSWORD')
        self.email_from = os.getenv('EMAIL_FROM', self.smtp_user)
        self.email_to = []
        for addr in os.getenv('EMAIL_TO', '').split(','):
            addr = addr.strip()
            if not addr:
                continue
            if _EMAIL_RE.match(addr):
                self.email_to.append(addr)
            else:
                logger.warning(f"Ignoring malformed EMAIL_TO address: {addr!r}")

        self.rate_limit_hours = rate_limit_hours
        self.last_notifications = defaultdict(lambda: None)  # rule_id -> datetime
    
    def _should_notify(self, rule_id: str) -> bool:
        """Check if enough time has passed since last notification for this rule."""
        last = self.last_notifications.get(rule_id)
        if last is None:
            return True
        
        if datetime.now(timezone.utc) - last >= timedelta(hours=self.rate_limit_hours):
            return True
        
        return False
    
    def send_telegram(self, alert: Dict) -> bool:
        """
        Send alert to Telegram.
        
        Args:
            alert: Processed alert dictionary
        
        Returns:
            Success status
        """
        if not self.telegram_token or not self.telegram_chat_id:
            logger.warning("Telegram credentials not configured")
            return False
        
        if not self._should_notify(alert['rule_id']):
            logger.debug(f"Rate limited notification for rule {alert['rule_id']}")
            return False
        
        # Format message
        severity_emoji = {
            'Critical': '🚨',
            'High': '⚠️',
            'Medium': '⚡',
            'Low': 'ℹ️',
        }
        
        emoji = severity_emoji.get(alert['severity'], '•')
        
        message = f"""
{emoji} *{alert['severity']} Alert*
Rule: `[{alert['rule_id']}]`
Description: _{alert['rule_description']}_

Agent: `{alert['agent_name']}`
Source IP: `{alert['source_ip']}`
Time: `{alert['timestamp']}`
"""
        
        if alert['threats']:
            message += f"\nThreats: {', '.join(t.replace('_', ' ').title() for t in alert['threats'])}"
        
        if alert['mitre_tactics']:
            message += f"\nMITRE: {', '.join(alert['mitre_tactics'])}"
        
        try:
            url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
            response = requests.post(
                url,
                json={
                    'chat_id': self.telegram_chat_id,
                    'text': message,
                    'parse_mode': 'Markdown'
                },
                timeout=10
            )
            
            if response.status_code == 200:
                self.last_notifications[alert['rule_id']] = datetime.now(timezone.utc)
                logger.info(f"Telegram notification sent for alert {alert['rule_id']}")
                return True
            else:
                logger.error(f"Telegram API error: {response.status_code}")
                return False

        except requests.exceptions.RequestException:
            # Exception messages from requests can embed the request URL
            # (which contains the bot token) — log without it.
            logger.error("Failed to send Telegram notification (network/API error)")
            return False
    
    def send_slack(self, alert: Dict) -> bool:
        """
        Send alert to Slack webhook.
        
        Args:
            alert: Processed alert dictionary
        
        Returns:
            Success status
        """
        if not self.slack_webhook:
            logger.warning("Slack webhook not configured")
            return False
        
        if not self._should_notify(alert['rule_id']):
            logger.debug(f"Rate limited Slack notification for rule {alert['rule_id']}")
            return False
        
        # Determine color
        color_map = {
            'Critical': '#FF3333',
            'High': '#FF9900',
            'Medium': '#FFCC00',
            'Low': '#66CC00',
        }
        
        color = color_map.get(alert['severity'], '#0066CC')
        
        payload = {
            'attachments': [{
                'color': color,
                'title': f"[{alert['severity'].upper()}] {alert['rule_description']}",
                'fields': [
                    {
                        'title': 'Rule ID',
                        'value': alert['rule_id'],
                        'short': True
                    },
                    {
                        'title': 'Agent',
                        'value': alert['agent_name'],
                        'short': True
                    },
                    {
                        'title': 'Source IP',
                        'value': alert['source_ip'] or 'N/A',
                        'short': True
                    },
                    {
                        'title': 'Severity',
                        'value': alert['severity'],
                        'short': True
                    },
                ],
                'ts': int(datetime.now(timezone.utc).timestamp())
            }]
        }
        
        if alert['threats']:
            payload['attachments'][0]['fields'].append({
                'title': 'Detected Threats',
                'value': ', '.join(t.replace('_', ' ').title() for t in alert['threats']),
                'short': False
            })
        
        if alert['mitre_tactics']:
            payload['attachments'][0]['fields'].append({
                'title': 'MITRE Tactics',
                'value': ', '.join(alert['mitre_tactics']),
                'short': False
            })
        
        try:
            response = requests.post(
                self.slack_webhook,
                json=payload,
                timeout=10
            )
            
            if response.status_code == 200:
                self.last_notifications[alert['rule_id']] = datetime.now(timezone.utc)
                logger.info(f"Slack notification sent for alert {alert['rule_id']}")
                return True
            else:
                logger.error(f"Slack API error: {response.status_code} "
                             f"({_redact_url(self.slack_webhook)})")
                return False

        except requests.exceptions.RequestException:
            logger.error(f"Failed to send Slack notification "
                         f"({_redact_url(self.slack_webhook)})")
            return False
    
    def send_email(self, alert: Dict) -> bool:
        """
        Send an alert via SMTP email.

        Args:
            alert: Processed alert dictionary

        Returns:
            Success status
        """
        if not self.smtp_host or not self.email_to:
            logger.warning("Email/SMTP not configured")
            return False

        if not self._should_notify(alert['rule_id']):
            logger.debug(f"Rate limited email for rule {alert['rule_id']}")
            return False

        subject = f"[{alert['severity'].upper()}] Wazuh Alert: {alert['rule_description'][:80]}"

        body_lines = [
            f"Severity:     {alert['severity']} (level {alert['level']})",
            f"Rule:         [{alert['rule_id']}] {alert['rule_description']}",
            f"Agent:        {alert['agent_name']} ({alert.get('agent_ip', 'n/a')})",
            f"Source IP:    {alert['source_ip'] or 'N/A'}",
            f"Timestamp:    {alert['timestamp']}",
        ]
        if alert['threats']:
            body_lines.append(
                "Threats:      " +
                ', '.join(t.replace('_', ' ').title() for t in alert['threats'])
            )
        if alert['mitre_tactics']:
            body_lines.append("MITRE:        " + ', '.join(alert['mitre_tactics']))
        body = "\n".join(body_lines)

        message = MIMEMultipart()
        message['Subject'] = subject
        message['From'] = self.email_from
        message['To'] = ', '.join(self.email_to)
        message.attach(MIMEText(body, 'plain'))

        try:
            context = ssl.create_default_context()
            with smtplib.SMTP(self.smtp_host, self.smtp_port, timeout=15) as server:
                server.starttls(context=context)
                if self.smtp_user and self.smtp_password:
                    server.login(self.smtp_user, self.smtp_password)
                server.sendmail(self.email_from, self.email_to, message.as_string())

            self.last_notifications[alert['rule_id']] = datetime.now(timezone.utc)
            logger.info(f"Email notification sent for alert {alert['rule_id']}")
            return True

        except (smtplib.SMTPException, OSError) as e:
            logger.error(f"Failed to send email notification: {e}")
            return False

    def send_webhook(self, alert: Dict) -> bool:
        """
        POST an alert as JSON to a generic webhook (e.g. PagerDuty Events API,
        Microsoft Teams, or a custom endpoint).

        Args:
            alert: Processed alert dictionary

        Returns:
            Success status
        """
        if not self.generic_webhook:
            logger.warning("Generic webhook not configured")
            return False

        if not self._should_notify(alert['rule_id']):
            logger.debug(f"Rate limited webhook for rule {alert['rule_id']}")
            return False

        payload = {
            'severity': alert['severity'],
            'level': alert['level'],
            'rule_id': alert['rule_id'],
            'rule_description': alert['rule_description'],
            'agent_name': alert['agent_name'],
            'agent_ip': alert.get('agent_ip', ''),
            'source_ip': alert['source_ip'],
            'timestamp': alert['timestamp'],
            'threats': alert['threats'],
            'mitre_tactics': alert['mitre_tactics'],
        }

        try:
            response = requests.post(self.generic_webhook, json=payload, timeout=10)
            if response.status_code in (200, 201, 202, 204):
                self.last_notifications[alert['rule_id']] = datetime.now(timezone.utc)
                logger.info(f"Webhook notification sent for alert {alert['rule_id']}")
                return True
            logger.error(f"Webhook error: {response.status_code} "
                         f"({_redact_url(self.generic_webhook)})")
            return False

        except requests.exceptions.RequestException:
            logger.error(f"Failed to send webhook notification "
                         f"({_redact_url(self.generic_webhook)})")
            return False

    def notify_critical_alerts(self, alerts: List[Dict], channels: List[str] = None) -> Dict[str, int]:
        """
        Send notifications for critical alerts.
        
        Args:
            alerts: List of processed alerts
            channels: List of channels to notify ('telegram', 'slack')
        
        Returns:
            Stats of notifications sent
        """
        if channels is None:
            channels = []
            if self.telegram_token:
                channels.append('telegram')
            if self.slack_webhook:
                channels.append('slack')
            if self.smtp_host and self.email_to:
                channels.append('email')
            if self.generic_webhook:
                channels.append('webhook')

        stats = {'telegram': 0, 'slack': 0, 'email': 0, 'webhook': 0, 'skipped': 0}

        for alert in alerts:
            if alert['severity'] not in ['Critical', 'High']:
                continue

            # Rate limiting is per rule_id and shared across all channels, so
            # check it once up front rather than after each channel has
            # already consumed/reset it.
            if not self._should_notify(alert['rule_id']):
                stats['skipped'] += 1
                continue

            if 'telegram' in channels:
                if self.send_telegram(alert):
                    stats['telegram'] += 1

            if 'slack' in channels:
                if self.send_slack(alert):
                    stats['slack'] += 1

            if 'email' in channels:
                if self.send_email(alert):
                    stats['email'] += 1

            if 'webhook' in channels:
                if self.send_webhook(alert):
                    stats['webhook'] += 1
        
        logger.info(f"Notification stats: {stats}")
        return stats
