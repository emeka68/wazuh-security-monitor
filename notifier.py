"""
Notifier - Sends alerts via Telegram and Slack

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Sends critical and high severity alerts with rate limiting to prevent spam.
"""

import os
import logging
import requests
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from collections import defaultdict

logger = logging.getLogger(__name__)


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
        
        self.rate_limit_hours = rate_limit_hours
        self.last_notifications = defaultdict(lambda: None)  # rule_id -> datetime
    
    def _should_notify(self, rule_id: str) -> bool:
        """Check if enough time has passed since last notification for this rule."""
        last = self.last_notifications.get(rule_id)
        if last is None:
            return True
        
        if datetime.utcnow() - last >= timedelta(hours=self.rate_limit_hours):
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
                self.last_notifications[alert['rule_id']] = datetime.utcnow()
                logger.info(f"Telegram notification sent for alert {alert['rule_id']}")
                return True
            else:
                logger.error(f"Telegram API error: {response.status_code}")
                return False
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to send Telegram notification: {e}")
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
                'ts': int(datetime.utcnow().timestamp())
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
                self.last_notifications[alert['rule_id']] = datetime.utcnow()
                logger.info(f"Slack notification sent for alert {alert['rule_id']}")
                return True
            else:
                logger.error(f"Slack API error: {response.status_code}")
                return False
                
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to send Slack notification: {e}")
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
        
        stats = {'telegram': 0, 'slack': 0, 'skipped': 0}
        
        for alert in alerts:
            if alert['severity'] not in ['Critical', 'High']:
                continue
            
            if 'telegram' in channels:
                if self.send_telegram(alert):
                    stats['telegram'] += 1
            
            if 'slack' in channels:
                if self.send_slack(alert):
                    stats['slack'] += 1
            
            if not self._should_notify(alert['rule_id']):
                stats['skipped'] += 1
        
        logger.info(f"Notification stats: {stats}")
        return stats
