"""Tests for Notifier rate limiting and channel dispatch (no network)."""

import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from notifier import Notifier


def _alert(rule_id='1001', severity='Critical'):
    return {
        'rule_id': rule_id,
        'rule_description': 'test',
        'agent_name': 'host-1',
        'agent_ip': '192.168.1.5',
        'source_ip': '10.0.0.1',
        'severity': severity,
        'level': 15,
        'timestamp': '2026-07-06T12:00:00Z',
        'threats': ['rootkit_indicator'],
        'mitre_tactics': ['Persistence'],
    }


def test_should_notify_first_time():
    n = Notifier()
    assert n._should_notify('1001') is True


def test_rate_limit_blocks_repeat():
    n = Notifier(rate_limit_hours=1)
    n.last_notifications['1001'] = datetime.now(timezone.utc)
    assert n._should_notify('1001') is False


def test_rate_limit_expires():
    n = Notifier(rate_limit_hours=1)
    n.last_notifications['1001'] = datetime.now(timezone.utc) - timedelta(hours=2)
    assert n._should_notify('1001') is True


def test_unconfigured_channels_are_noops():
    # No env vars => every channel should decline gracefully, returning False
    n = Notifier()
    n.telegram_token = n.telegram_chat_id = None
    n.slack_webhook = None
    n.generic_webhook = None
    n.smtp_host = None
    n.email_to = []
    alert = _alert()
    assert n.send_telegram(alert) is False
    assert n.send_slack(alert) is False
    assert n.send_email(alert) is False
    assert n.send_webhook(alert) is False


def test_notify_skips_low_severity(monkeypatch):
    n = Notifier()
    sent = []
    monkeypatch.setattr(n, 'send_telegram', lambda a: sent.append(a) or True)
    n.telegram_token = 'x'
    stats = n.notify_critical_alerts([_alert(severity='Low')], channels=['telegram'])
    assert stats['telegram'] == 0
    assert sent == []


def test_notify_rate_limited_alert_not_sent_to_any_channel(monkeypatch):
    # Regression test: a rate-limited alert must not be dispatched to any
    # channel, and must be counted as skipped exactly once.
    n = Notifier(rate_limit_hours=1)
    n.telegram_token = 'x'
    n.slack_webhook = 'https://hooks.slack.com/services/x'
    n.last_notifications['1001'] = datetime.now(timezone.utc)

    sent = []
    monkeypatch.setattr(n, 'send_telegram', lambda a: sent.append('telegram') or True)
    monkeypatch.setattr(n, 'send_slack', lambda a: sent.append('slack') or True)

    stats = n.notify_critical_alerts([_alert()], channels=['telegram', 'slack'])
    assert sent == []
    assert stats['telegram'] == 0
    assert stats['slack'] == 0
    assert stats['skipped'] == 1


def test_redact_url_strips_path_and_query():
    from notifier import _redact_url
    redacted = _redact_url('https://hooks.slack.com/services/T000/B000/xyzsecret')
    assert 'xyzsecret' not in redacted
    assert redacted.startswith('https://hooks.slack.com/')


def test_email_to_filters_malformed_addresses(monkeypatch):
    monkeypatch.setenv('EMAIL_TO', 'ok@example.com, not-an-email, also.ok@sub.example.com,,')
    n = Notifier()
    assert n.email_to == ['ok@example.com', 'also.ok@sub.example.com']
