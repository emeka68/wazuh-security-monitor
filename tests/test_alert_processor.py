"""Tests for AlertProcessor severity scoring, threat detection, and grouping."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from alert_processor import AlertProcessor


def _alert(level, description, tactic=None, agent='host-1', srcip='10.0.0.1'):
    """Build a minimal Wazuh-shaped alert dict."""
    rule = {'id': '1001', 'level': level, 'description': description}
    if tactic:
        rule['mitre'] = {'tactic': tactic if isinstance(tactic, list) else [tactic]}
    return {
        '_source': {
            'timestamp': '2026-07-06T12:00:00Z',
            'rule': rule,
            'agent': {'name': agent, 'ip': '192.168.1.5'},
            'data': {'srcip': srcip},
        }
    }


def test_severity_scoring_boundaries():
    p = AlertProcessor()
    p.add_alerts([
        _alert(15, 'rootkit detected'),   # Critical
        _alert(12, 'malware found'),      # High
        _alert(7, 'file integrity'),      # Medium
        _alert(3, 'informational'),       # Low
    ])
    p.process()
    stats = p.get_summary_stats()
    assert stats['critical'] == 1
    assert stats['high'] == 1
    assert stats['medium'] == 1
    assert stats['low'] == 1
    assert stats['total_alerts'] == 4


def test_ssh_brute_force_detection():
    p = AlertProcessor()
    p.add_alerts([_alert(8, 'sshd: authentication failure for user root')])
    processed = p.process()
    assert 'ssh_brute_force' in processed[0]['threats']


def test_threat_requires_min_level():
    # 'rootkit' keyword but level below the rootkit min_level (14) => not flagged
    p = AlertProcessor()
    p.add_alerts([_alert(5, 'possible rootkit signature')])
    processed = p.process()
    assert 'rootkit_indicator' not in processed[0]['threats']


def test_mitre_tactics_extracted():
    p = AlertProcessor()
    p.add_alerts([_alert(12, 'privilege escalation', tactic=['Privilege Escalation'])])
    processed = p.process()
    assert processed[0]['mitre_tactics'] == ['Privilege Escalation']


def test_filter_by_severity():
    p = AlertProcessor()
    p.add_alerts([_alert(15, 'crit'), _alert(3, 'low')])
    p.process()
    high_plus = p.filter_by_severity('High')
    assert len(high_plus) == 1
    assert high_plus[0]['severity'] == 'Critical'


def test_group_by_agent_and_top_agents():
    p = AlertProcessor()
    p.add_alerts([
        _alert(8, 'a', agent='web-1'),
        _alert(8, 'b', agent='web-1'),
        _alert(8, 'c', agent='db-1'),
    ])
    p.process()
    grouped = p.group_by_agent()
    assert len(grouped['web-1']) == 2
    top = p.get_top_affected_agents()
    assert top[0] == ('web-1', 2)


def test_load_demo_alerts():
    demo = os.path.join(os.path.dirname(__file__), '..', 'demo_alerts.json')
    p = AlertProcessor()
    assert p.load_demo_alerts(demo) is True
    assert len(p.alerts) > 0
