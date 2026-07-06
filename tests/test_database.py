"""Tests for AlertDatabase persistence, dedup, and aggregation."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest

from database import AlertDatabase


def _processed(rule_id='1001', agent='host-1', severity='High',
               level=12, srcip='10.0.0.1', ts='2026-07-06T12:00:00Z'):
    return {
        'timestamp': ts,
        'rule_id': rule_id,
        'rule_description': 'test alert',
        'agent_name': agent,
        'agent_ip': '192.168.1.5',
        'source_ip': srcip,
        'severity': severity,
        'level': level,
        'threats': ['ssh_brute_force'],
        'mitre_tactics': ['Credential Access'],
    }


@pytest.fixture
def db(tmp_path):
    database = AlertDatabase(str(tmp_path / 'test.db'))
    yield database
    database.close()


def test_save_and_count(db):
    assert db.save_alerts([_processed(), _processed(rule_id='1002')]) == 2
    assert db.total_count() == 2


def test_dedup_by_fingerprint(db):
    a = _processed()
    assert db.save_alerts([a]) == 1
    # Same rule/agent/source/timestamp => duplicate, not stored again
    assert db.save_alerts([a]) == 0
    assert db.total_count() == 1


def test_severity_counts(db):
    db.save_alerts([
        _processed(severity='Critical', rule_id='1'),
        _processed(severity='High', rule_id='2'),
        _processed(severity='High', rule_id='3'),
    ])
    counts = db.get_severity_counts()
    assert counts['Critical'] == 1
    assert counts['High'] == 2
    assert counts['total'] == 3


def test_recent_alerts_deserializes_json(db):
    db.save_alerts([_processed()])
    recent = db.get_recent_alerts(10)
    assert recent[0]['threats'] == ['ssh_brute_force']
    assert recent[0]['mitre_tactics'] == ['Credential Access']


def test_top_agents(db):
    db.save_alerts([
        _processed(agent='web-1', rule_id='1'),
        _processed(agent='web-1', rule_id='2'),
        _processed(agent='db-1', rule_id='3'),
    ])
    top = db.get_top_agents()
    assert top[0]['agent_name'] == 'web-1'
    assert top[0]['count'] == 2


def test_daily_trend(db):
    db.save_alerts([_processed()])
    trend = db.get_daily_trend(7)
    assert sum(d['count'] for d in trend) == 1
