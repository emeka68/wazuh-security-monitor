"""Tests for the Flask dashboard: API-key gate, pagination, CSV export."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest

import dashboard
from database import AlertDatabase


def _processed(rule_id):
    return {
        'timestamp': '2026-07-06T12:00:00Z',
        'rule_id': rule_id,
        'rule_description': 'test alert',
        'agent_name': 'host-1',
        'agent_ip': '192.168.1.5',
        'source_ip': '10.0.0.1',
        'severity': 'High',
        'level': 12,
        'threats': ['ssh_brute_force'],
        'mitre_tactics': ['Credential Access'],
    }


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / 'dash_test.db')
    db = AlertDatabase(db_path)
    db.save_alerts([_processed(str(i)) for i in range(5)])
    db.close()

    dashboard.app.config['DB_PATH'] = db_path
    dashboard.app.config['TESTING'] = True
    monkeypatch.delenv('DASHBOARD_API_KEY', raising=False)
    return dashboard.app.test_client()


def test_healthz_open_without_api_key(client):
    resp = client.get('/healthz')
    assert resp.status_code == 200
    assert resp.get_json()['stored_alerts'] == 5


def test_index_paginates(client):
    resp = client.get('/?limit=2&page=1')
    assert resp.status_code == 200
    body = resp.get_data(as_text=True)
    assert 'Next' in body  # 5 alerts, 2 per page -> next page exists


def test_api_alerts_limit_is_clamped(client):
    resp = client.get('/api/alerts?limit=999999')
    assert resp.status_code == 200
    # Clamped to MAX_LIMIT, but only 5 rows exist anyway
    assert len(resp.get_json()) == 5


def test_api_alerts_csv_export(client):
    resp = client.get('/api/alerts.csv')
    assert resp.status_code == 200
    assert resp.mimetype == 'text/csv'
    assert 'rule_id' in resp.get_data(as_text=True)


def test_api_key_required_when_configured(client, monkeypatch):
    monkeypatch.setenv('DASHBOARD_API_KEY', 'topsecret')
    resp = client.get('/api/summary')
    assert resp.status_code == 401

    resp = client.get('/api/summary', headers={'X-API-Key': 'topsecret'})
    assert resp.status_code == 200


def test_healthz_open_even_with_api_key_set(client, monkeypatch):
    monkeypatch.setenv('DASHBOARD_API_KEY', 'topsecret')
    resp = client.get('/healthz')
    assert resp.status_code == 200
