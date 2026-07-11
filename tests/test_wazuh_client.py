"""Tests for WazuhClient configuration validation."""

import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import pytest

from wazuh_client import WazuhClient, WazuhConfigError


def test_missing_password_raises(monkeypatch):
    monkeypatch.delenv('WAZUH_PASSWORD', raising=False)
    with pytest.raises(WazuhConfigError):
        WazuhClient(host='localhost', user='wazuh', password=None)


def test_configured_client_builds_base_url():
    client = WazuhClient(host='wazuh.example.com', port=55000,
                         user='wazuh', password='secret')
    assert client.base_url == 'https://wazuh.example.com:55000'


def test_session_has_retry_adapter():
    client = WazuhClient(host='localhost', password='secret')
    adapter = client.session.get_adapter('https://localhost')
    assert adapter.max_retries.total == 3
