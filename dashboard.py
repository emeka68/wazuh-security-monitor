#!/usr/bin/env python3
"""
Web Dashboard - Live view of stored Wazuh alerts

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

A lightweight Flask app that serves alert history from the SQLite database:
a summary of severity counts, a 7-day trend, top agents, and a searchable,
paginated table of recent alerts. Also exposes a small JSON/CSV API.

Run:
    python dashboard.py                 # http://127.0.0.1:5000
    python dashboard.py --port 8080

Set DASHBOARD_API_KEY in the environment to require a key on every request
(sent as an `X-API-Key` header or `?api_key=` query param). Without it, the
dashboard is unauthenticated — do not expose it beyond localhost/a trusted
network unless a key is set.
"""

import csv
import io
import logging
import os

import click
from flask import Flask, Response, abort, jsonify, render_template, request
from dotenv import load_dotenv

from database import AlertDatabase

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

MAX_LIMIT = 1000
DEFAULT_LIMIT = 100


def _db() -> AlertDatabase:
    """Open a fresh DB connection per request (sqlite3 is not thread-safe)."""
    db_path = app.config.get('DB_PATH')
    return AlertDatabase(db_path) if db_path else AlertDatabase()


@app.before_request
def _require_api_key():
    """
    Enforce DASHBOARD_API_KEY if it's set. /healthz always stays open so
    orchestrators (Docker, Kubernetes, systemd) can probe liveness.
    """
    api_key = os.getenv('DASHBOARD_API_KEY')
    if not api_key or request.path == '/healthz':
        return None

    supplied = request.headers.get('X-API-Key') or request.args.get('api_key')
    if supplied != api_key:
        abort(401, description='Missing or invalid API key')


def _clamp_limit(raw_limit: int) -> int:
    return max(1, min(raw_limit, MAX_LIMIT))


@app.route('/')
def index():
    limit = _clamp_limit(request.args.get('limit', default=DEFAULT_LIMIT, type=int))
    page = max(1, request.args.get('page', default=1, type=int))
    severity = request.args.get('severity', default=None, type=str) or None
    offset = (page - 1) * limit

    with _db() as db:
        total = db.count_alerts(severity=severity)
        return render_template(
            'dashboard.html',
            counts=db.get_severity_counts(),
            trend=db.get_daily_trend(7),
            top_agents=db.get_top_agents(10),
            alerts=db.get_recent_alerts(limit=limit, offset=offset, severity=severity),
            page=page,
            limit=limit,
            severity=severity or '',
            total=total,
            has_next=offset + limit < total,
            has_prev=page > 1,
        )


@app.route('/api/summary')
def api_summary():
    with _db() as db:
        return jsonify({
            'counts': db.get_severity_counts(),
            'trend': db.get_daily_trend(7),
            'top_agents': db.get_top_agents(10),
        })


@app.route('/api/alerts')
def api_alerts():
    limit = _clamp_limit(request.args.get('limit', default=DEFAULT_LIMIT, type=int))
    offset = max(0, request.args.get('offset', default=0, type=int))
    severity = request.args.get('severity', default=None, type=str)
    with _db() as db:
        return jsonify(db.get_recent_alerts(limit=limit, offset=offset, severity=severity))


@app.route('/api/alerts.csv')
def api_alerts_csv():
    """Export recent alerts as CSV for spreadsheets or downstream SIEM ingestion."""
    limit = _clamp_limit(request.args.get('limit', default=DEFAULT_LIMIT, type=int))
    offset = max(0, request.args.get('offset', default=0, type=int))
    severity = request.args.get('severity', default=None, type=str)

    with _db() as db:
        alerts = db.get_recent_alerts(limit=limit, offset=offset, severity=severity)

    buffer = io.StringIO()
    fieldnames = ['timestamp', 'severity', 'level', 'rule_id', 'rule_description',
                  'agent_name', 'agent_ip', 'source_ip', 'threats', 'mitre_tactics']
    writer = csv.DictWriter(buffer, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for alert in alerts:
        row = dict(alert)
        row['threats'] = ', '.join(alert.get('threats', []))
        row['mitre_tactics'] = ', '.join(alert.get('mitre_tactics', []))
        writer.writerow(row)

    return Response(
        buffer.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=wazuh_alerts.csv'},
    )


@app.route('/healthz')
def healthz():
    with _db() as db:
        return jsonify({'status': 'ok', 'stored_alerts': db.total_count()})


@click.command()
@click.option('--host', default='127.0.0.1', help='Bind host')
@click.option('--port', default=5000, type=int, help='Bind port')
@click.option('--db-path', default=None, help='Path to the SQLite history database')
@click.option('--debug', is_flag=True,
              help='Enable Flask debug mode (NEVER use outside local development)')
def main(host, port, db_path, debug):
    """Launch the Wazuh Security Monitor dashboard."""
    if db_path:
        app.config['DB_PATH'] = db_path
    if debug:
        logger.warning("Flask debug mode is ON — do not expose this process "
                        "to any untrusted network.")
    if not os.getenv('DASHBOARD_API_KEY') and host != '127.0.0.1':
        logger.warning("DASHBOARD_API_KEY is not set and the dashboard is bound "
                        "to a non-localhost address — it is reachable without "
                        "authentication.")
    logger.info(f"Starting dashboard on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)


if __name__ == '__main__':
    main()
