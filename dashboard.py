#!/usr/bin/env python3
"""
Web Dashboard - Live view of stored Wazuh alerts

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

A lightweight Flask app that serves alert history from the SQLite database:
a summary of severity counts, a 7-day trend, top agents, and a searchable
table of recent alerts. Also exposes a small JSON API for integrations.

Run:
    python dashboard.py                 # http://127.0.0.1:5000
    python dashboard.py --port 8080
"""

import logging

import click
from flask import Flask, jsonify, render_template, request

from database import AlertDatabase

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)


def _db() -> AlertDatabase:
    """Open a fresh DB connection per request (sqlite3 is not thread-safe)."""
    db_path = app.config.get('DB_PATH')
    return AlertDatabase(db_path) if db_path else AlertDatabase()


@app.route('/')
def index():
    with _db() as db:
        return render_template(
            'dashboard.html',
            counts=db.get_severity_counts(),
            trend=db.get_daily_trend(7),
            top_agents=db.get_top_agents(10),
            alerts=db.get_recent_alerts(100),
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
    limit = request.args.get('limit', default=100, type=int)
    severity = request.args.get('severity', default=None, type=str)
    with _db() as db:
        return jsonify(db.get_recent_alerts(limit=limit, severity=severity))


@app.route('/healthz')
def healthz():
    with _db() as db:
        return jsonify({'status': 'ok', 'stored_alerts': db.total_count()})


@click.command()
@click.option('--host', default='127.0.0.1', help='Bind host')
@click.option('--port', default=5000, type=int, help='Bind port')
@click.option('--db-path', default=None, help='Path to the SQLite history database')
@click.option('--debug', is_flag=True, help='Enable Flask debug mode')
def main(host, port, db_path, debug):
    """Launch the Wazuh Security Monitor dashboard."""
    if db_path:
        app.config['DB_PATH'] = db_path
    logger.info(f"Starting dashboard on http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)


if __name__ == '__main__':
    main()
