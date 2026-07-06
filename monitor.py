#!/usr/bin/env python3
"""
Wazuh Security Monitor - Main daemon

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Monitors Wazuh alerts, processes them, generates reports, and sends notifications.
"""

import os
import sys
import logging
import click
import schedule
import time
from pathlib import Path
from dotenv import load_dotenv

from wazuh_client import WazuhClient
from alert_processor import AlertProcessor
from threat_reporter import ThreatReporter
from notifier import Notifier
from database import AlertDatabase

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()


class WazuhMonitor:
    """Main monitoring daemon."""
    
    def __init__(self, use_demo: bool = False, verify_ssl: bool = True,
                 persist: bool = True, db_path: str = None):
        """Initialize monitor."""
        self.use_demo = use_demo
        self.verify_ssl = verify_ssl
        self.client = None if use_demo else WazuhClient(verify_ssl=verify_ssl)
        self.processor = AlertProcessor()
        self.reporter = None
        self.notifier = Notifier()
        self.db = AlertDatabase(db_path) if persist and db_path else (
            AlertDatabase() if persist else None
        )
    
    def run_once(self, min_severity: str = 'Medium', max_alerts: int = 100) -> bool:
        """
        Run monitoring cycle once.
        
        Args:
            min_severity: Minimum severity to process ('Low', 'Medium', 'High', 'Critical')
            max_alerts: Maximum alerts to fetch
        
        Returns:
            Success status
        """
        logger.info("Starting monitoring cycle...")
        
        try:
            # Get alerts
            if self.use_demo:
                logger.info("Using demo alerts (offline mode)")
                if not self.processor.load_demo_alerts('demo_alerts.json'):
                    logger.error("Failed to load demo alerts")
                    return False
            else:
                if not self.client.is_connected():
                    logger.error("Cannot connect to Wazuh API")
                    return False
                
                alerts = self.client.get_alerts(limit=max_alerts)
                if not alerts:
                    logger.warning("No alerts returned from API")
                self.processor.add_alerts(alerts)
            
            # Process alerts
            if not self.processor.alerts:
                logger.info("No alerts to process")
                return True
            
            processed = self.processor.process()
            logger.info(f"Processed {len(processed)} alerts")

            # Persist to history database (deduped by fingerprint)
            if self.db is not None:
                new_rows = self.db.save_alerts(processed)
                logger.info(f"Stored {new_rows} new alerts (history total: "
                            f"{self.db.total_count()})")

            # Filter by severity
            filtered = self.processor.filter_by_severity(min_severity)
            logger.info(f"After severity filter: {len(filtered)} alerts")
            
            # Generate report
            self.reporter = ThreatReporter(self.processor)
            self.reporter.generate_html_report()
            
            # Log summary
            summary = self.processor.get_summary_stats()
            logger.info(f"Summary: {summary['critical']} critical, {summary['high']} high, {summary['medium']} medium")
            
            # Send notifications for critical/high
            high_severity = self.processor.filter_by_severity('High')
            if high_severity:
                logger.info(f"Sending notifications for {len(high_severity)} high+ severity alerts")
                self.notifier.notify_critical_alerts(high_severity)
            
            logger.info("Monitoring cycle complete")
            return True
            
        except Exception as e:
            logger.error(f"Error during monitoring cycle: {e}", exc_info=True)
            return False
    
    def schedule_daemon(self, interval_minutes: int = 15, min_severity: str = 'Medium'):
        """
        Run as daemon with scheduled execution.
        
        Args:
            interval_minutes: Run interval in minutes
            min_severity: Minimum severity to process
        """
        logger.info(f"Starting Wazuh monitor daemon (interval: {interval_minutes} min)")
        
        schedule.every(interval_minutes).minutes.do(
            self.run_once,
            min_severity=min_severity
        )
        
        try:
            while True:
                schedule.run_pending()
                time.sleep(60)
        except KeyboardInterrupt:
            logger.info("Daemon stopped by user")


@click.command()
@click.option('--once', is_flag=True, help='Run once and exit')
@click.option('--interval', type=int, default=15, help='Interval in minutes for daemon mode')
@click.option('--min-severity', type=click.Choice(['Low', 'Medium', 'High', 'Critical']), 
              default='Medium', help='Minimum alert severity to process')
@click.option('--demo', is_flag=True, help='Use demo alerts (offline mode)')
@click.option('--no-verify-ssl', is_flag=True, help='Disable SSL verification')
@click.option('--no-db', is_flag=True, help='Disable persisting alerts to the history database')
@click.option('--db-path', type=str, default=None, help='Path to the SQLite history database')
def main(once, interval, min_severity, demo, no_verify_ssl, no_db, db_path):
    """
    Wazuh Security Monitor
    
    Automated SIEM alert processing, threat reporting, and notifications.
    
    Examples:
        python monitor.py --once                    # Run once with demo alerts
        python monitor.py --demo                    # Run daemon with demo alerts
        python monitor.py --interval 30 --min-severity high  # Real API, 30-min interval
    """
    verify_ssl = not no_verify_ssl

    monitor = WazuhMonitor(use_demo=demo, verify_ssl=verify_ssl,
                           persist=not no_db, db_path=db_path)
    
    if once:
        success = monitor.run_once(min_severity=min_severity)
        sys.exit(0 if success else 1)
    else:
        try:
            monitor.schedule_daemon(interval, min_severity)
        except KeyboardInterrupt:
            logger.info("Shutting down...")
            sys.exit(0)


if __name__ == '__main__':
    main()
