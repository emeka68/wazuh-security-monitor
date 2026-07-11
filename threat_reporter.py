"""
Threat Reporter - Generates professional security reports

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Creates HTML and text reports with executive summary, critical alerts, and MITRE coverage.
"""

import os
import logging
from datetime import datetime, timezone
from typing import Dict, List, Any, Optional
from jinja2 import Template

logger = logging.getLogger(__name__)


class ThreatReporter:
    """Generate security threat reports."""
    
    def __init__(self, processor):
        """Initialize reporter with processed alerts."""
        self.processor = processor
        self.timestamp = datetime.now(timezone.utc)
    
    def generate_text_summary(self) -> str:
        """Generate plain text summary for notifications."""
        stats = self.processor.get_summary_stats()
        critical = self.processor.get_critical_alerts()
        top_agents = self.processor.get_top_affected_agents(5)
        
        summary = f"""
WAZUH SECURITY ALERT SUMMARY
Generated: {self.timestamp.strftime('%Y-%m-%d %H:%M:%S')} UTC

ALERT STATISTICS
================
Total Alerts: {stats['total_alerts']}
Critical: {stats['critical']} ⚠️
High: {stats['high']}
Medium: {stats['medium']}
Low: {stats['low']}

Unique Agents: {stats['unique_agents']}
Unique Rules: {stats['unique_rules']}

THREATS DETECTED
================
"""
        for threat, count in sorted(stats['threats_detected'].items(), key=lambda x: x[1], reverse=True):
            summary += f"  • {threat.replace('_', ' ').title()}: {count}\n"
        
        if top_agents:
            summary += "\nTOP AFFECTED AGENTS\n"
            summary += "==================\n"
            for agent, count in top_agents:
                summary += f"  • {agent}: {count} alerts\n"
        
        if critical:
            summary += f"\n⚠️ CRITICAL ALERTS ({len(critical)}) ⚠️\n"
            summary += "=================\n"
            for alert in critical[:5]:
                summary += f"  • [{alert['rule_id']}] {alert['rule_description']}\n"
                summary += f"    Agent: {alert['agent_name']} | Source: {alert['source_ip']}\n"
        
        return summary
    
    def generate_html_report(self, template_path: str = 'templates/report.html',
                              output_dir: str = '.') -> str:
        """Generate HTML report and save to file.

        Args:
            template_path: Jinja2 template to render.
            output_dir: Directory the report file is written into.
        """
        stats = self.processor.get_summary_stats()
        critical_alerts = self.processor.get_critical_alerts()
        high_alerts = self.processor.filter_by_severity('High')
        top_agents = self.processor.get_top_affected_agents(10)
        top_rules = self.processor.get_top_rules(10)
        threat_breakdown = self.processor.group_by_threat()

        try:
            with open(template_path, 'r') as f:
                template_str = f.read()
        except FileNotFoundError:
            logger.warning(f"Template not found at {template_path}, using fallback")
            template_str = self._get_default_template()
        except OSError as e:
            logger.error(f"Could not read template {template_path}: {e}. Using fallback.")
            template_str = self._get_default_template()
        
        template = Template(template_str)
        
        # Prepare timeline data
        timeline_alerts = sorted(
            self.processor.processed_alerts[:50],
            key=lambda x: x['timestamp'],
            reverse=True
        )
        
        # Prepare MITRE coverage
        mitre_tactics = {}
        for alert in self.processor.processed_alerts:
            for tactic in alert['mitre_tactics']:
                if tactic not in mitre_tactics:
                    mitre_tactics[tactic] = []
                mitre_tactics[tactic].append(alert['rule_id'])
        
        html = template.render(
            timestamp=self.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC'),
            stats=stats,
            critical_alerts=critical_alerts[:20],
            high_alerts=high_alerts[:20],
            critical_count=len(critical_alerts),
            high_count=len(high_alerts),
            top_agents=top_agents,
            top_rules=top_rules,
            timeline_alerts=timeline_alerts,
            threat_breakdown=threat_breakdown,
            mitre_tactics=mitre_tactics,
        )
        
        # Save report
        os.makedirs(output_dir, exist_ok=True)
        filename = os.path.join(
            output_dir, self.timestamp.strftime('wazuh_report_%Y-%m-%d_%H-%M.html')
        )
        try:
            with open(filename, 'w') as f:
                f.write(html)
            logger.info(f"Report saved to {filename}")
        except OSError as e:
            # Re-raise so callers don't mistake a failed write for success.
            logger.error(f"Failed to write report to {filename}: {e}")
            raise

        return html
    
    def _get_default_template(self) -> str:
        """Return default HTML template."""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Wazuh Security Report</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif; background: #0f1419; color: #e0e0e0; line-height: 1.6; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        header { background: linear-gradient(135deg, #1a1f2e 0%, #16202a 100%); padding: 30px; border-radius: 8px; margin-bottom: 30px; border-left: 4px solid #0066cc; }
        h1 { color: #00d4ff; margin-bottom: 5px; font-size: 28px; }
        .timestamp { color: #888; font-size: 12px; }
        .section { background: #1a1f2e; padding: 25px; margin-bottom: 20px; border-radius: 8px; border-left: 4px solid #0066cc; }
        .section h2 { color: #00d4ff; margin-bottom: 15px; font-size: 20px; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin-bottom: 20px; }
        .stat-card { background: #0f1419; padding: 15px; border-radius: 6px; border-left: 3px solid #0066cc; }
        .stat-value { font-size: 28px; font-weight: bold; color: #00d4ff; }
        .stat-label { color: #888; font-size: 12px; margin-top: 5px; }
        .critical { border-left-color: #ff3333; color: #ff3333; }
        .high { border-left-color: #ff9900; color: #ff9900; }
        .medium { border-left-color: #ffcc00; color: #ffcc00; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th { background: #0f1419; padding: 12px; text-align: left; color: #00d4ff; border-bottom: 1px solid #333; font-weight: 600; }
        td { padding: 10px 12px; border-bottom: 1px solid #262d38; }
        tr:hover { background: #0f1419; }
        .alert-row { padding: 12px; margin-bottom: 10px; background: #0f1419; border-radius: 4px; border-left: 3px solid #333; }
        .alert-critical { border-left-color: #ff3333; }
        .alert-high { border-left-color: #ff9900; }
        .alert-medium { border-left-color: #ffcc00; }
        .alert-title { color: #00d4ff; font-weight: bold; margin-bottom: 5px; }
        .alert-meta { color: #888; font-size: 12px; }
        .severity-badge { padding: 4px 8px; border-radius: 3px; font-size: 11px; font-weight: bold; }
        .severity-critical { background: #ff3333; color: white; }
        .severity-high { background: #ff9900; color: white; }
        .severity-medium { background: #ffcc00; color: #000; }
        .severity-low { background: #66cc00; color: #000; }
        .recommendation { background: #0f1419; padding: 12px; margin-bottom: 10px; border-left: 3px solid #0066cc; border-radius: 4px; }
        footer { text-align: center; color: #666; font-size: 12px; margin-top: 30px; padding-top: 20px; border-top: 1px solid #333; }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ Wazuh Security Report</h1>
            <div class="timestamp">Generated: {{ timestamp }}</div>
        </header>
        
        <div class="section">
            <h2>Executive Summary</h2>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-value">{{ stats.total_alerts }}</div>
                    <div class="stat-label">Total Alerts</div>
                </div>
                <div class="stat-card critical">
                    <div class="stat-value">{{ stats.critical }}</div>
                    <div class="stat-label">Critical</div>
                </div>
                <div class="stat-card high">
                    <div class="stat-value">{{ stats.high }}</div>
                    <div class="stat-label">High</div>
                </div>
                <div class="stat-card medium">
                    <div class="stat-value">{{ stats.medium }}</div>
                    <div class="stat-label">Medium</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{{ stats.unique_agents }}</div>
                    <div class="stat-label">Affected Agents</div>
                </div>
                <div class="stat-card">
                    <div class="stat-value">{{ stats.unique_rules }}</div>
                    <div class="stat-label">Unique Rules</div>
                </div>
            </div>
        </div>
        
        {% if stats.critical > 0 %}
        <div class="section">
            <h2>🚨 Critical Alerts ({{ critical_count }})</h2>
            {% for alert in critical_alerts %}
            <div class="alert-row alert-critical">
                <div class="alert-title">
                    <span class="severity-badge severity-critical">CRITICAL</span>
                    [Rule {{ alert.rule_id }}] {{ alert.rule_description }}
                </div>
                <div class="alert-meta">
                    Agent: <strong>{{ alert.agent_name }}</strong> | 
                    Time: {{ alert.timestamp }} | 
                    Source IP: {{ alert.source_ip }}
                </div>
                {% if alert.threats %}
                <div class="alert-meta" style="margin-top: 5px;">
                    Threats: <strong>{{ alert.threats|join(', ')|replace('_', ' ')|title }}</strong>
                </div>
                {% endif %}
            </div>
            {% endfor %}
        </div>
        {% endif %}
        
        {% if stats.high > 0 %}
        <div class="section">
            <h2>⚠️ High Severity Alerts ({{ high_count }})</h2>
            <table>
                <thead>
                    <tr>
                        <th>Rule</th>
                        <th>Agent</th>
                        <th>Source IP</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody>
                    {% for alert in high_alerts[:10] %}
                    <tr>
                        <td><strong>[{{ alert.rule_id }}]</strong> {{ alert.rule_description[:50] }}...</td>
                        <td>{{ alert.agent_name }}</td>
                        <td>{{ alert.source_ip }}</td>
                        <td>{{ alert.timestamp }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        {% endif %}
        
        <div class="section">
            <h2>Top Affected Agents</h2>
            <table>
                <thead>
                    <tr>
                        <th>Agent Name</th>
                        <th>Alert Count</th>
                    </tr>
                </thead>
                <tbody>
                    {% for agent, count in top_agents %}
                    <tr>
                        <td>{{ agent }}</td>
                        <td><strong>{{ count }}</strong></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>Top Rules Triggered</h2>
            <table>
                <thead>
                    <tr>
                        <th>Rule</th>
                        <th>Occurrences</th>
                    </tr>
                </thead>
                <tbody>
                    {% for rule, count in top_rules %}
                    <tr>
                        <td>{{ rule[:70] }}...</td>
                        <td><strong>{{ count }}</strong></td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        
        <div class="section">
            <h2>Recommendations</h2>
            <div class="recommendation">
                <strong>1. Immediate Actions</strong><br>
                Review and respond to all critical severity alerts. Consider isolating affected systems if breach indicators are present.
            </div>
            <div class="recommendation">
                <strong>2. Investigation</strong><br>
                Correlate alerts across multiple agents. Look for lateral movement patterns and privilege escalation attempts.
            </div>
            <div class="recommendation">
                <strong>3. Hardening</strong><br>
                Apply security patches identified in vulnerability reports. Enforce strong SSH key policies and multi-factor authentication.
            </div>
            <div class="recommendation">
                <strong>4. Detection Tuning</strong><br>
                Review false positive alerts and tune detection rules to reduce alert fatigue while maintaining coverage.
            </div>
        </div>
        
        <footer>
            <p>Wazuh Security Monitor | Professional SIEM & XDR Integration</p>
        </footer>
    </div>
</body>
</html>"""
