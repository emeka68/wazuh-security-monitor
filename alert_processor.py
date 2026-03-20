"""
Alert Processor - Analyzes and categorizes Wazuh security alerts

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Processes alerts, scores severity, identifies threats, and maps to MITRE ATT&CK tactics.
"""

import json
import logging
from datetime import datetime
from typing import List, Dict, Any, Tuple
from collections import defaultdict

logger = logging.getLogger(__name__)

# MITRE ATT&CK tactic mapping
MITRE_TACTICS = {
    'reconnaissance': 'TA0043',
    'resource_development': 'TA0042',
    'initial_access': 'TA0001',
    'execution': 'TA0002',
    'persistence': 'TA0003',
    'privilege_escalation': 'TA0004',
    'defense_evasion': 'TA0005',
    'credential_access': 'TA0006',
    'discovery': 'TA0007',
    'lateral_movement': 'TA0008',
    'collection': 'TA0009',
    'command_and_control': 'TA0011',
    'exfiltration': 'TA0010',
    'impact': 'TA0040',
}

# Threat signature patterns
THREAT_PATTERNS = {
    'ssh_brute_force': {
        'keywords': ['sshd', 'authentication failure', 'failed password', 'failed publickey'],
        'min_level': 5,
    },
    'privilege_escalation': {
        'keywords': ['sudo', 'sudoers', 'privilege', 'uid changed', 'gid changed'],
        'min_level': 10,
    },
    'port_scan': {
        'keywords': ['port scan', 'network scan', 'syn scan', 'nmap'],
        'min_level': 6,
    },
    'rootkit_indicator': {
        'keywords': ['rootkit', 'kernel', 'lkm', 'suspicious driver'],
        'min_level': 14,
    },
    'file_integrity': {
        'keywords': ['file integrity', 'modified', 'deleted', 'added'],
        'min_level': 7,
    },
    'malware': {
        'keywords': ['malware', 'trojan', 'worm', 'ransomware', 'adware'],
        'min_level': 13,
    },
}


class AlertProcessor:
    """Process and analyze Wazuh alerts."""
    
    def __init__(self):
        self.alerts = []
        self.processed_alerts = []
        self.threat_summary = defaultdict(int)
    
    def load_demo_alerts(self, filepath: str = 'demo_alerts.json') -> bool:
        """Load demo alerts from JSON file for offline mode."""
        try:
            with open(filepath, 'r') as f:
                data = json.load(f)
                self.alerts = data.get('alerts', [])
                logger.info(f"Loaded {len(self.alerts)} demo alerts from {filepath}")
                return True
        except (FileNotFoundError, json.JSONDecodeError) as e:
            logger.error(f"Failed to load demo alerts: {e}")
            return False
    
    def add_alerts(self, alerts: List[Dict]) -> None:
        """Add raw alerts from Wazuh API."""
        self.alerts.extend(alerts)
        logger.info(f"Added {len(alerts)} alerts, total: {len(self.alerts)}")
    
    def _score_severity(self, alert: Dict) -> Tuple[str, int]:
        """
        Score alert severity based on level.
        
        Returns:
            Tuple of (severity_label, numeric_level)
        """
        level = alert.get('_source', {}).get('rule', {}).get('level', 1)
        
        if level >= 15:
            return 'Critical', level
        elif 12 <= level < 15:
            return 'High', level
        elif 7 <= level < 12:
            return 'Medium', level
        else:
            return 'Low', level
    
    def _identify_threats(self, alert: Dict) -> List[str]:
        """Identify threat types based on alert content."""
        threats = []
        description = (alert.get('_source', {}).get('rule', {}).get('description', '') 
                      or alert.get('_source', {}).get('rule', {}).get('mitre', {}).get('tactic', '')).lower()
        
        for threat_type, pattern in THREAT_PATTERNS.items():
            alert_level = alert.get('_source', {}).get('rule', {}).get('level', 0)
            
            if any(kw in description for kw in pattern['keywords']) and alert_level >= pattern['min_level']:
                threats.append(threat_type)
        
        return threats
    
    def _extract_mitre_tactics(self, alert: Dict) -> List[str]:
        """Extract MITRE ATT&CK tactics from alert."""
        mitre_data = alert.get('_source', {}).get('rule', {}).get('mitre', {})
        
        tactics = []
        if isinstance(mitre_data, dict):
            tactic = mitre_data.get('tactic', [])
            if isinstance(tactic, list):
                tactics = tactic
            elif isinstance(tactic, str):
                tactics = [tactic]
        
        return tactics
    
    def process(self) -> List[Dict]:
        """Process and enrich all alerts."""
        self.processed_alerts = []
        
        for alert in self.alerts:
            severity, level = self._score_severity(alert)
            threats = self._identify_threats(alert)
            mitre_tactics = self._extract_mitre_tactics(alert)
            
            processed = {
                'timestamp': alert.get('_source', {}).get('timestamp', ''),
                'rule_id': alert.get('_source', {}).get('rule', {}).get('id', 'unknown'),
                'rule_description': alert.get('_source', {}).get('rule', {}).get('description', ''),
                'agent_name': alert.get('_source', {}).get('agent', {}).get('name', 'unknown'),
                'agent_ip': alert.get('_source', {}).get('agent', {}).get('ip', 'unknown'),
                'source_ip': alert.get('_source', {}).get('data', {}).get('srcip', ''),
                'severity': severity,
                'level': level,
                'threats': threats,
                'mitre_tactics': mitre_tactics,
                'raw': alert
            }
            
            self.processed_alerts.append(processed)
            
            # Track threat statistics
            for threat in threats:
                self.threat_summary[threat] += 1
        
        logger.info(f"Processed {len(self.processed_alerts)} alerts")
        return self.processed_alerts
    
    def group_by_agent(self) -> Dict[str, List[Dict]]:
        """Group processed alerts by agent."""
        grouped = defaultdict(list)
        for alert in self.processed_alerts:
            grouped[alert['agent_name']].append(alert)
        return dict(grouped)
    
    def group_by_threat(self) -> Dict[str, List[Dict]]:
        """Group processed alerts by threat type."""
        grouped = defaultdict(list)
        for alert in self.processed_alerts:
            for threat in alert['threats']:
                grouped[threat].append(alert)
        return dict(grouped)
    
    def filter_by_severity(self, min_severity: str = 'Medium') -> List[Dict]:
        """Filter alerts by minimum severity."""
        severity_order = {'Low': 1, 'Medium': 2, 'High': 3, 'Critical': 4}
        min_level = severity_order.get(min_severity, 1)
        
        return [a for a in self.processed_alerts 
                if severity_order.get(a['severity'], 0) >= min_level]
    
    def get_top_affected_agents(self, limit: int = 10) -> List[Tuple[str, int]]:
        """Get agents with most alerts."""
        agent_counts = defaultdict(int)
        for alert in self.processed_alerts:
            agent_counts[alert['agent_name']] += 1
        
        return sorted(agent_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
    
    def get_top_rules(self, limit: int = 10) -> List[Tuple[str, int]]:
        """Get most frequently triggered rules."""
        rule_counts = defaultdict(int)
        for alert in self.processed_alerts:
            key = f"{alert['rule_id']} - {alert['rule_description']}"
            rule_counts[key] += 1
        
        return sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:limit]
    
    def get_critical_alerts(self) -> List[Dict]:
        """Get all critical severity alerts."""
        return [a for a in self.processed_alerts if a['severity'] == 'Critical']
    
    def get_summary_stats(self) -> Dict[str, Any]:
        """Get summary statistics."""
        critical = len(self.get_critical_alerts())
        high = len([a for a in self.processed_alerts if a['severity'] == 'High'])
        medium = len([a for a in self.processed_alerts if a['severity'] == 'Medium'])
        low = len([a for a in self.processed_alerts if a['severity'] == 'Low'])
        
        return {
            'total_alerts': len(self.processed_alerts),
            'critical': critical,
            'high': high,
            'medium': medium,
            'low': low,
            'threats_detected': dict(self.threat_summary),
            'unique_agents': len(set(a['agent_name'] for a in self.processed_alerts)),
            'unique_rules': len(set(a['rule_id'] for a in self.processed_alerts)),
        }
