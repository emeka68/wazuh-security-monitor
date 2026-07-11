"""
Wazuh REST API Client

Author: Nnaemeka Duru
Email: emekaduru09@gmail.com

Authenticates and communicates with Wazuh API endpoints.
Handles JWT token refresh, retries, and SSL verification.
"""

import os
import requests
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

logger = logging.getLogger(__name__)


class WazuhConfigError(RuntimeError):
    """Raised when required Wazuh API configuration is missing."""


class WazuhClient:
    """
    Wazuh REST API client with JWT authentication and automatic token refresh.
    
    Configuration via environment variables:
    - WAZUH_HOST: Wazuh manager hostname/IP (default: localhost)
    - WAZUH_PORT: Wazuh API port (default: 55000)
    - WAZUH_USER: API username (default: wazuh)
    - WAZUH_PASSWORD: API password
    - WAZUH_VERIFY_SSL: Verify SSL certs (default: True)
    """
    
    def __init__(self, host: str = None, port: int = None,
                 user: str = None, password: str = None,
                 verify_ssl: bool = True, max_retries: int = 3):
        """Initialize Wazuh API client."""
        self.host = host or os.getenv('WAZUH_HOST', 'localhost')
        self.port = port or int(os.getenv('WAZUH_PORT', '55000'))
        self.user = user or os.getenv('WAZUH_USER', 'wazuh')
        self.password = password or os.getenv('WAZUH_PASSWORD')
        self.verify_ssl = verify_ssl

        if not self.password:
            raise WazuhConfigError(
                "WAZUH_PASSWORD is not set. Configure it in .env before "
                "running against a live Wazuh API (use --demo to skip this)."
            )

        self.base_url = f"https://{self.host}:{self.port}"
        self.token = None
        self.token_expires = None
        self.session = requests.Session()

        # Retry transient failures (connection errors, 5xx, throttling) with
        # exponential backoff instead of dropping the monitoring cycle.
        retry = Retry(
            total=max_retries,
            backoff_factor=1.0,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=['GET', 'POST'],
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount('https://', adapter)
        self.session.mount('http://', adapter)

        if not self.verify_ssl:
            requests.packages.urllib3.disable_warnings()
    
    def _authenticate(self) -> bool:
        """Authenticate and obtain JWT token."""
        auth_url = f"{self.base_url}/security/user/authenticate"
        
        try:
            response = self.session.post(
                auth_url,
                auth=(self.user, self.password),
                verify=self.verify_ssl,
                timeout=10
            )
            response.raise_for_status()
            
            data = response.json()
            self.token = data.get('data', {}).get('token')
            # Token expires in 15 minutes, refresh at 14 minutes
            self.token_expires = datetime.now(timezone.utc) + timedelta(minutes=14)
            
            logger.info(f"Successfully authenticated with Wazuh API at {self.host}")
            return True
            
        except requests.exceptions.RequestException as e:
            logger.error(f"Failed to authenticate with Wazuh API: {e}")
            return False
    
    def _refresh_token_if_needed(self) -> bool:
        """Refresh token if expired or about to expire."""
        if not self.token or (self.token_expires and datetime.now(timezone.utc) >= self.token_expires):
            return self._authenticate()
        return True
    
    def _request(self, method: str, endpoint: str, **kwargs) -> Optional[Dict]:
        """Make authenticated API request."""
        if not self._refresh_token_if_needed():
            return None
        
        url = f"{self.base_url}{endpoint}"
        headers = {
            'Authorization': f'Bearer {self.token}',
            'Content-Type': 'application/json'
        }
        
        try:
            response = self.session.request(
                method,
                url,
                headers=headers,
                verify=self.verify_ssl,
                timeout=15,
                **kwargs
            )
            response.raise_for_status()
            return response.json()
            
        except requests.exceptions.RequestException as e:
            logger.error(f"API request failed ({method} {endpoint}): {e}")
            return None
    
    def get_alerts(self, limit: int = 100, offset: int = 0, 
                   min_level: int = 1, **kwargs) -> List[Dict]:
        """
        Fetch alerts from Wazuh.
        
        Args:
            limit: Number of alerts to fetch (default: 100)
            offset: Starting offset (default: 0)
            min_level: Minimum alert level (default: 1)
            **kwargs: Additional query parameters
        
        Returns:
            List of alert dictionaries
        """
        params = {
            'limit': limit,
            'offset': offset,
            'sort': '-timestamp'
        }
        
        if min_level > 1:
            params['q'] = f'level>{min_level-1}'
        
        params.update(kwargs)
        
        response = self._request('GET', '/alerts', params=params)
        if response:
            return response.get('data', {}).get('affected_items', [])
        return []
    
    def get_agents(self, limit: int = 100, offset: int = 0, 
                   status: str = None, **kwargs) -> List[Dict]:
        """
        Fetch Wazuh agents.
        
        Args:
            limit: Number of agents to fetch
            offset: Starting offset
            status: Filter by status (active, disconnected, etc.)
            **kwargs: Additional query parameters
        
        Returns:
            List of agent dictionaries
        """
        params = {
            'limit': limit,
            'offset': offset,
            'select': 'id,name,status,ip,version'
        }
        
        if status:
            params['q'] = f'status={status}'
        
        params.update(kwargs)
        
        response = self._request('GET', '/agents', params=params)
        if response:
            return response.get('data', {}).get('affected_items', [])
        return []
    
    def get_agent_summary(self, agent_id: str = 'all') -> Optional[Dict]:
        """
        Get summary of agent stats.
        
        Args:
            agent_id: Agent ID (default: 'all' for manager summary)
        
        Returns:
            Summary stats dictionary
        """
        response = self._request('GET', f'/agents/{agent_id}/stats/summary')
        if response:
            return response.get('data', {}).get('affected_items', [{}])[0]
        return None
    
    def get_vulnerabilities(self, agent_id: str = None, limit: int = 50) -> List[Dict]:
        """
        Fetch vulnerabilities detected on agents.
        
        Args:
            agent_id: Specific agent ID (optional)
            limit: Number of vulnerabilities to fetch
        
        Returns:
            List of vulnerability dictionaries
        """
        endpoint = f'/agents/{agent_id}/vulnerabilities' if agent_id else '/vulnerability'
        params = {
            'limit': limit,
            'sort': '-severity'
        }
        
        response = self._request('GET', endpoint, params=params)
        if response:
            return response.get('data', {}).get('affected_items', [])
        return []
    
    def is_connected(self) -> bool:
        """Check if connection to Wazuh API is working."""
        response = self._request('GET', '/ping')
        return response is not None
