# oracle_api_client.py
import httpx
from typing import Dict, Any, Optional, List
from retry import retry
import logging
from datetime import datetime
import time
import os
import socket
from config import OracleVMConfig, OracleGoldenGateConfig
from security.audit_logger import log_operation, log_security_event

logger = logging.getLogger(__name__)


class SecureOracleVMClient:
    """Secure client for Oracle VM Manager REST API"""
    
    def __init__(self, config: OracleVMConfig):
        self.config = config
        self.session_cookie = None
        self.session_created_at = None
        self.request_count = 0
        self.last_request_time = 0
        self.hostname = socket.gethostname()
        
        # Load credentials from secure store
        config.load_credentials()
        
        # Configure client with security settings
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=config.request_timeout
        )
    
    def authenticate(self) -> bool:
        """
        Authenticate to Oracle VM Manager using HTTP Basic Auth
        Returns session cookie for subsequent requests
        """
        try:
            # Apply rate limiting
            self._apply_rate_limiting()
            
            # Prepare request with security headers
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": f"OracleAgent/{self.hostname}",
                "X-Request-ID": f"{int(time.time())}",
                "Authorization": httpx.BasicAuth(
                    self.config.username, 
                    self.config.password
                )
            }
            
            # Log operation attempt
            log_operation(
                username=self.config.username,
                operation="authenticate",
                target=f"{self.config.host}:{self.config.port}",
                status="attempt",
                details={"protocol": self.config.protocol}
            )
            
            response = self.client.post(
                f"{self.config.base_url}/Manager",
                headers=headers
            )
            
            if response.status_code == 200:
                self.session_cookie = response.cookies.get("JSESSIONID")
                self.session_created_at = datetime.now()
                logger.info("Successfully authenticated to Oracle VM Manager")
                
                # Log successful authentication
                log_operation(
                    username=self.config.username,
                    operation="authenticate",
                    target=f"{self.config.host}:{self.config.port}",
                    status="success",
                    details={
                        "session_created": self.session_created_at.isoformat(),
                        "response_time_ms": response.elapsed.total_seconds() * 1000
                    }
                )
                
                return True
            else:
                logger.error(f"Authentication failed: {response.status_code}")
                
                # Log failed authentication
                log_operation(
                    username=self.config.username,
                    operation="authenticate",
                    target=f"{self.config.host}:{self.config.port}",
                    status="failed",
                    details={
                        "status_code": response.status_code,
                        "error": response.text
                    }
                )
                
                # Log security event for repeated failures
                if hasattr(self, "auth_failures"):
                    self.auth_failures += 1
                else:
                    self.auth_failures = 1
                    
                if self.auth_failures >= 3:
                    log_security_event(
                        component="OracleVMClient",
                        event_type="repeated_auth_failure",
                        severity="warning",
                        details={
                            "username": self.config.username,
                            "host": self.config.host,
                            "failure_count": self.auth_failures
                        }
                    )
                
                return False
                
        except httpx.RequestError as e:
            logger.error(f"Authentication request failed: {str(e)}")
            
            # Log connection error
            log_operation(
                username=self.config.username,
                operation="authenticate",
                target=f"{self.config.host}:{self.config.port}",
                status="error",
                details={"error": str(e)}
            )
            
            return False
    
    @retry(tries=3, delay=2)
    def get_manager_state(self) -> Dict[str, Any]:
        """Check Oracle VM Manager state"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        
        if self.session_cookie:
            headers["Cookie"] = f"JSESSIONID={self.session_cookie}"
        
        response = self.client.get(
            f"{self.config.base_url}/Manager",
            headers=headers
        )
        
        if response.status_code == 200:
            manager_data = response.json()
            return {
                "status": "success",
                "data": manager_data if isinstance(manager_data, list) else manager_data
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to get manager state: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def list_servers(self) -> Dict[str, Any]:
        """Get all servers in the Oracle VM environment"""
        headers = self._get_headers()
        
        response = self.client.get(
            f"{self.config.base_url}/Server",
            headers=headers
        )
        
        if response.status_code == 200:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to list servers: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def get_server_details(self, server_id: str) -> Dict[str, Any]:
        """Get details for a specific server"""
        headers = self._get_headers()
        
        response = self.client.get(
            f"{self.config.base_url}/Server/{server_id}",
            headers=headers
        )
        
        if response.status_code == 200:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to get server details: {response.status_code}"
            }
    
    def _get_headers(self) -> Dict[str, str]:
        """Get standard headers with session authentication"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"OracleAgent/{self.hostname}",
            "X-Request-ID": f"{int(time.time())}"
        }
        
        if self.session_cookie:
            headers["Cookie"] = f"JSESSIONID={self.session_cookie}"
        
        return headers
    
    def _apply_rate_limiting(self):
        """Apply rate limiting to API requests"""
        self.request_count += 1
        current_time = time.time()
        
        # Calculate requests per minute
        if current_time - self.last_request_time < 60:
            # If we're making too many requests too quickly, add delay
            if self.request_count > self.config.rate_limit_per_minute:
                sleep_time = 60 - (current_time - self.last_request_time)
                if sleep_time > 0:
                    logger.info(f"Rate limiting applied, sleeping for {sleep_time:.2f} seconds")
                    time.sleep(sleep_time)
                    self.request_count = 1
                    self.last_request_time = time.time()
        else:
            # Reset counter if more than a minute has passed
            self.request_count = 1
            self.last_request_time = current_time
    
    def close(self):
        """Close the HTTP client"""
        self.client.close()
        logger.info("Oracle VM API client closed")


class SecureOracleGoldenGateClient:
    """Secure client for Oracle GoldenGate REST API"""
    
    def __init__(self, config: OracleGoldenGateConfig):
        self.config = config
        self.access_token = None
        self.request_count = 0
        self.last_request_time = 0
        self.hostname = socket.gethostname()
        
        # Load credentials from secure store
        config.load_credentials()
        
        # Configure client with security settings
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=config.request_timeout
        )
    
    def authenticate(self) -> bool:
        """Authenticate to Oracle GoldenGate"""
        try:
            # Apply rate limiting
            self._apply_rate_limiting()
            
            # Prepare request with security headers
            headers = {
                "Content-Type": "application/json",
                "User-Agent": f"OracleAgent/{self.hostname}",
                "X-Request-ID": f"{int(time.time())}"
            }
            
            # Log operation attempt
            log_operation(
                username=self.config.username,
                operation="authenticate_goldengate",
                target=f"{self.config.host}:{self.config.port}",
                status="attempt",
                details={"protocol": self.config.protocol, "deployment": self.config.deployment_name}
            )
            
            auth = httpx.BasicAuth(self.config.username, self.config.password)
            response = self.client.post(
                f"{self.config.base_url}/authenticate",
                headers=headers,
                auth=auth
            )
            
            if response.status_code == 200:
                data = response.json()
                self.access_token = data.get("token")
                logger.info("Successfully authenticated to Oracle GoldenGate")
                
                # Log successful authentication
                log_operation(
                    username=self.config.username,
                    operation="authenticate_goldengate",
                    target=f"{self.config.host}:{self.config.port}",
                    status="success",
                    details={
                        "deployment": self.config.deployment_name,
                        "response_time_ms": response.elapsed.total_seconds() * 1000
                    }
                )
                
                return True
            else:
                logger.error(f"GoldenGate authentication failed: {response.status_code}")
                
                # Log failed authentication
                log_operation(
                    username=self.config.username,
                    operation="authenticate_goldengate",
                    target=f"{self.config.host}:{self.config.port}",
                    status="failed",
                    details={
                        "deployment": self.config.deployment_name,
                        "status_code": response.status_code,
                        "error": response.text
                    }
                )
                
                # Log security event for repeated failures
                if hasattr(self, "auth_failures"):
                    self.auth_failures += 1
                else:
                    self.auth_failures = 1
                    
                if self.auth_failures >= 3:
                    log_security_event(
                        component="OracleGoldenGateClient",
                        event_type="repeated_auth_failure",
                        severity="warning",
                        details={
                            "username": self.config.username,
                            "host": self.config.host,
                            "deployment": self.config.deployment_name,
                            "failure_count": self.auth_failures
                        }
                    )
                
                return False
                
        except httpx.RequestError as e:
            logger.error(f"GoldenGate authentication request failed: {str(e)}")
            
            # Log connection error
            log_operation(
                username=self.config.username,
                operation="authenticate_goldengate",
                target=f"{self.config.host}:{self.config.port}",
                status="error",
                details={
                    "deployment": self.config.deployment_name,
                    "error": str(e)
                }
            )
            
            return False
    
    @retry(tries=3, delay=2)
    def get_deployment_status(self) -> Dict[str, Any]:
        """Get GoldenGate deployment status"""
        headers = self._get_headers()
        
        response = self.client.get(
            f"{self.config.base_url}/deployments/{self.config.deployment_name}",
            headers=headers
        )
        
        if response.status_code == 200:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to get deployment status: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def list_processes(self) -> Dict[str, Any]:
        """List all GoldenGate processes (Extract, Replicat, etc.)"""
        headers = self._get_headers()
        
        response = self.client.get(
            f"{self.config.base_url}/deployments/{self.config.deployment_name}/processes",
            headers=headers
        )
        
        if response.status_code == 200:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to list processes: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def get_process_status(self, process_name: str) -> Dict[str, Any]:
        """Get status of a specific GoldenGate process"""
        headers = self._get_headers()
        
        response = self.client.get(
            f"{self.config.base_url}/deployments/{self.config.deployment_name}/processes/{process_name}",
            headers=headers
        )
        
        if response.status_code == 200:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to get process status: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def start_process(self, process_name: str) -> Dict[str, Any]:
        """Start a GoldenGate process"""
        headers = self._get_headers()
        
        response = self.client.post(
            f"{self.config.base_url}/deployments/{self.config.deployment_name}/processes/{process_name}/start",
            headers=headers
        )
        
        if response.status_code in [200, 202]:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to start process: {response.status_code}"
            }
    
    @retry(tries=3, delay=2)
    def stop_process(self, process_name: str) -> Dict[str, Any]:
        """Stop a GoldenGate process"""
        headers = self._get_headers()
        
        response = self.client.post(
            f"{self.config.base_url}/deployments/{self.config.deployment_name}/processes/{process_name}/stop",
            headers=headers
        )
        
        if response.status_code in [200, 202]:
            return {
                "status": "success",
                "data": response.json()
            }
        else:
            return {
                "status": "error",
                "error": f"Failed to stop process: {response.status_code}"
            }
    
    def _get_headers(self) -> Dict[str, str]:
        """Get standard headers with authentication"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": f"OracleAgent/{self.hostname}",
            "X-Request-ID": f"{int(time.time())}"
        }
        
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        
        return headers
    
    def _apply_rate_limiting(self):
        """Apply rate limiting to API requests"""
        self.request_count += 1
        current_time = time.time()
        
        # Calculate requests per minute
        if current_time - self.last_request_time < 60:
            # If we're making too many requests too quickly, add delay
            if self.request_count > self.config.rate_limit_per_minute:
                sleep_time = 60 - (current_time - self.last_request_time)
                if sleep_time > 0:
                    logger.info(f"Rate limiting applied, sleeping for {sleep_time:.2f} seconds")
                    time.sleep(sleep_time)
                    self.request_count = 1
                    self.last_request_time = time.time()
        else:
            # Reset counter if more than a minute has passed
            self.request_count = 1
            self.last_request_time = current_time
    
    def close(self):
        """Close the HTTP client"""
        self.client.close()
        logger.info("Oracle GoldenGate API client closed")
