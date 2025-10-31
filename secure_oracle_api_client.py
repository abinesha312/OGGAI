# secure_oracle_api_client.py
import httpx
import hashlib
import hmac
import time
import uuid
from typing import Dict, Any, Optional, List
from retry import retry
import logging
from datetime import datetime
import os
import json
from urllib.parse import urlparse

from secure_config import SecureOracleVMConfig, SecureOracleGoldenGateConfig, TokenManager

logger = logging.getLogger(__name__)


class RateLimiter:
    """Implements rate limiting for API requests"""
    
    def __init__(self, max_requests: int = 100, time_window: int = 60):
        """
        Initialize rate limiter
        
        Args:
            max_requests: Maximum requests allowed in time window
            time_window: Time window in seconds
        """
        self.max_requests = max_requests
        self.time_window = time_window
        self.request_timestamps = []
    
    def can_request(self) -> bool:
        """Check if request is allowed under rate limit"""
        current_time = time.time()
        
        # Remove timestamps outside the current window
        self.request_timestamps = [ts for ts in self.request_timestamps 
                                  if current_time - ts <= self.time_window]
        
        # Check if we're under the limit
        if len(self.request_timestamps) < self.max_requests:
            self.request_timestamps.append(current_time)
            return True
        
        return False


class RequestSigner:
    """Signs API requests for authentication and integrity verification"""
    
    def __init__(self, secret_key: str):
        """Initialize with secret key used for signing"""
        self.secret_key = secret_key
    
    def sign_request(self, method: str, path: str, timestamp: str, 
                    content_hash: Optional[str] = None) -> str:
        """
        Generate signature for request
        
        Args:
            method: HTTP method (GET, POST, etc.)
            path: Request path
            timestamp: Current timestamp
            content_hash: Optional hash of request body
        
        Returns:
            Request signature
        """
        # Create string to sign
        string_to_sign = f"{method}\n{path}\n{timestamp}"
        if content_hash:
            string_to_sign += f"\n{content_hash}"
        
        # Create signature
        signature = hmac.new(
            self.secret_key.encode(),
            string_to_sign.encode(),
            hashlib.sha256
        ).hexdigest()
        
        return signature


class SecureOracleVMClient:
    """Secure client for Oracle VM Manager REST API with enhanced security"""
    
    def __init__(self, config: SecureOracleVMConfig):
        """Initialize secure client with configuration"""
        self.config = config
        self.session_cookie = None
        self.session_created_at = None
        self.token_manager = TokenManager(expiry_minutes=config.token_expiry_minutes)
        self.rate_limiter = RateLimiter()
        
        # Get signing key from environment or generate one
        self.signing_key = os.environ.get("API_SIGNING_KEY", uuid.uuid4().hex)
        self.request_signer = RequestSigner(self.signing_key)
        
        # Configure HTTPS client with proper security settings
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=30.0
        )
    
    def authenticate(self) -> bool:
        """
        Authenticate to Oracle VM Manager using HTTP Basic Auth
        Returns session cookie for subsequent requests
        """
        if not self.rate_limiter.can_request():
            logger.warning("Rate limit exceeded, delaying authentication")
            time.sleep(5)  # Simple backoff
        
        try:
            # Generate request signature
            timestamp = str(int(time.time()))
            path = urlparse(f"{self.config.base_url}/Manager").path
            signature = self.request_signer.sign_request("POST", path, timestamp)
            
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "X-Request-ID": str(uuid.uuid4()),
                "X-Timestamp": timestamp,
                "X-Signature": signature,
                "Authorization": httpx.BasicAuth(
                    self.config.username, 
                    self.config.password
                )
            }
            
            response = self.client.post(
                f"{self.config.base_url}/Manager",
                headers=headers
            )
            
            if response.status_code == 200:
                self.session_cookie = response.cookies.get("JSESSIONID")
                self.session_created_at = datetime.now()
                
                # Store token in token manager
                if self.session_cookie:
                    self.token_manager.create_token(
                        self.config.username, 
                        self.session_cookie
                    )
                
                logger.info("Successfully authenticated to Oracle VM Manager")
                return True
            else:
                logger.error(f"Authentication failed: {response.status_code}")
                return False
                
        except httpx.RequestError as e:
            logger.error(f"Authentication request failed: {str(e)}")
            return False
    
    def _check_session_validity(self) -> bool:
        """Check if session is still valid and refresh if needed"""
        if not self.session_cookie or not self.session_created_at:
            return False
        
        # Check if token is still valid
        if not self.token_manager.validate_token(self.session_cookie):
            logger.info("Session token expired, re-authenticating")
            return self.authenticate()
        
        # Refresh token if it's still valid
        self.token_manager.refresh_token(self.session_cookie)
        return True
    
    @retry(tries=3, delay=2)
    def get_manager_state(self) -> Dict[str, Any]:
        """Check Oracle VM Manager state with security enhancements"""
        if not self._check_session_validity():
            if not self.authenticate():
                return {"status": "error", "error": "Authentication failed"}
        
        if not self.rate_limiter.can_request():
            logger.warning("Rate limit exceeded, delaying request")
            time.sleep(5)  # Simple backoff
        
        # Generate request signature
        timestamp = str(int(time.time()))
        path = urlparse(f"{self.config.base_url}/Manager").path
        signature = self.request_signer.sign_request("GET", path, timestamp)
        
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Request-ID": str(uuid.uuid4()),
            "X-Timestamp": timestamp,
            "X-Signature": signature
        }
        
        if self.session_cookie:
            headers["Cookie"] = f"JSESSIONID={self.session_cookie}"
        
        try:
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
            elif response.status_code == 401:
                # Session expired, try to re-authenticate
                if self.authenticate():
                    return self.get_manager_state()  # Retry after re-auth
                else:
                    return {"status": "error", "error": "Re-authentication failed"}
            else:
                return {
                    "status": "error",
                    "error": f"Failed to get manager state: {response.status_code}"
                }
        except httpx.RequestError as e:
            logger.error(f"Request failed: {str(e)}")
            return {"status": "error", "error": str(e)}
    
    @retry(tries=3, delay=2)
    def list_servers(self) -> Dict[str, Any]:
        """Get all servers in the Oracle VM environment"""
        if not self._check_session_validity():
            if not self.authenticate():
                return {"status": "error", "error": "Authentication failed"}
        
        if not self.rate_limiter.can_request():
            logger.warning("Rate limit exceeded, delaying request")
            time.sleep(5)  # Simple backoff
        
        # Generate request signature
        timestamp = str(int(time.time()))
        path = urlparse(f"{self.config.base_url}/Server").path
        signature = self.request_signer.sign_request("GET", path, timestamp)
        
        headers = self._get_headers()
        headers.update({
            "X-Request-ID": str(uuid.uuid4()),
            "X-Timestamp": timestamp,
            "X-Signature": signature
        })
        
        try:
            response = self.client.get(
                f"{self.config.base_url}/Server",
                headers=headers
            )
            
            if response.status_code == 200:
                return {
                    "status": "success",
                    "data": response.json()
                }
            elif response.status_code == 401:
                # Session expired, try to re-authenticate
                if self.authenticate():
                    return self.list_servers()  # Retry after re-auth
                else:
                    return {"status": "error", "error": "Re-authentication failed"}
            else:
                return {
                    "status": "error",
                    "error": f"Failed to list servers: {response.status_code}"
                }
        except httpx.RequestError as e:
            logger.error(f"Request failed: {str(e)}")
            return {"status": "error", "error": str(e)}
    
    def _get_headers(self) -> Dict[str, str]:
        """Get standard headers with session authentication"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        
        if self.session_cookie:
            headers["Cookie"] = f"JSESSIONID={self.session_cookie}"
        
        return headers
    
    def close(self):
        """Close the HTTP client and revoke token"""
        if self.session_cookie:
            self.token_manager.revoke_token(self.session_cookie)
        self.client.close()


class SecureOracleGoldenGateClient:
    """Secure client for Oracle GoldenGate REST API with enhanced security"""
    
    def __init__(self, config: SecureOracleGoldenGateConfig):
        """Initialize secure client with configuration"""
        self.config = config
        self.access_token = None
        self.token_expiry = None
        self.token_manager = TokenManager(expiry_minutes=config.token_expiry_minutes)
        self.rate_limiter = RateLimiter()
        
        # Get signing key from environment or generate one
        self.signing_key = os.environ.get("API_SIGNING_KEY", uuid.uuid4().hex)
        self.request_signer = RequestSigner(self.signing_key)
        
        # Configure HTTPS client with proper security settings
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=30.0
        )
    
    def authenticate(self) -> bool:
        """Authenticate to Oracle GoldenGate with enhanced security"""
        if not self.rate_limiter.can_request():
            logger.warning("Rate limit exceeded, delaying authentication")
            time.sleep(5)  # Simple backoff
        
        try:
            # Generate request signature
            timestamp = str(int(time.time()))
            path = urlparse(f"{self.config.base_url}/authenticate").path
            signature = self.request_signer.sign_request("POST", path, timestamp)
            
            headers = {
                "Content-Type": "application/json",
                "X-Request-ID": str(uuid.uuid4()),
                "X-Timestamp": timestamp,
                "X-Signature": signature
            }
            
            auth = httpx.BasicAuth(self.config.username, self.config.password)
            response = self.client.post(
                f"{self.config.base_url}/authenticate",
                headers=headers,
                auth=auth
            )
            
            if response.status_code == 200:
                data = response.json()
                self.access_token = data.get("token")
                
                # Store token in token manager
                if self.access_token:
                    self.token_manager.create_token(
                        self.config.username, 
                        self.access_token
                    )
                
                logger.info("Successfully authenticated to Oracle GoldenGate")
                return True
            else:
                logger.error(f"GoldenGate authentication failed: {response.status_code}")
                return False
                
        except httpx.RequestError as e:
            logger.error(f"GoldenGate authentication request failed: {str(e)}")
            return False
    
    def _check_token_validity(self) -> bool:
        """Check if token is still valid and refresh if needed"""
        if not self.access_token:
            return False
        
        # Check if token is still valid
        if not self.token_manager.validate_token(self.access_token):
            logger.info("Access token expired, re-authenticating")
            return self.authenticate()
        
        # Refresh token if it's still valid
        self.token_manager.refresh_token(self.access_token)
        return True
    
    @retry(tries=3, delay=2)
    def get_deployment_status(self) -> Dict[str, Any]:
        """Get GoldenGate deployment status with enhanced security"""
        if not self._check_token_validity():
            if not self.authenticate():
                return {"status": "error", "error": "Authentication failed"}
        
        if not self.rate_limiter.can_request():
            logger.warning("Rate limit exceeded, delaying request")
            time.sleep(5)  # Simple backoff
        
        # Generate request signature
        timestamp = str(int(time.time()))
        path = urlparse(f"{self.config.base_url}/deployments/{self.config.deployment_name}").path
        signature = self.request_signer.sign_request("GET", path, timestamp)
        
        headers = self._get_headers()
        headers.update({
            "X-Request-ID": str(uuid.uuid4()),
            "X-Timestamp": timestamp,
            "X-Signature": signature
        })
        
        try:
            response = self.client.get(
                f"{self.config.base_url}/deployments/{self.config.deployment_name}",
                headers=headers
            )
            
            if response.status_code == 200:
                return {
                    "status": "success",
                    "data": response.json()
                }
            elif response.status_code == 401:
                # Token expired, try to re-authenticate
                if self.authenticate():
                    return self.get_deployment_status()  # Retry after re-auth
                else:
                    return {"status": "error", "error": "Re-authentication failed"}
            else:
                return {
                    "status": "error",
                    "error": f"Failed to get deployment status: {response.status_code}"
                }
        except httpx.RequestError as e:
            logger.error(f"Request failed: {str(e)}")
            return {"status": "error", "error": str(e)}
    
    def _get_headers(self) -> Dict[str, str]:
        """Get standard headers with authentication"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        
        return headers
    
    def close(self):
        """Close the HTTP client and revoke token"""
        if self.access_token:
            self.token_manager.revoke_token(self.access_token)
        self.client.close()
