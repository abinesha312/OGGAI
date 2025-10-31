# security/rest_api_security.py
import time
import hmac
import hashlib
import uuid
import logging
import os
from typing import Dict, Any, Optional, Callable, List
from datetime import datetime, timedelta
from urllib.parse import urlparse
import json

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
        self.request_timestamps = {}  # Dict of IP -> list of timestamps
    
    def can_request(self, client_id: str) -> bool:
        """
        Check if request is allowed under rate limit
        
        Args:
            client_id: Client identifier (IP address or API key)
            
        Returns:
            True if request is allowed
        """
        current_time = time.time()
        
        # Initialize if first request from this client
        if client_id not in self.request_timestamps:
            self.request_timestamps[client_id] = []
        
        # Remove timestamps outside the current window
        self.request_timestamps[client_id] = [
            ts for ts in self.request_timestamps[client_id] 
            if current_time - ts <= self.time_window
        ]
        
        # Check if we're under the limit
        if len(self.request_timestamps[client_id]) < self.max_requests:
            self.request_timestamps[client_id].append(current_time)
            return True
        
        return False
    
    def get_remaining_requests(self, client_id: str) -> int:
        """
        Get remaining requests for client
        
        Args:
            client_id: Client identifier
            
        Returns:
            Number of remaining requests in window
        """
        if client_id not in self.request_timestamps:
            return self.max_requests
        
        current_time = time.time()
        valid_requests = [
            ts for ts in self.request_timestamps[client_id]
            if current_time - ts <= self.time_window
        ]
        
        return max(0, self.max_requests - len(valid_requests))


class RequestSigner:
    """Signs API requests for authentication and integrity verification"""
    
    def __init__(self, secret_key: str):
        """
        Initialize with secret key used for signing
        
        Args:
            secret_key: Secret key for signing
        """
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
    
    def verify_signature(self, signature: str, method: str, path: str, 
                        timestamp: str, content_hash: Optional[str] = None) -> bool:
        """
        Verify request signature
        
        Args:
            signature: Signature to verify
            method: HTTP method
            path: Request path
            timestamp: Request timestamp
            content_hash: Optional hash of request body
            
        Returns:
            True if signature is valid
        """
        expected_signature = self.sign_request(method, path, timestamp, content_hash)
        return hmac.compare_digest(signature, expected_signature)


class OAuth2Manager:
    """Manages OAuth 2.0 authentication for API access"""
    
    def __init__(self, client_id: str, client_secret: str, token_expiry_minutes: int = 60):
        """
        Initialize OAuth2 manager
        
        Args:
            client_id: OAuth client ID
            client_secret: OAuth client secret
            token_expiry_minutes: Token expiry in minutes
        """
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_expiry_minutes = token_expiry_minutes
        self.tokens = {}  # Dict of user_id -> token data
    
    def generate_token(self, user_id: str, scopes: List[str]) -> Dict[str, Any]:
        """
        Generate OAuth token for user
        
        Args:
            user_id: User identifier
            scopes: List of permission scopes
            
        Returns:
            Token data
        """
        token_value = str(uuid.uuid4())
        expiry = datetime.now() + timedelta(minutes=self.token_expiry_minutes)
        
        token_data = {
            "access_token": token_value,
            "token_type": "Bearer",
            "expires_at": expiry.isoformat(),
            "user_id": user_id,
            "scopes": scopes,
            "client_id": self.client_id
        }
        
        # Store token
        self.tokens[token_value] = token_data
        
        return token_data
    
    def validate_token(self, token: str, required_scopes: Optional[List[str]] = None) -> bool:
        """
        Validate OAuth token
        
        Args:
            token: Token to validate
            required_scopes: Optional list of required scopes
            
        Returns:
            True if token is valid and has required scopes
        """
        if token not in self.tokens:
            return False
        
        token_data = self.tokens[token]
        
        # Check expiration
        expires_at = datetime.fromisoformat(token_data["expires_at"])
        if datetime.now() > expires_at:
            # Token expired, remove it
            self.tokens.pop(token, None)
            return False
        
        # Check scopes if required
        if required_scopes:
            token_scopes = set(token_data["scopes"])
            if not all(scope in token_scopes for scope in required_scopes):
                return False
        
        return True
    
    def refresh_token(self, token: str) -> Optional[Dict[str, Any]]:
        """
        Refresh token expiration
        
        Args:
            token: Token to refresh
            
        Returns:
            Updated token data or None if invalid
        """
        if not self.validate_token(token):
            return None
        
        token_data = self.tokens[token]
        new_expiry = datetime.now() + timedelta(minutes=self.token_expiry_minutes)
        token_data["expires_at"] = new_expiry.isoformat()
        
        return token_data
    
    def revoke_token(self, token: str) -> bool:
        """
        Revoke token
        
        Args:
            token: Token to revoke
            
        Returns:
            True if token was revoked
        """
        if token in self.tokens:
            self.tokens.pop(token)
            return True
        return False


class APISecurityMiddleware:
    """Middleware for implementing API security measures"""
    
    def __init__(self, 
                signing_key: Optional[str] = None,
                rate_limiter: Optional[RateLimiter] = None,
                oauth_manager: Optional[OAuth2Manager] = None):
        """
        Initialize API security middleware
        
        Args:
            signing_key: Key for request signing
            rate_limiter: Rate limiter instance
            oauth_manager: OAuth manager instance
        """
        self.signing_key = signing_key or os.environ.get("API_SIGNING_KEY", uuid.uuid4().hex)
        self.request_signer = RequestSigner(self.signing_key)
        self.rate_limiter = rate_limiter or RateLimiter()
        self.oauth_manager = oauth_manager
    
    def secure_request(self, headers: Dict[str, str], method: str, url: str, 
                      body: Optional[Any] = None) -> Dict[str, str]:
        """
        Add security headers to outgoing request
        
        Args:
            headers: Original headers
            method: HTTP method
            url: Request URL
            body: Optional request body
            
        Returns:
            Updated headers with security measures
        """
        # Generate request ID
        request_id = str(uuid.uuid4())
        
        # Generate timestamp
        timestamp = str(int(time.time()))
        
        # Parse URL for path
        path = urlparse(url).path
        
        # Calculate content hash if body present
        content_hash = None
        if body:
            if isinstance(body, dict):
                body_str = json.dumps(body, sort_keys=True)
            else:
                body_str = str(body)
            content_hash = hashlib.sha256(body_str.encode()).hexdigest()
        
        # Generate signature
        signature = self.request_signer.sign_request(method, path, timestamp, content_hash)
        
        # Add security headers
        secure_headers = headers.copy()
        secure_headers.update({
            "X-Request-ID": request_id,
            "X-Timestamp": timestamp,
            "X-Signature": signature
        })
        
        if content_hash:
            secure_headers["X-Content-Hash"] = content_hash
        
        return secure_headers
    
    def verify_request(self, headers: Dict[str, str], method: str, path: str, 
                      body: Optional[Any] = None) -> Dict[str, Any]:
        """
        Verify incoming request security
        
        Args:
            headers: Request headers
            method: HTTP method
            path: Request path
            body: Optional request body
            
        Returns:
            Verification result with status and error if any
        """
        # Extract security headers
        request_id = headers.get("X-Request-ID")
        timestamp = headers.get("X-Timestamp")
        signature = headers.get("X-Signature")
        content_hash = headers.get("X-Content-Hash")
        
        # Check required headers
        if not all([request_id, timestamp, signature]):
            return {
                "valid": False, 
                "error": "Missing security headers"
            }
        
        # Check timestamp freshness (prevent replay attacks)
        try:
            request_time = int(timestamp)
            current_time = int(time.time())
            if abs(current_time - request_time) > 300:  # 5 minute window
                return {
                    "valid": False, 
                    "error": "Request timestamp too old or in future"
                }
        except ValueError:
            return {
                "valid": False, 
                "error": "Invalid timestamp format"
            }
        
        # Verify content hash if provided
        if content_hash and body:
            if isinstance(body, dict):
                body_str = json.dumps(body, sort_keys=True)
            else:
                body_str = str(body)
            calculated_hash = hashlib.sha256(body_str.encode()).hexdigest()
            
            if calculated_hash != content_hash:
                return {
                    "valid": False, 
                    "error": "Content hash mismatch"
                }
        
        # Verify signature
        if not self.request_signer.verify_signature(signature, method, path, timestamp, content_hash):
            return {
                "valid": False, 
                "error": "Invalid signature"
            }
        
        # Check rate limit
        client_id = headers.get("X-API-Key") or headers.get("X-Client-ID") or request_id
        if not self.rate_limiter.can_request(client_id):
            return {
                "valid": False, 
                "error": "Rate limit exceeded"
            }
        
        # Check OAuth token if required
        authorization = headers.get("Authorization")
        if self.oauth_manager and authorization and authorization.startswith("Bearer "):
            token = authorization[7:]  # Remove "Bearer " prefix
            if not self.oauth_manager.validate_token(token):
                return {
                    "valid": False, 
                    "error": "Invalid or expired OAuth token"
                }
        
        return {
            "valid": True,
            "request_id": request_id,
            "client_id": client_id
        }
