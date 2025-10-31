"""
API Security module for Oracle Agent
Implements request signing, verification, and rate limiting
"""
import hmac
import hashlib
import time
import logging
import ipaddress
from typing import Dict, Any, Optional, Callable
from datetime import datetime
from functools import wraps

logger = logging.getLogger(__name__)

class RateLimiter:
    """Implements API rate limiting"""
    
    def __init__(self, limit_per_minute: int = 100):
        """
        Initialize rate limiter
        
        Args:
            limit_per_minute: Maximum number of requests allowed per minute
        """
        self.limit_per_minute = limit_per_minute
        self.request_timestamps = []
        
    def check_rate_limit(self, client_id: str = "default") -> bool:
        """
        Check if request is within rate limit
        
        Args:
            client_id: Identifier for the client making the request
            
        Returns:
            True if request is allowed, False if rate limit exceeded
        """
        current_time = time.time()
        minute_ago = current_time - 60
        
        # Remove timestamps older than 1 minute
        self.request_timestamps = [ts for ts in self.request_timestamps if ts > minute_ago]
        
        # Check if we're over the limit
        if len(self.request_timestamps) >= self.limit_per_minute:
            logger.warning(f"Rate limit exceeded for client {client_id}")
            return False
            
        # Add current timestamp
        self.request_timestamps.append(current_time)
        return True


class RequestSigner:
    """Implements request signing and verification"""
    
    def __init__(self, secret_key: str):
        """
        Initialize request signer
        
        Args:
            secret_key: Secret key used for signing requests
        """
        self.secret_key = secret_key
        
    def sign_request(self, payload: Dict[str, Any], timestamp: Optional[str] = None) -> Dict[str, str]:
        """
        Sign a request payload
        
        Args:
            payload: Request payload to sign
            timestamp: Optional timestamp (uses current time if not provided)
            
        Returns:
            Dictionary containing signature and timestamp
        """
        if timestamp is None:
            timestamp = datetime.utcnow().isoformat()
            
        # Create string to sign
        payload_str = str(sorted(payload.items()))
        string_to_sign = f"{payload_str}|{timestamp}"
        
        # Create signature
        signature = hmac.new(
            key=self.secret_key.encode(),
            msg=string_to_sign.encode(),
            digestmod=hashlib.sha256
        ).hexdigest()
        
        return {
            "signature": signature,
            "timestamp": timestamp
        }
    
    def verify_request(self, payload: Dict[str, Any], signature: str, timestamp: str, 
                      max_age_seconds: int = 300) -> bool:
        """
        Verify a signed request
        
        Args:
            payload: Request payload
            signature: Request signature
            timestamp: Timestamp when request was signed
            max_age_seconds: Maximum age of request in seconds
            
        Returns:
            True if signature is valid and request is not expired
        """
        # Check request age
        try:
            request_time = datetime.fromisoformat(timestamp)
            current_time = datetime.utcnow()
            age_seconds = (current_time - request_time).total_seconds()
            
            if age_seconds > max_age_seconds:
                logger.warning(f"Request expired: {age_seconds} seconds old")
                return False
                
        except (ValueError, TypeError) as e:
            logger.error(f"Invalid timestamp format: {str(e)}")
            return False
            
        # Verify signature
        expected_signature = self.sign_request(payload, timestamp)["signature"]
        
        if not hmac.compare_digest(signature, expected_signature):
            logger.warning("Invalid request signature")
            return False
            
        return True


class NetworkSecurity:
    """Implements network security checks"""
    
    def __init__(self, allowed_ip_ranges: list[str]):
        """
        Initialize network security
        
        Args:
            allowed_ip_ranges: List of allowed IP ranges in CIDR notation
        """
        self.allowed_networks = [ipaddress.ip_network(cidr) for cidr in allowed_ip_ranges]
        
    def is_ip_allowed(self, ip_address: str) -> bool:
        """
        Check if IP address is allowed
        
        Args:
            ip_address: IP address to check
            
        Returns:
            True if IP is in allowed ranges, False otherwise
        """
        try:
            ip = ipaddress.ip_address(ip_address)
            
            for network in self.allowed_networks:
                if ip in network:
                    return True
                    
            logger.warning(f"Access attempt from unauthorized IP: {ip_address}")
            return False
            
        except ValueError:
            logger.error(f"Invalid IP address format: {ip_address}")
            return False


# Decorator for API endpoints
def secure_endpoint(
    require_api_key: bool = True,
    require_signature: bool = True,
    rate_limit: bool = True,
    ip_check: bool = True
):
    """
    Decorator for securing API endpoints
    
    Args:
        require_api_key: Whether to require API key authentication
        require_signature: Whether to require request signing
        rate_limit: Whether to apply rate limiting
        ip_check: Whether to check client IP against allowed ranges
    """
    def decorator(func: Callable):
        @wraps(func)
        def wrapper(self, *args, **kwargs):
            # Get security components from the API instance
            security_config = getattr(self, "security_config", None)
            rate_limiter = getattr(self, "rate_limiter", None)
            request_signer = getattr(self, "request_signer", None)
            network_security = getattr(self, "network_security", None)
            
            if security_config is None:
                logger.error("Security configuration not available")
                return {"status": "error", "error": "Security configuration not available"}
            
            # Extract request details
            request = kwargs.get("request", None)
            if request is None:
                logger.error("Request object not available")
                return {"status": "error", "error": "Request object not available"}
                
            # Check API key if required
            if require_api_key and security_config.api_key_required:
                api_key = request.headers.get(security_config.api_key_header)
                if api_key != security_config.api_key:
                    logger.warning("Invalid API key")
                    return {"status": "error", "error": "Invalid API key"}
            
            # Check IP address if required
            if ip_check and network_security:
                client_ip = request.client.host
                if not network_security.is_ip_allowed(client_ip):
                    logger.warning(f"Request from unauthorized IP: {client_ip}")
                    return {"status": "error", "error": "Unauthorized IP address"}
            
            # Check rate limit if required
            if rate_limit and rate_limiter:
                client_id = request.headers.get("X-Client-ID", "default")
                if not rate_limiter.check_rate_limit(client_id):
                    logger.warning(f"Rate limit exceeded for client {client_id}")
                    return {"status": "error", "error": "Rate limit exceeded"}
            
            # Verify request signature if required
            if require_signature and request_signer and security_config.request_signing_enabled:
                payload = kwargs.get("payload", {})
                signature = request.headers.get("X-Signature")
                timestamp = request.headers.get("X-Timestamp")
                
                if not signature or not timestamp:
                    logger.warning("Missing signature or timestamp")
                    return {"status": "error", "error": "Missing signature or timestamp"}
                
                if not request_signer.verify_request(payload, signature, timestamp):
                    logger.warning("Invalid request signature")
                    return {"status": "error", "error": "Invalid request signature"}
            
            # If all checks pass, call the original function
            return func(self, *args, **kwargs)
        
        return wrapper
    
    return decorator
