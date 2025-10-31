# security/network_security_enhanced.py
import logging
import ipaddress
import socket
import ssl
import os
import subprocess
import json
import time
import asyncio
import httpx
from typing import List, Dict, Any, Optional, Tuple, Set
from datetime import datetime, timedelta
import re

logger = logging.getLogger(__name__)


class FirewallRule:
    """Represents a firewall rule for API access control"""
    
    def __init__(self, 
                name: str,
                ip_range: str,
                ports: List[int],
                allow: bool = True,
                protocol: str = "tcp"):
        """
        Initialize a firewall rule
        
        Args:
            name: Rule name
            ip_range: IP range in CIDR notation
            ports: List of ports
            allow: True to allow, False to deny
            protocol: Network protocol (tcp, udp)
        """
        self.name = name
        self.ip_range = ipaddress.ip_network(ip_range)
        self.ports = ports
        self.allow = allow
        self.protocol = protocol
        self.created_at = datetime.now()
    
    def matches(self, ip_address: str, port: int, protocol: str = "tcp") -> bool:
        """
        Check if this rule matches the given IP and port
        
        Args:
            ip_address: IP address to check
            port: Port to check
            protocol: Network protocol
            
        Returns:
            True if rule matches
        """
        try:
            ip = ipaddress.ip_address(ip_address)
            return (ip in self.ip_range and 
                   port in self.ports and 
                   protocol.lower() == self.protocol.lower())
        except ValueError:
            return False
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert rule to dictionary"""
        return {
            "name": self.name,
            "ip_range": str(self.ip_range),
            "ports": self.ports,
            "allow": self.allow,
            "protocol": self.protocol,
            "created_at": self.created_at.isoformat()
        }


class NetworkSecurityManager:
    """Enhanced network security manager for agent-to-API communication"""
    
    def __init__(self, config_file: Optional[str] = None):
        """
        Initialize network security manager
        
        Args:
            config_file: Optional path to configuration file
        """
        self.firewall_rules: List[FirewallRule] = []
        self.blocked_ips: Dict[str, datetime] = {}
        self.failed_attempts: Dict[str, int] = {}
        self.suspicious_activity: Dict[str, List[Dict[str, Any]]] = {}
        self.max_failed_attempts = 5
        self.block_duration = timedelta(minutes=30)
        self.config_file = config_file or os.environ.get("NETWORK_SECURITY_CONFIG", "network_security.json")
        
        # Load configuration if exists
        self._load_config()
    
    def _load_config(self):
        """Load configuration from file"""
        if os.path.exists(self.config_file):
            try:
                with open(self.config_file, 'r') as f:
                    config = json.load(f)
                
                # Load firewall rules
                if "firewall_rules" in config:
                    for rule_data in config["firewall_rules"]:
                        try:
                            self.firewall_rules.append(FirewallRule(
                                name=rule_data["name"],
                                ip_range=rule_data["ip_range"],
                                ports=rule_data["ports"],
                                allow=rule_data.get("allow", True),
                                protocol=rule_data.get("protocol", "tcp")
                            ))
                        except Exception as e:
                            logger.error(f"Failed to load firewall rule: {str(e)}")
                
                # Load other settings
                if "max_failed_attempts" in config:
                    self.max_failed_attempts = config["max_failed_attempts"]
                
                if "block_duration_minutes" in config:
                    self.block_duration = timedelta(minutes=config["block_duration_minutes"])
                
                logger.info(f"Loaded {len(self.firewall_rules)} firewall rules from config")
            except Exception as e:
                logger.error(f"Failed to load network security config: {str(e)}")
    
    def save_config(self):
        """Save configuration to file"""
        try:
            config = {
                "firewall_rules": [rule.to_dict() for rule in self.firewall_rules],
                "max_failed_attempts": self.max_failed_attempts,
                "block_duration_minutes": int(self.block_duration.total_seconds() / 60)
            }
            
            with open(self.config_file, 'w') as f:
                json.dump(config, f, indent=2)
            
            logger.info(f"Saved network security config with {len(self.firewall_rules)} rules")
            return True
        except Exception as e:
            logger.error(f"Failed to save network security config: {str(e)}")
            return False
    
    def add_firewall_rule(self, rule: FirewallRule):
        """Add a firewall rule"""
        self.firewall_rules.append(rule)
        self.save_config()
    
    def remove_firewall_rule(self, rule_name: str) -> bool:
        """
        Remove firewall rule by name
        
        Args:
            rule_name: Name of rule to remove
            
        Returns:
            True if rule was removed
        """
        initial_count = len(self.firewall_rules)
        self.firewall_rules = [r for r in self.firewall_rules if r.name != rule_name]
        
        if len(self.firewall_rules) < initial_count:
            self.save_config()
            return True
        return False
    
    def is_allowed(self, ip_address: str, port: int, protocol: str = "tcp") -> bool:
        """
        Check if access is allowed for the given IP and port
        
        Args:
            ip_address: IP address to check
            port: Port to check
            protocol: Network protocol
            
        Returns:
            True if access is allowed
        """
        # Check if IP is currently blocked
        if ip_address in self.blocked_ips:
            block_time = self.blocked_ips[ip_address]
            if datetime.now() < block_time:
                logger.warning(f"Blocked access attempt from {ip_address}")
                return False
            else:
                # Block duration expired
                del self.blocked_ips[ip_address]
                if ip_address in self.failed_attempts:
                    del self.failed_attempts[ip_address]
        
        # Apply firewall rules
        for rule in self.firewall_rules:
            if rule.matches(ip_address, port, protocol):
                return rule.allow
        
        # Default deny if no rules match
        return False
    
    def record_failed_attempt(self, ip_address: str, reason: str = "Unknown"):
        """
        Record a failed access attempt and block IP if threshold exceeded
        
        Args:
            ip_address: IP address to record
            reason: Reason for failure
        """
        # Record timestamp and reason
        timestamp = datetime.now()
        
        if ip_address not in self.suspicious_activity:
            self.suspicious_activity[ip_address] = []
        
        self.suspicious_activity[ip_address].append({
            "timestamp": timestamp.isoformat(),
            "reason": reason
        })
        
        # Increment failed attempts counter
        if ip_address not in self.failed_attempts:
            self.failed_attempts[ip_address] = 1
        else:
            self.failed_attempts[ip_address] += 1
        
        # Block IP if threshold exceeded
        if self.failed_attempts[ip_address] >= self.max_failed_attempts:
            block_until = datetime.now() + self.block_duration
            self.blocked_ips[ip_address] = block_until
            logger.warning(f"Blocked {ip_address} until {block_until} due to failed attempts")
            
            # Log to security events
            self._log_security_event("ip_blocked", {
                "ip_address": ip_address,
                "reason": f"Exceeded {self.max_failed_attempts} failed attempts",
                "block_until": block_until.isoformat()
            })
    
    def _log_security_event(self, event_type: str, data: Dict[str, Any]):
        """Log security event to file"""
        try:
            log_file = os.environ.get("SECURITY_LOG_FILE", "security_events.jsonl")
            
            event = {
                "timestamp": datetime.now().isoformat(),
                "event_type": event_type,
                "data": data
            }
            
            with open(log_file, 'a') as f:
                f.write(json.dumps(event) + "\n")
        except Exception as e:
            logger.error(f"Failed to log security event: {str(e)}")
    
    def get_blocked_ips(self) -> Dict[str, str]:
        """
        Get currently blocked IPs with expiry times
        
        Returns:
            Dict of IP -> expiry time string
        """
        return {ip: dt.isoformat() for ip, dt in self.blocked_ips.items()}
    
    def unblock_ip(self, ip_address: str) -> bool:
        """
        Manually unblock an IP address
        
        Args:
            ip_address: IP address to unblock
            
        Returns:
            True if IP was unblocked
        """
        if ip_address in self.blocked_ips:
            del self.blocked_ips[ip_address]
            if ip_address in self.failed_attempts:
                del self.failed_attempts[ip_address]
            
            # Log to security events
            self._log_security_event("ip_unblocked", {
                "ip_address": ip_address,
                "reason": "Manual unblock"
            })
            
            return True
        return False


class VPNManager:
    """Enhanced VPN connection manager for secure agent-to-API communication"""
    
    def __init__(self, vpn_config_path: str, vpn_type: str = "openvpn"):
        """
        Initialize VPN manager
        
        Args:
            vpn_config_path: Path to VPN configuration file
            vpn_type: Type of VPN (openvpn, wireguard)
        """
        self.vpn_config_path = vpn_config_path
        self.vpn_type = vpn_type.lower()
        self.vpn_connected = False
        self.last_connection_check = None
        self.connection_attempts = 0
        self.max_attempts = 3
        self.vpn_process = None
        self.vpn_log_file = os.environ.get("VPN_LOG_FILE", "vpn_connection.log")
    
    async def ensure_vpn_connection(self) -> bool:
        """
        Ensure VPN connection is established
        
        Returns:
            True if connected
        """
        # Skip check if we checked recently
        if (self.last_connection_check and 
            datetime.now() - self.last_connection_check < timedelta(minutes=5)):
            return self.vpn_connected
        
        # Check VPN connection
        self.vpn_connected = await self._check_vpn_connection()
        self.last_connection_check = datetime.now()
        
        if not self.vpn_connected:
            logger.warning("VPN connection not established")
            
            # Don't exceed max attempts
            if self.connection_attempts < self.max_attempts:
                self.connection_attempts += 1
                await self._establish_vpn_connection()
                self.vpn_connected = await self._check_vpn_connection()
            else:
                logger.error(f"Failed to establish VPN connection after {self.max_attempts} attempts")
        else:
            # Reset attempts counter on successful connection
            self.connection_attempts = 0
        
        return self.vpn_connected
    
    async def _check_vpn_connection(self) -> bool:
        """
        Check if VPN connection is established
        
        Returns:
            True if connected
        """
        try:
            # Method depends on VPN type and OS
            if os.name == "posix":  # Linux/Mac
                if self.vpn_type == "openvpn":
                    # Check for tun/tap interface
                    result = subprocess.run(
                        ["ip", "addr", "show"], 
                        capture_output=True, 
                        text=True
                    )
                    return "tun0" in result.stdout or "tap0" in result.stdout
                
                elif self.vpn_type == "wireguard":
                    # Check for wireguard interface
                    result = subprocess.run(
                        ["ip", "addr", "show"], 
                        capture_output=True, 
                        text=True
                    )
                    return "wg0" in result.stdout
            
            elif os.name == "nt":  # Windows
                # Check for VPN connection in network adapters
                result = subprocess.run(
                    ["ipconfig"], 
                    capture_output=True, 
                    text=True
                )
                return "VPN" in result.stdout or "TAP-Windows" in result.stdout
            
            # Default check - try to ping VPN endpoint
            vpn_endpoint = os.environ.get("VPN_ENDPOINT", "10.0.0.1")
            ping_cmd = ["ping", "-c", "1", vpn_endpoint] if os.name == "posix" else ["ping", "-n", "1", vpn_endpoint]
            result = subprocess.run(ping_cmd, capture_output=True)
            return result.returncode == 0
            
        except Exception as e:
            logger.error(f"Error checking VPN connection: {str(e)}")
            return False
    
    async def _establish_vpn_connection(self) -> bool:
        """
        Establish VPN connection
        
        Returns:
            True if successful
        """
        try:
            logger.info(f"Establishing {self.vpn_type} VPN connection")
            
            # Kill any existing VPN process
            if self.vpn_process and self.vpn_process.poll() is None:
                self.vpn_process.terminate()
                try:
                    self.vpn_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.vpn_process.kill()
            
            # Start VPN based on type
            if self.vpn_type == "openvpn":
                with open(self.vpn_log_file, "a") as log_file:
                    self.vpn_process = subprocess.Popen(
                        ["openvpn", "--config", self.vpn_config_path],
                        stdout=log_file,
                        stderr=log_file
                    )
            
            elif self.vpn_type == "wireguard":
                with open(self.vpn_log_file, "a") as log_file:
                    self.vpn_process = subprocess.Popen(
                        ["wg-quick", "up", self.vpn_config_path],
                        stdout=log_file,
                        stderr=log_file
                    )
            
            # Wait for connection to establish
            await asyncio.sleep(5)
            
            # Check if connected
            return await self._check_vpn_connection()
            
        except Exception as e:
            logger.error(f"Error establishing VPN connection: {str(e)}")
            return False
    
    async def disconnect_vpn(self) -> bool:
        """
        Disconnect VPN
        
        Returns:
            True if successful
        """
        try:
            logger.info("Disconnecting VPN")
            
            if self.vpn_type == "openvpn":
                if self.vpn_process and self.vpn_process.poll() is None:
                    self.vpn_process.terminate()
                    try:
                        self.vpn_process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.vpn_process.kill()
            
            elif self.vpn_type == "wireguard":
                subprocess.run(["wg-quick", "down", self.vpn_config_path])
            
            self.vpn_connected = False
            return True
            
        except Exception as e:
            logger.error(f"Error disconnecting VPN: {str(e)}")
            return False


class SSLCertificateValidator:
    """Enhanced SSL certificate validator with comprehensive checks"""
    
    def __init__(self, trusted_ca_path: Optional[str] = None):
        """
        Initialize SSL certificate validator
        
        Args:
            trusted_ca_path: Path to trusted CA certificates
        """
        self.trusted_ca_path = trusted_ca_path or os.environ.get("TRUSTED_CA_PATH", "/etc/ssl/certs")
        self.cert_cache: Dict[str, Dict[str, Any]] = {}
        self.expiry_warning_days = 30
    
    def validate_certificate(self, hostname: str, port: int = 443) -> Tuple[bool, str]:
        """
        Validate SSL certificate for a host
        
        Args:
            hostname: Hostname to validate
            port: Port to connect to
            
        Returns:
            (valid, message) tuple
        """
        cache_key = f"{hostname}:{port}"
        
        # Check cache first
        if cache_key in self.cert_cache:
            cached = self.cert_cache[cache_key]
            # Only use cache if checked within last hour
            if datetime.now() - cached["checked_at"] < timedelta(hours=1):
                return cached["valid"], cached["message"]
        
        try:
            context = ssl.create_default_context(cafile=self.trusted_ca_path)
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Extract certificate details
                    subject = dict(x[0] for x in cert['subject'])
                    issuer = dict(x[0] for x in cert['issuer'])
                    not_before = datetime.strptime(cert['notBefore'], "%b %d %H:%M:%S %Y %Z")
                    not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                    
                    # Check certificate expiration
                    if datetime.now() > not_after:
                        result = (False, f"Certificate expired on {not_after}")
                        self._cache_result(cache_key, result)
                        return result
                    
                    # Check if certificate is not yet valid
                    if datetime.now() < not_before:
                        result = (False, f"Certificate not valid until {not_before}")
                        self._cache_result(cache_key, result)
                        return result
                    
                    # Check if certificate is about to expire
                    if datetime.now() + timedelta(days=self.expiry_warning_days) > not_after:
                        logger.warning(f"Certificate for {hostname} will expire soon: {not_after}")
                    
                    # Check hostname
                    ssl.match_hostname(cert, hostname)
                    
                    # Check certificate revocation if possible
                    # This would typically use OCSP or CRL checks
                    
                    # Check for weak signature algorithms
                    if 'SIGNATURE_ALGORITHM_SHA1' in ssock.context.get_ciphers():
                        logger.warning(f"Certificate for {hostname} uses weak SHA1 signature")
                    
                    # Check for weak cipher suites
                    ciphers = ssock.cipher()
                    if ciphers and ('RC4' in ciphers[0] or 'DES' in ciphers[0]):
                        logger.warning(f"Connection to {hostname} uses weak cipher: {ciphers[0]}")
                    
                    result = (True, "Certificate is valid")
                    self._cache_result(cache_key, result)
                    return result
        
        except ssl.SSLCertVerificationError as e:
            result = (False, f"Certificate verification failed: {str(e)}")
            self._cache_result(cache_key, result)
            return result
        except ssl.SSLError as e:
            result = (False, f"SSL error: {str(e)}")
            self._cache_result(cache_key, result)
            return result
        except socket.error as e:
            result = (False, f"Connection error: {str(e)}")
            self._cache_result(cache_key, result)
            return result
        except Exception as e:
            result = (False, f"Validation error: {str(e)}")
            self._cache_result(cache_key, result)
            return result
    
    def _cache_result(self, cache_key: str, result: Tuple[bool, str]):
        """Cache validation result"""
        self.cert_cache[cache_key] = {
            "valid": result[0],
            "message": result[1],
            "checked_at": datetime.now()
        }
    
    def check_certificates_expiry(self, hosts: List[Tuple[str, int]]) -> Dict[str, Any]:
        """
        Check expiry of multiple certificates
        
        Args:
            hosts: List of (hostname, port) tuples
            
        Returns:
            Dictionary with expiry information
        """
        results = {}
        
        for hostname, port in hosts:
            valid, message = self.validate_certificate(hostname, port)
            
            if valid:
                # Extract expiry date from cache
                cache_key = f"{hostname}:{port}"
                if cache_key in self.cert_cache:
                    # We'd need to store expiry in cache for this to work
                    expiry = "Unknown"  # Placeholder
                else:
                    expiry = "Unknown"
                
                results[f"{hostname}:{port}"] = {
                    "valid": True,
                    "expiry": expiry
                }
            else:
                results[f"{hostname}:{port}"] = {
                    "valid": False,
                    "error": message
                }
        
        return results


class NetworkSegmentation:
    """Implements network segmentation for secure communication"""
    
    def __init__(self):
        """Initialize network segmentation manager"""
        self.segments: Dict[str, Set[str]] = {
            "public": set(),      # Public-facing services
            "api": set(),         # API services
            "database": set(),    # Database services
            "monitoring": set(),  # Monitoring services
            "admin": set()        # Admin services
        }
    
    def add_to_segment(self, segment: str, host: str) -> bool:
        """
        Add host to network segment
        
        Args:
            segment: Segment name
            host: Hostname or IP
            
        Returns:
            True if added
        """
        if segment in self.segments:
            self.segments[segment].add(host)
            return True
        return False
    
    def remove_from_segment(self, segment: str, host: str) -> bool:
        """
        Remove host from network segment
        
        Args:
            segment: Segment name
            host: Hostname or IP
            
        Returns:
            True if removed
        """
        if segment in self.segments and host in self.segments[segment]:
            self.segments[segment].remove(host)
            return True
        return False
    
    def is_in_segment(self, segment: str, host: str) -> bool:
        """
        Check if host is in segment
        
        Args:
            segment: Segment name
            host: Hostname or IP
            
        Returns:
            True if in segment
        """
        return segment in self.segments and host in self.segments[segment]
    
    def get_segment_for_host(self, host: str) -> Optional[str]:
        """
        Get segment containing host
        
        Args:
            host: Hostname or IP
            
        Returns:
            Segment name or None
        """
        for segment, hosts in self.segments.items():
            if host in hosts:
                return segment
        return None
    
    def allow_communication(self, source_segment: str, target_segment: str) -> bool:
        """
        Check if communication is allowed between segments
        
        Args:
            source_segment: Source segment
            target_segment: Target segment
            
        Returns:
            True if allowed
        """
        # Define allowed communication paths
        allowed_paths = {
            "public": ["api"],
            "api": ["database", "monitoring"],
            "monitoring": ["api", "database"],
            "admin": ["api", "database", "monitoring", "public"]
        }
        
        return (source_segment in allowed_paths and 
                target_segment in allowed_paths.get(source_segment, []))


class UnauthorizedAccessMonitor:
    """Monitors for unauthorized access attempts"""
    
    def __init__(self, alert_threshold: int = 3):
        """
        Initialize unauthorized access monitor
        
        Args:
            alert_threshold: Number of attempts before alerting
        """
        self.access_attempts: Dict[str, List[Dict[str, Any]]] = {}
        self.alert_threshold = alert_threshold
        self.alert_callbacks: List[Callable] = []
    
    def register_alert_callback(self, callback: Callable):
        """Register callback for alerts"""
        self.alert_callbacks.append(callback)
    
    def record_attempt(self, source_ip: str, target: str, method: str, status_code: int, 
                      timestamp: Optional[datetime] = None) -> bool:
        """
        Record access attempt
        
        Args:
            source_ip: Source IP address
            target: Target resource
            method: HTTP method
            status_code: HTTP status code
            timestamp: Optional timestamp
            
        Returns:
            True if alert triggered
        """
        if not timestamp:
            timestamp = datetime.now()
        
        # Initialize if first attempt
        if source_ip not in self.access_attempts:
            self.access_attempts[source_ip] = []
        
        # Add attempt
        self.access_attempts[source_ip].append({
            "timestamp": timestamp.isoformat(),
            "target": target,
            "method": method,
            "status_code": status_code
        })
        
        # Check for unauthorized attempts (4xx status codes)
        recent_attempts = [
            a for a in self.access_attempts[source_ip]
            if datetime.fromisoformat(a["timestamp"]) > datetime.now() - timedelta(minutes=10)
            and 400 <= a["status_code"] < 500
        ]
        
        # Trigger alert if threshold exceeded
        if len(recent_attempts) >= self.alert_threshold:
            self._trigger_alert(source_ip, recent_attempts)
            return True
        
        return False
    
    def _trigger_alert(self, source_ip: str, attempts: List[Dict[str, Any]]):
        """Trigger alert callbacks"""
        alert = {
            "source_ip": source_ip,
            "timestamp": datetime.now().isoformat(),
            "message": f"Detected {len(attempts)} unauthorized access attempts from {source_ip}",
            "attempts": attempts
        }
        
        # Log alert
        logger.warning(f"SECURITY ALERT: {alert['message']}")
        
        # Call registered callbacks
        for callback in self.alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f"Error in alert callback: {str(e)}")
    
    def clear_old_attempts(self, max_age: timedelta = timedelta(days=1)):
        """
        Clear old access attempts
        
        Args:
            max_age: Maximum age of attempts to keep
        """
        cutoff = datetime.now() - max_age
        
        for ip in list(self.access_attempts.keys()):
            self.access_attempts[ip] = [
                a for a in self.access_attempts[ip]
                if datetime.fromisoformat(a["timestamp"]) > cutoff
            ]
            
            # Remove empty entries
            if not self.access_attempts[ip]:
                del self.access_attempts[ip]
