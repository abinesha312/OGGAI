"""
Network Security Module for Oracle Agent
Implements firewall rules, VPN configuration, and network segmentation
"""
import os
import logging
import ipaddress
import socket
import subprocess
import platform
from typing import List, Dict, Any, Optional

logger = logging.getLogger(__name__)

class NetworkSecurityManager:
    """Manages network security configurations"""
    
    def __init__(self, allowed_ip_ranges: List[str], vpn_required: bool = True):
        """
        Initialize network security manager
        
        Args:
            allowed_ip_ranges: List of allowed IP ranges in CIDR notation
            vpn_required: Whether VPN connection is required
        """
        self.allowed_ip_ranges = allowed_ip_ranges
        self.vpn_required = vpn_required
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
    
    def check_vpn_connection(self) -> Dict[str, Any]:
        """
        Check if VPN connection is active
        
        Returns:
            Dictionary with VPN status information
        """
        # This is a simplified implementation that would need to be customized
        # for the specific VPN solution being used
        
        system = platform.system()
        vpn_interfaces = []
        
        try:
            if system == "Linux":
                # Check for tun/tap interfaces on Linux
                if os.path.exists("/sys/class/net"):
                    for iface in os.listdir("/sys/class/net"):
                        if iface.startswith("tun") or iface.startswith("tap"):
                            vpn_interfaces.append(iface)
                            
            elif system == "Windows":
                # Check for VPN interfaces on Windows
                output = subprocess.check_output(
                    "netsh interface show interface", 
                    shell=True
                ).decode("utf-8")
                
                for line in output.splitlines():
                    if "VPN" in line or "TAP" in line:
                        parts = line.split()
                        if len(parts) >= 4:
                            vpn_interfaces.append(parts[3])
                            
            elif system == "Darwin":  # macOS
                # Check for utun interfaces on macOS
                output = subprocess.check_output(
                    "ifconfig", 
                    shell=True
                ).decode("utf-8")
                
                for line in output.splitlines():
                    if line.startswith("utun"):
                        parts = line.split(":")
                        if len(parts) >= 1:
                            vpn_interfaces.append(parts[0])
            
            vpn_active = len(vpn_interfaces) > 0
            
            if self.vpn_required and not vpn_active:
                logger.warning("VPN connection required but not active")
                
            return {
                "vpn_active": vpn_active,
                "vpn_interfaces": vpn_interfaces,
                "vpn_required": self.vpn_required,
                "status": "compliant" if not self.vpn_required or vpn_active else "non_compliant"
            }
            
        except Exception as e:
            logger.error(f"Error checking VPN connection: {str(e)}")
            return {
                "vpn_active": False,
                "error": str(e),
                "vpn_required": self.vpn_required,
                "status": "error"
            }
    
    def get_network_segmentation_status(self) -> Dict[str, Any]:
        """
        Check network segmentation status
        
        Returns:
            Dictionary with network segmentation information
        """
        # This is a simplified implementation that would need to be customized
        # for the specific network environment
        
        try:
            # Get local IP addresses
            hostname = socket.gethostname()
            local_ips = socket.gethostbyname_ex(hostname)[2]
            
            # Check if IPs are in allowed ranges
            segmented = True
            non_compliant_ips = []
            
            for ip in local_ips:
                if not any(ipaddress.ip_address(ip) in network for network in self.allowed_networks):
                    segmented = False
                    non_compliant_ips.append(ip)
            
            return {
                "segmented": segmented,
                "local_ips": local_ips,
                "non_compliant_ips": non_compliant_ips,
                "status": "compliant" if segmented else "non_compliant"
            }
            
        except Exception as e:
            logger.error(f"Error checking network segmentation: {str(e)}")
            return {
                "segmented": False,
                "error": str(e),
                "status": "error"
            }
    
    def check_firewall_status(self) -> Dict[str, Any]:
        """
        Check firewall status
        
        Returns:
            Dictionary with firewall status information
        """
        system = platform.system()
        
        try:
            if system == "Linux":
                # Check iptables on Linux
                output = subprocess.check_output(
                    "iptables -L", 
                    shell=True
                ).decode("utf-8")
                
                return {
                    "firewall_active": "Chain INPUT" in output,
                    "system": system,
                    "status": "active" if "Chain INPUT" in output else "inactive"
                }
                
            elif system == "Windows":
                # Check Windows Firewall
                output = subprocess.check_output(
                    "netsh advfirewall show allprofiles state", 
                    shell=True
                ).decode("utf-8")
                
                firewall_on = "ON" in output
                
                return {
                    "firewall_active": firewall_on,
                    "system": system,
                    "status": "active" if firewall_on else "inactive"
                }
                
            elif system == "Darwin":  # macOS
                # Check macOS firewall
                output = subprocess.check_output(
                    "defaults read /Library/Preferences/com.apple.alf globalstate", 
                    shell=True
                ).decode("utf-8").strip()
                
                firewall_on = output != "0"
                
                return {
                    "firewall_active": firewall_on,
                    "system": system,
                    "status": "active" if firewall_on else "inactive"
                }
                
            else:
                return {
                    "firewall_active": False,
                    "system": system,
                    "status": "unknown",
                    "error": f"Unsupported operating system: {system}"
                }
                
        except Exception as e:
            logger.error(f"Error checking firewall status: {str(e)}")
            return {
                "firewall_active": False,
                "system": system,
                "status": "error",
                "error": str(e)
            }
    
    def verify_network_security_compliance(self) -> Dict[str, Any]:
        """
        Verify overall network security compliance
        
        Returns:
            Dictionary with compliance status
        """
        vpn_status = self.check_vpn_connection()
        segmentation_status = self.get_network_segmentation_status()
        firewall_status = self.check_firewall_status()
        
        vpn_compliant = not self.vpn_required or vpn_status.get("vpn_active", False)
        segmentation_compliant = segmentation_status.get("segmented", False)
        firewall_compliant = firewall_status.get("firewall_active", False)
        
        overall_compliant = vpn_compliant and segmentation_compliant and firewall_compliant
        
        return {
            "compliant": overall_compliant,
            "vpn_status": vpn_status,
            "segmentation_status": segmentation_status,
            "firewall_status": firewall_status,
            "issues": [
                "VPN not active" if not vpn_compliant else None,
                "Network not properly segmented" if not segmentation_compliant else None,
                "Firewall not active" if not firewall_compliant else None
            ]
        }