# deployment/production_checklist.py
import logging
import os
import ssl
import socket
import json
import subprocess
import platform
import requests
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple

logger = logging.getLogger(__name__)


class ProductionDeploymentChecker:
    """Verifies production deployment readiness"""
    
    def __init__(self, config_path: str = "config.py"):
        """
        Initialize production deployment checker
        
        Args:
            config_path: Path to configuration file
        """
        self.config_path = config_path
        self.results = {
            "ssl_certificates": {"status": "pending", "details": {}},
            "error_handling": {"status": "pending", "details": {}},
            "monitoring": {"status": "pending", "details": {}},
            "logging": {"status": "pending", "details": {}},
            "failover": {"status": "pending", "details": {}},
            "credential_rotation": {"status": "pending", "details": {}},
            "documentation": {"status": "pending", "details": {}},
            "load_testing": {"status": "pending", "details": {}},
            "rate_limiting": {"status": "pending", "details": {}},
            "backup_recovery": {"status": "pending", "details": {}}
        }
    
    def run_all_checks(self) -> Dict[str, Any]:
        """
        Run all production deployment checks
        
        Returns:
            Check results
        """
        self.check_ssl_certificates()
        self.check_error_handling()
        self.check_monitoring()
        self.check_logging()
        self.check_failover()
        self.check_credential_rotation()
        self.check_documentation()
        self.check_rate_limiting()
        self.check_backup_recovery()
        
        # Calculate overall status
        passed = sum(1 for item in self.results.values() if item["status"] == "pass")
        failed = sum(1 for item in self.results.values() if item["status"] == "fail")
        pending = sum(1 for item in self.results.values() if item["status"] == "pending")
        
        return {
            "timestamp": datetime.now().isoformat(),
            "overall_status": "pass" if failed == 0 and pending == 0 else "fail",
            "summary": {
                "passed": passed,
                "failed": failed,
                "pending": pending,
                "total": len(self.results)
            },
            "results": self.results
        }
    
    def check_ssl_certificates(self) -> Dict[str, Any]:
        """
        Check SSL certificates
        
        Returns:
            Check results
        """
        logger.info("Checking SSL certificates")
        result = {"status": "pending", "details": {}}
        
        # Get hosts from configuration
        hosts = self._get_hosts_from_config()
        
        all_valid = True
        for host_info in hosts:
            host = host_info.get("host")
            port = host_info.get("port", 443)
            
            if not host:
                continue
                
            try:
                # Create SSL context
                context = ssl.create_default_context()
                with socket.create_connection((host, port)) as sock:
                    with context.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        
                        # Check certificate expiration
                        not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                        days_until_expiry = (not_after - datetime.now()).days
                        
                        cert_status = "valid"
                        if days_until_expiry <= 0:
                            cert_status = "expired"
                            all_valid = False
                        elif days_until_expiry <= 30:
                            cert_status = "expiring_soon"
                        
                        # Check if self-signed
                        issuer = dict(x[0] for x in cert['issuer'])
                        subject = dict(x[0] for x in cert['subject'])
                        is_self_signed = issuer == subject
                        
                        if is_self_signed:
                            cert_status = "self_signed"
                            all_valid = False
                        
                        result["details"][host] = {
                            "status": cert_status,
                            "expiry": not_after.isoformat(),
                            "days_until_expiry": days_until_expiry,
                            "is_self_signed": is_self_signed
                        }
            
            except (socket.error, ssl.SSLError) as e:
                result["details"][host] = {
                    "status": "error",
                    "error": str(e)
                }
                all_valid = False
        
        result["status"] = "pass" if all_valid else "fail"
        self.results["ssl_certificates"] = result
        return result
    
    def check_error_handling(self) -> Dict[str, Any]:
        """
        Check error handling and retry logic
        
        Returns:
            Check results
        """
        logger.info("Checking error handling and retry logic")
        result = {"status": "pending", "details": {}}
        
        # Check for retry decorators in code
        retry_usage = self._check_for_retry_usage()
        result["details"]["retry_decorators"] = retry_usage
        
        # Check for try-except blocks
        exception_handling = self._check_for_exception_handling()
        result["details"]["exception_handling"] = exception_handling
        
        # Overall assessment
        if retry_usage["found"] and exception_handling["found"]:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = []
            
            if not retry_usage["found"]:
                result["details"]["recommendations"].append(
                    "Implement retry logic for API calls using @retry decorator"
                )
            
            if not exception_handling["found"]:
                result["details"]["recommendations"].append(
                    "Implement proper exception handling with try-except blocks"
                )
        
        self.results["error_handling"] = result
        return result
    
    def check_monitoring(self) -> Dict[str, Any]:
        """
        Check monitoring setup
        
        Returns:
            Check results
        """
        logger.info("Checking monitoring setup")
        result = {"status": "pending", "details": {}}
        
        # Check for monitoring module
        monitoring_module = os.path.exists("monitoring/background_monitor.py")
        result["details"]["monitoring_module"] = monitoring_module
        
        # Check for alerting callbacks
        alerting_callbacks = self._check_for_alerting_callbacks()
        result["details"]["alerting_callbacks"] = alerting_callbacks
        
        # Overall assessment
        if monitoring_module and alerting_callbacks["found"]:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = []
            
            if not monitoring_module:
                result["details"]["recommendations"].append(
                    "Implement monitoring module"
                )
            
            if not alerting_callbacks["found"]:
                result["details"]["recommendations"].append(
                    "Implement alerting callbacks"
                )
        
        self.results["monitoring"] = result
        return result
    
    def check_logging(self) -> Dict[str, Any]:
        """
        Check logging setup
        
        Returns:
            Check results
        """
        logger.info("Checking logging setup")
        result = {"status": "pending", "details": {}}
        
        # Check for logging configuration
        logging_config = self._check_logging_configuration()
        result["details"]["logging_config"] = logging_config
        
        # Check for audit logging
        audit_logging = os.path.exists("monitoring/secure_monitor.py")
        result["details"]["audit_logging"] = audit_logging
        
        # Overall assessment
        if logging_config["configured"] and audit_logging:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = []
            
            if not logging_config["configured"]:
                result["details"]["recommendations"].append(
                    "Configure proper logging with appropriate log levels"
                )
            
            if not audit_logging:
                result["details"]["recommendations"].append(
                    "Implement audit logging for security events"
                )
        
        self.results["logging"] = result
        return result
    
    def check_failover(self) -> Dict[str, Any]:
        """
        Check failover and recovery scenarios
        
        Returns:
            Check results
        """
        logger.info("Checking failover and recovery scenarios")
        result = {"status": "pending", "details": {}}
        
        # Check for recovery logic in monitoring
        recovery_logic = self._check_for_recovery_logic()
        result["details"]["recovery_logic"] = recovery_logic
        
        # Overall assessment
        if recovery_logic["found"]:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = [
                "Implement automatic recovery logic for common failure scenarios",
                "Test failover scenarios with simulated failures"
            ]
        
        self.results["failover"] = result
        return result
    
    def check_credential_rotation(self) -> Dict[str, Any]:
        """
        Check credential rotation procedures
        
        Returns:
            Check results
        """
        logger.info("Checking credential rotation procedures")
        result = {"status": "pending", "details": {}}
        
        # Check for credential management
        credential_management = os.path.exists("secure_config.py")
        result["details"]["credential_management"] = credential_management
        
        # Check for token expiry
        token_expiry = self._check_for_token_expiry()
        result["details"]["token_expiry"] = token_expiry
        
        # Overall assessment
        if credential_management and token_expiry["found"]:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = []
            
            if not credential_management:
                result["details"]["recommendations"].append(
                    "Implement secure credential management"
                )
            
            if not token_expiry["found"]:
                result["details"]["recommendations"].append(
                    "Implement token expiry and rotation"
                )
        
        self.results["credential_rotation"] = result
        return result
    
    def check_documentation(self) -> Dict[str, Any]:
        """
        Check documentation
        
        Returns:
            Check results
        """
        logger.info("Checking documentation")
        result = {"status": "pending", "details": {}}
        
        # Check for troubleshooting guide
        troubleshooting_guide = os.path.exists("deployment/troubleshooting_guide.md")
        result["details"]["troubleshooting_guide"] = troubleshooting_guide
        
        # Check for deployment documentation
        deployment_docs = os.path.exists("deployment/README.md")
        result["details"]["deployment_docs"] = deployment_docs
        
        # Overall assessment
        if troubleshooting_guide and deployment_docs:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = []
            
            if not troubleshooting_guide:
                result["details"]["recommendations"].append(
                    "Create troubleshooting guide with common issues and solutions"
                )
            
            if not deployment_docs:
                result["details"]["recommendations"].append(
                    "Create deployment documentation"
                )
        
        self.results["documentation"] = result
        return result
    
    def check_rate_limiting(self) -> Dict[str, Any]:
        """
        Check rate limiting implementation
        
        Returns:
            Check results
        """
        logger.info("Checking rate limiting")
        result = {"status": "pending", "details": {}}
        
        # Check for rate limiting in API client
        rate_limiting = self._check_for_rate_limiting()
        result["details"]["rate_limiting"] = rate_limiting
        
        # Overall assessment
        if rate_limiting["found"]:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = [
                "Implement rate limiting for API requests",
                "Add backoff logic for rate limit handling"
            ]
        
        self.results["rate_limiting"] = result
        return result
    
    def check_backup_recovery(self) -> Dict[str, Any]:
        """
        Check backup and recovery procedures
        
        Returns:
            Check results
        """
        logger.info("Checking backup and recovery procedures")
        result = {"status": "pending", "details": {}}
        
        # This would typically check for backup scripts or configuration
        # For now, we'll just check if the directory exists
        backup_dir = os.path.exists("backup")
        result["details"]["backup_directory"] = backup_dir
        
        # Overall assessment
        if backup_dir:
            result["status"] = "pass"
        else:
            result["status"] = "fail"
            result["details"]["recommendations"] = [
                "Implement backup procedures for critical data",
                "Create recovery scripts and test them regularly"
            ]
        
        self.results["backup_recovery"] = result
        return result
    
    def _get_hosts_from_config(self) -> List[Dict[str, Any]]:
        """
        Extract hosts from configuration
        
        Returns:
            List of host information dictionaries
        """
        hosts = []
        
        # Try to read from main.py for hardcoded configs
        try:
            with open("main.py", "r") as f:
                content = f.read()
                
                # Very simple parsing - in production would use AST
                if "machine_configs" in content:
                    import re
                    host_matches = re.findall(r'"host":\s*"([^"]+)"', content)
                    port_matches = re.findall(r'"port":\s*(\d+)', content)
                    
                    for i, host in enumerate(host_matches):
                        port = int(port_matches[i]) if i < len(port_matches) else 443
                        hosts.append({"host": host, "port": port})
        except Exception as e:
            logger.error(f"Failed to parse main.py: {str(e)}")
        
        return hosts
    
    def _check_for_retry_usage(self) -> Dict[str, Any]:
        """
        Check for retry decorator usage
        
        Returns:
            Check results
        """
        result = {"found": False, "files": []}
        
        try:
            # Simple grep for retry decorator
            for root, _, files in os.walk("."):
                for file in files:
                    if file.endswith(".py"):
                        file_path = os.path.join(root, file)
                        with open(file_path, "r") as f:
                            content = f.read()
                            if "@retry" in content:
                                result["found"] = True
                                result["files"].append(file_path)
        except Exception as e:
            logger.error(f"Failed to check for retry usage: {str(e)}")
        
        return result
    
    def _check_for_exception_handling(self) -> Dict[str, Any]:
        """
        Check for exception handling
        
        Returns:
            Check results
        """
        result = {"found": False, "files": []}
        
        try:
            # Simple grep for try-except blocks
            for root, _, files in os.walk("."):
                for file in files:
                    if file.endswith(".py"):
                        file_path = os.path.join(root, file)
                        with open(file_path, "r") as f:
                            content = f.read()
                            if "try:" in content and "except" in content:
                                result["found"] = True
                                result["files"].append(file_path)
        except Exception as e:
            logger.error(f"Failed to check for exception handling: {str(e)}")
        
        return result
    
    def _check_for_alerting_callbacks(self) -> Dict[str, Any]:
        """
        Check for alerting callbacks
        
        Returns:
            Check results
        """
        result = {"found": False, "details": {}}
        
        try:
            # Check monitoring module
            if os.path.exists("monitoring/background_monitor.py"):
                with open("monitoring/background_monitor.py", "r") as f:
                    content = f.read()
                    if "register_alert_callback" in content:
                        result["found"] = True
                        result["details"]["has_callback_registration"] = True
        except Exception as e:
            logger.error(f"Failed to check for alerting callbacks: {str(e)}")
        
        return result
    
    def _check_logging_configuration(self) -> Dict[str, Any]:
        """
        Check logging configuration
        
        Returns:
            Check results
        """
        result = {"configured": False, "details": {}}
        
        try:
            # Check main.py for logging configuration
            if os.path.exists("main.py"):
                with open("main.py", "r") as f:
                    content = f.read()
                    if "logging.basicConfig" in content:
                        result["configured"] = True
                        result["details"]["has_basic_config"] = True
        except Exception as e:
            logger.error(f"Failed to check logging configuration: {str(e)}")
        
        return result
    
    def _check_for_recovery_logic(self) -> Dict[str, Any]:
        """
        Check for recovery logic
        
        Returns:
            Check results
        """
        result = {"found": False, "details": {}}
        
        try:
            # Check monitoring module
            if os.path.exists("monitoring/background_monitor.py"):
                with open("monitoring/background_monitor.py", "r") as f:
                    content = f.read()
                    if "_attempt_recovery" in content:
                        result["found"] = True
                        result["details"]["has_recovery_method"] = True
        except Exception as e:
            logger.error(f"Failed to check for recovery logic: {str(e)}")
        
        return result
    
    def _check_for_token_expiry(self) -> Dict[str, Any]:
        """
        Check for token expiry
        
        Returns:
            Check results
        """
        result = {"found": False, "details": {}}
        
        try:
            # Check secure_config.py
            if os.path.exists("secure_config.py"):
                with open("secure_config.py", "r") as f:
                    content = f.read()
                    if "token_expiry" in content:
                        result["found"] = True
                        result["details"]["has_token_expiry"] = True
        except Exception as e:
            logger.error(f"Failed to check for token expiry: {str(e)}")
        
        return result
    
    def _check_for_rate_limiting(self) -> Dict[str, Any]:
        """
        Check for rate limiting
        
        Returns:
            Check results
        """
        result = {"found": False, "details": {}}
        
        try:
            # Check secure_oracle_api_client.py
            if os.path.exists("secure_oracle_api_client.py"):
                with open("secure_oracle_api_client.py", "r") as f:
                    content = f.read()
                    if "RateLimiter" in content:
                        result["found"] = True
                        result["details"]["has_rate_limiter"] = True
        except Exception as e:
            logger.error(f"Failed to check for rate limiting: {str(e)}")
        
        return result


def generate_deployment_report(output_file: str = "deployment_report.json"):
    """
    Generate deployment readiness report
    
    Args:
        output_file: Path to output file
    """
    checker = ProductionDeploymentChecker()
    results = checker.run_all_checks()
    
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2)
    
    logger.info(f"Deployment report generated: {output_file}")
    
    # Print summary
    print("\nDeployment Readiness Report")
    print("===========================")
    print(f"Status: {results['overall_status'].upper()}")
    print(f"Passed: {results['summary']['passed']}/{results['summary']['total']}")
    print(f"Failed: {results['summary']['failed']}")
    print(f"Pending: {results['summary']['pending']}")
    print("\nDetails saved to:", output_file)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    generate_deployment_report()
