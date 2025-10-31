# secure_main.py
import asyncio
import logging
import os
import sys
import json
import uuid
import signal
from datetime import datetime
from typing import Dict, Any, Optional
import argparse

# Import secure configuration
from secure_config import SecureAgentConfig, SecureOracleVMConfig, SecureOracleGoldenGateConfig, CredentialManager
from agents.langgraph_system import OracleMultiAgentSystem
from monitoring.secure_monitor import SecureMonitoringService, AuditLogEntry
from security.network_security import NetworkSecurityManager, FirewallRule, VPNManager, SSLCertificateValidator
from secure_oracle_api_client import SecureOracleVMClient, SecureOracleGoldenGateClient

# Configure logging with proper format
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - [%(filename)s:%(lineno)d] - %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler('agent.log')
    ]
)
logger = logging.getLogger(__name__)


class SecureAgentSystem:
    """Secure implementation of the Oracle Agent System"""
    
    def __init__(self):
        """Initialize the secure agent system"""
        self.agent_config = None
        self.agent_system = None
        self.monitor_service = None
        self.monitoring_task = None
        self.network_security = None
        self.vpn_manager = None
        self.ssl_validator = None
        self.credential_manager = None
        self.run_id = str(uuid.uuid4())
        
        # Signal handling for graceful shutdown
        signal.signal(signal.SIGINT, self._handle_shutdown)
        signal.signal(signal.SIGTERM, self._handle_shutdown)
    
    def _handle_shutdown(self, signum, frame):
        """Handle shutdown signals gracefully"""
        logger.info(f"Received signal {signum}, shutting down...")
        if self.monitor_service:
            asyncio.create_task(self.monitor_service.stop_monitoring())
        sys.exit(0)
    
    def load_configuration(self):
        """Load configuration from environment variables or files"""
        logger.info("Loading secure configuration")
        
        try:
            # Load agent configuration
            self.agent_config = SecureAgentConfig()
            
            # Initialize credential manager
            encryption_key = os.environ.get("CREDENTIAL_ENCRYPTION_KEY")
            if not encryption_key:
                logger.warning("No encryption key found, generating temporary key")
                encryption_key = CredentialManager.generate_key()
                logger.warning(
                    "Temporary encryption key generated. For production, set CREDENTIAL_ENCRYPTION_KEY environment variable."
                )
            
            self.credential_manager = CredentialManager(encryption_key)
            
            # Initialize network security
            self.network_security = NetworkSecurityManager()
            
            # Add default firewall rules
            self._configure_firewall_rules()
            
            # Initialize VPN manager if configured
            vpn_config = os.environ.get("VPN_CONFIG_PATH")
            if vpn_config:
                self.vpn_manager = VPNManager(vpn_config)
            
            # Initialize SSL validator
            self.ssl_validator = SSLCertificateValidator()
            
            return True
        except Exception as e:
            logger.error(f"Failed to load configuration: {str(e)}")
            return False
    
    def _configure_firewall_rules(self):
        """Configure default firewall rules"""
        # Allow localhost
        self.network_security.add_firewall_rule(
            FirewallRule("localhost", "127.0.0.1/32", [80, 443, 7002], True)
        )
        
        # Allow internal network (example)
        internal_network = os.environ.get("INTERNAL_NETWORK_CIDR", "10.0.0.0/8")
        self.network_security.add_firewall_rule(
            FirewallRule("internal", internal_network, [80, 443, 7002], True)
        )
        
        # Block known bad actors (example)
        bad_actors = os.environ.get("BLOCKED_IP_RANGES", "").split(",")
        for ip_range in bad_actors:
            if ip_range:
                self.network_security.add_firewall_rule(
                    FirewallRule(f"block-{ip_range}", ip_range, [0, 65535], False)
                )
    
    def load_machine_configs(self) -> Dict[str, Dict[str, Any]]:
        """
        Load machine configurations from environment or config file
        
        Returns:
            Dictionary of machine configurations
        """
        logger.info("Loading secure machine configurations")
        
        # Try to load from environment first
        machine_configs = {}
        
        # Check for Oracle VM machines
        vm_hosts = os.environ.get("ORACLE_VM_HOSTS", "").split(",")
        for i, host in enumerate(vm_hosts):
            if not host:
                continue
                
            machine_id = f"vm_{i}"
            username = os.environ.get(f"ORACLE_VM_{i}_USERNAME") or os.environ.get("ORACLE_VM_USERNAME", "")
            password = os.environ.get(f"ORACLE_VM_{i}_PASSWORD") or os.environ.get("ORACLE_VM_PASSWORD", "")
            
            if username and password:
                # Encrypt password if credential manager is available
                if self.credential_manager:
                    password = self.credential_manager.encrypt(password)
                
                machine_configs[machine_id] = {
                    "type": "oracle_vm",
                    "host": host,
                    "port": int(os.environ.get(f"ORACLE_VM_{i}_PORT", 7002)),
                    "credentials": {
                        "username": username,
                        "password": password,
                        "encrypted": self.credential_manager is not None
                    }
                }
        
        # Check for GoldenGate machines
        gg_hosts = os.environ.get("ORACLE_GG_HOSTS", "").split(",")
        for i, host in enumerate(gg_hosts):
            if not host:
                continue
                
            machine_id = f"gg_{i}"
            username = os.environ.get(f"ORACLE_GG_{i}_USERNAME") or os.environ.get("ORACLE_GG_USERNAME", "")
            password = os.environ.get(f"ORACLE_GG_{i}_PASSWORD") or os.environ.get("ORACLE_GG_PASSWORD", "")
            deployment = os.environ.get(f"ORACLE_GG_{i}_DEPLOYMENT") or os.environ.get("ORACLE_GG_DEPLOYMENT", "")
            
            if username and password and deployment:
                # Encrypt password if credential manager is available
                if self.credential_manager:
                    password = self.credential_manager.encrypt(password)
                
                machine_configs[machine_id] = {
                    "type": "goldengate",
                    "host": host,
                    "port": int(os.environ.get(f"ORACLE_GG_{i}_PORT", 443)),
                    "deployment_name": deployment,
                    "credentials": {
                        "username": username,
                        "password": password,
                        "encrypted": self.credential_manager is not None
                    }
                }
        
        # If no machines found in environment, use example configuration for testing
        if not machine_configs and os.environ.get("ALLOW_EXAMPLE_CONFIG", "false").lower() == "true":
            logger.warning("Using example machine configurations. NOT RECOMMENDED FOR PRODUCTION!")
            machine_configs = {
                "machine_a": {
                    "type": "oracle_vm",
                    "host": "oracle-vm-a.example.com",
                    "port": 7002,
                    "credentials": {
                        "username": "admin",
                        "password": "secure_password",
                        "encrypted": False
                    }
                },
                "machine_b": {
                    "type": "goldengate",
                    "host": "goldengate-b.example.com",
                    "port": 443,
                    "deployment_name": "deployment1",
                    "credentials": {
                        "username": "ggate_admin",
                        "password": "secure_password",
                        "encrypted": False
                    }
                }
            }
        
        if not machine_configs:
            logger.error("No machine configurations found. Please set environment variables or enable example config.")
        
        return machine_configs
    
    def initialize_system(self) -> bool:
        """
        Initialize the agent system with secure configurations
        
        Returns:
            Success status
        """
        try:
            # Load machine configurations
            machine_configs = self.load_machine_configs()
            if not machine_configs:
                return False
            
            # Initialize the multi-agent system
            self.agent_system = OracleMultiAgentSystem(
                machine_configs, 
                self.agent_config.slm_model,
                credential_manager=self.credential_manager
            )
            self.agent_system.build_graph()
            
            # Initialize monitoring service
            self.monitor_service = SecureMonitoringService(
                self.agent_system, 
                self.agent_config.monitoring_interval_seconds
            )
            
            # Register alert callback
            self.monitor_service.register_alert_callback(self._alert_callback)
            
            return True
        except Exception as e:
            logger.error(f"Failed to initialize system: {str(e)}")
            return False
    
    def _alert_callback(self, machine_id: str, alert: Dict[str, Any]):
        """Handle alerts from monitoring service"""
        severity = alert.get("severity", "warning")
        message = alert.get("message", "Unknown alert")
        
        log_method = logger.info
        if severity == "warning":
            log_method = logger.warning
        elif severity in ["error", "critical"]:
            log_method = logger.error
        
        log_method(f"ALERT from {machine_id}: {message}")
        
        # Additional alert handling like sending to external systems could be added here
    
    async def start_monitoring(self):
        """Start the monitoring service"""
        if self.monitor_service:
            logger.info("Starting secure monitoring service")
            self.monitoring_task = asyncio.create_task(self.monitor_service.start_monitoring())
    
    async def stop_monitoring(self):
        """Stop the monitoring service"""
        if self.monitor_service:
            logger.info("Stopping secure monitoring service")
            await self.monitor_service.stop_monitoring()
            if self.monitoring_task:
                await self.monitoring_task
    
    async def execute_command(self, command: str) -> Dict[str, Any]:
        """
        Execute a command using the agent system
        
        Args:
            command: User command to execute
            
        Returns:
            Operation result
        """
        if not self.agent_system:
            return {"status": "error", "error": "Agent system not initialized"}
        
        try:
            # Import here to avoid circular imports
            from state import AgentState
            
            # Create initial state with user command
            initial_state = AgentState(user_command=command)
            
            # Log command execution
            logger.info(f"Executing command: {command}")
            
            # Execute the graph
            result = self.agent_system.graph.invoke(initial_state)
            
            # Log results
            logger.info(f"Operation result: {result.operation_status}")
            if result.errors:
                logger.warning(f"Errors encountered: {result.errors}")
            
            return {
                "status": "success",
                "operation_status": result.operation_status,
                "actions_taken": result.actions_taken,
                "errors": result.errors
            }
        
        except Exception as e:
            logger.error(f"Command execution failed: {str(e)}")
            return {"status": "error", "error": str(e)}


async def main():
    """Main application entry point with secure implementation"""
    # Parse command line arguments
    parser = argparse.ArgumentParser(description="Oracle Agent System")
    parser.add_argument("--command", help="Command to execute")
    parser.add_argument("--check-only", action="store_true", help="Only check configuration and exit")
    args = parser.parse_args()
    
    # Initialize secure agent system
    agent = SecureAgentSystem()
    
    # Load configuration
    if not agent.load_configuration():
        logger.error("Failed to load configuration, exiting")
        return 1
    
    # Check SSL certificates for configured hosts
    if agent.ssl_validator:
        logger.info("Validating SSL certificates")
        machine_configs = agent.load_machine_configs()
        for machine_id, config in machine_configs.items():
            host = config.get("host")
            port = config.get("port", 443)
            if host:
                valid, message = agent.ssl_validator.validate_certificate(host, port)
                if not valid:
                    logger.warning(f"SSL certificate validation failed for {host}: {message}")
    
    # If check-only mode, exit here
    if args.check_only:
        logger.info("Configuration check completed")
        return 0
    
    # Initialize the system
    if not agent.initialize_system():
        logger.error("Failed to initialize system, exiting")
        return 1
    
    # Start monitoring service
    await agent.start_monitoring()
    
    try:
        # Execute command if provided
        if args.command:
            result = await agent.execute_command(args.command)
            print(json.dumps(result, indent=2))
        else:
            # Wait for signal to exit
            while True:
                await asyncio.sleep(1)
    
    finally:
        # Clean shutdown
        await agent.stop_monitoring()
    
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
