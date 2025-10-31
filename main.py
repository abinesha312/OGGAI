# main.py
import asyncio
import logging
import os
from datetime import datetime
from typing import Dict, Any
from config import OracleVMConfig, OracleGoldenGateConfig, AgentConfig, SecurityConfig
from agents.langgraph_system import OracleMultiAgentSystem
from monitoring.background_monitor import MonitoringService
from security.credential_manager import CredentialManager
from security.network_security import NetworkSecurityManager
from security.audit_logger import log_system_event, log_operation, log_security_event, SecureAuditLogger

# Configure logging
log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
logging.basicConfig(
    level=logging.INFO,
    format=log_format
)
logger = logging.getLogger(__name__)


async def main():
    """Main application entry point"""
    
    # Create logs directory
    os.makedirs("logs", exist_ok=True)
    
    # Initialize audit logger
    audit_logger = SecureAuditLogger()
    log_system_event("main", "startup", {"timestamp": datetime.now().isoformat()})
    
    # Load configurations
    agent_config = AgentConfig()
    security_config = SecurityConfig()
    
    # Load API key from credential manager
    security_config.load_api_key()
    
    # Initialize network security manager
    network_security = NetworkSecurityManager(
        allowed_ip_ranges=security_config.allowed_ip_ranges,
        vpn_required=security_config.vpn_required
    )
    
    # Verify network security compliance
    network_compliance = network_security.verify_network_security_compliance()
    if not network_compliance["compliant"]:
        logger.warning(f"Network security non-compliant: {network_compliance['issues']}")
        
        # Log security event
        from security.audit_logger import log_security_event
        log_security_event(
            component="main",
            event_type="network_security_non_compliant",
            severity="warning",
            details=network_compliance
        )
    
    # Initialize credential manager
    credential_manager = CredentialManager()
    
    # Define machine configurations - using credential manager
    machine_configs = {
        "machine_a": {
            "type": "oracle_vm",
            "host": "oracle-vm-a.example.com",
            "port": 7002,
            "credentials": {
                "username": credential_manager.get_credential("oracle_vm_a", "username") or "admin",
                "password": credential_manager.get_credential("oracle_vm_a", "password") or ""
            }
        },
        "machine_b": {
            "type": "goldengate",
            "host": "goldengate-b.example.com",
            "port": 443,
            "deployment_name": "deployment1",
            "credentials": {
                "username": credential_manager.get_credential("goldengate_b", "username") or "ggate_admin",
                "password": credential_manager.get_credential("goldengate_b", "password") or ""
            }
        }
    }
    
    # Check for expiring credentials
    expiring_credentials = credential_manager.check_expiring_credentials(days_threshold=7)
    if expiring_credentials:
        logger.warning(f"Credentials expiring soon: {expiring_credentials}")
        
        # Log security event
        log_security_event(
            component="main",
            event_type="credentials_expiring",
            severity="info",
            details={"expiring_credentials": expiring_credentials}
        )
    
    # Initialize the multi-agent system
    agent_system = OracleMultiAgentSystem(machine_configs, agent_config.slm_model)
    agent_system.build_graph()
    
    # Initialize monitoring service
    monitor_service = MonitoringService(agent_system, agent_config.monitoring_interval_seconds)
    
    def alert_callback(machine_id: str, alert: Dict[str, Any]):
        """Handle alerts from monitoring service"""
        logger.warning(f"ALERT from {machine_id}: {alert}")
        
        # Log security event for critical alerts
        if alert.get("severity") == "critical":
            log_security_event(
                component="monitoring",
                event_type="critical_alert",
                severity="critical",
                details={
                    "machine_id": machine_id,
                    "alert": alert
                }
            )
        else:
            # Log regular operation event
            log_operation(
                username="system",
                operation="monitoring_alert",
                target=machine_id,
                status="alert",
                details=alert
            )
    
    monitor_service.register_alert_callback(alert_callback)
    
    # Start monitoring service in background
    monitoring_task = asyncio.create_task(monitor_service.start_monitoring())
    
    # Log system event
    log_system_event(
        component="monitoring",
        event_type="monitoring_started",
        details={"interval_seconds": agent_config.monitoring_interval_seconds}
    )
    
    try:
        # Example command
        from state import AgentState
        
        initial_state = AgentState(
            user_command="Fix the error in Machine A Oracle Virtual Environment"
        )
        
        # Execute the graph
        result = agent_system.graph.invoke(initial_state)
        
        logger.info(f"Operation result: {result.operation_status}")
        logger.info(f"Actions taken: {result.actions_taken}")
        
        if result.errors:
            logger.warning(f"Errors encountered: {result.errors}")
    
    finally:
        # Stop monitoring service
        await monitor_service.stop_monitoring()
        await monitoring_task
        
        # Log system shutdown
        log_system_event(
            component="main",
            event_type="shutdown",
            details={"timestamp": datetime.now().isoformat()}
        )


if __name__ == "__main__":
    asyncio.run(main())
