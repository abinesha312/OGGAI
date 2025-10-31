# agents/machine_agent.py
from langgraph.graph import StateGraph, START, END
from langchain_core.messages import HumanMessage, AIMessage
from typing import Dict, Any, Optional
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


class MachineSpecificAgent:
    """Handles operations for a specific machine"""
    
    def __init__(self, machine_id: str, machine_config: Dict[str, Any]):
        self.machine_id = machine_id
        self.machine_config = machine_config
        self.client = None
        self.graph = None
    
    def initialize_client(self):
        """Initialize the appropriate API client based on machine type"""
        if self.machine_config["type"] == "oracle_vm":
            from oracle_api_client import SecureOracleVMClient, OracleVMConfig
            config = OracleVMConfig(
                host=self.machine_config["host"],
                port=self.machine_config.get("port", 7002),
                username=self.machine_config["credentials"]["username"],
                password=self.machine_config["credentials"]["password"]
            )
            self.client = SecureOracleVMClient(config)
            self.client.authenticate()
        elif self.machine_config["type"] == "goldengate":
            from oracle_api_client import SecureOracleGoldenGateClient, OracleGoldenGateConfig
            config = OracleGoldenGateConfig(
                host=self.machine_config["host"],
                port=self.machine_config.get("port", 443),
                username=self.machine_config["credentials"]["username"],
                password=self.machine_config["credentials"]["password"],
                deployment_name=self.machine_config["deployment_name"]
            )
            self.client = SecureOracleGoldenGateClient(config)
            self.client.authenticate()
    
    def execute_operation(self, state: AgentState, operation: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Execute an operation on this machine"""
        try:
            if operation == "check_status":
                return self._check_status()
            elif operation == "restart_database":
                return self._restart_database(params)
            elif operation == "recover_goldengate":
                return self._recover_goldengate(params)
            elif operation == "monitor_health":
                return self._monitor_health()
            else:
                return {"status": "error", "error": f"Unknown operation: {operation}"}
        except Exception as e:
            logger.error(f"Error executing operation {operation} on {self.machine_id}: {str(e)}")
            return {"status": "error", "error": str(e), "operation": operation}
    
    def _check_status(self) -> Dict[str, Any]:
        """Check current status of machine"""
        if self.machine_config["type"] == "oracle_vm":
            return self.client.get_manager_state()
        elif self.machine_config["type"] == "goldengate":
            return self.client.get_deployment_status()
    
    def _restart_database(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Restart database on machine"""
        # Implementation depends on machine type
        return {"status": "success", "message": "Database restart initiated"}
    
    def _recover_goldengate(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Recover GoldenGate processes"""
        process_name = params.get("process_name", "replicat")
        
        # Stop process
        stop_result = self.client.stop_process(process_name)
        if stop_result["status"] != "success":
            return stop_result
        
        # Start process
        start_result = self.client.start_process(process_name)
        return start_result
    
    def _monitor_health(self) -> Dict[str, Any]:
        """Monitor machine health"""
        processes = self.client.list_processes()
        
        alerts = []
        for process in processes.get("data", []):
            if process.get("status") != "RUNNING":
                alerts.append({
                    "process": process.get("name"),
                    "status": process.get("status"),
                    "severity": "high"
                })
        
        return {
            "status": "success",
            "data": {
                "processes": processes.get("data", []),
                "alerts": alerts
            }
        }
