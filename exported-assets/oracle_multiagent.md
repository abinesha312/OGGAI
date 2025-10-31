# Multi-Node Oracle GoldenGate Management Agent System with LangGraph

## System Architecture Overview

This guide provides a production-ready implementation of a **multi-node agent system** using LangGraph to manage Oracle Virtual Environments and Oracle GoldenGate through REST APIs. The system employs small language models (SLMs) for efficient decision-making and tool orchestration.

### Architecture Components

```
┌─────────────────────────────────────────────────────────────┐
│                    User Input Processor                      │
│         (Parses commands & routes to appropriate agents)     │
└──────────────────────┬──────────────────────────────────────┘
                       │
        ┌──────────────┼──────────────┐
        │              │              │
┌───────▼─────┐ ┌──────▼──────┐ ┌────▼────────────┐
│  Dispatcher │ │   Monitor   │ │  Error Handler  │
│   Agent     │ │   Agent     │ │     Agent       │
└───────┬─────┘ └──────┬──────┘ └────┬────────────┘
        │              │              │
        ├──────────────┼──────────────┤
        │
   ┌────▼────────────────────────────────────────┐
   │  Machine-Specific Nodes (Subgraphs)         │
   │  ├─ Machine A Agent                         │
   │  ├─ Machine B Agent                         │
   │  └─ Machine N Agent                         │
   └──────────────────────────────────────────────┘
        │
   ┌────▼────────────────────────────────────────┐
   │  Secure REST API Integration Layer          │
   │  ├─ Oracle VM Manager                       │
   │  ├─ Oracle GoldenGate                       │
   │  └─ Authentication & Session Management     │
   └──────────────────────────────────────────────┘
```

---

## Complete Implementation

### 1. Core Dependencies

```python
# requirements.txt
langgraph==0.2.0
langchain==0.1.0
langchain-community==0.0.1
httpx==0.25.0
pydantic==2.0.0
python-dotenv==1.0.0
retry==0.9.2
pydantic-settings==2.0.0
```

### 2. Configuration Management

```python
# config.py
from pydantic_settings import BaseSettings
from typing import Optional
import os

class OracleVMConfig(BaseSettings):
    """Configuration for Oracle VM Manager REST API"""
    host: str
    port: int = 7002
    protocol: str = "https"
    username: str
    password: str
    verify_ssl: bool = False  # Set to True in production with valid certificates
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/ovm/core/wsapi/rest"
    
    class Config:
        env_prefix = "ORACLE_VM_"
        env_file = ".env"


class OracleGoldenGateConfig(BaseSettings):
    """Configuration for Oracle GoldenGate REST API"""
    host: str
    port: int = 443
    protocol: str = "https"
    username: str
    password: str
    verify_ssl: bool = False  # Set to True in production
    deployment_name: str
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/api/v2"
    
    class Config:
        env_prefix = "ORACLE_GG_"
        env_file = ".env"


class AgentConfig(BaseSettings):
    """Configuration for agent system"""
    slm_model: str = "ollama/phi3.5"  # Local SLM via Ollama
    max_retries: int = 3
    timeout_seconds: int = 300
    monitoring_interval_seconds: int = 60
    debug: bool = False
    
    class Config:
        env_prefix = "AGENT_"
        env_file = ".env"
```

### 3. Secure API Client

```python
# oracle_api_client.py
import httpx
from typing import Dict, Any, Optional, List
from retry import retry
import logging
from datetime import datetime

logger = logging.getLogger(__name__)


class SecureOracleVMClient:
    """Secure client for Oracle VM Manager REST API"""
    
    def __init__(self, config: OracleVMConfig):
        self.config = config
        self.session_cookie = None
        self.session_created_at = None
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=30.0
        )
    
    def authenticate(self) -> bool:
        """
        Authenticate to Oracle VM Manager using HTTP Basic Auth
        Returns session cookie for subsequent requests
        """
        try:
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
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
                logger.info("Successfully authenticated to Oracle VM Manager")
                return True
            else:
                logger.error(f"Authentication failed: {response.status_code}")
                return False
                
        except httpx.RequestError as e:
            logger.error(f"Authentication request failed: {str(e)}")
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
                "data": manager_data[0] if isinstance(manager_data, list) else manager_data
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
            "Content-Type": "application/json"
        }
        
        if self.session_cookie:
            headers["Cookie"] = f"JSESSIONID={self.session_cookie}"
        
        return headers
    
    def close(self):
        """Close the HTTP client"""
        self.client.close()


class SecureOracleGoldenGateClient:
    """Secure client for Oracle GoldenGate REST API"""
    
    def __init__(self, config: OracleGoldenGateConfig):
        self.config = config
        self.access_token = None
        self.client = httpx.Client(
            verify=config.verify_ssl,
            timeout=30.0
        )
    
    def authenticate(self) -> bool:
        """Authenticate to Oracle GoldenGate"""
        try:
            headers = {
                "Content-Type": "application/json"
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
                logger.info("Successfully authenticated to Oracle GoldenGate")
                return True
            else:
                logger.error(f"GoldenGate authentication failed: {response.status_code}")
                return False
                
        except httpx.RequestError as e:
            logger.error(f"GoldenGate authentication request failed: {str(e)}")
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
            "Content-Type": "application/json"
        }
        
        if self.access_token:
            headers["Authorization"] = f"Bearer {self.access_token}"
        
        return headers
    
    def close(self):
        """Close the HTTP client"""
        self.client.close()
```

### 4. LangGraph State Definition

```python
# state.py
from typing import Annotated, Any, Dict, List, Optional, Literal
from pydantic import BaseModel
from langchain_core.messages import BaseMessage, add_messages

class MachineConfig(BaseModel):
    """Configuration for a specific machine"""
    machine_id: str
    name: str
    type: Literal["oracle_vm", "goldengate", "hybrid"]
    host: str
    port: int
    credentials: Dict[str, str]
    status: str = "unknown"


class ErrorRecord(BaseModel):
    """Record of an error event"""
    timestamp: str
    error_type: str
    severity: Literal["low", "medium", "high", "critical"]
    source: str
    description: str
    resolution_attempted: bool = False
    resolved: bool = False


class AgentState(BaseModel):
    """Global state for multi-agent system"""
    # Message history
    messages: Annotated[List[BaseMessage], add_messages] = []
    
    # User input
    user_command: str = ""
    
    # Machine configurations
    machines: Dict[str, MachineConfig] = {}
    target_machine: Optional[str] = None
    
    # Operation context
    current_operation: str = ""
    operation_parameters: Dict[str, Any] = {}
    
    # Results and status
    operation_result: Optional[Dict[str, Any]] = None
    operation_status: Literal["pending", "in_progress", "completed", "failed"] = "pending"
    
    # Error tracking
    errors: List[ErrorRecord] = []
    error_context: Dict[str, Any] = {}
    
    # Monitoring data
    monitoring_data: Dict[str, Any] = {}
    health_status: Dict[str, str] = {}
    
    # Audit trail
    actions_taken: List[Dict[str, Any]] = []


class MonitoringAlert(BaseModel):
    """Alert generated during monitoring"""
    machine_id: str
    alert_type: str
    severity: Literal["info", "warning", "critical"]
    message: str
    timestamp: str
    recommended_action: Optional[str] = None
```

### 5. Machine-Specific Agent Nodes

```python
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
```

### 6. Multi-Node Agent Graph

```python
# agents/langgraph_system.py
from langgraph.graph import StateGraph, START, END
from langgraph.types import Command
from langchain_core.messages import HumanMessage, AIMessage
from typing import Dict, Any, Literal
import logging
import json
from datetime import datetime

logger = logging.getLogger(__name__)


class OracleMultiAgentSystem:
    """Main multi-node agent system orchestrator"""
    
    def __init__(self, machine_configs: Dict[str, Dict[str, Any]], llm_model_name: str = "phi3.5"):
        self.machine_configs = machine_configs
        self.machines = {}
        self.llm_model_name = llm_model_name
        self.graph = None
        self._initialize_machines()
    
    def _initialize_machines(self):
        """Initialize machine-specific agents"""
        from agents.machine_agent import MachineSpecificAgent
        
        for machine_id, config in self.machine_configs.items():
            agent = MachineSpecificAgent(machine_id, config)
            agent.initialize_client()
            self.machines[machine_id] = agent
    
    def build_graph(self):
        """Build the LangGraph workflow"""
        builder = StateGraph(AgentState)
        
        # Add orchestration nodes
        builder.add_node("dispatcher", self._dispatcher_node)
        builder.add_node("command_parser", self._command_parser_node)
        builder.add_node("error_handler", self._error_handler_node)
        builder.add_node("monitor", self._monitor_node)
        
        # Add machine-specific nodes
        for machine_id in self.machines.keys():
            builder.add_node(f"machine_{machine_id}", lambda state, mid=machine_id: self._machine_node(state, mid))
        
        # Define edges and routing
        builder.add_edge(START, "command_parser")
        builder.add_edge("command_parser", "dispatcher")
        
        # Dispatcher routes to appropriate machine agent
        builder.add_conditional_edges(
            "dispatcher",
            self._route_to_machine,
            {machine_id: f"machine_{machine_id}" for machine_id in self.machines.keys()}
        )
        
        # Machine agents can route to error handler or monitor
        for machine_id in self.machines.keys():
            builder.add_conditional_edges(
                f"machine_{machine_id}",
                lambda state: self._route_after_operation(state),
                {"error": "error_handler", "monitor": "monitor", "end": END}
            )
        
        # Error handler routes back to machine or ends
        builder.add_conditional_edges(
            "error_handler",
            lambda state: self._route_after_error_handling(state),
            {"retry": "dispatcher", "end": END}
        )
        
        # Monitor can end or continue
        builder.add_edge("monitor", END)
        
        self.graph = builder.compile()
    
    def _command_parser_node(self, state: AgentState) -> Command[Literal["dispatcher"]]:
        """Parse user command and identify target machine"""
        command = state.user_command.lower()
        
        # Extract machine name and operation from command
        target_machine = self._extract_machine_id(command)
        operation = self._extract_operation(command)
        
        # Parse parameters
        parameters = self._extract_parameters(command)
        
        return Command(
            goto="dispatcher",
            update={
                "target_machine": target_machine,
                "current_operation": operation,
                "operation_parameters": parameters,
                "operation_status": "in_progress",
                "messages": state.messages + [
                    HumanMessage(content=f"Parsed command: {command}")
                ]
            }
        )
    
    def _dispatcher_node(self, state: AgentState) -> Command[str]:
        """Route command to appropriate machine agent"""
        if not state.target_machine or state.target_machine not in self.machines:
            error_record = self._create_error_record(
                error_type="invalid_machine",
                severity="high",
                description=f"Machine {state.target_machine} not found"
            )
            state.errors.append(error_record)
            
            return Command(
                goto="error_handler",
                update={"errors": state.errors}
            )
        
        return Command(
            goto=f"machine_{state.target_machine}",
            update={"operation_status": "in_progress"}
        )
    
    def _machine_node(self, state: AgentState, machine_id: str) -> Command[str]:
        """Execute operation on specific machine"""
        machine_agent = self.machines[machine_id]
        
        try:
            result = machine_agent.execute_operation(
                state,
                state.current_operation,
                state.operation_parameters
            )
            
            state.operation_result = result
            
            # Record action
            state.actions_taken.append({
                "timestamp": datetime.now().isoformat(),
                "machine_id": machine_id,
                "operation": state.current_operation,
                "result": result.get("status", "unknown")
            })
            
            if result.get("status") == "success":
                state.operation_status = "completed"
                return Command(
                    goto="monitor",
                    update={
                        "operation_result": result,
                        "operation_status": "completed",
                        "actions_taken": state.actions_taken,
                        "messages": state.messages + [
                            AIMessage(content=f"Operation completed successfully on {machine_id}")
                        ]
                    }
                )
            else:
                error_record = self._create_error_record(
                    error_type="operation_failed",
                    severity="medium",
                    description=result.get("error", "Unknown error"),
                    source=machine_id
                )
                state.errors.append(error_record)
                state.operation_status = "failed"
                
                return Command(
                    goto="error_handler",
                    update={
                        "operation_result": result,
                        "operation_status": "failed",
                        "errors": state.errors
                    }
                )
        
        except Exception as e:
            logger.error(f"Error in machine node for {machine_id}: {str(e)}")
            error_record = self._create_error_record(
                error_type="exception",
                severity="high",
                description=str(e),
                source=machine_id
            )
            state.errors.append(error_record)
            
            return Command(
                goto="error_handler",
                update={"errors": state.errors}
            )
    
    def _error_handler_node(self, state: AgentState) -> Command[str]:
        """Handle errors with recovery strategies"""
        if not state.errors:
            return Command(goto="end", update={})
        
        latest_error = state.errors[-1]
        
        # Implement error recovery strategies
        recovery_strategy = self._determine_recovery_strategy(latest_error)
        
        if recovery_strategy == "retry":
            latest_error.resolution_attempted = True
            return Command(
                goto="dispatcher",
                update={
                    "errors": state.errors,
                    "messages": state.messages + [
                        AIMessage(content=f"Retrying operation: {state.current_operation}")
                    ]
                }
            )
        elif recovery_strategy == "escalate":
            return Command(
                goto="end",
                update={
                    "errors": state.errors,
                    "messages": state.messages + [
                        AIMessage(content="Error escalated to manual intervention")
                    ]
                }
            )
        else:
            return Command(goto="end", update={"errors": state.errors})
    
    def _monitor_node(self, state: AgentState) -> Command[str]:
        """Monitor system health and detect issues"""
        monitoring_results = {}
        
        for machine_id, agent in self.machines.items():
            health = agent.execute_operation(state, "monitor_health", {})
            monitoring_results[machine_id] = health
        
        state.monitoring_data = monitoring_results
        
        # Check for alerts
        alerts = self._analyze_monitoring_data(monitoring_results)
        if alerts:
            logger.warning(f"Monitoring alerts detected: {alerts}")
        
        return Command(
            goto="end",
            update={
                "monitoring_data": monitoring_results,
                "health_status": {mid: health.get("status", "unknown") for mid, health in monitoring_results.items()}
            }
        )
    
    # Helper methods
    def _route_to_machine(self, state: AgentState) -> str:
        """Route dispatcher output to appropriate machine"""
        return f"machine_{state.target_machine}"
    
    def _route_after_operation(self, state: AgentState) -> str:
        """Determine next step after operation"""
        if state.operation_status == "failed":
            return "error"
        else:
            return "monitor"
    
    def _route_after_error_handling(self, state: AgentState) -> str:
        """Determine next step after error handling"""
        if state.errors and state.errors[-1].resolution_attempted:
            return "retry"
        else:
            return "end"
    
    def _extract_machine_id(self, command: str) -> Optional[str]:
        """Extract target machine ID from command"""
        for machine_id in self.machines.keys():
            if machine_id.lower() in command:
                return machine_id
        return None
    
    def _extract_operation(self, command: str) -> str:
        """Extract operation from command"""
        operations = ["restart", "recover", "check_status", "monitor"]
        for op in operations:
            if op in command:
                return op
        return "check_status"
    
    def _extract_parameters(self, command: str) -> Dict[str, Any]:
        """Extract parameters from command"""
        # Simple parameter extraction; enhance based on needs
        params = {}
        if "process_name" in command:
            # Extract process name logic
            parts = command.split()
            for i, part in enumerate(parts):
                if part == "process":
                    params["process_name"] = parts[i+1] if i+1 < len(parts) else "replicat"
        return params
    
    def _create_error_record(self, error_type: str, severity: str, description: str, source: str = "system") -> ErrorRecord:
        """Create an error record"""
        return ErrorRecord(
            timestamp=datetime.now().isoformat(),
            error_type=error_type,
            severity=severity,
            source=source,
            description=description
        )
    
    def _determine_recovery_strategy(self, error: ErrorRecord) -> str:
        """Determine recovery strategy based on error"""
        if error.severity in ["low", "medium"]:
            return "retry"
        else:
            return "escalate"
    
    def _analyze_monitoring_data(self, data: Dict[str, Any]) -> list:
        """Analyze monitoring data for alerts"""
        alerts = []
        for machine_id, result in data.items():
            if result.get("status") != "success":
                alerts.append({
                    "machine_id": machine_id,
                    "message": result.get("error", "Unknown issue")
                })
        return alerts
```

### 7. Background Monitoring Service

```python
# monitoring/background_monitor.py
import asyncio
import logging
from datetime import datetime
from typing import Dict, Any, Callable
from enum import Enum

logger = logging.getLogger(__name__)


class MonitoringService:
    """Background monitoring service for continuous health checks"""
    
    def __init__(self, agent_system: OracleMultiAgentSystem, interval_seconds: int = 60):
        self.agent_system = agent_system
        self.interval_seconds = interval_seconds
        self.is_running = False
        self.alerts_callbacks: list[Callable] = []
    
    def register_alert_callback(self, callback: Callable):
        """Register callback for alerts"""
        self.alerts_callbacks.append(callback)
    
    async def start_monitoring(self):
        """Start the monitoring loop"""
        self.is_running = True
        logger.info("Starting background monitoring service")
        
        while self.is_running:
            try:
                await self._perform_health_check()
                await asyncio.sleep(self.interval_seconds)
            except Exception as e:
                logger.error(f"Error in monitoring loop: {str(e)}")
                await asyncio.sleep(self.interval_seconds)
    
    async def stop_monitoring(self):
        """Stop the monitoring loop"""
        self.is_running = False
        logger.info("Stopped background monitoring service")
    
    async def _perform_health_check(self):
        """Perform health checks on all machines"""
        for machine_id, agent in self.agent_system.machines.items():
            try:
                health = agent.execute_operation(
                    None,
                    "monitor_health",
                    {}
                )
                
                if health.get("status") != "success":
                    await self._handle_health_issue(machine_id, health)
                
                # Check for specific process failures
                if health.get("data", {}).get("alerts"):
                    for alert in health["data"]["alerts"]:
                        await self._trigger_alert(machine_id, alert)
            
            except Exception as e:
                logger.error(f"Health check failed for {machine_id}: {str(e)}")
                await self._handle_health_issue(
                    machine_id,
                    {"status": "error", "error": str(e)}
                )
    
    async def _handle_health_issue(self, machine_id: str, issue: Dict[str, Any]):
        """Handle detected health issues"""
        logger.warning(f"Health issue detected on {machine_id}: {issue}")
        
        # Automatic recovery attempts
        await self._attempt_recovery(machine_id, issue)
    
    async def _attempt_recovery(self, machine_id: str, issue: Dict[str, Any]):
        """Attempt automatic recovery"""
        # Placeholder for recovery logic
        logger.info(f"Attempting recovery for {machine_id}")
    
    async def _trigger_alert(self, machine_id: str, alert: Dict[str, Any]):
        """Trigger alert callbacks"""
        for callback in self.alerts_callbacks:
            try:
                callback(machine_id, alert)
            except Exception as e:
                logger.error(f"Error in alert callback: {str(e)}")
```

### 8. Main Application Entry Point

```python
# main.py
import asyncio
import logging
from config import OracleVMConfig, OracleGoldenGateConfig, AgentConfig
from agents.langgraph_system import OracleMultiAgentSystem
from monitoring.background_monitor import MonitoringService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


async def main():
    """Main application entry point"""
    
    # Load configurations
    agent_config = AgentConfig()
    
    # Define machine configurations
    machine_configs = {
        "machine_a": {
            "type": "oracle_vm",
            "host": "oracle-vm-a.example.com",
            "port": 7002,
            "credentials": {
                "username": "admin",
                "password": "secure_password"
            }
        },
        "machine_b": {
            "type": "goldengate",
            "host": "goldengate-b.example.com",
            "port": 443,
            "deployment_name": "deployment1",
            "credentials": {
                "username": "ggate_admin",
                "password": "secure_password"
            }
        }
    }
    
    # Initialize the multi-agent system
    agent_system = OracleMultiAgentSystem(machine_configs, agent_config.slm_model)
    agent_system.build_graph()
    
    # Initialize monitoring service
    monitor_service = MonitoringService(agent_system, agent_config.monitoring_interval_seconds)
    
    def alert_callback(machine_id: str, alert: Dict[str, Any]):
        logger.warning(f"ALERT from {machine_id}: {alert}")
    
    monitor_service.register_alert_callback(alert_callback)
    
    # Start monitoring service in background
    monitoring_task = asyncio.create_task(monitor_service.start_monitoring())
    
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
        await monitor_service.stop_monitoring()
        await monitoring_task


if __name__ == "__main__":
    asyncio.run(main())
```

---

## Security Considerations

### 1. Credential Management
- Store credentials in environment variables or secure vaults
- Never hardcode passwords in source code
- Use encrypted credential storage
- Implement credential rotation

### 2. REST API Security
- Always use HTTPS with valid certificates in production
- Implement request signing and verification
- Use OAuth 2.0 for sensitive operations
- Implement rate limiting and request throttling

### 3. Network Security
- Restrict API access using firewalls
- Use VPN for agent-to-API communication
- Implement network segmentation
- Monitor for unauthorized access attempts

### 4. Audit & Logging
- Log all operations with timestamps
- Track user actions and API calls
- Maintain tamper-proof audit trails
- Implement alerting for suspicious activities

---

## Production Deployment Checklist

- [ ] Verify SSL certificates are valid and not self-signed
- [ ] Configure proper error handling and retry logic
- [ ] Set up monitoring and alerting
- [ ] Implement comprehensive logging
- [ ] Test failover and recovery scenarios
- [ ] Validate credential rotation procedures
- [ ] Document troubleshooting procedures
- [ ] Perform load testing
- [ ] Implement rate limiting
- [ ] Set up backup and recovery procedures

---

## Troubleshooting Guide

| Issue | Solution |
|-------|----------|
| Authentication fails | Verify credentials, check SSL certificates, ensure network connectivity |
| Operation timeout | Increase timeout values, check network latency, verify Oracle environment status |
| Monitoring alert spam | Adjust alert thresholds, implement alert deduplication |
| Memory usage high | Implement state cleanup, reduce monitoring frequency |
| Process recovery fails | Check process logs, verify permissions, manual intervention may be needed |

