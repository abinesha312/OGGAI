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
