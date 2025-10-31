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
