# monitoring/secure_monitor.py
import asyncio
import logging
import json
import hashlib
import os
from datetime import datetime, timedelta
from typing import Dict, Any, Callable, List, Optional
from enum import Enum
import uuid

logger = logging.getLogger(__name__)


class AlertSeverity(Enum):
    """Alert severity levels"""
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class AuditLogEntry:
    """Tamper-proof audit log entry"""
    
    def __init__(self, 
                event_type: str, 
                machine_id: str, 
                data: Dict[str, Any],
                user_id: Optional[str] = None):
        """
        Create a new audit log entry
        
        Args:
            event_type: Type of event (e.g., auth, operation, alert)
            machine_id: ID of the machine involved
            data: Event data
            user_id: Optional user ID who triggered the event
        """
        self.timestamp = datetime.now().isoformat()
        self.event_id = str(uuid.uuid4())
        self.event_type = event_type
        self.machine_id = machine_id
        self.data = data
        self.user_id = user_id
        self.previous_hash = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert entry to dictionary"""
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "machine_id": self.machine_id,
            "user_id": self.user_id,
            "data": self.data,
            "previous_hash": self.previous_hash
        }
    
    def compute_hash(self) -> str:
        """Compute hash of this entry"""
        entry_json = json.dumps(self.to_dict(), sort_keys=True)
        return hashlib.sha256(entry_json.encode()).hexdigest()


class SecureAuditLogger:
    """Tamper-proof audit logging system"""
    
    def __init__(self, log_file: str = "audit_log.jsonl"):
        """
        Initialize audit logger
        
        Args:
            log_file: Path to audit log file
        """
        self.log_file = log_file
        self.last_hash = None
        self._ensure_log_file()
    
    def _ensure_log_file(self):
        """Ensure log file exists and load last hash if available"""
        if os.path.exists(self.log_file) and os.path.getsize(self.log_file) > 0:
            with open(self.log_file, 'r') as f:
                # Get the last line
                for line in f:
                    last_line = line
                
                try:
                    entry = json.loads(last_line)
                    self.last_hash = entry.get("hash")
                except json.JSONDecodeError:
                    logger.error("Failed to parse last audit log entry")
    
    def log_event(self, entry: AuditLogEntry) -> bool:
        """
        Log an event to the audit log
        
        Args:
            entry: Audit log entry
            
        Returns:
            Success status
        """
        # Set previous hash to maintain chain
        entry.previous_hash = self.last_hash
        
        # Compute new hash
        entry_hash = entry.compute_hash()
        self.last_hash = entry_hash
        
        # Write to log file
        try:
            with open(self.log_file, 'a') as f:
                log_data = entry.to_dict()
                log_data["hash"] = entry_hash
                f.write(json.dumps(log_data) + "\n")
            return True
        except Exception as e:
            logger.error(f"Failed to write audit log: {str(e)}")
            return False
    
    def verify_integrity(self) -> bool:
        """
        Verify the integrity of the audit log
        
        Returns:
            True if log is intact, False if tampered
        """
        if not os.path.exists(self.log_file):
            return True  # No log file yet
        
        previous_hash = None
        with open(self.log_file, 'r') as f:
            for line_num, line in enumerate(f):
                try:
                    entry = json.loads(line)
                    
                    # Check previous hash
                    if previous_hash is not None and entry.get("previous_hash") != previous_hash:
                        logger.error(f"Audit log integrity check failed at line {line_num+1}")
                        return False
                    
                    # Verify hash
                    stored_hash = entry.pop("hash", None)
                    if stored_hash is None:
                        logger.error(f"Missing hash in audit log at line {line_num+1}")
                        return False
                    
                    # Compute hash without the hash field
                    entry_json = json.dumps(entry, sort_keys=True)
                    computed_hash = hashlib.sha256(entry_json.encode()).hexdigest()
                    
                    if computed_hash != stored_hash:
                        logger.error(f"Hash mismatch in audit log at line {line_num+1}")
                        return False
                    
                    previous_hash = stored_hash
                    
                except json.JSONDecodeError:
                    logger.error(f"Invalid JSON in audit log at line {line_num+1}")
                    return False
        
        return True


class SecureMonitoringService:
    """Enhanced secure background monitoring service with audit logging"""
    
    def __init__(self, agent_system, interval_seconds: int = 60):
        """
        Initialize monitoring service
        
        Args:
            agent_system: Reference to agent system
            interval_seconds: Monitoring interval in seconds
        """
        self.agent_system = agent_system
        self.interval_seconds = interval_seconds
        self.is_running = False
        self.alerts_callbacks: List[Callable] = []
        
        # Initialize audit logger
        self.audit_logger = SecureAuditLogger()
        
        # Alert deduplication
        self.recent_alerts = {}
        self.alert_dedup_window = 300  # seconds
    
    def register_alert_callback(self, callback: Callable):
        """Register callback for alerts"""
        self.alerts_callbacks.append(callback)
    
    async def start_monitoring(self):
        """Start the monitoring loop with audit logging"""
        self.is_running = True
        logger.info("Starting secure background monitoring service")
        
        # Log service start
        start_entry = AuditLogEntry(
            event_type="service",
            machine_id="system",
            data={"action": "start_monitoring", "interval": self.interval_seconds}
        )
        self.audit_logger.log_event(start_entry)
        
        while self.is_running:
            try:
                await self._perform_health_check()
                await asyncio.sleep(self.interval_seconds)
            except Exception as e:
                logger.error(f"Error in monitoring loop: {str(e)}")
                
                # Log error
                error_entry = AuditLogEntry(
                    event_type="error",
                    machine_id="system",
                    data={"error": str(e), "component": "monitoring_loop"}
                )
                self.audit_logger.log_event(error_entry)
                
                await asyncio.sleep(self.interval_seconds)
    
    async def stop_monitoring(self):
        """Stop the monitoring loop with audit logging"""
        self.is_running = False
        logger.info("Stopped secure background monitoring service")
        
        # Log service stop
        stop_entry = AuditLogEntry(
            event_type="service",
            machine_id="system",
            data={"action": "stop_monitoring"}
        )
        self.audit_logger.log_event(stop_entry)
    
    async def _perform_health_check(self):
        """Perform health checks on all machines with audit logging"""
        for machine_id, agent in self.agent_system.machines.items():
            try:
                # Log health check start
                check_start_entry = AuditLogEntry(
                    event_type="health_check",
                    machine_id=machine_id,
                    data={"action": "start_check"}
                )
                self.audit_logger.log_event(check_start_entry)
                
                health = agent.execute_operation(
                    None,
                    "monitor_health",
                    {}
                )
                
                # Log health check result
                check_result_entry = AuditLogEntry(
                    event_type="health_check",
                    machine_id=machine_id,
                    data={
                        "status": health.get("status"),
                        "timestamp": datetime.now().isoformat()
                    }
                )
                self.audit_logger.log_event(check_result_entry)
                
                if health.get("status") != "success":
                    await self._handle_health_issue(machine_id, health)
                
                # Check for specific process failures
                if health.get("data", {}).get("alerts"):
                    for alert in health["data"]["alerts"]:
                        # Deduplicate alerts
                        if not self._is_duplicate_alert(machine_id, alert):
                            await self._trigger_alert(machine_id, alert)
            
            except Exception as e:
                logger.error(f"Health check failed for {machine_id}: {str(e)}")
                
                # Log health check error
                error_entry = AuditLogEntry(
                    event_type="health_check_error",
                    machine_id=machine_id,
                    data={"error": str(e)}
                )
                self.audit_logger.log_event(error_entry)
                
                await self._handle_health_issue(
                    machine_id,
                    {"status": "error", "error": str(e)}
                )
    
    def _is_duplicate_alert(self, machine_id: str, alert: Dict[str, Any]) -> bool:
        """
        Check if an alert is a duplicate within the deduplication window
        
        Args:
            machine_id: Machine ID
            alert: Alert data
            
        Returns:
            True if duplicate, False otherwise
        """
        # Create alert key
        alert_type = alert.get("alert_type", "unknown")
        alert_key = f"{machine_id}:{alert_type}"
        
        # Check if we've seen this alert recently
        current_time = datetime.now()
        if alert_key in self.recent_alerts:
            last_time = self.recent_alerts[alert_key]
            if (current_time - last_time).total_seconds() < self.alert_dedup_window:
                logger.debug(f"Suppressing duplicate alert: {alert_key}")
                return True
        
        # Not a duplicate or outside window, update last seen time
        self.recent_alerts[alert_key] = current_time
        return False
    
    async def _handle_health_issue(self, machine_id: str, issue: Dict[str, Any]):
        """Handle detected health issues with audit logging"""
        logger.warning(f"Health issue detected on {machine_id}: {issue}")
        
        # Log health issue
        issue_entry = AuditLogEntry(
            event_type="health_issue",
            machine_id=machine_id,
            data={
                "issue": issue,
                "timestamp": datetime.now().isoformat()
            }
        )
        self.audit_logger.log_event(issue_entry)
        
        # Automatic recovery attempts
        await self._attempt_recovery(machine_id, issue)
    
    async def _attempt_recovery(self, machine_id: str, issue: Dict[str, Any]):
        """Attempt automatic recovery with audit logging"""
        logger.info(f"Attempting recovery for {machine_id}")
        
        # Log recovery attempt
        recovery_entry = AuditLogEntry(
            event_type="recovery_attempt",
            machine_id=machine_id,
            data={
                "issue": issue,
                "timestamp": datetime.now().isoformat()
            }
        )
        self.audit_logger.log_event(recovery_entry)
        
        # Recovery logic would go here
        # ...
        
        # Log recovery result
        result_entry = AuditLogEntry(
            event_type="recovery_result",
            machine_id=machine_id,
            data={
                "status": "attempted",
                "timestamp": datetime.now().isoformat()
            }
        )
        self.audit_logger.log_event(result_entry)
    
    async def _trigger_alert(self, machine_id: str, alert: Dict[str, Any]):
        """Trigger alert callbacks with audit logging"""
        # Log alert
        alert_entry = AuditLogEntry(
            event_type="alert",
            machine_id=machine_id,
            data=alert
        )
        self.audit_logger.log_event(alert_entry)
        
        # Call registered callbacks
        for callback in self.alerts_callbacks:
            try:
                callback(machine_id, alert)
            except Exception as e:
                logger.error(f"Error in alert callback: {str(e)}")
                
                # Log callback error
                error_entry = AuditLogEntry(
                    event_type="callback_error",
                    machine_id=machine_id,
                    data={"error": str(e), "alert": alert}
                )
                self.audit_logger.log_event(error_entry)
