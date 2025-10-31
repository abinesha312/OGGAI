"""
Audit and Logging Module for Oracle Agent
Implements secure, tamper-proof audit trails
"""
import os
import json
import logging
import hashlib
from typing import Dict, Any, Optional, List
from datetime import datetime
import uuid
from logging.handlers import RotatingFileHandler
import threading

# Create loggers
logger = logging.getLogger(__name__)
audit_logger = logging.getLogger("audit")

class SecureAuditLogger:
    """Implements secure, tamper-proof audit logging"""
    
    def __init__(self, log_file: str = "logs/audit.log", max_size_mb: int = 10, backup_count: int = 5):
        """
        Initialize audit logger
        
        Args:
            log_file: Path to audit log file
            max_size_mb: Maximum size of log file in MB before rotation
            backup_count: Number of backup files to keep
        """
        self.log_file = log_file
        self.max_size_mb = max_size_mb
        self.backup_count = backup_count
        self.chain_hash = None
        self.lock = threading.Lock()
        
        # Ensure log directory exists
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Set up audit logger
        self._setup_audit_logger()
        
        # Initialize hash chain from existing log if available
        self._initialize_hash_chain()
    
    def _setup_audit_logger(self) -> None:
        """Set up audit logger with rotating file handler"""
        handler = RotatingFileHandler(
            self.log_file,
            maxBytes=self.max_size_mb * 1024 * 1024,
            backupCount=self.backup_count
        )
        
        formatter = logging.Formatter(
            '%(asctime)s|%(levelname)s|%(message)s',
            datefmt='%Y-%m-%dT%H:%M:%S.%fZ'
        )
        
        handler.setFormatter(formatter)
        audit_logger.addHandler(handler)
        audit_logger.setLevel(logging.INFO)
        
        # Prevent propagation to root logger
        audit_logger.propagate = False
    
    def _initialize_hash_chain(self) -> None:
        """Initialize hash chain from existing log file"""
        if not os.path.exists(self.log_file) or os.path.getsize(self.log_file) == 0:
            self.chain_hash = hashlib.sha256(b"INITIAL").hexdigest()
            return
            
        try:
            # Read the last line of the log file
            with open(self.log_file, 'rb') as f:
                # Seek to end of file
                f.seek(0, os.SEEK_END)
                file_size = f.tell()
                
                # Read last 4KB or entire file if smaller
                read_size = min(4096, file_size)
                f.seek(-read_size, os.SEEK_END)
                
                # Read chunk and split into lines
                chunk = f.read(read_size).decode('utf-8')
                lines = chunk.split('\n')
                
                # Get last non-empty line
                last_line = next((line for line in reversed(lines) if line.strip()), None)
                
                if last_line:
                    # Extract hash from last entry
                    parts = last_line.split('|', 2)
                    if len(parts) >= 3:
                        message = parts[2]
                        try:
                            entry = json.loads(message)
                            self.chain_hash = entry.get("chain_hash")
                        except json.JSONDecodeError:
                            pass
            
            # If we couldn't extract a hash, use default
            if not self.chain_hash:
                self.chain_hash = hashlib.sha256(b"INITIAL").hexdigest()
                
        except Exception as e:
            logger.error(f"Error initializing hash chain: {str(e)}")
            self.chain_hash = hashlib.sha256(b"INITIAL").hexdigest()
    
    def log_event(self, event_type: str, user: str, action: str, details: Dict[str, Any], 
                 severity: str = "info") -> str:
        """
        Log an audit event with tamper-proof chain
        
        Args:
            event_type: Type of event (e.g., "authentication", "operation")
            user: User or system component that performed the action
            action: Description of the action
            details: Additional details about the event
            severity: Event severity (info, warning, error, critical)
            
        Returns:
            Event ID of the logged event
        """
        with self.lock:
            # Generate event ID
            event_id = str(uuid.uuid4())
            
            # Create event record
            timestamp = datetime.utcnow().isoformat() + "Z"
            event = {
                "event_id": event_id,
                "timestamp": timestamp,
                "event_type": event_type,
                "user": user,
                "action": action,
                "details": details,
                "severity": severity,
                "previous_hash": self.chain_hash
            }
            
            # Calculate new hash including previous hash
            event_str = json.dumps(event, sort_keys=True)
            new_hash = hashlib.sha256(
                (self.chain_hash + event_str).encode()
            ).hexdigest()
            
            # Update event with new hash
            event["chain_hash"] = new_hash
            
            # Log the event
            log_level = getattr(logging, severity.upper(), logging.INFO)
            audit_logger.log(log_level, json.dumps(event))
            
            # Update chain hash
            self.chain_hash = new_hash
            
            return event_id
    
    def verify_log_integrity(self, start_index: int = 0, end_index: Optional[int] = None) -> Dict[str, Any]:
        """
        Verify integrity of audit log chain
        
        Args:
            start_index: Starting index in log file
            end_index: Ending index in log file (None for entire file)
            
        Returns:
            Dictionary with verification results
        """
        if not os.path.exists(self.log_file):
            return {
                "verified": False,
                "error": "Log file does not exist"
            }
            
        try:
            events = []
            with open(self.log_file, 'r') as f:
                for i, line in enumerate(f):
                    if i < start_index:
                        continue
                    if end_index is not None and i > end_index:
                        break
                        
                    parts = line.strip().split('|', 2)
                    if len(parts) >= 3:
                        try:
                            event = json.loads(parts[2])
                            events.append(event)
                        except json.JSONDecodeError:
                            continue
            
            # Verify hash chain
            if not events:
                return {
                    "verified": True,
                    "message": "No events to verify"
                }
                
            # Start with first event's previous hash
            current_hash = events[0]["previous_hash"]
            
            for event in events:
                # Check if previous hash matches
                if event["previous_hash"] != current_hash:
                    return {
                        "verified": False,
                        "error": f"Hash chain broken at event {event['event_id']}"
                    }
                    
                # Calculate expected hash
                event_copy = event.copy()
                event_copy.pop("chain_hash")
                event_str = json.dumps(event_copy, sort_keys=True)
                expected_hash = hashlib.sha256(
                    (current_hash + event_str).encode()
                ).hexdigest()
                
                # Check if hash matches
                if event["chain_hash"] != expected_hash:
                    return {
                        "verified": False,
                        "error": f"Invalid hash at event {event['event_id']}"
                    }
                    
                # Update current hash
                current_hash = event["chain_hash"]
            
            return {
                "verified": True,
                "message": f"Verified {len(events)} events"
            }
            
        except Exception as e:
            return {
                "verified": False,
                "error": f"Verification error: {str(e)}"
            }
    
    def search_audit_logs(self, filters: Dict[str, Any], 
                         start_time: Optional[str] = None, 
                         end_time: Optional[str] = None,
                         limit: int = 100) -> List[Dict[str, Any]]:
        """
        Search audit logs with filters
        
        Args:
            filters: Dictionary of field:value pairs to filter events
            start_time: ISO format start time filter
            end_time: ISO format end time filter
            limit: Maximum number of events to return
            
        Returns:
            List of matching audit events
        """
        if not os.path.exists(self.log_file):
            return []
            
        results = []
        try:
            with open(self.log_file, 'r') as f:
                for line in f:
                    parts = line.strip().split('|', 2)
                    if len(parts) >= 3:
                        try:
                            timestamp_str = parts[0]
                            event = json.loads(parts[2])
                            
                            # Apply time filters
                            if start_time and timestamp_str < start_time:
                                continue
                            if end_time and timestamp_str > end_time:
                                continue
                                
                            # Apply field filters
                            match = True
                            for field, value in filters.items():
                                if field in event:
                                    if isinstance(event[field], dict) and isinstance(value, dict):
                                        # For nested dictionaries, check if all filter key/values exist
                                        for k, v in value.items():
                                            if k not in event[field] or event[field][k] != v:
                                                match = False
                                                break
                                    elif event[field] != value:
                                        match = False
                                        break
                                else:
                                    match = False
                                    break
                                    
                            if match:
                                results.append(event)
                                if len(results) >= limit:
                                    break
                                    
                        except json.JSONDecodeError:
                            continue
                            
            return results
            
        except Exception as e:
            logger.error(f"Error searching audit logs: {str(e)}")
            return []


# Helper functions for application-wide audit logging
def log_authentication(username: str, success: bool, source_ip: str, details: Dict[str, Any] = None) -> str:
    """Log authentication event"""
    audit = SecureAuditLogger()
    return audit.log_event(
        event_type="authentication",
        user=username,
        action="login_success" if success else "login_failure",
        details={
            "source_ip": source_ip,
            "timestamp": datetime.utcnow().isoformat(),
            **(details or {})
        },
        severity="info" if success else "warning"
    )

def log_operation(username: str, operation: str, target: str, 
                 status: str, details: Dict[str, Any] = None) -> str:
    """Log operation event"""
    audit = SecureAuditLogger()
    severity = "error" if status == "failed" else "info"
    
    return audit.log_event(
        event_type="operation",
        user=username,
        action=operation,
        details={
            "target": target,
            "status": status,
            "timestamp": datetime.utcnow().isoformat(),
            **(details or {})
        },
        severity=severity
    )

def log_system_event(component: str, event_type: str, details: Dict[str, Any] = None) -> str:
    """Log system event"""
    audit = SecureAuditLogger()
    return audit.log_event(
        event_type="system",
        user=component,
        action=event_type,
        details={
            "timestamp": datetime.utcnow().isoformat(),
            **(details or {})
        },
        severity="info"
    )

def log_security_event(component: str, event_type: str, 
                      severity: str, details: Dict[str, Any] = None) -> str:
    """Log security event"""
    audit = SecureAuditLogger()
    return audit.log_event(
        event_type="security",
        user=component,
        action=event_type,
        details={
            "timestamp": datetime.utcnow().isoformat(),
            **(details or {})
        },
        severity=severity
    )
