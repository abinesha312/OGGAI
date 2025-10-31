# config.py
from pydantic_settings import BaseSettings
from typing import Optional, Dict, Any
import os
import logging
from security.credential_manager import CredentialManager

logger = logging.getLogger(__name__)

# Initialize credential manager
credential_manager = CredentialManager()

class OracleVMConfig(BaseSettings):
    """Configuration for Oracle VM Manager REST API"""
    host: str
    port: int = 7002
    protocol: str = "https"
    username: str = ""  # Will be loaded from credential manager
    password: str = ""  # Will be loaded from credential manager
    verify_ssl: bool = True  # Always use SSL verification in production
    service_id: str = "oracle_vm"  # Service ID for credential manager
    request_timeout: int = 60  # Request timeout in seconds
    rate_limit_per_minute: int = 100  # API rate limiting
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/ovm/core/wsapi/rest"
    
    def load_credentials(self) -> None:
        """Load credentials from secure credential manager"""
        try:
            self.username = credential_manager.get_credential(self.service_id, "username") or self.username
            self.password = credential_manager.get_credential(self.service_id, "password") or self.password
            
            if not self.username or not self.password:
                logger.warning(f"Credentials for {self.service_id} not found in credential manager")
        except Exception as e:
            logger.error(f"Failed to load credentials: {str(e)}")
    
    class Config:
        env_prefix = "ORACLE_VM_"
        env_file = ".env"


class OracleGoldenGateConfig(BaseSettings):
    """Configuration for Oracle GoldenGate REST API"""
    host: str
    port: int = 443
    protocol: str = "https"
    username: str = ""  # Will be loaded from credential manager
    password: str = ""  # Will be loaded from credential manager
    verify_ssl: bool = True  # Always use SSL verification in production
    deployment_name: str
    service_id: str = "oracle_gg"  # Service ID for credential manager
    request_timeout: int = 60  # Request timeout in seconds
    rate_limit_per_minute: int = 100  # API rate limiting
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/api/v2"
    
    def load_credentials(self) -> None:
        """Load credentials from secure credential manager"""
        try:
            self.username = credential_manager.get_credential(self.service_id, "username") or self.username
            self.password = credential_manager.get_credential(self.service_id, "password") or self.password
            
            if not self.username or not self.password:
                logger.warning(f"Credentials for {self.service_id} not found in credential manager")
        except Exception as e:
            logger.error(f"Failed to load credentials: {str(e)}")
    
    class Config:
        env_prefix = "ORACLE_GG_"
        env_file = ".env"


class SecurityConfig(BaseSettings):
    """Security configuration for the agent system"""
    api_key_required: bool = True
    api_key_header: str = "X-API-Key"
    api_key: str = ""  # Will be loaded from credential manager
    request_signing_enabled: bool = True
    allowed_ip_ranges: list[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    vpn_required: bool = True
    
    def load_api_key(self) -> None:
        """Load API key from credential manager"""
        try:
            self.api_key = credential_manager.get_credential("agent_system", "api_key") or self.api_key
        except Exception as e:
            logger.error(f"Failed to load API key: {str(e)}")
    
    class Config:
        env_prefix = "SECURITY_"
        env_file = ".env"


class AgentConfig(BaseSettings):
    """Configuration for agent system"""
    slm_model: str = "ollama/phi3.5"  # Local SLM via Ollama
    max_retries: int = 3
    timeout_seconds: int = 300
    monitoring_interval_seconds: int = 60
    debug: bool = False
    log_level: str = "INFO"
    log_file: str = "logs/agent.log"
    audit_log_file: str = "logs/audit.log"
    
    class Config:
        env_prefix = "AGENT_"
        env_file = ".env"
