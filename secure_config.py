# secure_config.py
import os
import logging
from typing import Optional, Dict, Any
from cryptography.fernet import Fernet
from pydantic_settings import BaseSettings
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class CredentialManager:
    """Secure credential management with encryption support"""
    
    def __init__(self, encryption_key: Optional[str] = None):
        """Initialize credential manager with optional encryption key"""
        self.encryption_key = encryption_key or os.environ.get("CREDENTIAL_ENCRYPTION_KEY")
        self._cipher = None
        
        if self.encryption_key:
            try:
                self._cipher = Fernet(self.encryption_key.encode())
            except Exception as e:
                logger.error(f"Failed to initialize encryption: {str(e)}")
    
    def encrypt(self, value: str) -> str:
        """Encrypt a sensitive value"""
        if not self._cipher:
            logger.warning("Encryption not available, returning plaintext")
            return value
            
        try:
            return self._cipher.encrypt(value.encode()).decode()
        except Exception as e:
            logger.error(f"Encryption failed: {str(e)}")
            return value
    
    def decrypt(self, encrypted_value: str) -> str:
        """Decrypt an encrypted value"""
        if not self._cipher:
            logger.warning("Decryption not available, returning as-is")
            return encrypted_value
            
        try:
            return self._cipher.decrypt(encrypted_value.encode()).decode()
        except Exception as e:
            logger.error(f"Decryption failed: {str(e)}")
            return encrypted_value
    
    @staticmethod
    def generate_key() -> str:
        """Generate a new encryption key"""
        return Fernet.generate_key().decode()


class SecureOracleVMConfig(BaseSettings):
    """Secure configuration for Oracle VM Manager REST API"""
    host: str
    port: int = 7002
    protocol: str = "https"
    username: str
    password: str
    verify_ssl: bool = True  # Default to True for production
    token_expiry_minutes: int = 60
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/ovm/core/wsapi/rest"
    
    class Config:
        env_prefix = "ORACLE_VM_"
        env_file = ".env"
        secrets_dir = "/run/secrets"  # For Docker secrets


class SecureOracleGoldenGateConfig(BaseSettings):
    """Secure configuration for Oracle GoldenGate REST API"""
    host: str
    port: int = 443
    protocol: str = "https"
    username: str
    password: str
    verify_ssl: bool = True  # Default to True for production
    deployment_name: str
    token_expiry_minutes: int = 60
    
    @property
    def base_url(self) -> str:
        return f"{self.protocol}://{self.host}:{self.port}/api/v2"
    
    class Config:
        env_prefix = "ORACLE_GG_"
        env_file = ".env"
        secrets_dir = "/run/secrets"  # For Docker secrets


class SecureAgentConfig(BaseSettings):
    """Secure configuration for agent system"""
    slm_model: str = "ollama/phi3.5"  # Local SLM via Ollama
    max_retries: int = 3
    timeout_seconds: int = 300
    monitoring_interval_seconds: int = 60
    debug: bool = False
    
    # Security settings
    api_rate_limit: int = 100  # Requests per minute
    api_token_expiry_minutes: int = 60
    
    class Config:
        env_prefix = "AGENT_"
        env_file = ".env"
        secrets_dir = "/run/secrets"  # For Docker secrets


class TokenManager:
    """Manages authentication tokens with expiration"""
    
    def __init__(self, expiry_minutes: int = 60):
        self.expiry_minutes = expiry_minutes
        self.tokens: Dict[str, Dict[str, Any]] = {}
    
    def create_token(self, user_id: str, token_value: str) -> Dict[str, Any]:
        """Create a new token with expiration"""
        expiry = datetime.now() + timedelta(minutes=self.expiry_minutes)
        token_data = {
            "token": token_value,
            "expiry": expiry,
            "user_id": user_id
        }
        self.tokens[token_value] = token_data
        return token_data
    
    def validate_token(self, token: str) -> bool:
        """Validate if token exists and is not expired"""
        if token not in self.tokens:
            return False
            
        token_data = self.tokens[token]
        if datetime.now() > token_data["expiry"]:
            # Token expired, remove it
            self.tokens.pop(token, None)
            return False
            
        return True
    
    def refresh_token(self, token: str) -> Optional[Dict[str, Any]]:
        """Refresh token expiration if valid"""
        if not self.validate_token(token):
            return None
            
        token_data = self.tokens[token]
        token_data["expiry"] = datetime.now() + timedelta(minutes=self.expiry_minutes)
        return token_data
    
    def revoke_token(self, token: str) -> bool:
        """Revoke a token"""
        if token in self.tokens:
            self.tokens.pop(token)
            return True
        return False
