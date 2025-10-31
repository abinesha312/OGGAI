"""
Secure credential management for Oracle Agent
Handles encryption, storage, and rotation of sensitive credentials
"""
import os
import json
import base64
import logging
from typing import Dict, Any, Optional
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)

class CredentialManager:
    """Manages secure storage and retrieval of credentials"""
    
    def __init__(self, vault_path: str = None, master_key_env: str = "ORACLE_AGENT_MASTER_KEY"):
        """
        Initialize credential manager
        
        Args:
            vault_path: Path to credential vault file (defaults to .credential_vault)
            master_key_env: Environment variable name for master encryption key
        """
        self.vault_path = vault_path or os.path.join(os.path.dirname(__file__), ".credential_vault")
        self.master_key_env = master_key_env
        self._fernet = None
        self._vault_data = None
        
    def _initialize_encryption(self) -> None:
        """Initialize encryption using master key from environment"""
        master_key = os.environ.get(self.master_key_env)
        if not master_key:
            raise ValueError(f"Master encryption key not found in environment variable {self.master_key_env}")
        
        # Derive key using PBKDF2
        salt = b'oracle_agent_salt'  # In production, this should be stored securely
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(master_key.encode()))
        self._fernet = Fernet(key)
    
    def _load_vault(self) -> Dict[str, Any]:
        """Load credential vault from file"""
        if self._vault_data is not None:
            return self._vault_data
            
        if not os.path.exists(self.vault_path):
            self._vault_data = {
                "credentials": {},
                "metadata": {
                    "created_at": datetime.now().isoformat(),
                    "last_rotation": None
                }
            }
            return self._vault_data
            
        try:
            if self._fernet is None:
                self._initialize_encryption()
                
            with open(self.vault_path, 'rb') as f:
                encrypted_data = f.read()
                
            decrypted_data = self._fernet.decrypt(encrypted_data).decode('utf-8')
            self._vault_data = json.loads(decrypted_data)
            return self._vault_data
            
        except Exception as e:
            logger.error(f"Failed to load credential vault: {str(e)}")
            raise
    
    def _save_vault(self) -> None:
        """Save credential vault to file"""
        try:
            if self._fernet is None:
                self._initialize_encryption()
                
            if self._vault_data is None:
                self._vault_data = self._load_vault()
                
            encrypted_data = self._fernet.encrypt(json.dumps(self._vault_data).encode('utf-8'))
            
            # Create directory if it doesn't exist
            os.makedirs(os.path.dirname(self.vault_path), exist_ok=True)
            
            # Secure file permissions
            with open(self.vault_path, 'wb') as f:
                f.write(encrypted_data)
                
            # Set restrictive permissions on Unix-like systems
            if os.name == 'posix':
                os.chmod(self.vault_path, 0o600)
                
        except Exception as e:
            logger.error(f"Failed to save credential vault: {str(e)}")
            raise
    
    def store_credential(self, service_id: str, credential_type: str, value: str, 
                        expiry_days: int = 90) -> None:
        """
        Store a credential in the secure vault
        
        Args:
            service_id: Unique identifier for the service (e.g., 'oracle_vm_prod')
            credential_type: Type of credential (e.g., 'password', 'api_key')
            value: The credential value to store
            expiry_days: Number of days until credential expires
        """
        vault_data = self._load_vault()
        
        # Create service entry if it doesn't exist
        if service_id not in vault_data["credentials"]:
            vault_data["credentials"][service_id] = {}
            
        # Store credential with metadata
        expiry_date = (datetime.now() + timedelta(days=expiry_days)).isoformat()
        
        vault_data["credentials"][service_id][credential_type] = {
            "value": value,
            "created_at": datetime.now().isoformat(),
            "expires_at": expiry_date,
            "last_used": None
        }
        
        self._vault_data = vault_data
        self._save_vault()
        logger.info(f"Stored credential for {service_id}/{credential_type}")
    
    def get_credential(self, service_id: str, credential_type: str) -> Optional[str]:
        """
        Retrieve a credential from the secure vault
        
        Args:
            service_id: Unique identifier for the service
            credential_type: Type of credential to retrieve
            
        Returns:
            The credential value or None if not found
        """
        try:
            vault_data = self._load_vault()
            
            if (service_id not in vault_data["credentials"] or 
                credential_type not in vault_data["credentials"][service_id]):
                logger.warning(f"Credential not found: {service_id}/{credential_type}")
                return None
                
            credential = vault_data["credentials"][service_id][credential_type]
            
            # Check expiration
            if datetime.now().isoformat() > credential["expires_at"]:
                logger.warning(f"Credential expired: {service_id}/{credential_type}")
                
            # Update last used timestamp
            vault_data["credentials"][service_id][credential_type]["last_used"] = datetime.now().isoformat()
            self._vault_data = vault_data
            self._save_vault()
            
            return credential["value"]
            
        except Exception as e:
            logger.error(f"Error retrieving credential: {str(e)}")
            return None
    
    def rotate_credential(self, service_id: str, credential_type: str, new_value: str) -> bool:
        """
        Rotate a credential to a new value
        
        Args:
            service_id: Unique identifier for the service
            credential_type: Type of credential to rotate
            new_value: New value for the credential
            
        Returns:
            True if rotation was successful, False otherwise
        """
        try:
            vault_data = self._load_vault()
            
            if (service_id not in vault_data["credentials"] or 
                credential_type not in vault_data["credentials"][service_id]):
                logger.warning(f"Cannot rotate non-existent credential: {service_id}/{credential_type}")
                return False
            
            # Get current expiry settings
            current = vault_data["credentials"][service_id][credential_type]
            created = datetime.fromisoformat(current["created_at"])
            expires = datetime.fromisoformat(current["expires_at"])
            expiry_days = (expires - created).days
            
            # Store new credential
            self.store_credential(service_id, credential_type, new_value, expiry_days)
            
            # Update metadata
            vault_data["metadata"]["last_rotation"] = datetime.now().isoformat()
            self._vault_data = vault_data
            self._save_vault()
            
            logger.info(f"Rotated credential for {service_id}/{credential_type}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to rotate credential: {str(e)}")
            return False
    
    def list_credentials(self) -> Dict[str, Any]:
        """
        List all credentials (without values) and their metadata
        
        Returns:
            Dictionary of credential metadata
        """
        vault_data = self._load_vault()
        result = {}
        
        for service_id, creds in vault_data["credentials"].items():
            result[service_id] = {}
            for cred_type, details in creds.items():
                # Copy metadata without the actual value
                metadata = details.copy()
                metadata.pop("value")
                result[service_id][cred_type] = metadata
                
        return result
    
    def check_expiring_credentials(self, days_threshold: int = 7) -> Dict[str, Any]:
        """
        Check for credentials expiring soon
        
        Args:
            days_threshold: Number of days to consider "expiring soon"
            
        Returns:
            Dictionary of expiring credentials
        """
        vault_data = self._load_vault()
        expiring = {}
        threshold_date = (datetime.now() + timedelta(days=days_threshold)).isoformat()
        
        for service_id, creds in vault_data["credentials"].items():
            for cred_type, details in creds.items():
                if details["expires_at"] <= threshold_date:
                    if service_id not in expiring:
                        expiring[service_id] = {}
                    expiring[service_id][cred_type] = {
                        "expires_at": details["expires_at"]
                    }
                    
        return expiring
