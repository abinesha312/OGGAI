# credential_manager.py
import os
import logging
import base64
import json
from typing import Dict, Any, Optional
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class CredentialManager:
    """Enhanced secure credential management with encryption, rotation and vault support"""
    
    def __init__(self, encryption_key: Optional[str] = None, vault_url: Optional[str] = None):
        """
        Initialize credential manager with optional encryption key and vault URL
        
        Args:
            encryption_key: Base64-encoded encryption key or None to use env var
            vault_url: URL to credential vault service (e.g., HashiCorp Vault)
        """
        self.encryption_key = encryption_key or os.environ.get("CREDENTIAL_ENCRYPTION_KEY")
        self.vault_url = vault_url or os.environ.get("CREDENTIAL_VAULT_URL")
        self._cipher = None
        self.rotation_interval = timedelta(days=90)  # Default 90-day rotation
        self.last_rotation = None
        self.credential_cache = {}
        
        if self.encryption_key:
            try:
                self._cipher = Fernet(self.encryption_key.encode())
                logger.info("Encryption initialized successfully")
            except Exception as e:
                logger.error(f"Failed to initialize encryption: {str(e)}")
        else:
            logger.warning("No encryption key provided, credentials will not be encrypted")
    
    def encrypt(self, value: str) -> str:
        """
        Encrypt a sensitive value
        
        Args:
            value: Value to encrypt
            
        Returns:
            Encrypted value as string
        """
        if not value:
            return value
            
        if not self._cipher:
            logger.warning("Encryption not available, returning plaintext")
            return value
            
        try:
            return self._cipher.encrypt(value.encode()).decode()
        except Exception as e:
            logger.error(f"Encryption failed: {str(e)}")
            return value
    
    def decrypt(self, encrypted_value: str) -> str:
        """
        Decrypt an encrypted value
        
        Args:
            encrypted_value: Encrypted value to decrypt
            
        Returns:
            Decrypted value
        """
        if not encrypted_value:
            return encrypted_value
            
        if not self._cipher:
            logger.warning("Decryption not available, returning as-is")
            return encrypted_value
            
        try:
            return self._cipher.decrypt(encrypted_value.encode()).decode()
        except Exception as e:
            logger.error(f"Decryption failed: {str(e)}")
            return encrypted_value
    
    def store_credential(self, service: str, username: str, password: str) -> bool:
        """
        Store credential securely
        
        Args:
            service: Service name
            username: Username
            password: Password
            
        Returns:
            Success status
        """
        try:
            encrypted_password = self.encrypt(password)
            
            # If vault is configured, store there
            if self.vault_url:
                return self._store_in_vault(service, username, encrypted_password)
            
            # Otherwise store in local secure file
            credentials = self._load_credentials_file()
            if service not in credentials:
                credentials[service] = {}
            
            credentials[service][username] = {
                "password": encrypted_password,
                "created_at": datetime.now().isoformat(),
                "rotated_at": datetime.now().isoformat()
            }
            
            return self._save_credentials_file(credentials)
            
        except Exception as e:
            logger.error(f"Failed to store credential: {str(e)}")
            return False
    
    def get_credential(self, service: str, username: str) -> Optional[str]:
        """
        Get credential for service and username
        
        Args:
            service: Service name
            username: Username
            
        Returns:
            Password or None if not found
        """
        # Check cache first
        cache_key = f"{service}:{username}"
        if cache_key in self.credential_cache:
            return self.credential_cache[cache_key]
        
        try:
            # If vault is configured, get from there
            if self.vault_url:
                password = self._get_from_vault(service, username)
                if password:
                    # Cache for performance
                    self.credential_cache[cache_key] = password
                    return password
            
            # Otherwise get from local secure file
            credentials = self._load_credentials_file()
            if service in credentials and username in credentials[service]:
                encrypted_password = credentials[service][username].get("password")
                if encrypted_password:
                    password = self.decrypt(encrypted_password)
                    # Cache for performance
                    self.credential_cache[cache_key] = password
                    return password
            
            return None
            
        except Exception as e:
            logger.error(f"Failed to get credential: {str(e)}")
            return None
    
    def rotate_credential(self, service: str, username: str, new_password: Optional[str] = None) -> bool:
        """
        Rotate credential with new password
        
        Args:
            service: Service name
            username: Username
            new_password: New password (if None, only updates rotation timestamp)
            
        Returns:
            Success status
        """
        try:
            # If vault is configured, rotate there
            if self.vault_url:
                if new_password:
                    return self._store_in_vault(service, username, self.encrypt(new_password))
                return True
            
            # Otherwise rotate in local secure file
            credentials = self._load_credentials_file()
            if service not in credentials or username not in credentials[service]:
                logger.error(f"Credential not found for rotation: {service}/{username}")
                return False
            
            if new_password:
                credentials[service][username]["password"] = self.encrypt(new_password)
            
            credentials[service][username]["rotated_at"] = datetime.now().isoformat()
            
            # Update cache
            cache_key = f"{service}:{username}"
            if new_password:
                self.credential_cache[cache_key] = new_password
            
            return self._save_credentials_file(credentials)
            
        except Exception as e:
            logger.error(f"Failed to rotate credential: {str(e)}")
            return False
    
    def check_rotation_needed(self, service: str, username: str) -> bool:
        """
        Check if credential rotation is needed
        
        Args:
            service: Service name
            username: Username
            
        Returns:
            True if rotation is needed
        """
        try:
            # If vault is configured, check there
            if self.vault_url:
                # Vault implementation would go here
                return False
            
            # Otherwise check local secure file
            credentials = self._load_credentials_file()
            if service in credentials and username in credentials[service]:
                rotated_at_str = credentials[service][username].get("rotated_at")
                if rotated_at_str:
                    rotated_at = datetime.fromisoformat(rotated_at_str)
                    return datetime.now() - rotated_at > self.rotation_interval
            
            return True
            
        except Exception as e:
            logger.error(f"Failed to check rotation status: {str(e)}")
            return True
    
    def _load_credentials_file(self) -> Dict[str, Any]:
        """Load credentials from secure file"""
        credentials_file = os.environ.get("CREDENTIALS_FILE", ".credentials.json")
        if os.path.exists(credentials_file):
            try:
                with open(credentials_file, 'r') as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"Failed to load credentials file: {str(e)}")
        
        return {}
    
    def _save_credentials_file(self, credentials: Dict[str, Any]) -> bool:
        """Save credentials to secure file"""
        credentials_file = os.environ.get("CREDENTIALS_FILE", ".credentials.json")
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(os.path.abspath(credentials_file)), exist_ok=True)
            
            # Set restrictive permissions
            with open(credentials_file, 'w') as f:
                json.dump(credentials, f)
            
            # Set file permissions to owner-only (0600)
            os.chmod(credentials_file, 0o600)
            
            return True
        except Exception as e:
            logger.error(f"Failed to save credentials file: {str(e)}")
            return False
    
    def _store_in_vault(self, service: str, username: str, encrypted_password: str) -> bool:
        """Store credential in external vault"""
        # This is a placeholder for vault integration
        # In a real implementation, this would use the vault API
        logger.info(f"Would store credential in vault: {service}/{username}")
        return True
    
    def _get_from_vault(self, service: str, username: str) -> Optional[str]:
        """Get credential from external vault"""
        # This is a placeholder for vault integration
        # In a real implementation, this would use the vault API
        logger.info(f"Would get credential from vault: {service}/{username}")
        return None
    
    @staticmethod
    def generate_key() -> str:
        """
        Generate a new encryption key
        
        Returns:
            Base64-encoded encryption key
        """
        return Fernet.generate_key().decode()
    
    @staticmethod
    def derive_key_from_password(password: str, salt: Optional[bytes] = None) -> str:
        """
        Derive encryption key from password and salt
        
        Args:
            password: Password to derive key from
            salt: Salt bytes (generates random if None)
            
        Returns:
            Base64-encoded encryption key
        """
        if not salt:
            salt = os.urandom(16)
        
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000
        )
        
        key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
        return key.decode()
