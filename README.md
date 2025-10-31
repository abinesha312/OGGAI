# Oracle Agent Security Implementation

This project implements a secure agent system for managing Oracle VM and Oracle GoldenGate environments. The implementation follows industry best practices for security, monitoring, and reliability.

## Security Features

### Credential Management
- Secure credential storage using encryption
- Environment variable-based master key
- Credential rotation capabilities
- Expiration monitoring for credentials

### REST API Security
- HTTPS with SSL/TLS certificate validation
- Request signing and verification
- OAuth 2.0 authentication support
- Rate limiting and request throttling

### Network Security
- Firewall configuration for API access restriction
- VPN support for secure agent-to-API communication
- Network segmentation implementation
- Unauthorized access monitoring

### Audit & Logging
- Comprehensive operation logging
- Tamper-proof audit trails
- User action and API call tracking
- Suspicious activity alerting

## Directory Structure

```
├── agents/
│   └── langgraph_system.py
├── config.py
├── docs/
│   ├── production_deployment_checklist.md
│   └── troubleshooting_guide.md
├── main.py
├── monitoring/
│   └── background_monitor.py
├── oracle_api_client.py
├── security/
│   ├── api_security.py
│   ├── audit_logger.py
│   ├── credential_manager.py
│   └── network_security.py
└── state.py
```

## Setup Instructions

1. Create a secure master key and set it as an environment variable:
   ```bash
   export ORACLE_AGENT_MASTER_KEY="your-secure-master-key"
   ```

2. Store credentials in the secure credential manager:
   ```python
   from security.credential_manager import CredentialManager
   
   cm = CredentialManager()
   cm.store_credential("oracle_vm", "username", "admin", expiry_days=90)
   cm.store_credential("oracle_vm", "password", "secure-password", expiry_days=90)
   ```

3. Configure security settings in `.env` file:
   ```
   # Oracle VM Configuration
   ORACLE_VM_HOST=oracle-vm.example.com
   ORACLE_VM_PORT=7002
   ORACLE_VM_SERVICE_ID=oracle_vm
   
   # Oracle GoldenGate Configuration
   ORACLE_GG_HOST=goldengate.example.com
   ORACLE_GG_PORT=443
   ORACLE_GG_DEPLOYMENT_NAME=deployment1
   ORACLE_GG_SERVICE_ID=oracle_gg
   
   # Security Configuration
   SECURITY_API_KEY_REQUIRED=true
   SECURITY_VPN_REQUIRED=true
   SECURITY_ALLOWED_IP_RANGES=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
   
   # Agent Configuration
   AGENT_LOG_LEVEL=INFO
   AGENT_MONITORING_INTERVAL_SECONDS=60
   ```

4. Run the agent:
   ```bash
   python main.py
   ```

## Documentation

- [Production Deployment Checklist](docs/production_deployment_checklist.md)
- [Troubleshooting Guide](docs/troubleshooting_guide.md)

## Security Best Practices

1. **Credential Management**
   - Never hardcode passwords in source code
   - Use encrypted credential storage
   - Implement credential rotation
   - Monitor for expiring credentials

2. **API Security**
   - Always use HTTPS with valid certificates
   - Implement request signing
   - Use OAuth 2.0 for sensitive operations
   - Apply rate limiting

3. **Network Security**
   - Restrict API access using firewalls
   - Use VPN for secure communication
   - Implement network segmentation
   - Monitor for unauthorized access

4. **Audit & Logging**
   - Log all operations with timestamps
   - Maintain tamper-proof audit trails
   - Track all user actions and API calls
   - Set up alerting for suspicious activities
