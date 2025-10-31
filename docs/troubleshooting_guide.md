# Oracle Agent Troubleshooting Guide

This document provides guidance for diagnosing and resolving common issues with the Oracle Agent system.

## Authentication Issues

### Authentication Fails

**Symptoms:**
- "Authentication failed" error messages in logs
- HTTP 401 or 403 response codes
- Unable to connect to Oracle VM or GoldenGate services

**Possible Causes:**
- Invalid credentials
- Expired credentials
- Network connectivity issues
- SSL certificate problems
- Account lockout due to too many failed attempts

**Solutions:**
1. **Verify credentials**:
   ```bash
   # Check if credentials exist in credential store
   python -c "from security.credential_manager import CredentialManager; cm = CredentialManager(); print(cm.list_credentials())"
   ```

2. **Check SSL certificates**:
   ```bash
   # Verify SSL certificate validity
   openssl s_client -connect <host>:<port> -showcerts
   ```

3. **Ensure network connectivity**:
   ```bash
   # Test basic connectivity
   ping <host>
   
   # Test port connectivity
   telnet <host> <port>
   ```

4. **Check for account lockouts**:
   - Review Oracle VM/GoldenGate admin console for account status
   - Check security logs for repeated authentication failures

5. **Rotate credentials if necessary**:
   ```bash
   # Rotate credentials in credential store
   python -c "from security.credential_manager import CredentialManager; cm = CredentialManager(); cm.rotate_credential('<service_id>', '<credential_type>', '<new_value>')"
   ```

## Operation Timeout

**Symptoms:**
- Operations taking longer than expected
- Timeout errors in logs
- Incomplete operations

**Possible Causes:**
- Network latency
- Oracle environment under heavy load
- Insufficient timeout values
- Resource constraints

**Solutions:**
1. **Increase timeout values**:
   - Update timeout settings in config.py
   - Adjust request_timeout parameter for affected service

2. **Check network latency**:
   ```bash
   # Measure network latency
   ping -c 20 <host>
   
   # Trace route to identify bottlenecks
   traceroute <host>
   ```

3. **Verify Oracle environment status**:
   - Check Oracle VM/GoldenGate management console for system health
   - Review system metrics for CPU, memory, and disk usage

4. **Optimize resource allocation**:
   - Adjust concurrent operation limits
   - Schedule resource-intensive operations during off-peak hours

## Monitoring Alert Spam

**Symptoms:**
- Excessive alerts for the same issue
- Repeated notifications
- Alert fatigue

**Possible Causes:**
- Thresholds set too low
- Missing alert deduplication
- Flapping service status
- Misconfigured monitoring parameters

**Solutions:**
1. **Adjust alert thresholds**:
   - Review and update thresholds in monitoring configuration
   - Implement graduated alerting (warning, error, critical)

2. **Implement alert deduplication**:
   - Add logic to suppress duplicate alerts within a time window
   - Update monitoring service to track alert history

3. **Add hysteresis to monitoring**:
   - Require multiple consecutive failures before alerting
   - Require sustained recovery before clearing alerts

4. **Review monitoring frequency**:
   - Adjust monitoring_interval_seconds in AgentConfig
   - Implement adaptive monitoring intervals based on system health

## High Memory Usage

**Symptoms:**
- Increasing memory consumption over time
- Out of memory errors
- Performance degradation

**Possible Causes:**
- Memory leaks
- Accumulated state data not being cleaned up
- Excessive logging
- Too many concurrent operations

**Solutions:**
1. **Implement state cleanup**:
   - Add periodic cleanup of old monitoring data
   - Implement session management with timeouts

2. **Reduce monitoring frequency**:
   - Adjust monitoring_interval_seconds in AgentConfig
   - Implement tiered monitoring (critical services more frequently)

3. **Optimize memory usage**:
   - Review code for memory leaks
   - Implement resource limits
   - Use streaming APIs for large data transfers

4. **Configure log rotation**:
   - Set up log rotation with compression
   - Adjust log levels to reduce verbosity in production

## Process Recovery Fails

**Symptoms:**
- Failed recovery attempts in logs
- Services remain in failed state after recovery attempt
- Cascading failures across services

**Possible Causes:**
- Insufficient permissions
- Dependency failures
- Corrupted state
- Timeout during recovery
- Missing recovery procedures

**Solutions:**
1. **Check process logs**:
   ```bash
   # Examine agent logs
   tail -n 100 logs/agent.log
   
   # Check audit logs for errors
   tail -n 100 logs/audit.log
   ```

2. **Verify permissions**:
   - Ensure service accounts have required permissions
   - Check for permission changes in Oracle environments

3. **Manual intervention**:
   - Follow manual recovery procedures in runbook
   - Restart services in correct dependency order
   - Clear corrupted state if necessary

4. **Escalate to Oracle support**:
   - Gather diagnostic information
   - Contact Oracle support with relevant logs and error details

## Network Security Issues

**Symptoms:**
- "Network security non-compliant" warnings
- Connection failures
- Intermittent connectivity

**Possible Causes:**
- VPN connection issues
- Firewall blocking required ports
- Network segmentation problems
- IP allowlist configuration issues

**Solutions:**
1. **Verify VPN connection**:
   ```bash
   # Check VPN status
   python -c "from security.network_security import NetworkSecurityManager; nsm = NetworkSecurityManager(['10.0.0.0/8']); print(nsm.check_vpn_connection())"
   ```

2. **Check firewall status**:
   ```bash
   # Verify firewall configuration
   python -c "from security.network_security import NetworkSecurityManager; nsm = NetworkSecurityManager(['10.0.0.0/8']); print(nsm.check_firewall_status())"
   ```

3. **Test network connectivity**:
   ```bash
   # Test connectivity to required services
   telnet <oracle_vm_host> <port>
   telnet <goldengate_host> <port>
   ```

4. **Update allowed IP ranges**:
   - Review and update allowed_ip_ranges in SecurityConfig
   - Verify network segmentation compliance

## API Rate Limiting Issues

**Symptoms:**
- HTTP 429 (Too Many Requests) errors
- Throttling messages in logs
- Intermittent API failures

**Possible Causes:**
- Excessive API calls
- Misconfigured rate limits
- Concurrent operations exceeding limits
- Missing rate limiting implementation

**Solutions:**
1. **Adjust rate limiting parameters**:
   - Update rate_limit_per_minute in service configurations
   - Implement backoff strategy for retries

2. **Optimize API usage**:
   - Batch API requests where possible
   - Cache frequently accessed data
   - Implement request coalescing

3. **Monitor API usage**:
   - Track API call frequency in logs
   - Set up alerts for approaching rate limits

4. **Implement client-side throttling**:
   - Add delay between consecutive API calls
   - Prioritize critical operations

## Credential Rotation Issues

**Symptoms:**
- Failed credential rotation
- Authentication failures after rotation
- Inconsistent credential state

**Possible Causes:**
- Insufficient permissions
- Credential vault access issues
- Incomplete rotation process
- Missing environment variables

**Solutions:**
1. **Verify credential manager setup**:
   ```bash
   # Check if master key is set
   echo $ORACLE_AGENT_MASTER_KEY | wc -c
   
   # List available credentials
   python -c "from security.credential_manager import CredentialManager; cm = CredentialManager(); print(cm.list_credentials())"
   ```

2. **Check credential vault permissions**:
   ```bash
   # Verify vault file permissions
   ls -la security/.credential_vault
   ```

3. **Manual credential rotation**:
   - Update credentials in Oracle VM/GoldenGate admin console
   - Update credential store with new values
   - Test authentication with new credentials

4. **Restore from backup**:
   - Restore credential vault from backup if available
   - Re-create credentials if necessary

## Audit Log Issues

**Symptoms:**
- Missing audit logs
- Log integrity verification failures
- Incomplete audit trails

**Possible Causes:**
- Insufficient disk space
- Permissions issues
- Logging configuration problems
- Log corruption

**Solutions:**
1. **Check disk space**:
   ```bash
   # Verify available disk space
   df -h
   ```

2. **Verify log permissions**:
   ```bash
   # Check log file permissions
   ls -la logs/
   ```

3. **Test audit log integrity**:
   ```bash
   # Verify log integrity
   python -c "from security.audit_logger import SecureAuditLogger; logger = SecureAuditLogger(); print(logger.verify_log_integrity())"
   ```

4. **Reconfigure audit logging**:
   - Update log file paths in configuration
   - Adjust log rotation settings
   - Verify audit logger initialization

## Diagnostic Commands

### System Status Check
```bash
# Check overall system status
python -c "from monitoring.background_monitor import MonitoringService; from agents.langgraph_system import OracleMultiAgentSystem; from config import AgentConfig; config = AgentConfig(); print('Agent config:', config)"
```

### Security Compliance Check
```bash
# Verify security compliance
python -c "from security.network_security import NetworkSecurityManager; from config import SecurityConfig; config = SecurityConfig(); nsm = NetworkSecurityManager(config.allowed_ip_ranges, config.vpn_required); print(nsm.verify_network_security_compliance())"
```

### Credential Health Check
```bash
# Check credential health
python -c "from security.credential_manager import CredentialManager; cm = CredentialManager(); print('Expiring credentials:', cm.check_expiring_credentials())"
```

### Audit Log Verification
```bash
# Verify audit log integrity
python -c "from security.audit_logger import SecureAuditLogger; logger = SecureAuditLogger(); print('Log integrity:', logger.verify_log_integrity())"
```

## Contact Information

For issues that cannot be resolved using this guide, contact the following support resources:

- **Oracle Agent Support Team**: agent-support@example.com
- **Oracle VM Support**: oracle-vm-support@example.com
- **Oracle GoldenGate Support**: goldengate-support@example.com
- **Security Team**: security@example.com
- **On-Call Engineer**: +1-555-123-4567
