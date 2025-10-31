# Oracle Agent System Troubleshooting Guide

This guide provides solutions for common issues encountered when running the Oracle Agent System in production environments.

## Authentication Issues

### Issue: Authentication fails

**Symptoms:**
- "Authentication failed" errors in logs
- HTTP 401 responses from API
- Unable to perform operations due to authentication failures

**Solutions:**
1. **Verify credentials**
   - Check that environment variables or credential files contain correct values
   - Ensure no trailing spaces in credentials
   - Verify account has not been locked due to failed attempts

2. **Check SSL certificates**
   - Ensure certificates are valid and not expired
   - If using self-signed certificates, verify they are properly configured
   - Run `python -m deployment.production_checklist` to validate certificates

3. **Ensure network connectivity**
   - Verify firewall rules allow connections to required endpoints
   - Check if VPN connection is required and active
   - Test basic connectivity with `curl` or similar tool

4. **Check token expiration**
   - Tokens may have expired and need refresh
   - Verify token rotation is working correctly
   - Check logs for token expiration messages

## Operation Timeouts

### Issue: Operation timeout

**Symptoms:**
- Operations fail with timeout errors
- Processes hang or take too long to complete
- Monitoring reports timeout issues

**Solutions:**
1. **Increase timeout values**
   - Adjust `AGENT_TIMEOUT_SECONDS` in configuration
   - Consider separate timeouts for different operation types
   - Example: `export AGENT_TIMEOUT_SECONDS=600` for longer operations

2. **Check network latency**
   - Run network diagnostics to identify latency issues
   - Consider using closer geographic endpoints if available
   - Implement connection pooling for better performance

3. **Verify Oracle environment status**
   - Check Oracle VM or GoldenGate console for service status
   - Verify target systems are not under heavy load
   - Check for scheduled maintenance windows

4. **Implement progressive backoff**
   - Use exponential backoff for retries
   - Add jitter to prevent thundering herd problem
   - Example retry pattern is included in `secure_oracle_api_client.py`

## Monitoring Alert Spam

### Issue: Monitoring alert spam

**Symptoms:**
- Too many similar alerts in short time periods
- Alert fatigue for operators
- Difficulty identifying critical issues among noise

**Solutions:**
1. **Adjust alert thresholds**
   - Review and tune alerting thresholds based on normal operation patterns
   - Implement different thresholds for different times of day/week
   - Configure in `monitoring/secure_monitor.py`

2. **Implement alert deduplication**
   - Use the alert deduplication window in `SecureMonitoringService`
   - Adjust `alert_dedup_window` value (default: 300 seconds)
   - Group similar alerts together

3. **Add severity levels**
   - Ensure alerts have appropriate severity levels
   - Only route critical alerts to immediate notification channels
   - Use `AlertSeverity` enum for consistent classification

4. **Create alert routing rules**
   - Route different alert types to appropriate channels
   - Implement time-based routing (e.g., non-critical alerts during business hours only)
   - Configure in alert callback handlers

## High Memory Usage

### Issue: Memory usage high

**Symptoms:**
- Agent process consuming excessive memory
- System performance degradation
- Out of memory errors

**Solutions:**
1. **Implement state cleanup**
   - Add periodic cleanup of old monitoring data
   - Limit history retention in state objects
   - Add the following to `state.py`:
   ```python
   def cleanup_old_data(self, max_age_hours=24):
       """Remove old monitoring data to reduce memory usage"""
       cutoff = datetime.now() - timedelta(hours=max_age_hours)
       # Clean up old monitoring data
       self.monitoring_data = {k: v for k, v in self.monitoring_data.items() 
                             if v.get('timestamp') and v.get('timestamp') > cutoff}
   ```

2. **Reduce monitoring frequency**
   - Adjust `AGENT_MONITORING_INTERVAL_SECONDS` to a higher value
   - Implement adaptive monitoring (less frequent when system is stable)
   - Example: `export AGENT_MONITORING_INTERVAL_SECONDS=300` for 5-minute intervals

3. **Profile memory usage**
   - Use tools like `memory_profiler` to identify leaks
   - Add logging of memory usage at regular intervals
   - Consider implementing resource limits

4. **Implement pagination**
   - For large data retrievals, use pagination
   - Process data in chunks rather than all at once
   - Add batch processing for operations on large datasets

## Process Recovery Failures

### Issue: Process recovery fails

**Symptoms:**
- Automatic recovery attempts fail
- Services remain in failed state after recovery
- Recovery errors in logs

**Solutions:**
1. **Check process logs**
   - Review detailed logs from the failed process
   - Look for specific error codes or messages
   - Verify logs are being properly captured and retained

2. **Verify permissions**
   - Ensure agent has sufficient permissions for recovery actions
   - Check for permission changes or security updates
   - Verify service account permissions

3. **Manual intervention steps**
   - Document step-by-step manual recovery procedures:
     1. Stop the agent service: `systemctl stop oracle-agent`
     2. Check Oracle VM/GoldenGate status directly
     3. Manually restart required services
     4. Clear any locks or stale state
     5. Restart agent service: `systemctl start oracle-agent`

4. **Implement recovery escalation**
   - Add tiered recovery approach:
     1. Soft restart of specific component
     2. Full service restart
     3. Alert for manual intervention
     4. Integration with incident management system

## Network Security Issues

### Issue: Firewall or VPN connectivity problems

**Symptoms:**
- Connection refused errors
- Timeout when connecting to services
- Intermittent connectivity

**Solutions:**
1. **Verify firewall rules**
   - Check both inbound and outbound rules
   - Verify IP addresses and ports are correctly configured
   - Test with temporary rule relaxation if possible

2. **Check VPN status**
   - Verify VPN connection is established
   - Check for VPN client logs and errors
   - Test alternative VPN endpoints if available

3. **Network diagnostics**
   - Run traceroute to identify routing issues
   - Check for packet loss or high latency
   - Verify DNS resolution is working correctly

## API Rate Limiting

### Issue: Rate limit exceeded

**Symptoms:**
- HTTP 429 responses
- Operations failing during high activity periods
- Throttling messages in logs

**Solutions:**
1. **Implement request queuing**
   - Queue requests and process within rate limits
   - Add prioritization for critical operations
   - Use the `RateLimiter` class in `secure_oracle_api_client.py`

2. **Add backoff strategy**
   - Implement exponential backoff with jitter
   - Increase delays between retries
   - Example implementation:
   ```python
   def backoff_sleep(attempt, base=1, cap=60):
       """Calculate backoff sleep time with jitter"""
       backoff = min(cap, base * (2 ** attempt))
       jitter = random.uniform(0, 0.1 * backoff)
       return backoff + jitter
   ```

3. **Optimize request patterns**
   - Batch related operations where possible
   - Cache responses to reduce request frequency
   - Implement conditional requests (If-Modified-Since)

## Credential Rotation Issues

### Issue: Credential rotation fails

**Symptoms:**
- Unable to authenticate after credential rotation
- Errors during rotation process
- Services using old credentials

**Solutions:**
1. **Verify rotation procedure**
   - Follow documented rotation steps exactly
   - Ensure all services are updated with new credentials
   - Test credentials before full deployment

2. **Implement phased rotation**
   - Update one service at a time
   - Maintain old credentials during transition period
   - Verify each service before proceeding

3. **Use credential manager**
   - Leverage the `CredentialManager` in `secure_config.py`
   - Centralize credential handling
   - Add validation before and after rotation

## Running Diagnostics

To help diagnose issues, run the built-in diagnostic tool:

```bash
python -m deployment.production_checklist
```

This will generate a comprehensive report of potential issues and recommendations.

## Contact Support

If you continue to experience issues after trying the solutions in this guide, contact support:

- Email: oracle-agent-support@example.com
- Support portal: https://support.example.com/oracle-agent
- Emergency hotline: +1-555-123-4567
