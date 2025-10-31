# Quick Implementation Reference Guide

## System Overview

A **production-ready multi-node agent system** using LangGraph that manages Oracle Virtual Environments (OVM) and Oracle GoldenGate through REST APIs. Each node represents either a specialized function or a specific machine, enabling distributed, fault-tolerant operations.

---

## Key Architecture Components

### 1. **Orchestration Layer**
- **Command Parser Node**: Interprets user commands and extracts machine ID, operation, and parameters
- **Dispatcher Node**: Routes operations to appropriate machine-specific agent
- **Error Handler Node**: Implements recovery strategies with retry logic and escalation
- **Monitor Node**: Continuous health monitoring with proactive alerting

### 2. **Machine-Specific Nodes**
- Dedicated agent per machine (Machine A, Machine B, etc.)
- Encapsulates machine configuration and API client
- Executes operations: status checks, database recovery, process management
- Reports back to orchestration layer with results

### 3. **Secure REST API Layer**
- **SecureOracleVMClient**: Manages Oracle VM Manager REST API with session authentication
- **SecureOracleGoldenGateClient**: Manages GoldenGate REST API with bearer token auth
- Retry logic with exponential backoff for resilience
- SSL certificate validation in production

---

## Example Usage Scenarios

### Scenario 1: Fix Error in Oracle Virtual Environment Machine A

```
User Command: "Fix the error in Oracle Virtual Environment Machine A"

Flow:
1. Command Parser → Extracts: machine_id="machine_a", operation="recover"
2. Dispatcher → Routes to Machine A Agent
3. Machine A Agent → Checks GoldenGate status
4. If processes down → Attempts restart
5. Monitor → Verifies recovery success
6. End → Reports results and logs action
```

### Scenario 2: Database Recovery in GoldenGate

```
User Command: "Database is down, recover GoldenGate replicat process on machine_b"

Flow:
1. Command Parser → Extracts machine, operation, parameters
2. Dispatcher → Routes to Machine B Agent
3. Machine B Agent:
   - Calls: stop_process("replicat")
   - Calls: start_process("replicat")
4. If successful → Monitor confirms health
5. If failed → Error Handler initiates retry or escalation
6. End → Complete action with audit trail
```

### Scenario 3: Proactive Monitoring & Alerts

```
Background Monitoring Service (continuous):

Every 60 seconds:
1. Monitor → Polls all machine agents
2. Health check → Lists processes, checks states
3. Alert Detection → Identifies failures/anomalies
4. Threshold Check → Compares against baseline
5. Alert Trigger:
   - Process down → Alert + trigger auto-recovery
   - High lag → Warning + manual review flag
   - Connection error → Critical + immediate escalation
```

---

## Core Implementation Components

### State Management (AgentState)

```
- messages: Conversation history for audit
- user_command: Original user input
- machines: Configuration of all managed machines
- target_machine: Selected machine for operation
- current_operation: Operation to execute
- operation_status: pending|in_progress|completed|failed
- errors: List of ErrorRecords with severity levels
- monitoring_data: Health check results
- actions_taken: Audit trail of all operations
```

### Error Handling Strategy

```
Low/Medium Severity → Automatic Retry
├─ Reset connection
├─ Re-attempt operation with exponential backoff
└─ Max 3 retries before escalation

High/Critical Severity → Immediate Escalation
├─ Log detailed error context
├─ Trigger alerts to operators
└─ Require manual intervention
```

### Monitoring & Recovery

```
Background Service Checks (every 60 seconds):
1. Process Status Verification
2. Database Connection Validation
3. Replication Lag Analysis
4. Error Log Review
5. Performance Metrics Tracking

Auto-Recovery Triggers:
- Process down > 30 seconds → Restart attempt
- Connection failures > 2 consecutive → Reconnect routine
- High lag > threshold → Performance tuning recommendation
```

---

## API Integration Details

### Oracle VM Manager REST API

**Authentication:**
- HTTP Basic Auth on initial request
- Session cookie for subsequent requests
- Base URI: `https://<host>:7002/ovm/core/wsapi/rest`

**Key Endpoints:**
- GET `/Manager` - Check system state
- GET `/Server` - List all servers
- POST `/Server/discover` - Add new server
- GET `/Cluster/<id>` - Get cluster details

### Oracle GoldenGate REST API

**Authentication:**
- HTTP Basic Auth or OAuth 2.0
- Bearer token in Authorization header
- Base URI: `https://<host>/api/v2`

**Key Endpoints:**
- GET `/deployments/<name>` - Check deployment status
- GET `/deployments/<name>/processes` - List all processes
- POST `/deployments/<name>/processes/<name>/start` - Start process
- POST `/deployments/<name>/processes/<name>/stop` - Stop process
- GET `/deployments/<name>/processes/<name>/lag` - Check replication lag

---

## Security Best Practices

### 1. Credential Management
```
✓ Store in environment variables (.env file)
✓ Use secure credential vaults (HashiCorp Vault, AWS Secrets Manager)
✓ Implement automated credential rotation
✓ Never log passwords or sensitive data
```

### 2. Network Security
```
✓ HTTPS with valid certificates (not self-signed in production)
✓ VPN or private networks for API communication
✓ Firewall restrictions on API ports
✓ Request signing and verification
```

### 3. Access Control
```
✓ Role-based access control (RBAC)
✓ Principle of least privilege per agent
✓ API key rotation schedules
✓ Audit logging for all operations
```

### 4. Error & Exception Handling
```
✓ Graceful degradation on failures
✓ Detailed error logging without exposing internals
✓ Automatic failover mechanisms
✓ Circuit breaker pattern for failing services
```

---

## Deployment Configuration

### Environment Variables (.env)

```bash
# Oracle VM Manager Configuration
ORACLE_VM_HOST=oracle-vm.example.com
ORACLE_VM_PORT=7002
ORACLE_VM_USERNAME=admin
ORACLE_VM_PASSWORD=secure_password
ORACLE_VM_VERIFY_SSL=false

# Oracle GoldenGate Configuration
ORACLE_GG_HOST=goldengate.example.com
ORACLE_GG_PORT=443
ORACLE_GG_USERNAME=ggate_admin
ORACLE_GG_PASSWORD=secure_password
ORACLE_GG_DEPLOYMENT_NAME=deployment1
ORACLE_GG_VERIFY_SSL=false

# Agent Configuration
AGENT_SLM_MODEL=ollama/phi3.5
AGENT_MAX_RETRIES=3
AGENT_TIMEOUT_SECONDS=300
AGENT_MONITORING_INTERVAL_SECONDS=60
AGENT_DEBUG=false
```

### Docker Deployment

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Environment setup
ENV PYTHONUNBUFFERED=1

# Run the agent system
CMD ["python", "main.py"]
```

---

## Monitoring & Alerting Integration

### Alert Channels

```
1. Logging Service
   └─ All errors/warnings logged with timestamps

2. Email Notifications
   └─ Critical alerts sent to ops team

3. Slack/Teams Integration
   └─ Real-time notifications in chat

4. PagerDuty Integration
   └─ On-call escalation for critical issues

5. Metrics Collection
   └─ Prometheus/Grafana dashboards
```

### Alert Severity Levels

```
INFO (Green)
- Status updates, routine operations completed

WARNING (Yellow)
- Non-critical issues detected, monitoring continues

CRITICAL (Red)
- Immediate action required, escalation triggered

AUTO_RECOVERY (Blue)
- System attempting automatic fix, status pending
```

---

## Testing Checklist

- [ ] Unit tests for each agent node
- [ ] Integration tests with mock Oracle APIs
- [ ] End-to-end workflow tests
- [ ] Error handling and recovery scenarios
- [ ] Load testing with concurrent operations
- [ ] Authentication and authorization tests
- [ ] SSL/TLS certificate validation
- [ ] Network failure simulation
- [ ] Credential rotation procedures
- [ ] Monitoring alert generation
- [ ] Data cleanup and state management
- [ ] Performance baseline establishment

---

## Troubleshooting Common Issues

### Issue: Authentication Fails to Oracle VM Manager

**Symptoms:** 401 Unauthorized errors
**Solutions:**
1. Verify username and password are correct
2. Check SSL certificate validity (use verify_ssl=False only in dev)
3. Ensure Oracle VM Manager service is running
4. Verify network connectivity to host:port
5. Check if user account has API access permissions

### Issue: GoldenGate Process Recovery Fails

**Symptoms:** Process won't start after stop command
**Solutions:**
1. Check process logs for specific errors
2. Verify process is actually stopped (wait 5-10 seconds)
3. Check disk space on target system
4. Verify database connectivity and state
5. Manual intervention may be required

### Issue: Monitoring Alerts Create Spam

**Symptoms:** Excessive duplicate alerts
**Solutions:**
1. Increase alert threshold values
2. Implement alert deduplication logic
3. Adjust monitoring interval timing
4. Add cooldown period between alerts
5. Correlate alerts to reduce noise

### Issue: High Memory Usage in Container

**Symptoms:** OOMKilled or container restart
**Solutions:**
1. Reduce monitoring interval frequency
2. Implement state cleanup for old messages
3. Limit error history retention
4. Implement connection pooling
5. Add resource limits: memory/CPU in container config

---

## Performance Optimization

### Connection Pooling

```python
# Reuse HTTP connections across requests
client = httpx.Client(
    limits=httpx.Limits(max_keepalive_connections=5),
    timeout=30.0
)
```

### Caching Strategy

```python
# Cache machine configurations and static data
cache_ttl = 300  # 5 minutes
last_cached = {}
```

### Async Operations

```python
# Parallel health checks across machines
async def parallel_health_checks():
    tasks = [agent.monitor_health() for agent in agents]
    results = await asyncio.gather(*tasks)
```

---

## Documentation References

- [Oracle VM Manager REST API Documentation](https://docs.oracle.com/en/virtualization/oracle-vm/3.4/developer/vmapi-rest.html)
- [Oracle GoldenGate REST API Documentation](https://docs.oracle.com/en/middleware/goldengate/core/21.3/oggra/)
- [LangGraph Official Documentation](https://langchain-ai.github.io/langgraph/)
- [Small Language Models for Agentic AI](https://arxiv.org/pdf/2506.02153.pdf)

