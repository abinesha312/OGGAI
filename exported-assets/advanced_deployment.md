# Advanced Configuration & Deployment Guide

## Production Deployment Architecture

### Kubernetes Deployment (Recommended for Scale)

```yaml
# deployment.yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oracle-langgraph-agent
  namespace: infrastructure
spec:
  replicas: 2
  selector:
    matchLabels:
      app: oracle-agent
  template:
    metadata:
      labels:
        app: oracle-agent
    spec:
      serviceAccountName: oracle-agent
      containers:
      - name: agent
        image: oracle-langgraph-agent:latest
        imagePullPolicy: Always
        ports:
        - containerPort: 8080
        env:
        - name: ORACLE_VM_HOST
          valueFrom:
            secretKeyRef:
              name: oracle-credentials
              key: vm-host
        - name: ORACLE_VM_PASSWORD
          valueFrom:
            secretKeyRef:
              name: oracle-credentials
              key: vm-password
        - name: ORACLE_GG_HOST
          valueFrom:
            secretKeyRef:
              name: oracle-credentials
              key: gg-host
        - name: ORACLE_GG_PASSWORD
          valueFrom:
            secretKeyRef:
              name: oracle-credentials
              key: gg-password
        - name: AGENT_DEBUG
          value: "false"
        resources:
          requests:
            memory: "512Mi"
            cpu: "250m"
          limits:
            memory: "1Gi"
            cpu: "500m"
        livenessProbe:
          httpGet:
            path: /health
            port: 8080
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8080
          initialDelaySeconds: 10
          periodSeconds: 5
        securityContext:
          runAsNonRoot: true
          readOnlyRootFilesystem: true
          allowPrivilegeEscalation: false
          capabilities:
            drop:
            - ALL
        volumeMounts:
        - name: tmp
          mountPath: /tmp
      volumes:
      - name: tmp
        emptyDir: {}
---
apiVersion: v1
kind: Service
metadata:
  name: oracle-agent-service
  namespace: infrastructure
spec:
  selector:
    app: oracle-agent
  ports:
  - protocol: TCP
    port: 80
    targetPort: 8080
  type: ClusterIP
---
apiVersion: v1
kind: Secret
metadata:
  name: oracle-credentials
  namespace: infrastructure
type: Opaque
stringData:
  vm-host: "oracle-vm.internal.example.com"
  vm-password: "secure_encrypted_password"
  gg-host: "goldengate.internal.example.com"
  gg-password: "secure_encrypted_password"
```

### Docker Compose for Development

```yaml
# docker-compose.yml
version: '3.8'

services:
  oracle-agent:
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "8080:8080"
    environment:
      ORACLE_VM_HOST: oracle-vm-dev
      ORACLE_VM_PORT: 7002
      ORACLE_VM_USERNAME: admin
      ORACLE_VM_PASSWORD: password
      ORACLE_GG_HOST: goldengate-dev
      ORACLE_GG_PORT: 443
      ORACLE_GG_USERNAME: ggate_admin
      ORACLE_GG_PASSWORD: password
      ORACLE_GG_DEPLOYMENT_NAME: dev_deployment
      AGENT_DEBUG: "true"
      AGENT_MONITORING_INTERVAL_SECONDS: 30
    volumes:
      - ./logs:/app/logs
      - ./config:/app/config
    networks:
      - oracle-network
    depends_on:
      - monitoring
  
  monitoring:
    image: prometheus:latest
    ports:
      - "9090:9090"
    volumes:
      - ./monitoring/prometheus.yml:/etc/prometheus/prometheus.yml
      - prometheus-data:/prometheus
    networks:
      - oracle-network
  
  grafana:
    image: grafana/grafana:latest
    ports:
      - "3000:3000"
    environment:
      GF_SECURITY_ADMIN_PASSWORD: admin
    volumes:
      - grafana-data:/var/lib/grafana
    networks:
      - oracle-network

volumes:
  prometheus-data:
  grafana-data:

networks:
  oracle-network:
    driver: bridge
```

---

## Advanced State Management

### Persistent State with Redis

```python
# state_persistence.py
import redis
import json
from datetime import datetime, timedelta

class RedisStateStore:
    """Persistent state storage using Redis"""
    
    def __init__(self, redis_url: str = "redis://localhost:6379"):
        self.redis_client = redis.from_url(redis_url)
        self.ttl = 86400  # 24 hours
    
    def save_operation_state(self, operation_id: str, state: Dict[str, Any]):
        """Save operation state to Redis"""
        key = f"operation:{operation_id}"
        state_json = json.dumps(state, default=str)
        self.redis_client.setex(key, self.ttl, state_json)
    
    def get_operation_state(self, operation_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve operation state from Redis"""
        key = f"operation:{operation_id}"
        data = self.redis_client.get(key)
        if data:
            return json.loads(data)
        return None
    
    def get_machine_status(self, machine_id: str) -> Dict[str, Any]:
        """Get cached status of a machine"""
        key = f"machine:status:{machine_id}"
        data = self.redis_client.get(key)
        return json.loads(data) if data else {}
    
    def update_machine_status(self, machine_id: str, status: Dict[str, Any]):
        """Cache machine status"""
        key = f"machine:status:{machine_id}"
        status["last_updated"] = datetime.now().isoformat()
        self.redis_client.setex(key, 300, json.dumps(status, default=str))
```

---

## Advanced Monitoring with Prometheus Metrics

```python
# monitoring/metrics.py
from prometheus_client import Counter, Histogram, Gauge
import time

# Counters
operations_total = Counter(
    'oracle_operations_total',
    'Total operations executed',
    ['machine_id', 'operation', 'status']
)

errors_total = Counter(
    'oracle_errors_total',
    'Total errors encountered',
    ['machine_id', 'error_type', 'severity']
)

recovery_attempts = Counter(
    'oracle_recovery_attempts_total',
    'Total recovery attempts',
    ['machine_id', 'recovery_type', 'success']
)

# Histograms
operation_duration = Histogram(
    'oracle_operation_duration_seconds',
    'Operation duration in seconds',
    ['machine_id', 'operation']
)

recovery_time = Histogram(
    'oracle_recovery_time_seconds',
    'Time to recover from error',
    ['machine_id', 'error_type']
)

# Gauges
active_processes = Gauge(
    'oracle_active_processes',
    'Active processes on machine',
    ['machine_id', 'process_type']
)

replication_lag = Gauge(
    'oracle_replication_lag_seconds',
    'Replication lag in seconds',
    ['deployment_name']
)

system_health = Gauge(
    'oracle_system_health',
    'Overall system health (1=healthy, 0=unhealthy)',
    ['machine_id']
)

# Instrumentation
def record_operation(machine_id: str, operation: str, status: str, duration: float):
    """Record operation metrics"""
    operations_total.labels(machine_id=machine_id, operation=operation, status=status).inc()
    operation_duration.labels(machine_id=machine_id, operation=operation).observe(duration)

def record_error(machine_id: str, error_type: str, severity: str):
    """Record error metrics"""
    errors_total.labels(
        machine_id=machine_id,
        error_type=error_type,
        severity=severity
    ).inc()

def record_recovery(machine_id: str, recovery_type: str, success: bool, duration: float):
    """Record recovery metrics"""
    recovery_attempts.labels(
        machine_id=machine_id,
        recovery_type=recovery_type,
        success=success
    ).inc()
    recovery_time.labels(machine_id=machine_id, error_type=recovery_type).observe(duration)
```

---

## Advanced Error Recovery Strategies

### Circuit Breaker Pattern

```python
# resilience/circuit_breaker.py
from enum import Enum
from datetime import datetime, timedelta
import logging

class CircuitState(Enum):
    CLOSED = "closed"      # Normal operation
    OPEN = "open"          # Failing, reject requests
    HALF_OPEN = "half_open"  # Testing recovery

class CircuitBreaker:
    """Circuit breaker for API calls"""
    
    def __init__(
        self,
        failure_threshold: int = 5,
        recovery_timeout: int = 60,
        expected_exception: Exception = Exception
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.expected_exception = expected_exception
        
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = None
        self.state = CircuitState.CLOSED
        self.logger = logging.getLogger(__name__)
    
    def call(self, func, *args, **kwargs):
        """Execute function with circuit breaker protection"""
        if self.state == CircuitState.OPEN:
            if self._should_attempt_reset():
                self.state = CircuitState.HALF_OPEN
                self.logger.info("Circuit breaker entering HALF_OPEN state")
            else:
                raise Exception("Circuit breaker is OPEN")
        
        try:
            result = func(*args, **kwargs)
            self._on_success()
            return result
        except self.expected_exception as e:
            self._on_failure()
            raise
    
    def _on_success(self):
        """Handle successful call"""
        self.failure_count = 0
        if self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.CLOSED
            self.logger.info("Circuit breaker entering CLOSED state")
    
    def _on_failure(self):
        """Handle failed call"""
        self.failure_count += 1
        self.last_failure_time = datetime.now()
        
        if self.failure_count >= self.failure_threshold:
            self.state = CircuitState.OPEN
            self.logger.warning(
                f"Circuit breaker entering OPEN state after {self.failure_count} failures"
            )
    
    def _should_attempt_reset(self) -> bool:
        """Check if enough time has passed to attempt reset"""
        if not self.last_failure_time:
            return True
        return datetime.now() >= self.last_failure_time + timedelta(seconds=self.recovery_timeout)
```

### Bulkhead Pattern for Resource Isolation

```python
# resilience/bulkhead.py
import asyncio
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

class Bulkhead:
    """Bulkhead pattern for resource isolation"""
    
    def __init__(self, max_concurrent: int = 10):
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.executor = ThreadPoolExecutor(max_workers=max_concurrent)
        self.active_count = 0
        self.max_concurrent = max_concurrent
    
    async def execute(self, func: Callable, *args, **kwargs):
        """Execute function with bulkhead protection"""
        async with self.semaphore:
            self.active_count += 1
            try:
                loop = asyncio.get_event_loop()
                return await loop.run_in_executor(self.executor, lambda: func(*args, **kwargs))
            finally:
                self.active_count -= 1
```

---

## Advanced Notification System

```python
# notifications/notifier.py
import smtplib
import json
import asyncio
from typing import List, Dict
from datetime import datetime
import aiohttp

class NotificationManager:
    """Multi-channel notification system"""
    
    def __init__(self):
        self.channels: List[BaseNotificationChannel] = []
    
    def register_channel(self, channel: 'BaseNotificationChannel'):
        """Register a notification channel"""
        self.channels.append(channel)
    
    async def notify(self, alert: Dict[str, any]):
        """Send notification through all channels"""
        tasks = [channel.send(alert) for channel in self.channels]
        await asyncio.gather(*tasks, return_exceptions=True)


class EmailNotificationChannel:
    """Email notification channel"""
    
    def __init__(self, smtp_server: str, from_addr: str, recipients: List[str]):
        self.smtp_server = smtp_server
        self.from_addr = from_addr
        self.recipients = recipients
    
    async def send(self, alert: Dict[str, any]):
        """Send email notification"""
        subject = f"[{alert['severity']}] Oracle Agent Alert: {alert['alert_type']}"
        body = f"""
        Machine: {alert['machine_id']}
        Severity: {alert['severity']}
        Message: {alert['message']}
        Time: {alert['timestamp']}
        """
        
        # Implementation
        pass


class SlackNotificationChannel:
    """Slack notification channel"""
    
    def __init__(self, webhook_url: str):
        self.webhook_url = webhook_url
    
    async def send(self, alert: Dict[str, any]):
        """Send Slack notification"""
        color_map = {
            "critical": "ff0000",
            "warning": "ffaa00",
            "info": "0099ff"
        }
        
        payload = {
            "attachments": [
                {
                    "color": color_map.get(alert['severity'], "808080"),
                    "title": f"[{alert['severity'].upper()}] {alert['alert_type']}",
                    "text": alert['message'],
                    "fields": [
                        {
                            "title": "Machine",
                            "value": alert['machine_id'],
                            "short": True
                        },
                        {
                            "title": "Time",
                            "value": alert['timestamp'],
                            "short": True
                        }
                    ]
                }
            ]
        }
        
        async with aiohttp.ClientSession() as session:
            await session.post(self.webhook_url, json=payload)


class PagerDutyNotificationChannel:
    """PagerDuty integration for critical incidents"""
    
    def __init__(self, integration_key: str):
        self.integration_key = integration_key
        self.pagerduty_url = "https://events.pagerduty.com/v2/enqueue"
    
    async def send(self, alert: Dict[str, any]):
        """Send PagerDuty incident"""
        if alert['severity'] != 'critical':
            return  # Only send critical alerts
        
        payload = {
            "routing_key": self.integration_key,
            "event_action": "trigger",
            "dedup_key": f"{alert['machine_id']}:{alert['alert_type']}",
            "payload": {
                "summary": alert['message'],
                "severity": "critical",
                "source": alert['machine_id'],
                "custom_details": alert
            }
        }
        
        async with aiohttp.ClientSession() as session:
            await session.post(self.pagerduty_url, json=payload)
```

---

## Health Check Endpoints

```python
# api/health.py
from fastapi import FastAPI, HTTPException
from typing import Dict, Any
import psutil

app = FastAPI()

@app.get("/health")
async def health_check() -> Dict[str, Any]:
    """Basic health check"""
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat()
    }

@app.get("/ready")
async def readiness_check() -> Dict[str, Any]:
    """Readiness probe for Kubernetes"""
    try:
        # Check if all dependencies are accessible
        # Check API clients connectivity
        # Check Redis connectivity (if used)
        
        return {
            "status": "ready",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))

@app.get("/metrics")
async def metrics():
    """Prometheus metrics endpoint"""
    from prometheus_client import REGISTRY, generate_latest
    return generate_latest(REGISTRY)

@app.get("/status")
async def detailed_status() -> Dict[str, Any]:
    """Detailed system status"""
    return {
        "status": "operational",
        "cpu_usage": psutil.cpu_percent(),
        "memory_usage": psutil.virtual_memory().percent,
        "disk_usage": psutil.disk_usage("/").percent,
        "active_agents": 2,
        "last_operation": datetime.now().isoformat()
    }
```

---

## Testing Strategy

```python
# tests/test_agent_system.py
import pytest
from unittest.mock import Mock, patch, AsyncMock
from state import AgentState
from agents.langgraph_system import OracleMultiAgentSystem

@pytest.fixture
def agent_system():
    """Create test agent system"""
    configs = {
        "test_machine": {
            "type": "oracle_vm",
            "host": "test-host",
            "port": 7002,
            "credentials": {"username": "test", "password": "test"}
        }
    }
    return OracleMultiAgentSystem(configs)

@pytest.mark.asyncio
async def test_command_parsing():
    """Test command parsing"""
    system = OracleMultiAgentSystem({})
    state = AgentState(user_command="Fix error in Machine A")
    
    result = system._command_parser_node(state)
    assert result.goto == "dispatcher"

@pytest.mark.asyncio
async def test_error_recovery():
    """Test error recovery mechanism"""
    # Mock API failure
    with patch('api.get_status') as mock_api:
        mock_api.side_effect = Exception("Connection failed")
        # Test retry logic
        pass

@pytest.mark.asyncio
async def test_monitoring_alert():
    """Test monitoring alert generation"""
    # Simulate process failure
    # Verify alert is generated
    pass
```

---

## Scaling Considerations

### Horizontal Scaling
- Run multiple agent instances
- Use load balancer to distribute commands
- Shared state via Redis
- Centralized monitoring

### Vertical Scaling
- Increase CPU/memory limits
- Optimize code for efficiency
- Connection pooling
- Caching strategies

### Cost Optimization
- Auto-scaling based on load
- Spot instances for non-critical agents
- Resource consolidation
- Monitoring for idle resources

