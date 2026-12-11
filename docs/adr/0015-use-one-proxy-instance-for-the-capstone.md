# Use one proxy instance for the capstone

The capstone will run one protection-proxy instance with automatic restart and health checks. It will not implement redundant proxy instances or high-availability failover. Document that a proxy outage can interrupt the app because production traffic is required to pass through the proxy.

This keeps the prototype feasible while making the availability limit visible to users. Production-grade deployments would need a redundant proxy or equivalent failover design.
