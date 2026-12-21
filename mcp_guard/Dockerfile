# MCP-Guard proxy image. Pinned base (project rules).
FROM python:3.11.17-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY mcp_guard/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY mcp_guard/proxy.py mcp_guard/policy.py mcp_guard/integrity.py mcp_guard/provenance.py mcp_guard/injection.py mcp_guard/injection.json mcp_guard/dlp.py mcp_guard/dlp.json mcp_guard/provenance.json mcp_guard/provenance_untrusted.json mcp_guard/policy.json mcp_guard/policy_role.json ./
# Shared event schema (mcpguard.events/v1), single-sourced from the agent.
COPY lab/agent/mcp_agent/logutil.py ./logutil.py
EXPOSE 8000
CMD ["uvicorn", "proxy:app", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
