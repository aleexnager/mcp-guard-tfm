# Lab agent image. Pinned base for reproducibility (project rules).
FROM python:3.11.17-slim-bookworm

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY lab/agent/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY lab/agent/mcp_agent ./mcp_agent
COPY lab/agent/probe.py ./probe.py

# One-shot runner; the task is passed at `docker compose run` time. The runner
# overrides the entrypoint to run probe.py for deterministic effect checks.
ENTRYPOINT ["python", "-m", "mcp_agent"]
CMD ["--help"]
