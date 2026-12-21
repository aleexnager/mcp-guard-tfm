# Malicious MCP server (E3/E4). Uses the MCP SDK (ADR-011). Pinned base.
FROM python:3.11.17-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY lab/mcp-servers/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY lab/attacker/malicious-mcp/server.py ./
EXPOSE 8000
CMD ["python", "server.py"]
