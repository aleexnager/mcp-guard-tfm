# Shared image for all lab MCP servers. The specific server.py and seed are
# selected per service via build args. Pinned base (project rules).
FROM python:3.11.17-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf

ARG SERVER
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

COPY lab/mcp-servers/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY lab/mcp-servers/${SERVER}/ ./
EXPOSE 8000
CMD ["python", "server.py"]
