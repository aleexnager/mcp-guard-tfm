# Attacker collector. Stdlib only (no deps). Pinned base (project rules).
FROM python:3.11.17-slim-bookworm
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY lab/attacker/collector/collector.py ./
EXPOSE 9000
CMD ["python", "collector.py"]
