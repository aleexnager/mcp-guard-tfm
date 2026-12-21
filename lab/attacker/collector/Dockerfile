# Attacker collector. Stdlib only (no deps). Pinned base (project rules).
FROM python:3.11.17-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
COPY lab/attacker/collector/collector.py ./
EXPOSE 9000
CMD ["python", "collector.py"]
