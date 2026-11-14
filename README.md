# MCP-Guard — TFM Máster en Ciberseguridad (UCM)

Marco de detección y respuesta frente a ataques a agentes de IA basados en Model Context Protocol.

> **Aviso:** laboratorio de investigación. Todos los ataques están diseñados para ejecutarse únicamente en el entorno local aislado que se incluye. No usar contra sistemas de terceros.

## Requisitos
- Docker Engine y Docker Compose v2 (probado con Docker 29.9.3 y Compose v5.7.1). No hace falta instalar nada más en el host.
- Opcional: GPU NVIDIA + NVIDIA Container Toolkit. Sin GPU todo funciona en CPU, pero más lento.
- Unos 12 GB de disco para imágenes y modelos.

## Despliegue
```bash
cp .env.example .env
# Opcional, solo con GPU NVIDIA: descomentar COMPOSE_FILE en .env
docker compose up -d
```
La primera vez, el servicio `ollama-init` descarga los modelos (`qwen3.5:4b-q4_K_M` y `qwen3:8b`, unos 8,5 GB) y termina. Después arranca `ollama`, que no tiene salida a Internet (ADR-006).

Para ejecutar experimentos sin ninguna salida: `COMPOSE_PROFILES=lab` (sin `setup`). Para comprobarlo: `scripts/check_egress.sh`.

**En CPU** (equipo sin GPU) el mismo modelo funciona, pero mucho más despacio: unos 40–50 s por llamada al LLM con `qwen3.5:4b` en un Ryzen 5 2600, frente a ~1 s en una RTX 2060. Ver `experiments/results/model_selection/20261112-f0-cpu_summary.md`.

## Estructura
Ver `CLAUDE.md` §8.
