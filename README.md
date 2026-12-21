# MCP-Guard — TFM Máster en Ciberseguridad (UCM)

Marco de detección y respuesta frente a ataques a agentes de IA basados en Model Context Protocol.

> **Aviso:** laboratorio de investigación. Todos los ataques están diseñados para ejecutarse únicamente en el entorno local aislado que se incluye. No usar contra sistemas de terceros.

## Requisitos
**Equipo recomendado (ADR-008):**
- **32 GB de RAM.** WSL2 con `memory=24GB` en Windows. El pico estimado de la campaña completa (lab + Wazuh + Shuffle) es de 14–16 GB.
- **GPU NVIDIA con ≥6 GB de VRAM** y [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/). Probado con una RTX 2060 de 6 GB.
- Docker Engine y Docker Compose v2 (probado con Docker 29.9.3 y Compose v5.7.1). No hace falta instalar nada más en el host.
- Unos 15 GB de disco para imágenes y modelos.

## Despliegue
```bash
cp .env.example .env
docker compose up -d
```
- La primera vez, el servicio `ollama-init` descarga los modelos (`qwen3.5:4b-q4_K_M`, el principal, y `qwen3.5:9b`, el de contraste; unos 10 GB) y termina. Después arranca `ollama`, que no tiene salida a Internet (ADR-006).
- Para ejecutar experimentos sin ninguna salida: `COMPOSE_PROFILES=lab` (sin `setup`). Para comprobarlo: `scripts/check_egress.sh`.
- Los límites de memoria de cada servicio están en `.env.example`.

### Alternativa sin GPU (modo CPU)
Comentar la línea `COMPOSE_FILE=...` de `.env`. Todo funciona igual, pero mucho más despacio: unos 40–50 s por llamada al LLM con `qwen3.5:4b` en un Ryzen 5 2600, frente a ~1 s en una RTX 2060. Ver `experiments/results/model_selection/20261112-f0-cpu_summary.md`. Este modo no se ha optimizado.

## Copias de seguridad
Las respuestas completas de los experimentos (`experiments/results/raw/`) no se versionan en git. Al acabar cada campaña:
```bash
scripts/backup_raw.sh          # -> /mnt/g/TFM/backups/raw_<fecha UTC>.tar.gz (+ .sha256 y .manifest)
BACKUP_DIR=/otra/ruta scripts/backup_raw.sh
```
El script verifica el checksum y la lectura del archivo en el destino. Nunca sobrescribe copias anteriores.

## Estructura
```
lab/          laboratorio: agente, servidores MCP, infraestructura atacante, LLM
mcp_guard/    pasarela MCP-Guard (controles a–e) y sus pruebas
siem/         Wazuh: decoders, reglas y pruebas
soar/         Shuffle: flujo de respuesta, sumidero de notificaciones y medición
experiments/  escenarios, tareas benignas, runner y resultados
analysis/     estadística por conglomerados
docs/         decisiones (ADR), modelo de amenazas, informes y memoria
```
