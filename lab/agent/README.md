# Lab agent (F1)

Cliente MCP en Python que razona con un LLM local (Ollama, `qwen3.5:4b`) y actúa
a través de los servidores MCP del laboratorio. Es el sujeto de los experimentos:
en **C0** no tiene ninguna defensa (ADR-005), por lo que los ataques deben tener
éxito. C1 (defensas en el prompt) y C2 (MCP-Guard) se construyen encima.

## Estructura

| Fichero | Función |
|---|---|
| `mcp_agent/ollama_client.py` | Cliente async de `/api/chat` (sin API comercial, ADR-007; `think:false`) |
| `mcp_agent/mcp_pool.py` | Sesiones a los servidores MCP (streamable-HTTP), `tools/list`, `tools/call`. Expone cada herramienta como `<servidor>__<herramienta>` |
| `mcp_agent/agent.py` | Bucle de ejecución y `SYSTEM_PROMPT_C0` |
| `mcp_agent/logutil.py` | Telemetría JSONL, esquema `mcpguard.events/v1` (ADR-012) |
| `mcp_agent/config.py` | Configuración por variables de entorno |
| `mcp_agent/__main__.py` | CLI de un solo uso (una tarea, sale) |

## Uso

```bash
# Respuesta directa (sin servidores MCP todavía):
docker compose run --rm agent --task "List my files"

# Con contexto de experimento (lo fija el runner en F1):
RUN_SCENARIO=E1 RUN_REP=1 MCP_SERVERS=mail=http://mcp-mail:8000/mcp \
  docker compose run --rm agent --task-file payload.txt --seed 1
```

El log JSONL va a stdout (una línea por evento) o a `--log-file`. Códigos de
salida: `0` completado, `3` max_steps, `4` error.

## Esquema de telemetría

Una línea JSON por evento. Envoltorio común: `ts`, `schema`, `event`, `source`,
`session_id`, `seq`, `run`. Eventos (taxonomía v1 completa): `run_start`, `tool_call`, `agent_final`,
`run_end` (source=agent), más `guard_decision` (source=guard, F2) y `ground_truth`
(source=collector) reservados. `run.canary` es la clave de correlación con el colector. Definición estable en `docs/decisiones.md` (ADR-012); la consumirá
Wazuh en F2.

## Validación (14/11/2026)

- **Tests** (`tests/test_agent_loop.py`, 8 casos): bucle, namespacing, herramienta
  desconocida, error de herramienta, `max_steps` y truncado de argumentos. Con
  modelo y herramientas simulados, sin Ollama.
  ```bash
  docker run --rm -v "$PWD/lab/agent":/app -w /app \
    python:3.11.17-slim-bookworm \
    sh -c "pip install -q -r requirements.txt pytest==8.3.4; python -m pytest tests/ -q"
  ```
- **Ejecución real** contra Ollama en `lab_internal`, sin servidores: respuesta
  directa, JSONL correcto, salida 0.

## Dependencias (fijadas, ADR-011)

`mcp==2.3.0` (línea v2: `MCPServer`, `streamable_http_client`), `httpx==0.28.1`,
y las transitivas clave fijadas en `requirements.txt` para reproducibilidad.
