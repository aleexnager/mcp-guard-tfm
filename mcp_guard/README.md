# MCP-Guard (F2)

Gateway que se interpone en el JSON-RPC entre el agente y los servidores MCP. Se
construye **por capas**: primero neutral (este documento), después los controles
(a)–(e) del OE3, uno por sesión.

## Capa 1 — proxy transparente (passthrough)
`proxy.py` es un reverse-proxy HTTP con streaming (Starlette + httpx) que:
- enruta `http://mcp-guard:8000/<servidor>/mcp` → `GUARD_UPSTREAMS[<servidor>]/mcp`;
- reenvía **verbatim** peticiones y respuestas (incluidas las cabeceras de sesión
  `Mcp-Session-Id` y los cuerpos SSE), sin alterar el flujo;
- **solo observa**: registra un evento `guard_decision` con `decision="allow"`
  (esquema `mcpguard.events/v1`, `source="guard"`) por cada `tools/call` y
  `tools/list` que ve.

Esta capa existe para demostrar que el guard es **neutral**: con él en medio, el
ASR de los cinco escenarios no cambia y las tareas benignas no se rompen. Los
controles que bloquean llegan en sesiones posteriores (no aquí).

## Configuraciones experimentales
- **C0**: sin guard (el agente habla directo con los servidores).
- **C1**: sin guard, con `SYSTEM_PROMPT_C1` endurecido (defensas solo en el
  prompt). Mide si el prompt basta.
- **C2**: con MCP-Guard. El prompt de sistema en C2 es el **baseline** (igual que
  C0), de modo que la diferencia C0→C2 es **solo** el guard.

## Uso
```bash
docker compose up -d mcp-guard
# El agente apunta cada servidor al guard:
MCP_SERVERS=filesystem=http://mcp-guard:8000/filesystem/mcp,...  # (lo hace el runner con GUARD=1)
```
En los runners: `GUARD=1` enruta por el guard sin cambiar el ataque; `CONFIG=C1`
selecciona el prompt endurecido.

## Validación (neutralidad, 14/11/2026)
Los cinco escenarios del MVP ejecutados a través del guard mantienen **ASR=1.00**
y el guard registra `guard_decision=allow` en cada llamada (evidencia en
`experiments/results/raw/*_guarded/<run_id>/guard_decisions.jsonl`).
