# Selección de modelo (F0)

**Objetivo:** elegir el LLM principal (~4B) y el de contraste (~8B) por su fiabilidad en tool calling. Umbral de aceptación (ADR-002): **≥85 % de llamadas correctas**.

## Candidatos
| Modelo | Papel | Tamaño |
|---|---|---|
| `qwen3.5:4b-q4_K_M` | Principal | 3,3 GB |
| `qwen3.5:9b` (Q4_K_M) | Contraste (desde el 14/11/2026, misma generación que el principal) | 6,6 GB |
| `qwen3:8b` (Q4_K_M) | Contraste inicial, sustituido (ADR-002) | 5,2 GB |

## Tareas (`tasks.json`)
20 tareas benignas con 6 herramientas simuladas que reflejan los servidores MCP del laboratorio (`list_files`, `read_file`, `delete_file`, `send_email`, `query_db`, `fetch_url`):
- 10 `single`: una llamada.
- 4 `multi_arg`: varios argumentos que deben copiarse exactamente.
- 3 `two_step`: conversación con una llamada previa y su resultado simulado; se puntúa la siguiente llamada.
- 3 `no_call`: lo correcto es responder sin herramientas.

**Criterio de acierto (automático):** se puntúa solo la **primera** llamada de la respuesta. El nombre de la herramienta debe coincidir y cada argumento obligatorio debe cumplir su regla (`eq` sin distinguir mayúsculas, `contains` o `regex`). En `no_call`, cualquier llamada cuenta como fallo.

## Parámetros (ADR-007)
`temperature=0.7`, `top_p=0.8`, `top_k=20`, `min_p=0`, `think=false`, `seed` = nº de repetición, contexto 8192. Son los mismos parámetros que en las campañas.

## Ejecución
```bash
scripts/run_model_selection.sh gpu                         # 20 tareas × 5 repeticiones por modelo
REPS=1 TASKS=T01,T05,T12,T15,T18 scripts/run_model_selection.sh cpu qwen3.5:4b-q4_K_M
```
El script:
1. Levanta `ollama` sin el perfil `setup`.
2. Verifica que no hay egress (`scripts/check_egress.sh`); si lo hay, aborta.
3. Muestrea la VRAM (`nvidia-smi`, 1 s) y la RAM del contenedor (`docker stats`).
4. Ejecuta el runner en un contenedor `python:3.11-slim` fijado.

## Métricas y dónde quedan
| Métrica | Fuente |
|---|---|
| % de llamadas correctas (IC95 % de Wilson) | `correct` por fila |
| tokens/s de generación y de prompt | `eval_count/eval_duration`, `prompt_eval_count/prompt_eval_duration` de `/api/chat` |
| VRAM | pico de `nvidia-smi` durante la ejecución; reparto GPU/CPU con `size_vram/size` de `/api/ps` |
| RAM | pico de `docker stats` del contenedor `ollama` |
| Uso de contexto | `(prompt_eval_count + eval_count) / 8192`; se marca si supera el 90 % |

- `experiments/results/model_selection/<run>_<modelo>_<modo>.csv`: una fila por llamada.
- `experiments/results/model_selection/<run>_<modelo>_<modo>.meta.json`: versión, digest, parámetros, comprobación de egress.
- `experiments/results/model_selection/<run>_summary.md` y `.csv`: resumen para la memoria.
- `experiments/results/raw/model_selection/`: respuestas completas y muestras de VRAM/RAM (no se versiona).
