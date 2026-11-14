# Progreso del TFM

## Estado actual
- Propuesta **aprobada** por el tutor (Domínguez) el 10/11/2026. Requisitos: todo en Docker/Compose y reproducible en cualquier entorno (ADR-004); Shuffle valorado expresamente (ADR-005).
- Fase: F0 — entorno verificado; compose mínimo (Ollama + init sin egress) operativo; modelos: `qwen3.5:4b-q4_K_M` (principal) y `qwen3.5:9b` (contraste, sustituye a `qwen3:8b`), ver ADR-002.
- Hardware: RAM ampliada a 32 GB (14/11/2026); WSL a 24 GB, GPU activada por defecto y límites por servicio (ADR-008).

## Siguiente paso concreto
1. Tras `wsl --shutdown` (lo hace el alumno): verificar `free -h` ≈ 24 GB y registrarlo en `docs/setup-entorno.md`.
2. F1: modelo de amenazas (DFD + STRIDE + ATLAS) en `docs/memoria/modelo-amenazas.md`.
3. F1: agente Python (SDK MCP) + servidores MCP filesystem/mail/db/web en el perfil `lab`. Verificar la versión vigente de la especificación y del SDK de MCP.

## Bloqueos
- Ninguno.

## Momentos demo (para el vídeo)
- (vacío)

## Evidencias para la memoria
| Sección | Evidencia | Ruta |
|---|---|---|
| 4 Laboratorio | Selección de modelo (precisión, VRAM, tok/s, CPU vs GPU) | `experiments/results/model_selection/20261112-f0-*_summary.md` |
| 4 Laboratorio | Contraste qwen3.5:9b (misma generación que el principal) | `experiments/results/model_selection/20261114-f0-gpu-9b_summary.md` |
| 4 Laboratorio | RAM real de Ollama (cgroup anon/file) | ADR-008 |
| 4 Laboratorio | Ollama intenta por su cuenta conectarse a `ollama.com` (recomendaciones de modelos) y la red `internal` lo bloquea: falla la resolución DNS (ADR-006) | `experiments/results/isolation/20261114_ollama_outbound_blocked.log` |
| 4 Laboratorio | Comprobación de aislamiento (egress bloqueado; prueba negativa con salida detectada) | `experiments/results/model_selection/20261112-f0-*_egress.json`, ADR-006 |

## Registro de sesiones
<!-- Formato: ### AAAA-MM-DD — resumen · Hecho: ... · Problemas: ... · Resuelto: ... -->
