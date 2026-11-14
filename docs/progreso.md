# Progreso del TFM

## Estado actual
- Propuesta **aprobada** por el tutor (Domínguez) el 10/11/2026. Requisitos: todo en Docker/Compose y reproducible en cualquier entorno (ADR-004); Shuffle valorado expresamente (ADR-005).
- Fase: F0 — entorno verificado; compose mínimo (Ollama + init sin egress) operativo; modelo elegido: `qwen3.5:4b-q4_K_M` (principal) y `qwen3:8b` (contraste), ver ADR-002.

## Siguiente paso concreto
1. Probar el criterio de aceptación en CPU puro (sin `COMPOSE_FILE` de GPU) desde un clon limpio. Opcional en F0; obligatorio en F4.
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
| 4 Laboratorio | Comprobación de aislamiento (egress bloqueado; prueba negativa con salida detectada) | `experiments/results/model_selection/20261112-f0-*_egress.json`, ADR-006 |

## Registro de sesiones
<!-- Formato: ### AAAA-MM-DD — resumen · Hecho: ... · Problemas: ... · Resuelto: ... -->
