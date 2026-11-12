# Progreso del TFM

## Estado actual
- Propuesta **aprobada** por el tutor (Domínguez) el 10/11/2026. Requisitos: todo en Docker/Compose y reproducible en cualquier entorno (ADR-004); Shuffle valorado expresamente (ADR-005).
- Fase: F0 — entorno instalado según `docs/setup-entorno.md`; pendiente la elección de modelo.

## Siguiente paso concreto
1. Verificar el entorno (ver `docs/INICIO_CLAUDE_CODE.md`).
2. Crear `lab/docker-compose.yml` mínimo con el servicio Ollama (CPU por defecto + `docker-compose.gpu.yml`) y descarga automática del modelo.
3. Prueba comparativa de 2–3 modelos (~4B y ~8B) en tool calling: ≥85% de llamadas correctas en 20 tareas benignas; medir VRAM, tokens/s y RAM.

## Bloqueos
- Ninguno.

## Momentos demo (para el vídeo)
- (vacío)

## Evidencias para la memoria
| Sección | Evidencia | Ruta |
|---|---|---|

## Registro de sesiones
<!-- Formato: ### AAAA-MM-DD — resumen · Hecho: ... · Problemas: ... · Resuelto: ... -->
