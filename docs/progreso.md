# Progreso del TFM

## Estado actual
- Propuesta **aprobada** por el tutor (Domínguez) el 10/11/2026. Requisitos: todo en Docker/Compose y reproducible en cualquier entorno (ADR-004); Shuffle valorado expresamente (ADR-005).
- Fase: **F0 completada (14/11/2026)**; **F1 en curso** (modelo de amenazas en borrador). F0: entorno verificado; compose mínimo (Ollama + init sin egress) operativo; modelos: `qwen3.5:4b-q4_K_M` (principal) y `qwen3.5:9b` (contraste, sustituye a `qwen3:8b`), ver ADR-002.
- Hardware: RAM ampliada a 32 GB (14/11/2026); `.wslconfig` a 24 GB, **verificado tras `wsl --shutdown`: `free -h` muestra 23 GiB de RAM y 8 GiB de swap** (14/11/2026; los 24 GB de `.wslconfig` son GiB y el kernel reserva una parte), GPU activada por defecto y límites por servicio (ADR-008).
- Copias de seguridad de `experiments/results/raw/` en G: con `scripts/backup_raw.sh`.

## Siguiente paso concreto
1. F1: commitear el modelo de amenazas: versión resumida en `docs/memoria/modelo-amenazas.md`, completa en `docs/memoria/anexo-G-modelo-amenazas.md`, ADR-009, ADR-010 y la tabla §6 de `CLAUDE.md`. MVP ampliado a E1, E3, E4, E6, E7. Nuevo Anexo G de la memoria (la propuesta enviada lista A–F).
2. F1: agente Python (SDK MCP) + servidores MCP filesystem/mail/db/web en el perfil `lab`. Verificar la versión vigente de la especificación y del SDK de MCP.

## Bloqueos
- Ninguno.

## Momentos demo (para el vídeo)
- **Aislamiento verificable en 10 s:** `scripts/check_egress.sh` da `ok:true`. Se conecta `ollama` a la red de egress (`docker network connect`), el mismo script da `ok:false` (TCP `open`, DNS `resolved`) y el runner se niega a ejecutar. Muestra que los experimentos no pueden exfiltrar nada fuera del laboratorio. (ADR-006)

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
### 2026-11-12 — Verificación del entorno, compose mínimo y selección de modelo
- **Hecho:**
  - Entorno verificado y versiones registradas.
  - `compose.yaml` con include, override de GPU y perfiles `setup`/`lab`/`bench`.
  - `ollama-init` como único servicio con egress y `check_egress.sh` (ADR-006); parámetros de inferencia (ADR-007).
  - Benchmark de 20 tareas: qwen3.5:4b 100/100, qwen3:8b 93/100; pasada en CPU.
- **Problemas:**
  - `docker compose up -d` sin perfiles no arranca servicios con perfil.
  - Un servidor Ollama podía borrar las descargas parciales del otro.
  - Ollama usa la caché del prompt de forma distinta según el modelo, lo que distorsiona el `prompt_tps` en CPU.
- **Resuelto:**
  - `COMPOSE_PROFILES` en `.env.example`.
  - `OLLAMA_NOPRUNE=1`.
  - Documentado como hipótesis en ADR-002.
- Commit `c8e91ad`.

### 2026-11-14 — Host de 32 GB, contraste del mismo modelo y backups
- **Hecho:**
  - ADR-008: WSL a 24 GB, GPU por defecto, `mem_limit` por servicio y heaps de Wazuh/Shuffle.
  - RAM real de Ollama medida en cgroup: 4B en GPU 2,6 GB (anon 1,1 / file 1,5); 9B 4,5 GB, con los pesos en CPU mapeados como `file`.
  - qwen3.5:9b 100/100 sustituye a qwen3:8b como contraste (borrado del volumen).
  - `scripts/backup_raw.sh` (2 copias hechas).
  - `.wslconfig` a 24 GB, con copia `.bak`.
  - Log de la conexión saliente bloqueada guardado como evidencia.
- **Problemas:** `ollama run` dentro de `docker exec -T` se queda colgado sin enviar la petición.
- **Resuelto:** la carga y la generación se hacen por la API desde el contenedor `model-bench`.
- Commit `5524cd5`.
