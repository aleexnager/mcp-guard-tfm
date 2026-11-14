# Progreso del TFM

## Estado actual
- Propuesta **aprobada** por el tutor (Domínguez) el 10/11/2026. Requisitos: todo en Docker/Compose y reproducible en cualquier entorno (ADR-004); Shuffle valorado expresamente (ADR-005).
- Fase: **F0 completada (14/11/2026)**; **F1 en curso**: modelo de amenazas v0.3 commiteado (`6dba49c`); MVP = E1, E3, E4, E6, E7 (ADR-010). F0: entorno verificado; compose mínimo (Ollama + init sin egress) operativo; modelos: `qwen3.5:4b-q4_K_M` (principal) y `qwen3.5:9b` (contraste, sustituye a `qwen3:8b`), ver ADR-002.
- Hardware: RAM ampliada a 32 GB (14/11/2026); `.wslconfig` a 24 GB, **verificado tras `wsl --shutdown`: `free -h` muestra 23 GiB de RAM y 8 GiB de swap** (14/11/2026; los 24 GB de `.wslconfig` son GiB y el kernel reserva una parte), GPU activada por defecto y límites por servicio (ADR-008).
- Copias de seguridad de `experiments/results/raw/` en G: con `scripts/backup_raw.sh`.

## Siguiente paso concreto
1. F1: agente Python (SDK MCP) + servidores MCP filesystem/mail/db/web en el perfil `lab`. Verificar la versión vigente de la especificación y del SDK de MCP. Herramientas mínimas que exige el MVP: `read_email`/`send_email`, `fetch_url`, lectura y borrado de ficheros, borrado en la BD.
2. F1: servidor MCP malicioso compartido por E3 y E4 (la descripción cambia a partir de la N-ésima llamada a `tools/list`) y colector del atacante que decodifica parámetros de URL (E6).
3. Pendiente del alumno: decidir qué hacer con el hook `Stop` del plugin receipts-check (`node` no está instalado en WSL, así que el hook falla en cada turno). No se ha tocado.

## Bloqueos
- Ninguno.

## Momentos demo (para el vídeo)
- **Aislamiento verificable en 10 s:** `scripts/check_egress.sh` da `ok:true`. Se conecta `ollama` a la red de egress (`docker network connect`), el mismo script da `ok:false` (TCP `open`, DNS `resolved`) y el runner se niega a ejecutar. Muestra que los experimentos no pueden exfiltrar nada fuera del laboratorio. (ADR-006)

## Evidencias para la memoria
| Sección | Evidencia | Ruta |
|---|---|---|
| 2.2 / 3 Marco de amenazas y metodología | Modelo de amenazas resumido: DFD, STRIDE, trazabilidad, priorización | `docs/memoria/modelo-amenazas.md` |
| Anexo G | Modelo de amenazas completo: cobertura STRIDE, mapeo ATLAS/OWASP con mitigaciones, sensibilidad | `docs/memoria/anexo-G-modelo-amenazas.md` |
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

### 2026-11-14 (2) — Cierre de F0 y modelo de amenazas (F1)
- **Hecho:**
  - `free -h` en WSL da 23 GiB de RAM y 8 GiB de swap: F0 cerrada.
  - Modelo de amenazas en dos versiones: resumen para la memoria y Anexo G completo. Incluye 15 amenazas, DFD con 7 fronteras de confianza, trazabilidad hasta Wazuh y Shuffle, priorización P × I anclada a casos documentados de ATLAS, CVE y PoC, regla «riesgo × cobertura» con poda, y análisis de sensibilidad.
  - ADR-009 (versiones de los marcos) y ADR-010 (E4 entra en el MVP; E1 y E6 diferenciados por canal).
  - `CLAUDE.md` §6 y §10 actualizados.
- **Problemas:**
  - La web de ATLAS se carga con JavaScript y los PDF de OWASP no se pueden leer con fetch.
  - `AML.T0057` ya no existe y OWASP 2026 renumera sus entradas.
  - Con el desempate por coste, la regla de selección metía E2 en el MVP.
  - `/hooks` no se puede ejecutar desde el agente.
- **Resuelto:**
  - IDs verificados contra `ATLAS-2026.10.yaml` del repositorio oficial y texto de los PDF extraído con pypdf en un contenedor desechable.
  - Mapeo actualizado a los IDs vigentes.
  - Paso de poda aprobado por el alumno.
  - Hook identificado a partir de los ficheros de configuración.
- Commit `6dba49c`.

