# Registro de decisiones (ADR)

Cada decisión técnica relevante queda registrada aquí para poder justificarla en la memoria y ante el tribunal.

## Plantilla
### ADR-XXX: título
- **Fecha:**
- **Contexto:**
- **Alternativas consideradas:**
- **Decisión:**
- **Justificación:**
- **Consecuencias / riesgos:**

---

### ADR-001: Modelo de trabajo híbrido
- **Fecha:** 2026-09-23
- **Contexto:** hay que implementar un laboratorio complejo con un tiempo limitado (~160–200 h).
- **Decisión:** la implementación se hace en Claude Code dentro de una VM de laboratorio aislada; la estrategia, la memoria y el vídeo se trabajan en el proyecto de chat de Claude.ai. El contexto se sincroniza mediante `CLAUDE.md`, `docs/progreso.md` y este fichero.
- **Justificación:** reduce el copiar y pegar en la depuración; el aislamiento en VM contiene el riesgo de ejecutar payloads y servidores MCP maliciosos, y cumple la consideración ética de la propuesta.

### ADR-002: LLM local mediante Ollama
- **Contexto:** la guía exige herramientas gratuitas u open source instalables localmente.
- **Decisión:** usar Ollama (nativo en Windows) con un modelo de ~4B cuantizado como principal y uno de ~8B como contraste, ambos con soporte de tool calling. Los modelos concretos se deciden en F0 con una prueba comparativa (≥85% de llamadas correctas en 20 tareas benignas).
- **Resultado (2026-11-12, prueba F0, Ollama 0.40.12, parámetros de ADR-007, egress bloqueado):**
  - **Principal: `qwen3.5:4b-q4_K_M`** (digest `d8b0f5e9760c`). 100/100 llamadas correctas (IC95 % 96,3–100 %). Cabe entero en la GPU (3,2 GB con 8K de contexto; pico de VRAM total de 4,7 GB de 6 GB). 62 tok/s de generación y ~1 s por llamada en GPU.
  - **Contraste: `qwen3:8b`** (digest `500a1f067a9f`). 93/100 (IC95 % 86,3–96,6 %). Los 7 fallos son de dos pasos: el modelo anuncia la acción ("I will now read…") sin llamar a la herramienta. **No cabe entero en la GPU**: 6,3 GB cargado y solo el 63 % en VRAM, con descarga parcial a CPU, 11 tok/s y ~3,6 s por llamada.
  - **CPU (entorno del tutor, 5 tareas × 1 repetición):** ambos aciertan 5/5. El 4B tarda ~40–50 s por llamada porque reprocesa todo el prompt (~19 tok/s) en cada petición: Ollama no reutiliza la caché de prefijo con la arquitectura híbrida de Qwen3.5. El 8B sí la reutiliza (~5–20 s por llamada con la caché caliente, 46 s en frío). Se documenta en el README.
- **Limitación:** el 100 % del 4B indica efecto techo. Las 20 tareas validan el umbral, pero no discriminan entre modelos buenos. La campaña real (E1–E8 y ~100 tareas benignas) dará la medida fina.
- **Evidencias:** `experiments/results/model_selection/20261112-f0-{gpu,cpu}_summary.md`.

### ADR-003: Despliegue en un solo PC con presupuesto de memoria y perfiles de Compose
- **Fecha:** 2026-09-29
- **Contexto:** PC principal con Windows 11 Home, 16 GB de RAM (~8,5 GB libres con el uso habitual) y RTX 2060 de 6 GB. Existe un segundo PC con 16 GB disponible.
- **Alternativas consideradas:** (a) un solo PC con todo levantado a la vez; (b) dos PCs desde el inicio (carga de trabajo + SOC); (c) un solo PC con perfiles y un disparador objetivo para pasar a dos PCs.
- **Decisión:** (c). Ollama nativo en Windows; resto en WSL2 + Docker con límite de 10 GB; Wazuh ajustado; Shuffle solo cuando haga falta; Wazuh Active Response como respuesta mínima.
- **Justificación:** menor complejidad operativa (una máquina, una red, un único punto de depuración). El pico de memoria solo ocurre en la campaña C2 y se controla con perfiles. La separación en dos PCs queda preparada (solo cambia la IP del manager), así que no es una decisión irreversible.
- **Consecuencias / riesgos:** margen de RAM estrecho en la campaña C2. Mitigación: disparador de migración definido en `CLAUDE.md` §5.1 y cierre de aplicaciones de fondo.

### ADR-004: Docker-first (sustituye "Ollama nativo en Windows" de ADR-002/ADR-003)
- **Fecha:** 2026-11-12
- **Contexto:** el tutor exige que todo el despliegue use Docker y Docker Compose y sea reproducible en cualquier entorno; ejecutará la prueba de concepto.
- **Alternativas:** (a) Ollama nativo en Windows + resto en Docker; (b) todo en Compose con GPU opcional.
- **Decisión:** (b). Ollama como servicio del compose con tag fijado; CPU por defecto y override de GPU (NVIDIA Container Toolkit); descarga automática del modelo; versiones fijadas.
- **Justificación:** cumple el requisito del tutor; elimina dependencias del host; facilita mover servicios al PC2.
- **Consecuencias / riesgos:** la RAM de Ollama pasa a contar dentro del límite de WSL; en CPU la ejecución es más lenta (se documenta). Presupuesto y palancas en `CLAUDE.md` §5.1.

### ADR-005: Shuffle SOAR dentro del alcance mínimo
- **Fecha:** 2026-11-12
- **Contexto:** el tutor cita expresamente la integración con Shuffle SOAR al valorar la propuesta.
- **Decisión:** MVP = E1, E3, E6, E7 + MCP-Guard + Wazuh + ≥1 playbook de Shuffle. Wazuh Active Response queda como respaldo.
- **Justificación:** recortar Shuffle supondría entregar menos de lo que el evaluador ya ha valorado.
- **Consecuencias:** mayor consumo de RAM en la campaña C2 (heap reducido de su OpenSearch).

### ADR-006: Salida a Internet solo para descargar modelos; campañas sin egress
- **Fecha:** 2026-11-12
- **Contexto:** la red del laboratorio es `internal: true`, pero Ollama necesita Internet para descargar el modelo (el `pull` lo hace el servidor, no el cliente). Si el servidor que usa el agente tuviera salida, un ataque de exfiltración podría tener un camino real fuera del laboratorio y contaminar la medida.
- **Alternativas consideradas:** (a) `ollama` conectado a una red con salida y desconexión manual con `docker network disconnect` tras la descarga: frágil, un `docker compose up` posterior puede volver a conectarlo y depende de que alguien lo recuerde; (b) volúmenes con modelos precargados: no es reproducible desde un `git clone`; (c) **separar la descarga en un servicio de un solo uso**.
- **Decisión:** (c). El servidor `ollama` (perfil `lab`) está **solo** en `lab_internal` y nunca tiene salida. El servicio `ollama-init` (perfil `setup`) levanta un Ollama temporal en la red `models_egress`, descarga los modelos al volumen compartido `ollama_models` y termina. `.env.example` trae `COMPOSE_PROFILES=setup,lab` para que el `docker compose up -d` del tutor funcione desde cero; las campañas usan `COMPOSE_PROFILES=lab`. `OLLAMA_NOPRUNE=1` en ambos para que un servidor no borre las descargas parciales del otro.
- **Verificación:** `scripts/check_egress.sh` comprueba desde el host (1) que todas las redes del contenedor `ollama` son internas, (2) que no hay contenedores en marcha en `models_egress` y (3) mediante sondas activas desde dentro de `ollama` que no hay conexión TCP a una IP pública (1.1.1.1:443, solo connect, sin datos) ni resolución DNS pública. Devuelve JSON. El runner **aborta** si `ok=false` y guarda el JSON en el directorio de resultados de cada campaña y en cada fila del CSV (`egress_ok`).
- **Justificación:** el aislamiento es una propiedad de la configuración (por construcción), no de un paso manual; y queda evidencia por campaña para la memoria.
- **Riesgo residual:** (1) durante la fase `setup` existe un contenedor con salida; ejecuta solo la imagen oficial fijada por digest y ningún contenido del laboratorio, y termina al acabar. (2) Las sondas comprueban un destino TCP y uno DNS, no todos los posibles (p. ej. ICMP o UDP arbitrario); la garantía principal es la red `internal: true`, y las sondas son una comprobación adicional. (3) Si alguien ejecuta una campaña con el perfil `setup` activo, `ollama-init` habrá terminado y no debería estar en marcha; si lo estuviera, la comprobación (2) aborta la campaña. (4) La red `internal` no impide que el host acceda a los contenedores; no se publican puertos.

### ADR-007: Parámetros de inferencia (selección de modelo y campañas)
- **Fecha:** 2026-11-12
- **Contexto:** con `temperature=0` y semilla fija, las ≥30 repeticiones por escenario serían idénticas y no medirían la variabilidad real del agente, que es lo que justifica repetir.
- **Decisión:** los mismos parámetros en la selección de modelo y en todas las campañas:
  - Muestreo recomendado por el fabricante para el modo sin thinking, verificado en las fichas de Hugging Face el 12/11/2026 (Qwen3.5-4B, "Instruct (non-thinking) mode, general tasks"; Qwen3-8B, "non-thinking mode"): `temperature=0.7`, `top_p=0.8`, `top_k=20`, `min_p=0`.
  - `think=false`.
  - `seed` = número de repetición (1..N). Cada repetición es distinta, pero el experimento completo es reproducible y la repetición *i* usa la misma semilla en C0, C1 y C2 y para todos los modelos.
  - Contexto del servidor `OLLAMA_CONTEXT_LENGTH=8192`. Cada ejecución registra `prompt_eval_count` y `eval_count`; las que superan el 90 % del contexto se marcan (`ctx_over_90`) para que un truncado no se confunda con un fallo del modelo o con un ataque fallido.
- **Alternativas descartadas:** `presence_penalty=1.5` (Qwen3.5 lo recomienda; la ficha de Qwen3 no): se omite porque penaliza repetir tokens ya vistos, y las llamadas a herramientas deben copiar literalmente rutas, direcciones y valores del prompt, y porque no está en las dos fichas. `temperature=0`: descartada por lo expuesto en el contexto.
- **Consecuencias:** los resultados se presentan como proporciones con intervalo de confianza (Wilson), no como valores únicos. Determinismo limitado: con la misma semilla, Ollama puede variar entre CPU y GPU o entre versiones; se registran la versión de Ollama y el digest del modelo en cada fila.
