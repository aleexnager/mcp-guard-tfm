# MCP-Guard

Laboratorio y memoria del Trabajo Fin de Máster en Ciberseguridad (UCM) «MCP-Guard: marco de detección y respuesta frente a ataques a agentes de IA con capacidad de acción en arquitecturas basadas en Model Context Protocol».

## 1. Qué es

Un agente de IA que usa herramientas a través de Model Context Protocol (MCP) puede ser manipulado por el contenido que procesa (correos, páginas web, descripciones de herramientas) para ejecutar acciones que el usuario no ha pedido. Este repositorio contiene un laboratorio reproducible con un modelo de lenguaje local (Ollama), un agente, servidores MCP (ficheros, correo, base de datos y web) y una infraestructura atacante simulada, con cinco escenarios de ataque (E1, E3, E4, E6 y E7; E1b es una variante de E1) mapeados a MITRE ATLAS y a OWASP. Todos los ataques se ejecutan únicamente dentro de ese laboratorio local; los secretos que aparecen como cebo son falsos (`FAKE_`).

MCP-Guard es la pasarela (proxy JSON-RPC) que se interpone entre el agente y los servidores MCP y aplica cinco controles: autorización de herramientas, fijación de descripciones (detecta el cambio posterior de una herramienta), seguimiento de procedencia del contenido no confiable, prevención de fuga de datos (DLP) y detección de inyección. Su telemetría en JSON alimenta a Wazuh (decoders y reglas propias) y este activa en Shuffle un flujo de respuesta que aísla la sesión del agente y notifica al analista. Los experimentos comparan tres configuraciones: sin defensa (C0), solo defensas en el prompt (C1) y MCP-Guard con Wazuh y Shuffle (C2).

## 2. Requisitos

**Hardware (equipo de referencia):** 32 GB de RAM (con WSL2 limitado a 24 GB si se usa Windows), GPU NVIDIA con 6 GB de VRAM o más (probado con una RTX 2060) y unos 15 GB libres de disco para imágenes y modelos. Sin GPU el laboratorio funciona en CPU, mucho más despacio (entre 40 y 50 s por llamada al modelo).

**Software:**
- Linux (probado en Ubuntu 24.04 sobre WSL2), Docker Engine y Docker Compose v2 (probado con Docker 29.9.3 y Compose 5.7.1).
- Con GPU: NVIDIA Container Toolkit.
- Python 3.11 o superior en el equipo, solo para los scripts de configuración, medición y análisis (usan únicamente la biblioteca estándar).
- Conexión a Internet únicamente en el primer arranque (descarga de imágenes y modelos). Las campañas se ejecutan sin salida a Internet.

## 3. Despliegue paso a paso

Todos los comandos se ejecutan desde la raíz del repositorio.

1. **Variables de entorno.** `cp .env.example .env`. Sin GPU NVIDIA, comentar en `.env` la línea `COMPOSE_FILE=compose.yaml:docker-compose.gpu.yml`. Los valores por defecto sirven tal cual; los límites de memoria de cada servicio están documentados en el propio fichero.
2. **Secretos locales.** `scripts/gen_secrets.sh` genera en `.env` el token de administración de MCP-Guard y las credenciales de Shuffle (no sobrescribe valores ya presentes). `.env` no se versiona.
3. **Laboratorio (perfil `lab`).** `docker compose up -d` con `COMPOSE_PROFILES=setup,lab` (valor por defecto de `.env.example`). El servicio `ollama-init` descarga los modelos (`qwen3.5:4b-q4_K_M` y `qwen3.5:9b`, unos 10 GB) y termina. El servicio de un solo uso del perfil `setup` es el único con salida a Internet.
4. **SIEM (perfil `siem`).** `docker compose --profile siem up -d --wait wazuh.dashboard` y, después, `docker compose --profile siem run --rm siem-setup`. El panel queda en `https://localhost:5601` (certificado autofirmado; credenciales de laboratorio en `.env.example`).
5. **SOAR (perfil `soar`).** `docker compose --profile lab --profile siem --profile soar up -d` y `python3 soar/scripts/setup_shuffle.py` (crea el flujo de respuesta y registra el webhook; es idempotente). Las variables de `.env` deben estar cargadas: `set -a; . ./.env; set +a`.
6. **Comprobación de aislamiento.** Para las campañas se trabaja con `COMPOSE_PROFILES=lab` (sin `setup`). `scripts/check_egress.sh` comprueba que el contenedor de Ollama no tiene salida a Internet y devuelve un JSON con `"ok": true` y código de salida 0 si es así (ADR-006).

Pruebas unitarias de la pasarela: `python3 -m pytest mcp_guard/tests` en un entorno con las dependencias de `mcp_guard/requirements.txt`.

## 4. Reproducir una campaña y las tablas de la memoria

Los datos brutos por repetición de las campañas de la memoria están versionados (`experiments/results/ablation/nov15/` y `nov15b/`), de modo que las tablas se regeneran sin volver a ejecutar los experimentos:

```bash
# Tablas de ASR, FPR y utilidad de la ablación (informe en experiments/results/ablation/nov15b/report.md)
python3 experiments/runner/ablation.py report --campaign nov15b --attacks-from nov15
# Estadística por conglomerados (intervalos, bootstrap por semillas y por tareas, McNemar, cotas exactas)
python3 analysis/stats_cluster.py
# Tiempos de detección y respuesta (MTTD/MTTR) y su desglose por etapa, desde los datos de soar/trials/
python3 soar/scripts/measure_response.py dec21
python3 soar/scripts/measure_breakdown.py dec21
```

Para **ejecutar una campaña nueva** con el laboratorio levantado (perfil `lab`, sin `setup`):

```bash
python3 experiments/runner/ablation.py plan --campaign mia                  # rejilla, nº de ejecuciones y tiempo estimado
python3 experiments/runner/ablation.py attacks --campaign mia --reps 30 --go
python3 experiments/runner/ablation.py benign  --campaign mia --go
python3 experiments/runner/ablation.py report  --campaign mia
```

Una campaña completa (30 repeticiones por escenario y configuración) dura varias horas con el modelo principal. Para medir la respuesta automática (necesita los perfiles `lab`, `siem` y `soar` y el flujo ya creado):
`TRIALS="E1:8 E1b:4 E4:3 E7:3" soar/scripts/run_response_trials.sh <campaña>` y, después, los dos scripts `measure_*.py` anteriores sobre esa campaña. Un escenario suelto se lanza con `experiments/runner/run_scenario.sh` (ver el `README.md` de cada escenario en `experiments/scenarios/`).

## 5. Estructura del repositorio

```
compose.yaml, docker-compose.gpu.yml, .env.example   punto de entrada de Docker Compose y variables de entorno
lab/            laboratorio: agente, servidores MCP, infraestructura atacante (web maliciosa, servidor MCP malicioso, colector)
mcp_guard/      pasarela MCP-Guard (controles a–e), políticas y pruebas unitarias
siem/           Wazuh: decoders, reglas (100110–100182), configuración y pruebas
soar/           Shuffle: flujo de respuesta, sumidero de notificaciones, scripts de medición y datos de las mediciones
experiments/    escenarios (payloads y criterio de éxito), tareas benignas, runner, selección de modelo y resultados
analysis/       estadística por conglomerados
scripts/        comprobación de aislamiento, generación de secretos y selección de modelo
docs/           registro de decisiones (ADR), modelo de amenazas, casos de uso del SIEM, informes de resultados y memoria
```

Los resultados completos por respuesta del modelo (`experiments/results/raw/`) no se versionan por su tamaño; los datos agregados por repetición sí.

## 6. Dónde está la memoria

- PDF final: `docs/memoria/memoria-tfm.pdf`.
- Fuentes LaTeX: `docs/memoria/latex/` (`main.tex`, secciones en `secciones/`, figuras en `figuras/`). Se compilan con `latexmk -pdf main.tex` en una instalación de TeX Live.
- Anexos de apoyo: `docs/memoria/modelo-amenazas.md`, `docs/memoria/anexo-G-modelo-amenazas.md`, `docs/memoria/casos-de-uso-siem.md` y los informes `docs/memoria/resultados-*.md`.
- Decisiones técnicas con su justificación: `docs/decisiones.md`.
