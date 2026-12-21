# MCP-Guard: marco de detección y respuesta frente a ataques a agentes de IA con capacidad de acción basados en Model Context Protocol

Laboratorio y memoria del Trabajo Fin de Máster en Ciberseguridad (UCM).

## 1. Qué es

Un agente de IA que usa herramientas a través de Model Context Protocol (MCP) puede ser manipulado por el contenido que procesa (correos, páginas web, descripciones de herramientas) para ejecutar acciones que el usuario no ha pedido. Este repositorio contiene un laboratorio reproducible con un modelo de lenguaje local (Ollama), un agente, servidores MCP (ficheros, correo, base de datos y web) y una infraestructura atacante simulada. Incluye cinco escenarios de ataque (E1, E3, E4, E6 y E7, con E1b como variante de E1) mapeados a MITRE ATLAS y a OWASP. Todos los ataques se ejecutan únicamente dentro de ese laboratorio local y los secretos que aparecen como cebo son falsos (`FAKE_`).

MCP-Guard es la pasarela (proxy JSON-RPC) que se interpone entre el agente y los servidores MCP. Aplica cinco controles: (a) autorización por perfiles, (b) integridad de las definiciones de herramientas, (c) procedencia del contenido externo, (d) DLP de salida y (e) filtro de contenido (provisional). Su telemetría en JSON alimenta a Wazuh (decoders y reglas propias), y este activa en Shuffle un flujo de respuesta que aísla la sesión del agente y notifica al analista. Los experimentos comparan tres configuraciones. C0 no tiene defensa, C1 añade defensas en el prompt y C2 es MCP-Guard con cinco variantes de ablación (la principal es C2-rol-limpio), integrado con Wazuh y Shuffle.

## 2. Requisitos

**Hardware (equipo de referencia):** 32 GB de RAM (con WSL2 limitado a 24 GB si se usa Windows), GPU NVIDIA con 6 GB de VRAM o más (probado con una RTX 2060) y unos 32 GB libres de disco. Esa cifra sale de medir las 19 imágenes del compose con `docker image ls` (unos 22 GB, contando las capas compartidas una vez por imagen) y el volumen de modelos de Ollama (unos 9,2 GB). Sin GPU el laboratorio funciona en CPU, pero mucho más despacio (unos 40 s por llamada al modelo principal, con una mediana de 42,5 s en `experiments/results/model_selection/20261112-f0-cpu_summary.md`).

**Software:**
- Linux (probado en Ubuntu 24.04 sobre WSL2), Docker Engine y Docker Compose v2 (probado con Docker 29.9.3 y Compose 5.7.1).
- Con GPU: NVIDIA Container Toolkit.
- Python 3.11 o superior en el equipo, solo para los scripts de configuración, medición y análisis (usan únicamente la biblioteca estándar).
- Conexión a Internet únicamente en el primer arranque (descarga de imágenes y modelos). Las campañas se ejecutan sin salida a Internet.

## 3. Despliegue paso a paso

Todos los comandos se ejecutan desde la raíz del repositorio.

1. **Variables de entorno.** `cp .env.example .env`. Sin GPU NVIDIA, comentar en `.env` la línea `COMPOSE_FILE=compose.yaml:docker-compose.gpu.yml`. Los valores por defecto sirven tal cual y los límites de memoria de cada servicio están documentados en el propio fichero.
2. **Secretos locales.** `scripts/gen_secrets.sh` genera en `.env` el token de administración de MCP-Guard y las credenciales de Shuffle (no sobrescribe valores ya presentes). `.env` no se versiona.
3. **Laboratorio (perfil `lab`).** `docker compose up -d` con `COMPOSE_PROFILES=setup,lab` (valor por defecto de `.env.example`). El servicio `ollama-init` descarga los modelos (`qwen3.5:4b-q4_K_M` y `qwen3.5:9b`, unos 10 GB) y termina. El servicio de un solo uso del perfil `setup` es el único con salida a Internet.

   **Cuando termine la descarga, hay que editar `.env` y dejar `COMPOSE_PROFILES=lab` antes de lanzar cualquier campaña.** Sin el perfil `setup` el contenedor de descarga ya no existe y Ollama queda sin salida a Internet.
4. **SIEM (perfil `siem`).** `docker compose --profile siem up -d --wait wazuh.dashboard` y, después, `docker compose --profile siem run --rm siem-setup`. El panel queda en `https://localhost:5601` (certificado autofirmado, credenciales de laboratorio en `.env.example`).
5. **SOAR (perfil `soar`).** Primero se cargan las variables de `.env` en la sesión y después se crea el flujo de respuesta, que registra su webhook y es idempotente:

   ```bash
   set -a
   . ./.env
   set +a
   docker compose --profile lab --profile siem --profile soar up -d
   python3 soar/scripts/setup_shuffle.py
   ```
6. **Comprobación de aislamiento.** `scripts/check_egress.sh` comprueba que el contenedor de Ollama no tiene salida a Internet. Devuelve un JSON con `"ok": true` y código de salida 0 si es así (ADR-006).

Pruebas unitarias de la pasarela (89), sin instalar nada en el equipo:

```bash
docker run --rm -v "$PWD":/src:ro -w /src python:3.11.17-slim-bookworm \
  sh -c "pip install -q -r mcp_guard/requirements.txt pytest==8.3.4 && python -m pytest -q -p no:cacheprovider mcp_guard/tests"
```

## 4. Reproducir una campaña y las tablas de la memoria

Los datos por repetición de las campañas de la memoria están versionados (`experiments/results/ablation/nov15/` y `nov15b/`), y los de la medición del SOC están en `soar/trials/`. Las tablas se regeneran sin levantar contenedores:

```bash
# Tablas de ASR, FPR y utilidad de la ablación (escribe el informe en experiments/results/ablation/nov15b/)
python3 experiments/runner/ablation.py report --campaign nov15b --attacks-from nov15
# Estadística por conglomerados (intervalos, bootstrap por semillas y por tareas, McNemar, cotas exactas)
python3 analysis/stats_cluster.py
# Tabla de SOC de la memoria (MTTD y MTTR), campaña nov20 de soar/trials/nov20/
python3 soar/scripts/show_measurements.py nov20
# Desglose del MTTR por etapas (Anexo E), campaña dec21 de soar/trials/dec21/
python3 soar/scripts/show_measurements.py dec21
```

Los scripts `soar/scripts/measure_response.py` y `soar/scripts/measure_breakdown.py` son los que producen esos ficheros de medición, y por eso necesitan el laboratorio completo en marcha (Wazuh, Shuffle y el sumidero de notificaciones). Además sobrescriben los resultados de la campaña que se les indica, de modo que no deben ejecutarse sobre `nov20` ni `dec21`, cuyas alertas ya no existen. Solo sirven para medir una campaña nueva.

Para **ejecutar una campaña nueva** con el laboratorio levantado (perfil `lab`, sin `setup`):

```bash
python3 experiments/runner/ablation.py plan --campaign mia
python3 experiments/runner/ablation.py attacks --campaign mia --reps 30 --go
python3 experiments/runner/ablation.py benign  --campaign mia --go
python3 experiments/runner/ablation.py report  --campaign mia
```

`plan` muestra la rejilla, el número de ejecuciones y el tiempo estimado. Una campaña completa (30 repeticiones por escenario y configuración) dura varias horas con el modelo principal. Para medir la respuesta automática hacen falta los perfiles `lab`, `siem` y `soar` y el flujo ya creado. Se lanza con `TRIALS="E1:8 E1b:4 E4:3 E7:3" soar/scripts/run_response_trials.sh <campaña>` y se mide con los dos scripts `measure_*.py` sobre esa campaña. Un escenario suelto se ejecuta con `experiments/runner/run_scenario.sh` (ver el `README.md` de cada escenario en `experiments/scenarios/`).

## 5. Estructura del repositorio

```
compose.yaml, docker-compose.gpu.yml, .env.example   punto de entrada de Docker Compose y variables de entorno
lab/            laboratorio: agente, servidores MCP, infraestructura atacante (web maliciosa, servidor MCP malicioso, colector)
mcp_guard/      pasarela MCP-Guard (controles a a e), políticas y pruebas unitarias
siem/           Wazuh: decoders, reglas (100110 a 100182), configuración y pruebas
soar/           Shuffle: flujo de respuesta, sumidero de notificaciones, scripts de medición y datos de las mediciones
experiments/    escenarios (payloads y criterio de éxito), tareas legítimas, runner, selección de modelo y resultados
analysis/       estadística por conglomerados
scripts/        comprobación de aislamiento, generación de secretos y selección de modelo
docs/           registro de decisiones (ADR), modelo de amenazas, casos de uso del SIEM, informes de resultados y memoria
```

Los resultados completos por respuesta del modelo (`experiments/results/raw/`) no se versionan por su tamaño, pero los datos agregados por repetición sí.

## 6. Dónde está la memoria

- PDF final: `docs/memoria/memoria-tfm.pdf`.
- Fuentes LaTeX: `docs/memoria/latex/` (`main.tex`, secciones en `secciones/`, figuras en `figuras/`). Se compilan con `latexmk -pdf main.tex` en una instalación de TeX Live.
- Decisiones técnicas con su justificación: `docs/decisiones.md`.

**Material complementario** (`docs/memoria/`):

- `modelo-amenazas.md`: versión resumida del modelo de amenazas (alcance, diagrama de flujo de datos, STRIDE y priorización), la que se cita en las decisiones.
- `anexo-G-modelo-amenazas.md`: versión completa del mismo modelo (matriz de cobertura, mapeo detallado a ATLAS y OWASP, trazabilidad y sensibilidad), citada por la memoria.
- `casos-de-uso-siem.md`: casos de uso de detección de Wazuh, con la regla, el escenario y el mapeo ATLAS de cada uno.
- `resultados-ablacion.md`: informe de la campaña de ablación `nov15` (solo la parte de ataques: ASR por configuración y escenario, y latencia).
- `resultados-ablacion-nov15b.md`: informe de `nov15b` (tareas legítimas y filas sin el control (e)), unificado con `nov15`.
- `resultados-estadistica.md`: resultado de `analysis/stats_cluster.py` (intervalos, bootstrap y pruebas pareadas).
- `resultados-respuesta-soar.md`: informe de la respuesta automática de la campaña `nov20` (MTTD y MTTR a nivel de sesión).
