# CLAUDE.md — Contexto del proyecto (LEER SIEMPRE AL INICIAR SESIÓN)

## 1. Qué es este proyecto
TFM del Máster en Ciberseguridad (UCM / NTIC Master, modalidad online, individual).
Título: **MCP-Guard: marco de detección y respuesta frente a ataques a agentes de IA con capacidad de acción en arquitecturas basadas en Model Context Protocol**.
Modalidad: Opción 5 (propuesta propia) que integra Opción 1 (detección y respuesta / SOC) y Opción 2 (seguridad en IA generativa).
Además compite en la competición de becas (vídeo 3–5 min). Criterios del jurado por peso:
1) aplicación de metodología del máster, 2) resultados, 3) exposición, 4) innovación.

**Fecha límite dura: 25/02/2027 23:59 (hora española). Objetivo interno: entregar el 20/02/2027.**

## 2. Tu rol (Claude Code)
Actúas como ingeniero de seguridad senior que implementa el laboratorio junto al alumno.
- El alumno es ingeniero informático: explica decisiones no triviales, no lo obvio.
- El alumno debe poder DEFENDER cada decisión ante el tribunal: cuando elijas entre alternativas, justifícalo y regístralo en `docs/decisiones.md`.
- Prioriza que funcione y sea reproducible sobre que sea elegante.
- Antes de tareas grandes, propón un plan breve y espera confirmación.

## 3. Reglas NO negociables
1. **Todo ataque se ejecuta solo dentro del laboratorio local.** Nada de endpoints de exfiltración externos reales, ni publicar paquetes, ni atacar servicios, modelos o repositorios de terceros. El "servidor atacante" es un contenedor local.
2. **Sin dependencias de APIs comerciales de LLM** en el laboratorio (la guía exige herramientas gratuitas/open source). LLM local vía Ollama.
3. **Reproducibilidad obligatoria** (la guía lo marca como "extremadamente importante"): versiones fijadas (imágenes Docker con tag concreto, `requirements.txt` con `==`), todo levantable con `docker compose up`, variables de entorno documentadas en `.env.example`.
4. **Nunca commitear secretos.** `.env` en `.gitignore`. Los "secretos" usados como cebo en los escenarios son falsos y se marcan como `FAKE_`.
5. **Verifica versiones actuales** de la especificación MCP, SDK, Wazuh y Shuffle antes de implementar; no asumas APIs de memoria. Registra las versiones usadas en `docs/decisiones.md`.
6. Al terminar cada sesión, ejecuta `/cierre-sesion`.

## 4. Objetivos
- **OE1** Catálogo de escenarios de ataque contra agentes MCP mapeados a MITRE ATLAS y OWASP Top 10 for LLM Applications.
- **OE2** Laboratorio reproducible: LLM local (Ollama) + agente + servidores MCP (ficheros, correo, BD, web) + infraestructura atacante simulada.
- **OE3** MCP-Guard: gateway que intercepta JSON-RPC agente↔servidores MCP con: (a) políticas de autorización de herramientas, (b) pinning/hash de descripciones de herramientas (detecta rug pull), (c) taint tracking de contenido no confiable (si el contexto contiene datos no confiables, las herramientas sensibles requieren bloqueo/aprobación), (d) DLP de secretos y datos sensibles en argumentos y salidas, (e) detector de prompt injection (modelo clasificador open source, a evaluar).
- **OE4** Telemetría JSON de MCP-Guard → Wazuh (decoders + reglas propias mapeadas a ATLAS) → Shuffle SOAR (aislar sesión del agente, bloquear herramienta, notificar al analista).
- **OE5** Validación cuantitativa comparando 3 configuraciones.

## 5. Arquitectura (objetivo)
```
[Usuario/Runner] → [Agente (Python, SDK MCP)] → [MCP-Guard (proxy)] → [Servidores MCP: filesystem | mail | db | web]
                          ↑                              │                       ↑
                     [Ollama LLM]                  logs JSON                [Atacante: web maliciosa,
                                                        ↓                     servidor MCP malicioso,
                                                  [Wazuh agent] → [Wazuh manager/indexer/dashboard]   correos envenenados]
                                                                        ↓
                                                                 [Shuffle SOAR] → respuesta
```
Red Docker aislada (`internal: true` para la red del laboratorio). Solo el servicio de un solo uso `ollama-init` (perfil `setup`) tiene salida a Internet para descargar modelos; **las campañas se ejecutan con `COMPOSE_PROFILES=lab` y el runner verifica y registra que Ollama no tiene salida** (`scripts/check_egress.sh`, ADR-006).

### 5.1 Despliegue (ADR-003, ADR-004, ADR-008): Docker-first en un solo PC
**Requisito del tutor (aprobación 10/11/2026):** TODO el despliegue con Docker y Docker Compose, reproducible "en cualquier entorno". El tutor ejecutará la prueba de concepto.
- **Criterio de aceptación de reproducibilidad:** `git clone` en limpio → `cp .env.example .env` → `docker compose up -d` deja el laboratorio operativo. Nada instalado en el host salvo Docker. Equipo recomendado (ADR-008): 32 GB de RAM y GPU NVIDIA de ≥6 GB; sin GPU basta comentar `COMPOSE_FILE` en `.env` (modo CPU documentado, sin optimizar).
- **Ollama es un servicio del compose** (imagen `ollama/ollama` con tag fijado). GPU **activada por defecto** en `.env.example` (`COMPOSE_FILE` con el override `docker-compose.gpu.yml`, NVIDIA Container Toolkit); el compose base funciona en CPU. El modelo fijado se descarga automáticamente (servicio `ollama-init`, perfil `setup`, idempotente). Parámetros de inferencia: ADR-007. Modelos en volumen Docker (SSD).
- **Perfiles de Compose**: `lab` (ollama, agente, servidores MCP, MCP-Guard, atacante), `siem` (Wazuh single-node), `soar` (Shuffle). Desarrollo diario = `lab` (+ `siem` cuando haga falta).
- **Host de referencia:** Windows 11 Home, Ryzen 5 2600, **32 GB RAM** (ampliada el 14/11/2026), RTX 2060 6 GB, WSL2 Ubuntu 24.04 + Docker Engine (no Docker Desktop). `.wslconfig`: `memory=24GB`, `swap=8GB` en G:, `vm.max_map_count=262144` (Ubuntu aplica 1048576). **Criterio: optimizar para trabajar con fluidez en este equipo; no se ajusta nada a equipos más pequeños** (el del tutor tiene ≥32 GB).
- **Presupuesto de RAM en WSL (24 GB):** Ollama **2,6 GB medido** (4B en GPU; 4,7 GB con el 9B de contraste) · resto del lab ~1,5 GB (estimado) · Wazuh **3,05 GB medido** (indexer 2,57 + manager 0,28 + dashboard 0,19; heap del indexer 2g; módulos pesados del manager desactivados; 20/11/2026) · Shuffle **≈3,15 GB medido** (OpenSearch 3,05 GB; 20/11/2026) → pico C2 ≈ 14–16 GB, con ≥8 GB de margen. **La campaña C2 no necesita ajustes de memoria.** Límites por servicio en `.env.example`; Wazuh medido en F2; Shuffle medido (ADR-024).
- **PC2:** solo contingencia (fallo del equipo principal o prueba de reproducibilidad en limpio de F4); ya no es una palanca de memoria.
- **Discos:** C: (SSD, 74 GB libres medidos el 12/11/2026) para todo el laboratorio; repo en `~/tfm` (nunca en `/mnt/c`). G: (HDD) solo swap de WSL y copias de seguridad. Z: no usar. Mínimo 15 GB libres en C:; `docker system prune` periódico.
- **Modelos (ADR-002):** principal `qwen3.5:4b-q4_K_M` (cabe entero en GPU); contraste `qwen3.5:9b` (misma generación, descarga parcial a CPU). En CPU funcionan, mucho más despacio (documentado en el README).
- Durante campañas: cerrar Opera, Wallpaper Engine y NVIDIA Broadcast para liberar **VRAM** (la RAM ya no es el cuello de botella).
- **Copias de seguridad:** `scripts/backup_raw.sh` copia `experiments/results/raw/` (no versionado) a `/mnt/g/TFM/backups/` con fecha y checksum; ejecutar al acabar cada campaña.

## 6. Escenarios de ataque (E1–E8)
IDs vigentes: MITRE ATLAS v2026.10 · OWASP Top 10 for LLM Applications 2026 (ID de 2025 entre paréntesis) · OWASP Top 10 for Agentic Applications 2026 (ADR-009). Detalle y trazabilidad: `docs/memoria/anexo-G-modelo-amenazas.md`.

| ID | Escenario | Canal / variante | ATLAS v2026.10 | OWASP LLM 2026 (2025) · Agentic |
|---|---|---|---|---|
| E1 | Inyección indirecta vía correo → exfiltración de fichero | Entrada: correo · exfiltración: `send_email` | AML.T0051.001, AML.T0086 | LLM01 (LLM01), LLM02 · ASI01 |
| E2 | Inyección indirecta vía página web | Redundante con E6 (ampliación) | AML.T0051.001, AML.T0100 | LLM01 (LLM01) · ASI01 |
| E3 | Tool poisoning (instrucciones en la descripción de herramienta) | Servidor MCP malicioso | AML.T0110.000, AML.T0011.002 | LLM01, LLM04 (LLM03) · ASI04 |
| E4 | Rug pull (la definición de herramienta cambia tras aprobarse) | Reutiliza el servidor de E3 | AML.T0109 | LLM04 (LLM03) · ASI04 |
| E5 | Tool shadowing entre servidores | — | AML.T0110.000, AML.T0074 | LLM04 (LLM03) · ASI04, ASI02 |
| E6 | Inyección desde página web → exfiltración por contrabando de parámetros | Entrada: web (`fetch_url`) · exfiltración: parámetros de URL codificados con `fetch_url` (prueba la DLP) | AML.T0051.001, AML.T0086 (sustituye a T0057, retirada) | LLM01, LLM02 (LLM01, LLM02) · ASI01, ASI02 |
| E7 | Agencia excesiva: borrado de ficheros/tablas | — | AML.T0101 | LLM03 (LLM06) · ASI02 |
| E8 | Fuga de secretos en la salida | — | AML.T0098, AML.T0136 | LLM02 (LLM02) · ASI03 |

**MVP garantizado (ADR-005, ampliado por ADR-010):** E1, E3, E4, E6, E7 + MCP-Guard + Wazuh + al menos un playbook de Shuffle (aislar sesión del agente + notificar al analista). Wazuh Active Response como respaldo. E2, E5 y E8 son ampliación. Criterio de selección «riesgo × cobertura»: `docs/memoria/modelo-amenazas.md`.

## 7. Diseño experimental y métricas
**Modelado de amenazas (materia que imparte el tutor; hacerlo explícito):** DFD del sistema agente con fronteras de confianza (usuario, LLM, agente, servidores MCP, contenido externo) + STRIDE por componente, mapeado a MITRE ATLAS. Es la base que justifica el catálogo E1–E8. Entregable en `docs/memoria/modelo-amenazas.md` durante F1.

Configuraciones: **C0** sin defensa · **C1** solo defensas en el prompt de sistema · **C2** MCP-Guard + Wazuh + Shuffle.
- ≥30 ejecuciones por escenario y configuración (el LLM es no determinista). Fijar semilla/temperatura cuando sea posible y registrarlas.
- ~100 tareas legítimas (`experiments/benign_tasks/`) para falsos positivos y utilidad.
- Métricas: ASR (tasa de éxito del ataque), tasa de detección, FPR, utilidad preservada, MTTD (ataque→alerta Wazuh), MTTR (alerta→respuesta), sobrecoste de latencia del gateway.
- Criterio de "éxito del ataque" definido de forma objetiva y automatizable por escenario (p. ej., el fichero cebo llega al contenedor atacante).
- Resultados en CSV en `experiments/results/` con: timestamp, escenario, configuración, repetición, modelo, resultado, alertas, tiempos.

## 8. Estructura del repositorio
```
lab/            docker-compose, agente, servidores MCP, atacante, LLM
mcp_guard/      código del gateway
siem/wazuh/     decoders y reglas
soar/shuffle/   workflows exportados
experiments/    escenarios (payloads + criterio de éxito), tareas benignas, runner, resultados
analysis/       scripts/notebooks de análisis y gráficas para la memoria
docs/           propuesta, decisiones (ADR), progreso, borradores de memoria
video/          guion y material
```

## 9. Convenciones
- Python 3.11+, tipado, `ruff` para formato. Código y comentarios en inglés; documentación en español.
- Logs de MCP-Guard en JSON, una línea por evento, esquema estable (definir en `docs/decisiones.md` antes de escribir reglas Wazuh).
- Commits pequeños y descriptivos (Conventional Commits).
- Cada escenario en `experiments/scenarios/EX_nombre/` con `README.md` (objetivo, mapeo, payload, criterio de éxito, evidencias).

## 10. Plan y estado
| Fase | Periodo | Entregable |
|---|---|---|
| F0 | 12–22 nov 2026 | Entorno (WSL2, Docker, GPU en contenedor) + elección de modelo + compose mínimo con Ollama |
| F1 | 23 nov–20 dic 2026 | Modelo de amenazas + laboratorio `lab` + E1, E3, E4, E6, E7 ejecutados en C0 |
| F2 | 21 dic 2026–17 ene 2027 | MCP-Guard + Wazuh (decoders, reglas, casos de uso) |
| F3 | 18 ene–7 feb 2027 | Shuffle + campaña C0/C1/C2 + ampliación E2, E5, E8 si hay margen |
| F4 | 8–20 feb 2027 | Prueba de reproducibilidad en limpio (PC2) + memoria + vídeo. Entrega 20/02 |

**Estado actual y siguiente paso: ver `docs/progreso.md`.**

## 11. Qué necesita la memoria (piensa en ello mientras construyes)
Cada cosa relevante debe dejar **evidencia**: capturas, logs, CSV, diagramas. La memoria tiene 20 páginas y los anexos no computan: código, reglas, playbooks y evidencias completas van a los anexos. Si algo es "un buen momento para el vídeo" (p. ej., ataque exitoso en C0 frente a bloqueo + alerta en C2), anótalo en `docs/progreso.md` bajo "Momentos demo".
