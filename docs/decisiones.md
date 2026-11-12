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
- **Pendiente:** registrar el modelo y la versión elegidos.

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
