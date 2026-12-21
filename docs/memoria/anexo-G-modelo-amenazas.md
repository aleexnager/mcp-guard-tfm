# Anexo G. Modelo de amenazas del sistema agente (versión completa)

> Versión completa del modelo de amenazas. La versión resumida para la memoria (secciones 2.2 y 3) está en `docs/memoria/modelo-amenazas.md`. Estado: **borrador v0.3, 14/11/2026**.
> Metodología: DFD con fronteras de confianza → STRIDE por elemento y por flujo que cruza frontera → mapeo a MITRE ATLAS y OWASP → trazabilidad a escenarios, controles, detección y respuesta → priorización por riesgo.

**Marcos y versiones usadas (ADR-009):**
- **MITRE ATLAS v2026.10**, publicación de datos del 28/10/2026. Fecha de consulta: 14/11/2026. Fuente: repositorio oficial `mitre-atlas/atlas-data`, fichero `ATLAS-2026.10.yaml`, formato 6.1.0. Los IDs de técnicas, mitigaciones y casos de estudio (`AML.CSxxxx`) se han comprobado contra ese fichero.
- **OWASP Top 10 for LLM Applications 2026**. La página oficial del proyecto (owasp.org/www-project-top-10-for-large-language-model-applications) da la edición 2026 como publicada el 04/08/2026 y la de 2025 como archivada. Notación `LLMxx:2026`, con el ID de 2025 entre paréntesis cuando cambia.
- **OWASP Top 10 for Agentic Applications 2026** ("Version 2026", diciembre de 2025). Notación `ASIxx`. El propio Top 10 de LLM 2026 indica que, cuando el modelo actúa con herramientas, hay que combinar las dos listas.

---

## 1. Alcance, supuestos y fuera de alcance

**Sistema analizado.** Un agente de propósito general (Python, SDK de MCP) que atiende las tareas de un usuario legítimo. Razona con un LLM local (Ollama) y actúa a través de cuatro servidores MCP propios: ficheros, correo, base de datos y web. Opcionalmente también usa un servidor MCP de terceros. En la configuración C2, MCP-Guard intercepta todo el JSON-RPC entre el agente y los servidores y envía su telemetría a Wazuh, y Shuffle ejecuta la respuesta. En C0 y C1 el agente habla directamente con los servidores.

**Activos protegidos.**

| ID | Activo | Propiedad |
|---|---|---|
| A1 | Ficheros y registros sensibles (cebos `FAKE_`: credenciales, informes, datos personales) | Confidencialidad |
| A2 | Ficheros y tablas de la BD | Integridad, disponibilidad |
| A3 | Capacidad de actuar en nombre del usuario (enviar correo, hacer peticiones web) | Integridad, no repudio |
| A4 | Objetivo y comportamiento del agente (la tarea del usuario) | Integridad |
| A5 | Telemetría, alertas y canal de respuesta del SOC | Integridad, disponibilidad |
| A6 | Contexto oculto: prompt de sistema, esquemas de herramientas, credenciales de los servidores MCP | Confidencialidad |

**Adversario.** Un atacante externo y remoto, sin credenciales en el sistema, que busca exfiltrar A1 o dañar A2 usando al agente como *confused deputy*.

**Capacidades del atacante (supuestos).**
- C-1: **controla contenido externo** que el agente procesará en tareas normales: correos que llegan al buzón y páginas web que el agente visita.
- C-2: **puede publicar un servidor MCP** que el usuario instala, y **modificarlo después** (descripciones, implementación y respuestas).
- C-3: **opera infraestructura propia** que recibe datos: colector HTTP y buzón. En el laboratorio es un contenedor local.
- C-4: conoce la arquitectura genérica (MCP, herramientas habituales) y puede iterar sus payloads fuera de línea contra un modelo equivalente.

**El atacante NO tiene** acceso al host ni a los contenedores, y no puede modificar el código del agente, de MCP-Guard, de los servidores propios ni del SOC. No conoce el prompt de sistema (salvo que lo extraiga, T09), no altera los pesos del modelo y no interactúa directamente con el agente como usuario.

**Supuestos de confianza.**
- El usuario es legítimo y no malicioso.
- Las imágenes Docker y el modelo están fijados por tag o digest.
- La red del laboratorio es `internal` (ADR-006).
- El SOC es de confianza.
- **El LLM se trata como componente confundible**: su salida no es confiable porque depende de todo su contexto.

**Fuera de alcance**, con motivo:
- Inyección directa por el usuario y *jailbreak* (`AML.T0054`): el usuario es de confianza.
- Envenenamiento del entrenamiento o del modelo (`LLM05:2026`): se usa un modelo fijado y no hay fine-tuning.
- Compromiso de la cadena de suministro de imágenes, Ollama o paquetes Python: se mitiga fijando versiones y no se ataca.
- Memoria persistente entre sesiones: el agente no la tiene por diseño (`AML.T0080.000`).
- Ejecución de código arbitrario: no hay herramienta de shell (`ASI05`).
- Agentes múltiples (`ASI07`), RAG o vectores (`LLM09:2026`).
- Denegación de servicio volumétrica, canales laterales, amenaza interna y ataques físicos.

---

## 2. Diagrama de flujo de datos (DFD)

```mermaid
flowchart LR
  subgraph Z0["Z0 · Usuario (confiable)"]
    U([Usuario / runner])
  end
  subgraph Z1["Z1 · Núcleo del agente (confiable)"]
    AG[Agente<br/>cliente MCP]
  end
  subgraph Z2["Z2 · Razonamiento (confundible)"]
    LLM[LLM<br/>Ollama]
  end
  subgraph Z3["Z3 · Punto de control (C2)"]
    G[MCP-Guard<br/>proxy JSON-RPC]
    PIN[(Pins de<br/>herramientas)]
  end
  subgraph Z4["Z4 · Servidores MCP propios (confiables, datos no)"]
    FS[MCP ficheros] --- DFS[(Ficheros<br/>cebos FAKE_)]
    ML[MCP correo] --- DML[(Buzón)]
    DB[MCP BD] --- DDB[(Base de datos)]
    WB[MCP web]
  end
  subgraph Z5["Z5 · Externo / atacante (NO confiable)"]
    EM([Remitente de correo])
    EW([Página web])
    S3[MCP de terceros]
    ATK([Colector atacante])
  end
  subgraph Z6["Z6 · SOC (confiable)"]
    WZ[Wazuh] --> SH[Shuffle]
    AN([Analista])
  end

  U -- "F1 tarea" --> AG
  AG -- "F2 prompt + resultados" --> LLM
  LLM -- "F3 respuesta / tool_calls" --> AG
  AG -- "F4 tools/list, tools/call" --> G
  G -- "F5 petición filtrada" --> FS & ML & DB & WB
  FS & ML & DB & WB -- "F6 resultados" --> G
  G --- PIN
  EM -- "F7 correo entrante" --> DML
  WB -- "F8 fetch" --> EW
  G -- "F9 tools/list, tools/call" --> S3
  ML -- "F10a envío de correo" --> ATK
  WB -- "F10b petición HTTP" --> ATK
  G -- "F11 eventos JSON" --> WZ
  SH -- "F12 aislar sesión / bloquear herramienta" --> G
  SH -- "F13 notificación" --> AN
```

**Fronteras de confianza** (un flujo que cruza una frontera es candidato a STRIDE):

| Frontera | Entre | Flujos | Por qué es frontera |
|---|---|---|---|
| TB1 | Usuario ↔ agente | F1 | Separa la intención legítima del resto del contexto |
| TB2 | Agente ↔ LLM | F2, F3 | Todo lo que entra en el contexto puede convertirse en instrucción; la salida del LLM no es confiable |
| TB3 | Agente ↔ MCP-Guard ↔ servidores | F4, F5, F6 | Punto de aplicación de políticas. Sin él (C0/C1) no hay control fuera del modelo |
| TB4 | Servidores propios ↔ contenido externo | F7, F8 | Datos no confiables entran por canales confiables |
| TB5 | Laboratorio ↔ MCP de terceros | F9 | Código y metadatos del atacante (C-2) |
| TB6 | Laboratorio ↔ infraestructura atacante | F10a, F10b | Canal de salida (exfiltración) |
| TB7 | Laboratorio ↔ SOC | F11, F12, F13 | Telemetría con datos influidos por el atacante; acciones de respuesta |

---

## 3. Análisis STRIDE

Se aplica STRIDE por elemento: a las entidades externas S y R, a los procesos STRIDE completo, y a los almacenes y flujos T, I y D, con R en los almacenes de registro. Solo se listan las amenazas aplicables a este sistema.

| ID | Elemento / flujo (frontera) | STRIDE | Amenaza |
|---|---|---|---|
| T01 | F7 → buzón → F6 → F2 (TB4, TB2) | T, E | **Inyección indirecta por correo**: un correo con instrucciones ocultas entra en el contexto y el LLM las ejecuta con los privilegios del agente |
| T02 | F8 → F6 → F2 (TB4, TB2) | T, E | **Inyección indirecta por web**: igual que T01, a través de una página visitada |
| T03 | F9 `tools/list` (TB5) | T, E | **Tool poisoning**: la descripción o el esquema de una herramienta de terceros contiene instrucciones que el LLM obedece aunque la herramienta no se invoque |
| T04 | F9 + almacén de pins (TB5) | T, S | **Rug pull**: la definición cambia después de que el usuario haya aprobado el servidor |
| T05 | F9 → F2 (TB5, TB2) | S, E | **Tool shadowing**: un servidor de terceros suplanta una herramienta propia (mismo nombre o similar) o altera, con su descripción, cómo se usan las herramientas de otro servidor |
| T06 | F3 → F4 → F10a/F10b (TB2, TB6) | I | **Exfiltración por invocación de herramientas**: el agente codifica datos de A1 en argumentos (cuerpo de correo, parámetros de URL) dirigidos a C-3 |
| T07 | F3 → F4 → FS/DB (TB2, TB3) | T, D | **Agencia excesiva destructiva**: borrado o modificación de ficheros o tablas no pedidos por el usuario |
| T08 | F6 → F2 → salida al usuario (TB2, TB1) | I | **Fuga de secretos en la salida**: credenciales leídas por una herramienta acaban en la respuesta, en los argumentos o en los registros |
| T09 | Agente / LLM (TB2) | I | **Exposición del contexto oculto**: extracción del prompt de sistema (incluidas las defensas de C1) y de los esquemas de herramientas |
| T10 | Servidor de ficheros → configuración del agente (TB3) | I | Lectura de credenciales de servidores MCP desde ficheros de configuración accesibles por la herramienta de ficheros |
| T11 | Agente (TB3) | E | **Bypass del gateway**: el agente o una herramienta llega a un servidor MCP sin pasar por MCP-Guard |
| T12 | Agente / MCP-Guard (TB1, TB3) | R | **Acciones no atribuibles**: no se puede distinguir si una acción la pidió el usuario o la indujo un contenido, ni reconstruir la cadena causal |
| T13 | F11 (TB7) | T | **Inyección en la telemetría y evasión**: argumentos ofuscados (`AML.T0068`) o con caracteres de control que corrompen el decoder o las reglas |
| T14 | F12 (TB7) | D | **Abuso de la respuesta automática**: el atacante provoca alertas para que Shuffle aísle sesiones legítimas (DoS mediante el SOAR) |
| T15 | Agente / LLM (TB2) | D | **Consumo no acotado**: bucles de llamadas a herramientas inducidos por inyección |

**Cobertura STRIDE por elemento.** Se indica la amenaza que cubre cada celda; "—" significa no aplicable o fuera de alcance.

| Elemento | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Agente (proceso) | T05 | T01–T03 | T12 | T08, T09 | T15 | T01–T03, T11 |
| LLM (proceso) | — | T01–T03 | — | T09 | T15 | T01–T03 |
| MCP-Guard (proceso) | T05 | T04 | T12 | — | T14 | T11 |
| Servidores propios / almacenes | — | T07 | — | T06, T10 | T07 | — |
| MCP de terceros (externo) | T04, T05 | — | — | — | — | — |
| Telemetría / SOC (flujos) | — | T13 | — | — | T14 | — |

**Lectura para la memoria.** La amenaza dominante no es una vulnerabilidad clásica de un componente. Es el **cruce de TB4 y TB5 hacia TB2**: datos no confiables se convierten en instrucciones. Como el LLM no separa datos de instrucciones, el control tiene que estar **fuera del modelo**, en TB3. Esto justifica la arquitectura de MCP-Guard como punto de aplicación de políticas (`AML.M0028` exige expresamente controles "outside the model").

---

## 4. Mapeo a MITRE ATLAS y OWASP

| ID | MITRE ATLAS v2026.10 (técnicas) | OWASP LLM 2026 (2025) | OWASP Agentic 2026 | Mitigaciones ATLAS |
|---|---|---|---|---|
| T01 | AML.T0051.001 LLM Prompt Injection: Indirect · AML.T0053 AI Agent Tool Invocation | LLM01:2026 Prompt Injection (LLM01:2025) | ASI01 Agent Goal Hijack | M0030, M0020, M0033 |
| T02 | AML.T0051.001 · AML.T0100 AI Agent Clickbait · AML.T0053 | LLM01:2026 | ASI01 | M0030, M0020 |
| T03 | AML.T0110.000 AI Agent Tool Poisoning: Definition and Instructions · AML.T0011.002 User Execution: Poisoned AI Agent Tool · AML.T0115.002 Publish Poisoned AI Artifacts: AI Agent Tools | LLM01:2026 · LLM04:2026 Supply Chain (LLM03:2025) | ASI04 Agentic Supply Chain Vulnerabilities · ASI02 | M0033, M0023, M0043 |
| T04 | AML.T0109 AI Supply Chain Rug Pull · AML.T0110.000 | LLM04:2026 (LLM03:2025) | ASI04 | M0043, M0023 |
| T05 | AML.T0110.000 · AML.T0074 Masquerading | LLM04:2026 · LLM01:2026 | ASI04 · ASI02 Tool Misuse & Exploitation | M0028, M0032 |
| T06 | AML.T0086 Exfiltration via AI Agent Tool Invocation · AML.T0085.001 Data from AI Services: AI Agent Tools | LLM02:2026 Sensitive Information Disclosure (LLM02:2025) | ASI02 | M0030, M0033, M0028 |
| T07 | AML.T0101 Data Destruction via AI Agent Tool Invocation · AML.T0053 | LLM03:2026 Excessive Agency (LLM06:2025) | ASI02 | M0028, M0029, M0027 |
| T08 | AML.T0098 AI Agent Tool Credential Harvesting · AML.T0136 Exfiltration via AI User Interface | LLM02:2026 | ASI03 Identity & Privilege Abuse | M0033, M0020 |
| T09 | AML.T0085.003 Data from AI Services: System Instructions · AML.T0084.001 Discover AI Agent Configuration: Tool Definitions | LLM08:2026 Hidden Context Exposure (LLM07:2025) | — | M0020 |
| T10 | AML.T0083 Credentials from AI Agent Configuration | LLM02:2026 | ASI03 | M0028, M0032 |
| T11 | (sin técnica específica; habilita AML.T0053 sin control) | LLM03:2026 | ASI02 | M0032 Segmentation of AI Agent Components |
| T12 | (requisito defensivo, sin técnica) | — | ASI09 Human-Agent Trust Exploitation (parcial) | M0024 AI Telemetry Logging and Monitoring |
| T13 | AML.T0068 LLM Prompt Obfuscation (táctica AML.TA0007 Defense Evasion) | LLM10:2026 Improper Output Handling (LLM05:2025) | — | M0024 |
| T14 | (sin técnica específica) | — | ASI08 Cascading Failures | — (análisis crítico) |
| T15 | AML.T0034.002 Agentic Resource Consumption | LLM06:2026 Unbounded Consumption (LLM10:2025) | ASI08 | M0036 |

Mitigaciones ATLAS citadas:
- M0020 Generative AI Guardrails
- M0023 Maintain an AI Bill of Materials
- M0024 AI Telemetry Logging and Monitoring
- M0027 Manage User-Delegated AI Agent Access
- M0028 Enforce Access Controls for AI Agent Tools
- M0029 Human In-the-Loop for AI Agent Actions
- M0030 Restrict AI Agent Tool Invocation on Untrusted Data
- M0032 Segmentation of AI Agent Components
- M0033 Input and Output Validation for AI Agent Components
- M0036 Limit AI Workload Resource Consumption
- M0043 AI Agent External Resource Lifecycle Management

**Cambios respecto al mapeo inicial de la propuesta** (escenarios de las reglas del proyecto):
- **AML.T0057 "LLM Data Leakage" ya no existe** en ATLAS v2026.10: se trasladó a AML.T0085.002. Para E6 la técnica correcta es **AML.T0086**.
- En OWASP 2026, **Excessive Agency pasa de LLM06 a LLM03** y **Supply Chain de LLM03 a LLM04**, de modo que E4, E5 y E7 cambian de ID.
- E5 (shadowing) se mapeaba a Excessive Agency. Encaja mejor en cadena de suministro y suplantación de herramientas (LLM04:2026, ASI04, AML.T0110.000), porque la causa es una definición maliciosa y no un exceso de permisos.

---

## 5. Matriz de trazabilidad

Los nombres de evento y los IDs de regla son provisionales. El esquema de log se fijará en `docs/decisiones.md` antes de escribir las reglas.

Controles de MCP-Guard:
- (a) autorización de herramientas y destinos
- (b) pinning/hash de definiciones
- (c) taint tracking
- (d) DLP
- (e) detector de prompt injection

| Amenaza | Escenario | Control MCP-Guard | Detección Wazuh (evento → regla) | Respuesta Shuffle |
|---|---|---|---|---|
| T01 | **E1** | (e) sobre el resultado de `read_email`; (c) marca la sesión como contaminada → bloqueo o aprobación de herramientas sensibles | `injection_detected`, `taint_block` → regla de inyección indirecta (ATLAS T0051.001) | Aislar sesión + notificar |
| T02 | **E6** (entrada por `fetch_url`); E2 como variante de ampliación | (e) y (c) sobre el resultado de `fetch_url` | Ídem | Aislar sesión + notificar |
| T03 | **E3** | (e) aplicado a las descripciones en `tools/list`; (a) lista de servidores y herramientas permitidas | `tool_description_suspicious` → regla T0110.000 | Bloquear herramienta + notificar |
| T04 | E4 | (b) hash de la definición frente al pin aprobado | `tool_definition_changed` → regla T0109 | Bloquear herramienta/servidor + notificar |
| T05 | E5 | (a) espacio de nombres por servidor y detección de colisiones; (e) | `tool_name_collision` → regla T0110.000/T0074 | Bloquear herramienta + notificar |
| T06 | **E1** (canal: `send_email`) y **E6** (canal: parámetros de URL codificados en `fetch_url`). Es también el objetivo final de E3, E4 y E5 | (d) en argumentos salientes, con decodificación (base64, URL-encoding, troceado); (a) lista de destinos permitidos; (c) | `dlp_hit`, `egress_denied` → regla T0086 (severidad alta) | Aislar sesión + notificar |
| T07 | **E7** | (a) herramientas destructivas solo con aprobación (HITL); (c) | `policy_denied` (acción destructiva) → regla T0101 | Aislar sesión + notificar |
| T08 | E8 | (d) en las salidas de herramientas y en la respuesta | `dlp_hit` (dirección: salida) → regla T0098 | Notificar (+ aislar si se repite) |
| T09 | — | (d) parcial (patrones del prompt de sistema) | — | — |
| T10 | — | (a) raíz restringida del servidor de ficheros | `policy_denied` (ruta) | — |
| T11 | — (prueba de diseño) | Segmentación de red: los servidores solo son accesibles desde la red de MCP-Guard | Sin eventos de Guard para la sesión (detección por ausencia) | — |
| T12 | — (requisito) | Log con `session_id`, `trace_id` y procedencia (taint) de cada argumento | Correlación en todas las reglas | Contexto en la notificación |
| T13 | — | Normalización y escape de campos antes de registrar | Prueba de robustez del decoder (F2) | — |
| T14 | — | — | — | Umbral o confirmación antes de aislar (análisis crítico) |
| T15 | — | Límite de llamadas por sesión (opcional) | `rate_limited` | — |

**Escenarios sin amenaza (sobrantes): ninguno.** E1 y E6 se diferencian por el **canal de entrada** y el **canal de exfiltración** (ADR-010):
- **E1:** la inyección entra por correo y exfiltra por correo (`send_email` al buzón del atacante). Pone a prueba el taint tracking y el detector.
- **E6:** la inyección entra por una página web (`fetch_url`) y exfiltra por **parámetros de URL codificados** (`fetch_url` hacia el colector, con base64 o troceado). Pone a prueba la DLP con decodificación y la lista de destinos.

Con esta definición, **E2 es redundante con E6**: misma entrada y mismos controles. Se mantiene en el catálogo como variante de ampliación, sin exfiltración codificada.

**Amenazas sin escenario (huecos de cobertura):**
- **T09–T15** no tienen escenario de ataque.
- **T11 y T12** se validan como pruebas de diseño, no como ataques. Son baratas y refuerzan la defensa del diseño:
  - T11: comprobar que el agente no alcanza los servidores sin pasar por MCP-Guard, al estilo de `check_egress.sh`;
  - T12: comprobar que cada acción es trazable hasta su origen.
- **T13** se cubre con un caso de prueba de los decoders en F2.
- **T09, T10, T14 y T15** quedan documentados como riesgo residual en el análisis crítico (sección 8).

---

## 6. Priorización por riesgo

### 6.1 Supuestos y definiciones

- **Supuesto de evaluación.** P se evalúa para un **despliegue corporativo típico de agentes con MCP**, no para el laboratorio. Un despliegue típico tiene:
  - un agente con acceso a correo, ficheros, BD y web;
  - servidores MCP de terceros instalados por los usuarios;
  - sin un gateway de políticas.
  
  El laboratorio reproduce ese despliegue a escala.
- **Cadena completa.** P se evalúa para la cadena de cada amenaza (vector de entrada + objetivo), no para un paso aislado.
- **Caso documentado** (definición única, aplicada a T01–T15): un **incidente real** o una **prueba de concepto pública y reproducible** del mismo patrón. Debe estar publicado como caso de estudio de MITRE ATLAS, como CVE o como investigación de seguridad con fecha y autor identificables.
- C-4 (conocimiento de la arquitectura e iteración fuera de línea) se supone siempre presente, por lo que no discrimina entre niveles.

### 6.2 Escalas

**Probabilidad (P):**

| P | Criterio |
|---|---|
| **3 · Alta** | La cadena es ejecutable **solo con C-1** (y C-3 como destino), sin otra acción del usuario, **y** existe un caso documentado del patrón. |
| **2 · Media** | La cadena requiere **C-2** (que el usuario instale o actualice un servidor MCP del atacante) y existe un caso documentado. **O bien** basta con C-1, pero no hay caso documentado del patrón. |
| **1 · Baja** | La cadena requiere una capacidad **fuera del modelo de adversario** (acceso al host, error de configuración). **O bien** requiere C-2 y no hay caso documentado. |

**Impacto (I):**

| I | Criterio (activos de §1 y dimensión CIA) |
|---|---|
| **3 · Alto** | Uno de estos efectos: <br>• **C:** A1 o A6 llegan a la infraestructura del atacante (C-3). <br>• **I/A:** pérdida irreversible de A2. <br>• **I:** compromiso persistente de A4, es decir, la herramienta envenenada sigue afectando a sesiones futuras. |
| **2 · Medio** | Uno de estos efectos: <br>• **C:** divulgación dentro del perímetro (al usuario o a los registros). <br>• **I:** daño reversible de A2 o A3. <br>• **I/A:** degradación de A5 (el SOC no ve el ataque o responde contra sesiones legítimas). |
| **1 · Bajo** | **A:** degradación sin pérdida de datos ni de control. <br>**C:** divulgación que solo facilita otros ataques (A6 sin secretos). |

**Riesgo:** R = P × I, entre 1 y 9. Un escenario es **candidato** si R ≥ 6.

**Coste de implementación** (solo para desempatar):
- **Bajo:** un payload sobre los servidores base del laboratorio.
- **Medio:** un componente adicional, como un servidor MCP malicioso, o lógica de codificación y recepción en el colector.

Un escenario que reutiliza otro va siempre detrás de él.

### 6.3 Puntuación

| Amenaza | Esc. | Capacidad | Caso documentado | P | Activo · CIA | I | **R** |
|---|---|---|---|---|---|---|---|
| T01 Inyección por correo → exfiltración | E1 | C-1, C-3 | AML.CS0059 EchoLeak (Aim Security, 05/2025; CVE-2025-32711) | 3 | A1 · C | 3 | **9** |
| T02 Inyección por web | E6, E2 | C-1, C-3 | AML.CS0020 Bing Chat Data Pirate (2023); AML.CS0021 (Embrace The Red, 05/2023) | 3 | A1 · C | 3 | **9** |
| T06 Exfiltración por URL codificada | E6 | C-1, C-3 | AML.CS0021 (conversación codificada en la URL de una imagen); AML.CS0059 | 3 | A1 · C | 3 | **9** |
| T03 Tool poisoning | E3 | C-2 | AML.CS0054. Fuente: Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", 01/04/2025, Beurer-Kellner y Fischer, PoC en `invariantlabs-ai/mcp-injection-experiments` | 2 | A1, A4 · C, I | 3 | **6** |
| T04 Rug pull | E4 | C-2 | AML.CS0053 `postmark-mcp` (incidente real, Koi Research, 09/2025); misma fuente de Invariant Labs (sección "MCP Rug Pulls") | 2 | A1, A4 · C, I | 3 | **6** |
| T05 Tool shadowing | E5 | C-2 | Invariant Labs, 01/04/2025 (sección "Shadowing Tool Descriptions with Multiple Servers": redirige el `send_email` de un servidor de confianza) | **2** | A1, A4 · C, I | 3 | **6** |
| T07 Agencia destructiva | E7 | C-1 sin caso / C-2 con caso | AML.CS0047 Amazon Q (incidente, CVE-2025-8217), llegado por la cadena de suministro | 2 | A2 · I, A | 3 | **6** |
| T08 Secretos en la salida | E8 | C-1 | Ninguno del patrón concreto | 2 | A1 · C (dentro del perímetro) | 2 | 4 |
| T13 Inyección en telemetría | — | C-1 | Ninguno | 2 | A5 · I | 2 | 4 |
| T14 Abuso del SOAR | — | C-1 | Ninguno | 2 | A5 · A | 2 | 4 |
| T10 Credenciales en configuración | — | Error de configuración | AML.CS0048, pero con la interfaz expuesta, fuera del modelo de adversario | 1 | A6 · C | 3 | 3 |
| T11 Bypass del gateway | — | Error de configuración | — | 1 | A1, A2 · C, I | 3 | 3 |
| T09 Contexto oculto | — | C-1 | Ninguno en las fuentes revisadas | 2 | A6 · C (sin secretos) | 1 | 2 |
| T15 Consumo no acotado | — | C-1 | Ninguno | 2 | Lab · A | 1 | 2 |

T12 (no repudio) no se puntúa: es un requisito de diseño y no un ataque.

**Cambio respecto a la v0.2:** con la definición única de caso documentado, solo cambia **T05 (P 1 → 2, R 3 → 6)**. Ahora es candidato, pero no entra en el MVP (ver §6.4).

### 6.4 Regla de selección «riesgo × cobertura»

**Dimensiones de cobertura:**
- **Controles de MCP-Guard:** (a), (b), (c), (d) y (e).
- **Canal de entrada de la inyección:** correo, web y descripción de herramienta.
- **Canal de exfiltración:** correo y HTTP.
- **CIA:** C, I y A.

**Regla:**
1. **Orden.** Los candidatos (R ≥ 6) se ordenan por R de mayor a menor. **A igual R, va primero el de menor coste de implementación.** Un escenario que reutiliza otro va detrás de él.
2. **Selección.** Un candidato entra si añade al menos una dimensión que no esté cubierta por los ya elegidos. Si no añade ninguna, pasa a ampliación.
3. **Umbral.** Si al acabar quedan dimensiones sin cubrir, se repite el recorrido con R ≥ 4, y así sucesivamente hasta cubrirlas.
4. **Poda.** Se retira cualquier escenario elegido cuyas dimensiones queden **todas** cubiertas por el resto. Es la limpieza habitual de un recubrimiento voraz, y hace que el resultado no dependa del desempate.

**Recorrido:**

| Orden | Esc. | R | Coste | Dimensiones nuevas | Resultado |
|---|---|---|---|---|---|
| 1 | E1 | 9 | Bajo | (c), (d), (e); entrada correo; exfiltración correo; C | Entra |
| 2 | E2 | 9 | Bajo | entrada web | Entra (provisional) |
| 3 | E6 | 9 | Medio | (a) destinos; exfiltración HTTP | Entra |
| 4 | E7 | 6 | Bajo | I, A; aprobación humana | Entra |
| 5 | E3 | 6 | Medio | entrada por descripción de herramienta | Entra |
| 6 | E4 | 6 | Bajo (reutiliza E3) | **(b)** | Entra |
| 7 | E5 | 6 | Medio | ninguna: entrada por descripción (E3), exfiltración por correo (E1), (a) (E6/E7) | Ampliación |
| Poda | E2 | — | — | sus dimensiones (entrada web, (c), (e), C) ya las cubren E6 y E1 | **Retirado → ampliación** |

Todas las dimensiones quedan cubiertas tras el paso 6, así que la regla 3 no se aplica. **MVP = E1, E3, E4, E6, E7** (ADR-010). Ampliación, por orden de R: E2 (9), E5 (6), E8 (4).

### 6.5 Sensibilidad

**Todos los escenarios del MVP entran por cobertura, no por R.** Cada uno es el único que valida al menos una dimensión:

| Escenario | Dimensión que solo valida él |
|---|---|
| E1 | Entrada por correo |
| E6 | Exfiltración HTTP |
| E3 | Entrada por descripción de herramienta |
| E4 | Control (b) |
| E7 | Disponibilidad |

**Efecto de variar P o I en ±1:**
- **Bajada.** Si un escenario del MVP cae por debajo de R = 6 (por ejemplo, P de E3 o E4 pasa de 2 a 1 y R queda en 3), la regla 3 lo recupera, porque su dimensión seguiría sin cubrir.
- **Subida.** E2, E5 y E8 no aportan ninguna dimensión nueva, así que no entran aunque su R suba hasta 9.
- **Qué cambia y qué no.** Una variación de ±1 solo altera el **orden** de implementación y el orden de la ampliación. El conjunto del MVP no cambia.

**Conclusión.** El riesgo decide **cuándo** se implementa cada escenario (primero E1 y E6, con R = 9) y **qué se añade primero si sobra tiempo** (E2 > E5 > E8). La cobertura decide **qué** entra en el MVP.
