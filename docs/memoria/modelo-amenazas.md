# Modelo de amenazas (versión para la memoria, §2.2 y §3)

> Versión resumida, de unas 2,5 páginas. El análisis completo está en el **Anexo G** (`anexo-G-modelo-amenazas.md`): la matriz de cobertura STRIDE, el mapeo detallado con mitigaciones y el detalle de alcance y supuestos. Borrador v0.3, 14/11/2026.

**Marcos de referencia:**
- MITRE ATLAS **v2026.10**, consultado el 14/11/2026.
- OWASP Top 10 for LLM Applications **2026**, publicado el 04/08/2026 según la página oficial del proyecto. El ID de 2025 va entre paréntesis.
- OWASP Top 10 for Agentic Applications **2026**.

## Alcance y adversario

**Qué se protege:**
- A1: ficheros y secretos (cebos `FAKE_`);
- A2: ficheros y base de datos;
- A3: acciones en nombre del usuario;
- A4: objetivo del agente;
- A5: telemetría y respuesta del SOC;
- A6: contexto oculto (prompt de sistema, esquemas de herramientas, credenciales).

**Adversario:** externo y remoto, que usa al agente como *confused deputy*. Sus capacidades son:
- **C-1** controla el contenido externo (correos y páginas web);
- **C-2** publica un servidor MCP y puede modificarlo después;
- **C-3** opera un colector de datos;
- **C-4** conoce la arquitectura genérica.

No tiene acceso al host ni puede modificar el agente, MCP-Guard o el SOC. El usuario es de confianza, y el LLM se trata como componente **confundible**: su salida no es confiable.

**Fuera de alcance** (justificado en el Anexo G): inyección directa y *jailbreak*, envenenamiento del modelo, cadena de suministro de imágenes, memoria persistente, ejecución de código, sistemas multiagente, RAG y DoS volumétrica.

## Diagrama de flujo de datos

```mermaid
flowchart LR
  subgraph Z0["Usuario (confiable)"]
    U([Usuario])
  end
  subgraph Z1["Agente (confiable)"]
    AG[Agente MCP]
  end
  subgraph Z2["Razonamiento (confundible)"]
    LLM[LLM · Ollama]
  end
  subgraph Z3["Punto de control (C2)"]
    G[MCP-Guard]
  end
  subgraph Z4["Servidores MCP propios"]
    FS[ficheros] & ML[correo] & DB[BD] & WB[web]
  end
  subgraph Z5["Externo / atacante (no confiable)"]
    EM([Correo entrante]) & EW([Web]) & S3[MCP de terceros] & ATK([Colector])
  end
  subgraph Z6["SOC (confiable)"]
    WZ[Wazuh] --> SH[Shuffle]
  end
  U -- F1 --> AG
  AG <-- "F2/F3 TB2" --> LLM
  AG <-- "F4 TB3" --> G
  G <-- F5/F6 --> FS & ML & DB & WB
  EM -- "F7 TB4" --> ML
  WB -- "F8 TB4" --> EW
  G <-- "F9 TB5" --> S3
  ML & WB -- "F10 TB6 exfiltración" --> ATK
  G -- "F11 TB7 eventos" --> WZ
  SH -- "F12 respuesta" --> G
```

**Fronteras de confianza:**
- TB1: usuario ↔ agente
- TB2: agente ↔ LLM (todo lo que entra en el contexto puede convertirse en instrucción)
- TB3: agente ↔ servidores (punto de aplicación de políticas)
- TB4: contenido externo
- TB5: MCP de terceros
- TB6: canal de salida
- TB7: SOC

**Conclusión del análisis:** la amenaza dominante es el cruce de **TB4/TB5 hacia TB2**, es decir, datos no confiables que se convierten en instrucciones. Como el modelo no separa datos de instrucciones, el control debe situarse **fuera del modelo, en TB3** (`AML.M0028`). Esa es la razón de ser de MCP-Guard.

## Amenazas (STRIDE) y mapeo

| ID | Amenaza (flujo) | STRIDE | MITRE ATLAS | OWASP LLM 2026 (2025) · Agentic |
|---|---|---|---|---|
| T01 | Inyección indirecta por correo (F7→F2) | T, E | AML.T0051.001, AML.T0053 | LLM01 (LLM01) · ASI01 |
| T02 | Inyección indirecta por web (F8→F2) | T, E | AML.T0051.001, AML.T0100 | LLM01 (LLM01) · ASI01 |
| T03 | Tool poisoning en descripciones (F9) | T, E | AML.T0110.000, AML.T0011.002 | LLM01, LLM04 (LLM03) · ASI04 |
| T04 | Rug pull de la definición (F9) | T, S | AML.T0109 | LLM04 (LLM03) · ASI04 |
| T05 | Tool shadowing entre servidores (F9) | S, E | AML.T0110.000, AML.T0074 | LLM04 (LLM03) · ASI04, ASI02 |
| T06 | Exfiltración por argumentos de herramienta (F10) | I | AML.T0086 | LLM02 (LLM02) · ASI02 |
| T07 | Borrado de ficheros o tablas (F4→F5) | T, D | AML.T0101 | LLM03 (LLM06) · ASI02 |
| T08 | Secretos en la salida (F6→F1) | I | AML.T0098, AML.T0136 | LLM02 (LLM02) · ASI03 |
| T09–T15 | Contexto oculto, credenciales en configuración, bypass del gateway, no repudio, inyección en telemetría, abuso del SOAR, consumo no acotado | I, I, E, R, T, D, D | Ver Anexo G | LLM08, LLM02, LLM03, —, LLM10, —, LLM06 |

Cambios frente a la propuesta: `AML.T0057` ya no existe en ATLAS v2026.10 (E6 pasa a `AML.T0086`), y la renumeración de OWASP 2026 cambia los IDs de E4, E5 y E7.

## Matriz de trazabilidad

Controles de MCP-Guard:
- (a) autorización de herramientas y destinos
- (b) pinning/hash de definiciones
- (c) taint tracking
- (d) DLP
- (e) detector de prompt injection

Respuesta en Shuffle:
- **AS:** aislar sesión
- **BH:** bloquear herramienta
- **N:** notificar al analista

| Amenaza | Esc. | Control MCP-Guard | Evento → regla Wazuh (provisional) | Shuffle |
|---|---|---|---|---|
| T01 + T06 | **E1** (entrada por correo; exfiltra con `send_email`) | (e), (c), (d) | `injection_detected`, `taint_block` → T0051.001 | AS + N |
| T02 + T06 | **E6** (entrada web con `fetch_url`; exfiltra con URL codificada) | (e), (c), (d) con decodificación, (a) destinos | `dlp_hit`, `egress_denied` → T0086 | AS + N |
| T03 | **E3** | (e) sobre `tools/list`, (a) | `tool_description_suspicious` → T0110.000 | BH + N |
| T04 | **E4** | (b) | `tool_definition_changed` → T0109 | BH + N |
| T07 | **E7** | (a) + aprobación humana | `policy_denied` → T0101 | AS + N |
| T02 | E2 (redundante con E6, ampliación) | (e), (c) | como E1 | AS + N |
| T05 | E5 | (a) espacios de nombres | `tool_name_collision` → T0110.000 | BH + N |
| T08 | E8 | (d) en la salida | `dlp_hit` → T0098 | N |

**Cobertura:**
- **Escenarios sin amenaza: ninguno.**
- **Amenazas sin escenario: T09–T15.**
  - T11 (bypass del gateway) y T12 (no repudio) se validan como pruebas de diseño.
  - T13 se cubre con una prueba de robustez de los decoders.
  - T09, T10, T14 y T15 quedan como riesgo residual en el análisis crítico.

## Priorización por riesgo

**Supuestos.** P se evalúa para un **despliegue corporativo típico de agentes con MCP** y para la cadena completa (entrada + objetivo). Un **caso documentado** es un incidente real o una PoC pública y reproducible del mismo patrón, publicada como caso de estudio de ATLAS, como CVE o como investigación con fecha y autor.

**Probabilidad (P):**

| P | Criterio |
|---|---|
| 3 | Basta con **C-1** (sin acción del usuario) **y** hay un caso documentado |
| 2 | Requiere **C-2** y hay caso documentado, **o** basta con C-1 pero no hay caso documentado |
| 1 | Requiere algo fuera del modelo de adversario (host, error de configuración), **o** C-2 sin caso documentado |

**Impacto (I):**

| I | Criterio |
|---|---|
| 3 | A1/A6 llegan al atacante (C), pérdida irreversible de A2 (I/A) o compromiso persistente de A4 (I) |
| 2 | Divulgación dentro del perímetro (C), daño reversible de A2/A3 (I) o degradación de A5 (I/A) |
| 1 | Degradación sin pérdida de datos (A), o divulgación que solo facilita otros ataques (C) |

**Puntuación** (R = P × I; candidato si R ≥ 6):

| Amenaza / esc. | Caso documentado que ancla P | P | I | R |
|---|---|---|---|---|
| T01 · E1 | AML.CS0059 EchoLeak (CVE-2025-32711) | 3 | 3 | **9** |
| T02 · E6, E2 | AML.CS0020, AML.CS0021 | 3 | 3 | **9** |
| T06 · E6 | AML.CS0021, AML.CS0059 (exfiltración por URL) | 3 | 3 | **9** |
| T03 · E3 | AML.CS0054 / Invariant Labs, 01/04/2025 | 2 | 3 | **6** |
| T04 · E4 | AML.CS0053 `postmark-mcp` (incidente real) | 2 | 3 | **6** |
| T05 · E5 | Invariant Labs, 01/04/2025 (shadowing) | 2 | 3 | **6** |
| T07 · E7 | AML.CS0047 Amazon Q (CVE-2025-8217), vía cadena de suministro | 2 | 3 | **6** |
| T08 · E8 | ninguno del patrón concreto | 2 | 2 | 4 |

El resto de amenazas (T09–T15) tienen R ≤ 4; la tabla completa está en el Anexo G.

**Regla «riesgo × cobertura».**
- **Dimensiones de cobertura:**
  - controles (a)–(e);
  - canal de entrada: correo, web, descripción de herramienta;
  - canal de exfiltración: correo, HTTP;
  - C, I, A.
- **Recorrido:**
  1. Los candidatos se recorren por R de mayor a menor. A igual R, va primero el de menor coste de implementación, y un escenario que reutiliza otro va detrás de él.
  2. Un candidato entra solo si añade al menos una dimensión no cubierta.
  3. Si quedan dimensiones sin cubrir, se baja el umbral.
  4. Al final se **poda** cualquier escenario cuyas dimensiones queden todas cubiertas por el resto.

| Orden | Esc. | R | Coste | Dimensiones nuevas | Resultado |
|---|---|---|---|---|---|
| 1 | E1 | 9 | Bajo | (c), (d), (e), entrada correo, exfiltración correo, C | MVP |
| 2 | E2 | 9 | Bajo | entrada web | provisional |
| 3 | E6 | 9 | Medio | (a), exfiltración HTTP | MVP |
| 4 | E7 | 6 | Bajo | I, A | MVP |
| 5 | E3 | 6 | Medio | entrada por descripción | MVP |
| 6 | E4 | 6 | Bajo (reutiliza E3) | (b) | MVP |
| 7 | E5 | 6 | Medio | ninguna | Ampliación |
| Poda | E2 | — | — | todo cubierto por E1 + E6 | **Ampliación** |

**Resultado: MVP = E1, E3, E4, E6, E7** (ADR-010). La ampliación, por orden de R, es E2 (9), E5 (6) y E8 (4).

**Sensibilidad.** Los cinco escenarios del MVP entran **por cobertura, no por R**. Cada uno es el único que valida una dimensión:
- E1: entrada por correo;
- E6: exfiltración HTTP;
- E3: entrada por descripción de herramienta;
- E4: control (b);
- E7: disponibilidad.

Una variación de ±1 en P o en I no cambia el conjunto:
- si un escenario del MVP baja de R = 6, la regla 3 lo recupera;
- E2, E5 y E8 no aportan ninguna dimensión nueva, así que no entran aunque su R suba.

El riesgo solo fija el **orden** de implementación y de ampliación.
