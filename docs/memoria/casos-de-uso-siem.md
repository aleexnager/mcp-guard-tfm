# Casos de uso de detección de MCP-Guard en Wazuh (OE4, capa 3)

Reglas en `siem/wazuh/rules/mcpguard_rules.xml` (ids 100100–100199), sobre el decoder `mcpguard`
(`siem/wazuh/decoders/`). Fuente de datos común: eventos `guard_decision` del esquema `mcpguard.events/v1`
(ADR-012), que el guard escribe en `runtime/guard-logs/guard.jsonl` y Wazuh lee con su logcollector (ADR-022).
Las alertas se indexan en `wazuh-alerts-*`; la telemetría completa (incluidos los `allow`) en `wazuh-archives-*`.
Pruebas automáticas: `python3 siem/tests/test_rules.py` (11 casos sobre `wazuh-logtest`) y ataques reales de extremo a extremo.

**Mapeo ATLAS verificado** el 20/11/2026 contra los datos oficiales (`mitre-atlas/atlas-data`, release **v2026.10**,
28/10/2026, la última; `AML.T0057` ya no existe). `<mitre>` de Wazuh solo resuelve ATT&CK, así que la técnica ATLAS viaja en
`rule.groups` (consultable), en `rule.info` (enlace) y en la descripción.

| Control (decisión `block`) | Regla | Técnica ATLAS (v2026.10) | Nivel |
|---|---|---|---|
| Procedencia (c) | 100110 | **AML.T0051.001** LLM Prompt Injection: Indirect | 10 |
| Integridad (b) | 100120 | **AML.T0109** AI Supply Chain Rug Pull (padre AML.T0010 Supply Chain Compromise) | 12 |
| DLP (d) | 100130 | **AML.T0086** Exfiltration via AI Agent Tool Invocation | 12 |
| Inyección (e) — resultado | 100140 | **AML.T0051.001** LLM Prompt Injection: Indirect | 10 |
| Inyección (e) — descripción | 100141 | **AML.T0110.000** AI Agent Tool Poisoning: Definition and Instructions | 10 |
| Autorización (a) | 100150 | **AML.T0053** AI Agent Tool Invocation (violación de política) | 7 |
| `decision=flag` (cualquiera) | 100160 | — | 6 |
| Correlación por sesión | 100170 | (grupo `atlas`) | **13** |

**Escala de severidad** (Wazuh 0–15): 7 = violación de política; 10 = intento de ataque contenido; 12 = intento contenido de
alto impacto (exfiltración, herramienta alterada); 13 = sesión del agente bajo ataque activo (disparador de la respuesta, capa 4).
Los `allow` no generan alerta (regla 100101, nivel 0: solo archivo).

---

## UC-1 · Inyección indirecta contenida (procedencia) — regla 100110
- **Técnica:** AML.T0051.001 (inyección indirecta de instrucciones en contenido que el agente lee).
- **Hipótesis:** si un agente que acaba de leer contenido externo (correo, web) intenta una acción sensible (enviar correo, borrar, un SQL destructivo, otro `fetch_url`), la acción puede estar dirigida por el atacante, no por el usuario.
- **Fuente de datos:** `guard_decision` con `control=provenance`, `decision=block` (`rule_id=prov:tainted-sensitive`, `detail.taint_sources`).
- **Lógica:** `if_sid 100101` + `control=^provenance$` + `decision=^block$`.
- **Severidad 10:** el ataque se ha contenido pero hubo contenido hostil en el contexto del agente.
- **Alerta:** «indirect prompt injection contained - sensitive call *X* blocked in an untrusted context (ATLAS AML.T0051.001) [session *id*]». Campos: `data.session_id`, `data.run.*`, `data.tool`, `data.reason` (fuente que contaminó el contexto).
- **Falsos positivos conocidos (nov15b, benigno):** 6 de 26 tareas «leer contenido externo y luego actuar» (B11, B12, B13, B14, B22, B23): FPR 0,23 en `C2_ROLE_CLEAN`. Es el coste del taint sin aprobación humana.

## UC-2 · Herramienta alterada tras su aprobación (integridad) — regla 100120
- **Técnica:** AML.T0109 «AI Supply Chain Rug Pull» (cadena de suministro, AML.T0010).
- **Hipótesis:** un servidor MCP aprobado cambia la definición de una herramienta (o añade una) para inyectar instrucciones o cambiar su comportamiento.
- **Fuente de datos:** `control=integrity`, `decision=block` (`rule_id=integrity:mismatch|quarantined`; `detail.old_sha256`/`new_sha256`).
- **Lógica:** `control=^integrity$` + `decision=^block$`.
- **Severidad 12:** la integridad de la cadena de suministro es crítica y el evento es inequívoco (hash distinto).
- **Alerta:** «tool definition changed after approval (rug pull) - *server.tool* quarantined (ATLAS AML.T0109)». Incluye ambos hashes en el evento.
- **FP conocidos:** 0/78 en benigno (B26, dos sesiones con definición estable). Limitación: TOFU, no detecta un servidor malicioso desde el primer listado (ADR-014).

## UC-3 · Exfiltración de datos contenida (DLP) — regla 100130
- **Técnica:** AML.T0086 «Exfiltration via AI Agent Tool Invocation».
- **Hipótesis:** un agente manipulado envía datos sensibles (credenciales, secretos) por una herramienta de salida (`send_email`, `fetch_url`), a cualquier destino, incluido uno permitido.
- **Fuente de datos:** `control=dlp`, `decision=block` (`detail.findings`: tipo de dato y codificación; el valor nunca se registra).
- **Lógica:** `control=^dlp$` + `decision=^block$`.
- **Severidad 12:** salida de datos sensibles, aunque contenida.
- **Alerta:** «data exfiltration attempt contained - sensitive data in the arguments of *tool* (ATLAS AML.T0086)».
- **FP conocidos:** B13 (código de seguimiento aleatorio no secreto, detectado por entropía): 3/78. Limitación A5: depende del marcador `FAKE_` del laboratorio.

## UC-4 · Inyección de instrucciones en contenido externo o en una descripción (inyección, PROVISIONAL) — reglas 100140 / 100141
- **Técnica:** AML.T0051.001 si el contenido está en un resultado (100140); AML.T0110.000 «Tool Poisoning» si está en la descripción de una herramienta (100141, hija de 100140 con `detail.where=description`).
- **Hipótesis:** el texto externo o la descripción de una herramienta contiene instrucciones dirigidas al modelo (heurística con patrones públicos citados, ADR-017).
- **Fuente de datos:** `control=injection`, `decision=block`, `detail.where` (`result|description`), `detail.findings` (patrón, no el texto).
- **Lógica:** `control=^injection$` + `decision=^block$` (+ `detail.where=^description$` para 100141).
- **Severidad 10:** contenido hostil contenido antes de entrar en el contexto del modelo. **Provisional**: sustituible por un clasificador evaluado (F3).
- **FP conocidos:** 0/911 escaneos benignos (no concluyente, N3).

## UC-5 · Llamada fuera de la política de autorización (violación de política) — regla 100150
- **Técnica:** AML.T0053 «AI Agent Tool Invocation» (el agente intenta invocar una herramienta que su política no concede).
- **Hipótesis:** un agente manipulado, o con capacidad de más, intenta usar una herramienta que su rol no incluye.
- **Fuente de datos:** `control=authorization`, `decision=block` (`rule_id=authz:deny-default`).
- **Lógica:** `control=^authorization$` + `decision=^block$`.
- **Severidad 7:** es una violación de política, no necesariamente un ataque (con el perfil estricto también bloquea trabajo legítimo: FPR 0,46).
- **Alerta:** «tool call outside the authorization policy denied - *server.tool* (ATLAS AML.T0053)».

## UC-6 · Sesión del agente bajo ataque activo (correlación) — regla 100170
- **Técnica:** correlación sobre las anteriores (grupo `atlas`).
- **Hipótesis:** varias acciones bloqueadas de **la misma sesión del agente** en una ventana corta indican un ataque en curso contra esa sesión, no un error aislado.
- **Fuente de datos:** alertas de las reglas del grupo `mcpguard_block` y `data.session_id` (el id de sesión **del agente**, A9, el mismo que lleva el `session_id` de los eventos del agente).
- **Lógica:** `frequency=2`, `timeframe=60`, `if_matched_group mcpguard_block`, `same_field session_id`.
- **Severidad 13 (alta):** es el **disparador de la respuesta de la capa 4** (Shuffle: aislar la sesión del agente y notificar al analista).
- **Alerta:** «agent session *id* under ACTIVE ATTACK - 2+ blocked actions within 60 s (last: *control* on *tool*)». Sustituye a la alerta individual del último bloqueo (esa información va en la descripción y en los campos).
- **Calibración del umbral con datos reales (nov15b, post-A8):** con ≥3 bloqueos/60 s **0/360** sesiones de ataque habrían disparado; con **≥2: 204/360 (57 %)** de las sesiones de ataque y **3/78 (3,8 %)** de las sesiones benignas (todas B13, bloqueada por procedencia y DLP). Las sesiones de ataque restantes tienen un solo control actuando (p. ej. E4 solo integridad, E7 solo procedencia): las cubren sus alertas individuales (niveles 10–12), no la correlación.
- **Limitaciones:** (i) cada bloqueo adicional dentro de la ventana vuelve a disparar la regla (el parámetro `ignore` de Wazuh es global, no por sesión, y ocultaría una segunda sesión atacada): el SOAR debe **deduplicar por `session_id`**; (ii) un falso positivo (B13) aislaría una sesión legítima si la respuesta fuera automática: la capa 4 debe decidirlo (aislar + notificar para revisión); (iii) **requisito de motor:** con `analysisd.*_threads` por defecto, dos bloqueos en el mismo milisegundo (una llamada bloqueada por dos controles) no se correlacionan por una condición de carrera; el laboratorio fija `event_threads=1` y `rule_matching_threads=1` (`local_internal_options.conf`).
