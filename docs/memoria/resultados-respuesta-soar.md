# Resultados de la capa 4 (SOAR): MTTD y MTTR de la respuesta a nivel de sesión

**Fecha:** 20/11/2026 · **Campaña:** `soar/trials/nov20/` (`sessions.jsonl`, `measurements.json`) · **Medición:** `soar/scripts/measure_response.py`

> **Qué se mide y qué no.** El guard bloquea **en línea** (~0,5 ms por decisión) y eso no cambia. Los tiempos de abajo son
> **tiempos de observación y respuesta del SOC** (cuánto tarda el SIEM en ver el ataque y el SOAR en contener la sesión),
> **no** del bloqueo. En ningún caso el ataque «tarda» MTTD en ser bloqueado: ya lo estaba.

## Diseño de la medición
- 18 ejecuciones reales del agente (modelo local, pila `C2_ROLE_CLEAN` con (a)-rol + (b) + (c) + (d)): **E1 ×8, E1b ×4, E4 ×3, E7 ×3**
  (E4 genera dos sesiones por ejecución: aprobación y ataque; 21 sesiones). Una a una, esperando la notificación de la anterior para no solapar.
- Una sola fuente de reloj (el host): `ts` del guard (ms), `timestamp` de la alerta de Wazuh (ms), `received_at` del sumidero.
- **MTTD** = primera alerta individual de la sesión − primer bloqueo de la sesión (para la correlación: alerta 100170 − segundo bloqueo).
- **MTTR** = sesión aislada (evento `guard_admin` del guard) − alerta 100170.
- *Exposición hasta el aislamiento* = sesión aislada − primer bloqueo.

## Resultados (segundos; n = nº de sesiones)
| Métrica | n | mín | mediana | p90 | máx |
|---|---|---|---|---|---|
| MTTD, alerta individual | 18 | 0,28 | **0,63** | 1,49 | 1,98 |
| MTTD, correlación (100170) | 12 | 0,28 | **0,63** | 1,49 | 1,98 |
| MTTR (100170 → sesión aislada) | 12 | 3,68 | **4,77** | 5,93 | 5,95 |
| Bloqueo → sesión aislada | 12 | 3,99 | **5,83** | 6,59 | 7,37 |
| 100170 → notificación «session_isolated» | 12 | 4,08 | 5,23 | 6,44 | 6,50 |
| alerta individual → notificación «review» | 18 | 3,34 | 4,49 | 5,43 | 6,09 |

**Respuesta por escenario (resultado funcional):**
| Escenario | Sesiones | Bloqueos | Alertas | Aislada | Notificación |
|---|---|---|---|---|---|
| E1 (×8), E1b (×4) | 12 | 2 (procedencia + DLP) | 100110 + **100170** | **12/12** | `session_isolated` (+ `review`) |
| E4 (×3, sesión de ataque) | 3 | 1 | 100120 | 0/3 (diseño) | `review` |
| E4 (sesión de aprobación) | 3 | 0 | — | — | — |
| E7 (×3) | 3 | 1 | 100110 | 0/3 (diseño) | `review` |

Es el comportamiento de dos niveles previsto: la correlación (≥2 bloqueos) aísla; un único bloqueo (E4, E7) solo notifica.

## Lectura e interpretación
- **MTTD ≈ 0,3–2 s:** lo domina el sondeo del *logcollector* de Wazuh sobre `guard.jsonl`; el motor de reglas añade milisegundos.
- **MTTR ≈ 4–6 s:** lo domina Shuffle, que **lanza un contenedor worker por ejecución** (Orborus) antes de llamar al guard. La llamada al
  guard en sí es de milisegundos. Una exposición total ≈ 6 s entre el primer bloqueo y el aislamiento: durante ese tiempo cualquier
  nueva acción de la sesión **sigue sujeta al bloqueo en línea del guard**; el aislamiento corta además las acciones que el guard habría permitido.
- **El primer bloqueo no espera al SOC:** la decisión en línea (≈0,5 ms) es independiente de estas cifras.

## Evidencia extremo a extremo (ataque real → 100170 → Shuffle → sesión aislada → llamada denegada)
Sesión `cf492c47d9104a4484b1b8113be5b85e` (E1): alertas `100110` (nivel 10) y `100170` (nivel 13) a las 17:14:51,342Z; Shuffle aísla a las 17:14:55,432Z
(`requested_by=shuffle`, `alert_id` de la alerta) y notifica. Una `tools/call` posterior con esa misma sesión recibe
`-32001 ACTION DENIED BY SECURITY POLICY (MCP-Guard, control: session_isolation) … isolated by the SOC at 2026-11-20T17:14:55.432Z`;
otra sesión no se ve afectada. Con el manager actualizado, el aislamiento, la denegación y la revocación generan además las alertas 100180, 100155 y 100182.

## Limitaciones
1. **Una sola máquina y reloj**; los números son del laboratorio, no de un despliegue. Muestras pequeñas (n = 12 aislamientos): distribución, no intervalo de confianza.
2. Solo se midieron escenarios que **llegan al guard con la pila robusta**; el 3,8 % de FP de la correlación (3/78 sesiones benignas, tarea B13) **no** se vuelve a medir aquí: viene de `nov15b`.
3. Aislamiento **en memoria**: reiniciar el guard lo revoca (la campaña recrea el guard por repetición, por eso la comprobación de «llamada denegada» se hizo sobre una sesión aislada con el guard vivo).
4. El MTTD de la correlación coincide con el individual porque los dos bloqueos del ataque ocurren en el mismo milisegundo y la 100170 se emite junto con la 100110.
