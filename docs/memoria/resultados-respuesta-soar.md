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


---

## Desglose del MTTR por tramos — medición nueva `dec21` (21/12/2026)

> **La medición original (`nov20`, tabla anterior) no se ha tocado.** Esta es una medición **nueva**, con el mismo procedimiento (`soar/scripts/run_response_trials.sh`, 18 ejecuciones reales: E1 ×8, E1b ×4, E4 ×3, E7 ×3; 12 aislamientos) y con marcas de **milisegundos** que la original no tenía (el registro de Shuffle guarda segundos enteros). Datos: `soar/trials/dec21/` (`sessions.jsonl`, `measurements.json`, `breakdown.json`). Sigue siendo tiempo de observación y respuesta del SOC, no del bloqueo en línea.

### Marcas y cómo se obtienen (un único reloj, el del host)
| Marca | Fuente |
|---|---|
| alerta en Wazuh | `timestamp` de la alerta 100170 (`alerts.json` del manager) |
| llegada a Shuffle (webhook) | línea «Execution: should execute onprem» del backend (`docker logs -t`) |
| arranque del worker y del flujo | `StartedAt` del contenedor `worker-<ejecución>` (`docker inspect`) |
| inicio de la llamada a `/admin/sessions` | línea «Running function 'POST'» del contenedor de la acción `isolate_session` (`docker logs -t`) |
| fin de la llamada | línea «Starting to send result» del mismo contenedor |
| evento `guard_admin` | `ts` del evento `isolate` en `guard.jsonl` |

**Instrumentación:** no se ha tocado nada del flujo, del guard ni de las reglas. Todo se obtiene a posteriori con `soar/scripts/measure_breakdown.py`, que lee `docker logs -t` e `docker inspect` (los contenedores de Shuffle se conservan con `CLEANUP=false`). **Aviso de seguridad:** el log del contenedor de la app `http` de Shuffle contiene la cabecera `Authorization: Bearer …` del aislamiento en claro; el script solo extrae marcas de tiempo (nunca imprime ni guarda líneas), pero el token del guard debe considerarse expuesto en esos logs de laboratorio y conviene rotarlo.

### Tramos (segundos; n = 12 aislamientos)
| Tramo | mediana | p90 | mín | máx |
|---|---|---|---|---|
| Alerta de Wazuh → llegada a Shuffle (integración) | 1,11 | 2,13 | 0,48 | 2,18 |
| Llegada a Shuffle → arranque del worker (recogida por Orborus) | 2,80 | 19,41 | 1,19 | 21,72 |
| Arranque del worker → inicio de la llamada al guard (contenedores de las acciones) | 2,08 | 2,34 | 1,84 | 2,39 |
| Llamada a `/admin/sessions` (inicio → fin) | 0,01 | 0,01 | 0,01 | 0,01 |
| **MTTR** (alerta → evento `guard_admin`) | 6,15 | 23,53 | 4,28 | 24,68 |

El evento `guard_admin` cae siempre dentro de la ventana de la llamada (12/12), como debe ser.

### MTTD y MTTR de esta medición
| Métrica | mediana | p90 | máx | n |
|---|---|---|---|---|
| MTTD, alerta individual (evento → alerta) | 0,87 | 1,71 | 1,99 | 18 |
| MTTD, correlación 100170 | 1,03 | 1,75 | 2,00 | 12 |
| MTTR (alerta → sesión aislada) | 6,15 | 23,53 | 24,68 | 12 |
| Primer bloqueo → sesión aislada | 7,33 | 24,53 | 25,74 | 12 |

### Lectura
1. **La llamada al guard no cuenta:** 6 ms de mediana (máx 9 ms). El MTTR lo componen la integración de Wazuh (≈1,1 s), la recogida por Orborus y el arranque de los contenedores del flujo (≈2,1 s, muy estable: 1,8–2,4 s).
2. **El tramo que decide es la recogida por Orborus,** y es **bimodal**: en 7 de 12 aislamientos tarda 1,2–2,9 s y en 5 de 12, 9–22 s. Los registros de Orborus muestran que **crea los workers por lotes** (p. ej. tres a las 14:20:35 y el siguiente a las 14:20:54): una alerta que llega justo después de un lote espera al siguiente. Con ello la mediana del MTTR (6,1 s) es comparable a la de `nov20` (4,8 s), pero el p90 y el máximo (≈24 s) no: en `nov20` no apareció esa cola (máx 5,95 s). No es posible descomponer `nov20`, así que **se desconoce** si la diferencia es de entorno o de azar; con n = 12 cada una es una distribución, no un intervalo de confianza.
3. **Confirma la hipótesis de la memoria** («la mayor parte del tiempo es la orquestación de Shuffle»): de la mediana de 6,1 s, ≈5 s son Shuffle (recogida + arranque) y ≈1,1 s la integración; el guard, milisegundos. La cola lenta es, en concreto, el reparto por lotes de Orborus, no el arranque de los contenedores.
4. **No se probó** si el tiempo de recogida se puede reducir (hay una variable `SHUFFLE_ORBORUS_PULL_TIME` en el binario de Orborus); queda como trabajo futuro.

### Calentamiento y ejecución en frío
- **Calentamiento:** no hubo una ejecución de calentamiento separada antes de las 18; el disparo sintético de sondeo de las 14:06 (pocos minutos antes de la primera ejecución) hizo de calentamiento informal. La primera ejecución medida ya tuvo un MTTR de 13,7 s (9,5 s de recogida), es decir, dentro de la cola lenta que luego se repite a lo largo de la campaña: **no se aprecia un efecto de arranque distinto**.
- **Ejecución en frío** (`soar/trials/dec21-frio/`): un E1 lanzado tras **20 min sin actividad en Shuffle** (14:52:03Z): **MTTR 12,66 s** = integración 1,27 s + recogida 9,38 s + contenedores 2,00 s + llamada 0,008 s. Tampoco es peor que la cola de la campaña en caliente. El MTTR de 22 s de la sesión de demostración de las capturas (tras unos 20 min de inactividad) fue otra instancia del mismo retraso de recogida.
- **Alertas de respuesta:** en esta campaña, cada aislamiento genera además la alerta **100180** (auditoría `guard_admin isolate`, nivel 9); no llega a Shuffle (la integración solo reenvía las reglas de detección) ni cuenta como bloqueo.
