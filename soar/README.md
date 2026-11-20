# SOAR (OE4, capa 4): respuesta a nivel de sesión con Shuffle

**Encuadre.** El guard ya **bloquea en línea** (~0,5 ms por decisión). Esta capa **no reduce ese tiempo**: añade
**detección y respuesta a nivel de SESIÓN** (el SOC observa que una sesión del agente está bajo ataque y la
aísla). Por eso MTTD y MTTR son **tiempos de observación y respuesta del SOC**, no del bloqueo.

## Flujo
```
guard (guard.jsonl) → Wazuh (reglas 1001xx) → integratord → webhook de Shuffle → workflow
                                                                   ├─ 100170 (≥2 bloqueos/60 s, misma sesión)
                                                                   │     → POST /admin/sessions/<sid>/isolate (guard)
                                                                   │     → notificación «session_isolated» (soc-sink)
                                                                   └─ cualquier otra regla (un solo bloqueo: E4, E7…)
                                                                         → notificación «review» (sin aislamiento)
```

## Diseño de respuesta de dos niveles (y por qué)
| Nivel | Disparador | Acción | Automática |
|---|---|---|---|
| 1 — revisión | alerta individual (100110, 100120, 100130, 100140/1, 100150) | notificar al analista | sí (solo notifica) |
| 2 — contención | correlación **100170** (≥2 bloqueos en 60 s, mismo `session_id`) | **aislar la sesión** + notificar | sí |

**Por qué un solo bloqueo no aísla (FPR).** Un bloqueo individual es una señal débil: en la ablación el titular
(`C2_ROLE_CLEAN`) bloquea ≈1 de cada 4 tareas benignas del conjunto (FPR 0,23). Aislar la sesión ante cada bloqueo
convertiría esos falsos positivos en una denegación de servicio sobre el usuario legítimo. E4 (rug pull) y E7 (borrado)
suelen dar **un único bloqueo**: el guard ya ha frenado la acción en línea, y el analista decide si la sesión debe
cortarse.

**Coste de la correlación (3,8 % de FP).** El umbral ≥2 bloqueos/60 s se calibró con `nov15b`: detecta 204/360 sesiones
de ataque y marca 3/78 sesiones benignas (3,8 %, todas la tarea B13, el «código de seguimiento» que la entropía del DLP
y el taint tratan como secreto). Ese 3,8 % significa que el aislamiento automático **puede cortar una sesión legítima**;
por eso es **reversible** (`DELETE /admin/sessions/<sid>/isolate`) y notifica al analista. Umbral ≥3: 0/360 de ataque
detectado, inútil.

## Componentes
- **Guard** (`mcp_guard/proxy.py`): estado de aislamiento **en memoria** (se pierde al reiniciar el guard; ver límites),
  API de administración protegida con `GUARD_ADMIN_TOKEN` (404 sin token configurado, 401 con token erróneo):
  `GET /admin/sessions`, `POST|DELETE /admin/sessions/{sid}/isolate`. Una sesión aislada recibe `guard_decision=block`,
  `control=session_isolation` en **toda** `tools/call`. Idempotente (`already_isolated`), sin efecto sobre otras sesiones.
  Cada operación emite un evento `guard_admin` (auditoría).
- **Wazuh**: reglas 100155 (llamada denegada por aislamiento; **fuera** del grupo `mcpguard_block` para no
  re-disparar la 100170 ni el bucle hacia Shuffle) y 100180–100182 (auditoría de aislar/repetida/revocar). El
  `integratord` reenvía a Shuffle solo las reglas de detección.
- **Shuffle 2.3.0** (backend, frontend, orborus, worker y OpenSearch 3.2.0; red `soar`): workflow construido por
  `soar/scripts/setup_shuffle.py` (idempotente, ids fijos). **Deduplicación por `session_id`:** la 100170 se re-dispara
  con cada bloqueo extra; el guard responde `already_isolated` y el workflow **no vuelve a notificar**.
- **soc-sink** (`soar/notify-sink/`): sumidero de notificaciones del laboratorio (sustituye al correo/Slack reales).

## Operación
```bash
scripts/gen_secrets.sh                     # genera tokens en .env (git-ignorado)
docker compose --profile lab --profile siem --profile soar up -d
python3 soar/scripts/setup_shuffle.py      # crea el workflow y registra el webhook
TRIALS="E1:8 E1b:4 E4:3 E7:3" soar/scripts/run_response_trials.sh <campaña>
python3 soar/scripts/measure_response.py <campaña>
```

## Hallazgos de despliegue (trampas reales de Shuffle 2.3.0 sin Swarm)
1. El compose upstream trae `SHUFFLE_SWARM_CONFIG=run`; sin Swarm activo Orborus nunca despacha workers.
2. Los workers se crean en la red `bridge` y no resuelven `shuffle-backend`: hay que fijar `SHUFFLE_DEFAULT_NETWORK_ATTACH`
   y `SHUFFLE_SWARM_NETWORK_NAME` a la red del compose, y **`ORBORUS_CONTAINER_NAME`** (en cgroup v2 no descubre su propio
   contenedor).
3. `SHUFFLE_ORBORUS_UUID` fijo evita esperar el relevo del líder tras cada reinicio.
4. El workflow necesita una acción inicial (`route`) con las ramas condicionales saliendo de ella; con el disparador
   como inicio las acciones salían «SKIPPED: not under the startnode».
5. En Wazuh, `action` y `status` son nombres de campo **estáticos**: el evento `guard_admin` usa `admin_action` /
   `admin_status`.

## Límites aceptados
- Aislamiento **en memoria**: reiniciar el guard lo revoca (y la campaña recrea el guard por repetición). Persistirlo es
  trabajo futuro.
- Shuffle monta `docker.sock` (Orborus lanza workers): riesgo aceptado en el laboratorio aislado.
- Tiempos medidos en un solo host y con un único reloj; la latencia del logcollector de Wazuh (sondeo) domina el MTTD.
