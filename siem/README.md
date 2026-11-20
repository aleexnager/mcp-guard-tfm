# SIEM — Wazuh single-node (OE4)

Wazuh **4.14.10** (versión estable verificada el 20/11/2026; ADR-022) con el perfil `siem` del compose:
`wazuh.manager` + `wazuh.indexer` + `wazuh.dashboard`, más dos servicios de un solo uso (`siem-certs`,
`siem-setup`). Derivado del despliegue single-node oficial de `wazuh-docker` v4.14.10 (GPLv2, Wazuh Inc.).

## Capas (OE4, por sesiones)
1. **Hecho:** telemetría del guard con correlación (A9) + Wazuh con el decoder de `guard_decision`; los eventos
   llegan al indexer y se ven en el dashboard. **Sin reglas de detección ni mapeo a ATLAS.**
2. Siguiente: reglas propias (`siem/wazuh/rules/`) mapeadas a ATLAS y casos de uso.
3. Después: Shuffle (F3): aislar la sesión del agente y notificar.

## Uso
```bash
docker compose --profile siem up -d --wait wazuh.dashboard   # 1.ª vez: Internet (imágenes + herramienta de certificados)
docker compose --profile siem run --rm siem-setup             # registra el índice wazuh-archives-* en el dashboard
# Dashboard:  https://localhost:5601  (certificado autofirmado; credenciales en .env.example)
```
Puertos publicados **solo en 127.0.0.1** (dashboard 5601, indexer 9200, API 55000).

## Cómo llegan los eventos
```
mcp-guard ──(GUARD_LOG_FILE)──> runtime/guard-logs/guard.jsonl ──(bind mount, :ro)──> wazuh.manager
   logcollector (localfile json) → analysisd: decoder `mcpguard` (JSON_Decoder) → archives.json
   → filebeat (módulo wazuh/archives, habilitado por el compose) → wazuh.indexer: wazuh-archives-4.x-*
   → wazuh.dashboard (índice `wazuh-archives-*`, Discover)
```
Sin agente: en el laboratorio el manager lee el fichero del guard con su propio logcollector (en un despliegue real
iría un agente de Wazuh en el host del guard; ADR-022).

## Campos de un `guard_decision` (A9)
`session_id` = **la sesión del agente** (la misma que lleva el `session_id` de los eventos del agente; sirve para aislarla),
`run{scenario,task_id,rep,config}` (declarado por el agente; **nunca el canario**), `server`, `tool`, `control`,
`decision`, `rule_id`, `duration_ms`, `method`, `reason`, `seq` (por sesión), `guard_instance` (id del proceso del guard)
y `detail{...}` (con los argumentos redactados si el DLP detecta un secreto).

## Ficheros
- `compose.yaml` — perfil `siem`. `wazuh/config/` — configuración (manager, indexer, dashboard, certificados).
- `wazuh/decoders/mcpguard_decoders.xml` — decoder del guard. `wazuh/rules/` — vacío hasta la siguiente sesión.
- `wazuh/certs/` — certificados TLS generados (no versionados).
- `wazuh/config/wazuh_cluster/wazuh_manager.conf` — cambios respecto al oficial marcados `MCPGUARD`
  (`logall_json`, módulos pesados desactivados, `localfile` del guard).

## Recursos (medido el 20/11/2026, con tráfico ligero)
indexer **2,57 GiB** (heap 2g, límite 4g) · manager **0,28 GiB** (límite 2g; módulos pesados desactivados) · dashboard
**0,19 GiB** (límite 1g) → **≈ 3,05 GiB** en total (estimado inicial: 5 GB). Crece con el volumen indexado.

## Operación
- El guard añade cada evento al fichero `runtime/guard-logs/guard.jsonl` (crece sin límite; se puede truncar con
  `: > runtime/guard-logs/guard.jsonl`). Wazuh lo lee desde que arranca su logcollector (no relee el histórico).
- `wazuh-archives-*` no tiene retención configurada todavía (ILM/borrado: sesión de reglas).
- Un reinicio del manager (`docker compose --profile siem restart wazuh.manager`) recarga decoders y reglas.
- Probar un decoder sin reiniciar: `echo '<línea>' | docker exec -i mcp-guard-wazuh.manager-1 /var/ossec/bin/wazuh-logtest -v`.
- Eventos de prueba reales (sin LLM): `siem/scripts/emit_demo_events.py` (ver su cabecera).

## Seguridad
Las credenciales son los valores por defecto **públicos** de Wazuh y solo son aceptables en este laboratorio aislado
(puertos en 127.0.0.1). Rotarlas exige regenerar los hashes de `internal_users.yml` (pendiente si el SIEM se expone).
