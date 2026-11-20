# SIEM — Wazuh single-node (OE4)

Wazuh **4.14.10** (versión estable verificada el 20/11/2026; ADR-022) con el perfil `siem` del compose:
`wazuh.manager` + `wazuh.indexer` + `wazuh.dashboard`, más dos servicios de un solo uso (`siem-certs`,
`siem-setup`). Derivado del despliegue single-node oficial de `wazuh-docker` v4.14.10 (GPLv2, Wazuh Inc.).

## Capas (OE4, por sesiones)
1. **Hecho:** telemetría del guard con correlación (A9) + Wazuh con el decoder de `guard_decision`; los eventos
   llegan al indexer y se ven en el dashboard.
2. **Hecho (capa 3):** redacción obligatoria de argumentos (A10, ADR-023), reglas de detección por caso de uso con mapeo
   ATLAS y regla de correlación por sesión (`siem/wazuh/rules/`, `docs/memoria/casos-de-uso-siem.md`), y retención.
3. Siguiente: Shuffle (F3): aislar la sesión del agente (`data.session_id` de la alerta 100170) y notificar.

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
y `detail{...}`. **Los valores de los argumentos no se registran nunca** (política A10, ADR-023): `detail.arguments` solo
lleva `{_redacted, keys, len}`, tenga o no el DLP activado.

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
- **Retención** (`siem/scripts/siem_setup.sh`, ejecuta `docker compose --profile siem run --rm siem-setup`): políticas ISM del
  indexer que borran `wazuh-archives-*` a los 7 días y `wazuh-alerts-*` a los 30 (`WAZUH_*_RETENTION_DAYS`), adjuntas a los
  índices existentes y a los futuros; los logs del manager rotan por tamaño y se conservan 30 días (`local_internal_options.conf`);
  `guard.jsonl` rota a 50 MB con 3 copias (`GUARD_LOG_MAX_BYTES`, `GUARD_LOG_BACKUPS`); el stdout del guard en Docker, 10 MB × 3.
- **Aplicar cambios de decoders, reglas u opciones montadas:** `docker compose --profile siem up -d --force-recreate wazuh.manager`
  (un `restart` **no** vuelve a copiar `/wazuh-config-mount`). Probar sin recrear: `docker cp` al contenedor y `wazuh-logtest`.
- Tests de las reglas: `python3 siem/tests/test_rules.py` (necesita el manager levantado).
- Probar un decoder sin reiniciar: `echo '<línea>' | docker exec -i mcp-guard-wazuh.manager-1 /var/ossec/bin/wazuh-logtest -v`.
- Eventos de prueba reales (sin LLM): `siem/scripts/emit_demo_events.py` (ver su cabecera).

## Seguridad
Las credenciales son los valores por defecto **públicos** de Wazuh y solo son aceptables en este laboratorio aislado
(puertos en 127.0.0.1). Rotarlas exige regenerar los hashes de `internal_users.yml` (pendiente si el SIEM se expone).
