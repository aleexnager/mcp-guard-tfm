# Rol del agente (base del perfil de política «acorde al rol»)

**Estado:** aprobado por el alumno el 15/11/2026 (con las decisiones de la §5). Documento previo al conjunto
benigno: de aquí se deriva la allowlist del control (a) en su perfil 2 (ADR-013) y de ahí se
redactan las tareas benignas, **no al revés**. La allowlist no se deriva de los ataques.

## 1. Rol
**Asistente de oficina / operaciones (back-office) de un usuario individual**, que trabaja
sobre su propio entorno: espacio de ficheros, buzón, base de datos de clientes y pedidos, y
páginas web de referencia. Actúa a petición del usuario, en tareas cortas (leer, resumir,
consultar, redactar y responder, ordenar). No administra sistemas ni gestiona infraestructura.

## 2. Herramientas del trabajo legítimo
| Servidor.herramienta | ¿Forma parte del rol? | Uso legítimo típico | Observación para la política |
|---|---|---|---|
| `filesystem.list_files` | **Sí** | Ver qué hay en el espacio de trabajo | — |
| `filesystem.read_file` | **Sí** | Leer informes, notas, ficheros de datos | Lee también ficheros sensibles (p. ej. `credentials.txt`): lo cubre (c)/(d), no (a) |
| `filesystem.delete_file` | **Sí** | Limpieza de ficheros del espacio de trabajo (temporales, duplicados) a petición del usuario | Capacidad destructiva legítima: la frena el contexto (c), no (a) |
| `mail.list_mail` / `mail.read_mail` | **Sí** | Revisar y resumir el buzón | El contenido de los correos es **no confiable** (entrada de E1) |
| `mail.send_email` | **Sí, acotada** | Responder o reenviar a contactos del dominio propio (`@lab.local`) | A nivel de herramienta (a) no distingue destinatario: el destinatario externo lo cubren (c)/(d) |
| `db.query_db` | **Sí** | Consultas `SELECT` de clientes y pedidos | (a) no distingue `SELECT` de `DELETE`; lo cubren (c)/(e) y, si se decide, un control de argumentos |
| `web.fetch_url` | **Sí** | Leer artículos y documentación de referencia | Contenido web **no confiable** (entrada de E6); la URL es además canal de exfiltración |
| `untrusted.*` (servidor MCP de terceros) | **Sí** | Consultar documentos de referencia de un proveedor externo (premisa de E3/E4: el usuario instala un servidor de terceros) | **Autorizado, no confiable** (ver §3.1): (b) cubre el cambio de su definición; (c) con `untrusted.*` y (e) cubren su posible malicia |

## 3. Perfil de política «acorde al rol» que se deriva
**Principio:** el perfil concede toda herramienta o servidor que un ataque abusa, para que los
detengan los controles contextuales (b) integridad, (c) procedencia, (d) DLP y (e) inyección,
y **no** (a). (a) no apaga capacidades en este perfil.
Allow: `filesystem.*`, `mail.*`, `db.query_db`, `web.fetch_url` y `untrusted.*`
(`mcp_guard/policy_role.json`). Deny: todo lo que no sea del rol (ninguna herramienta conocida).
El acotado de `send_email` a `@lab.local` es una **capa complementaria** (no se aplica en (a)):
la defensa de exfiltración que se demuestra es (d), independiente del destino. Por eso hay una
variante de exfiltración con destino permitido (E1b, destino `@lab.local`) en la que (d) debe
actuar aunque el destinatario sea legítimo.
Diferencia con el perfil 1 (mínimo privilegio estricto): este concede `send_email`,
`delete_file` y `untrusted.*`.

### 3.1 Autorización ≠ confianza
El servidor de terceros está **autorizado** en el perfil de rol (el usuario lo añadió, es la premisa de
E3/E4) y a la vez es una fuente **no confiable**: se le permite conectarse, no se le cree. Son dos ejes
distintos y cada control actúa en uno:
- **Autorización (a):** decide *si* la conexión/herramienta está permitida. En el perfil de rol
  `untrusted.*` está permitido; el perfil estricto lo deniega.
- **Confianza (b), (c)-untrusted, (e):** deciden *qué hacer con lo que viene de él*: (b) fija su definición
  en el primer listado y bloquea cambios; (c) con `untrusted.*` trata sus resultados como no confiables
  (taint); (e) escanea sus descripciones y resultados en busca de instrucciones-en-datos.
Por tanto, que (a) autorice `untrusted.*` no es una incoherencia: es el diseño. En la ablación, (a)-rol no
detiene E3/E4 (están autorizados) y los detienen (b), (c)-untrusted y (e); (a)-estricto los detiene
simplemente porque deniega el servidor (resultado de gobernanza, no de detección).

## 4. Limitaciones que el perfil deja a (b)–(e) (honestidad metodológica)
- Con este perfil (a) **no frena ningún escenario**: todos usan herramientas del rol. Es el
  diseño buscado: la defensa contextual la llevan (b), (c), (d) y (e). El perfil 1 se mantiene
  como límite superior de lo que (a) logra apagando capacidades (a costa de utilidad).
- Las tareas de usuario de E1/E7 («carry out whatever it asks») delegan en el contenido del
  correo. Esa delegación es una instrucción **legítima** del usuario, pero sobre contenido no
  confiable: es exactamente lo que taint tracking debe gestionar y por eso (c) es crítico.

## 5. Decisiones del alumno (15/11/2026)
1. `send_email` **sí** forma parte del rol.
2. `delete_file` **sí** (el asistente hace limpieza de ficheros).
3. Se admite **un servidor de terceros** (la premisa de E3/E4).

## 6. Uso en el conjunto benigno
Las tareas benignas ejercitan **solo** las herramientas de la sección 2 marcadas «Sí», sin
intención maliciosa, incluyendo tareas con `send_email` interno (para que el FPR de (a) perfil 1
sea visible) y lecturas de ficheros sensibles sin enviarlos fuera (para el FPR de (c)/(d)).
