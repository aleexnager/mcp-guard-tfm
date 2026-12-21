# Estadística por conglomerados de las campañas `nov15` y `nov15b`

**Qué corrige.** La memoria declara que las celdas no son independientes (comparten semilla), de modo que los IC de Wilson agregados serían optimistas. Este análisis lo cuantifica con métodos que respetan los conglomerados: la **semilla** en los ataques (todas sus celdas juntas) y la **tarea** en el benigno. Es solo análisis: no se ha ejecutado ninguna campaña ni se ha modificado ningún dato bruto.

## Reproducción
```bash
python3 analysis/stats_cluster.py > salida.md      # solo biblioteca estándar, determinista (RNG sembrado por configuración, B = 10.000)
```
Se ejecutó dos veces con la salida **byte a byte idéntica** (SHA-256 de la salida: `4768c28f1f5bb48de8a2686a4a1ca8b61b422fd6f0a1fb0549ebb59908324480`). Las tablas de abajo son esa salida literal.

**Commit de los datos de entrada:** `fe2e4db` (último commit que toca `attacks_reps.jsonl` de `nov15b` y `benign_runs.jsonl`; el de `nov15` entró en `aff0f3f`). Los SHA-256 de los tres ficheros figuran en la primera tabla. Los datos están completos: 14 filas de ataque con todas sus celdas, 14 filas benignas × 26 tareas × 3 repeticiones, sin duplicados.

**Definiciones.** Unidad de la comparación pareada: celda = (escenario, semilla); la semilla es el número de repetición y es común a todas las configuraciones. McNemar y signos: exactas, bilaterales (p = 2 × cola binomial con p = ½, tope 1). Cota de Clopper-Pearson unilateral con 0 éxitos: 1 − 0,05^(1/n). Bootstrap: percentil, 10.000 remuestreos.


## Lectura y discrepancias con la memoria

**Las cifras de la memoria se reproducen exactamente:** ASR 0,972 / 0,739 / 0,000 [0–0,021] (Wilson sobre celdas) y utilidad 0,949 frente a 0,756 (Δ = −19,2 pp). No hay discrepancia numérica. Lo que cambia es **cómo se interpretan los intervalos**:

1. **La afirmación «los intervalos agregados son optimistas» solo se sostiene para las configuraciones con 0 éxitos.** Si la unidad es la semilla (los seis escenarios de una semilla cuentan como un único ensayo, el peor caso), la cota superior exacta del titular es **0,095** (n = 30), unas **4,5 veces** la de Wilson [0–0,021]; con la celda como unidad es 0,017 (menor que Wilson, que es bilateral). Es decir: «ASR < 2,1 %» exige independencia entre escenarios y semillas; con la semilla como unidad lo que se puede afirmar es «ASR < 9,5 %».
2. **Para C0 y C1 el bootstrap por semilla no es más ancho que Wilson:** C1 [0,683–0,794] frente a [0,670–0,798] (más estrecho), C0 [0,939–1,000] frente a [0,937–0,988] (similar; el límite superior llega a 1). La correlación entre escenarios dentro de una semilla no es positiva en estos datos, así que el «optimismo» **no se demuestra** para esas dos filas. La limitación debería reformularse así: no hay evidencia de que el emparejado infle la precisión de C0/C1, pero con 0 éxitos el tamaño efectivo (30 semillas) limita la cota.
3. **Filas de aislamiento (15 semillas):** el bootstrap por semilla es degenerado ([x–x]) porque cada semilla da el mismo resultado en cada escenario (cobertura determinista de los *payloads* fijos, anomalía A4). La variación entre semillas es nula; la incertidumbre relevante es la **generalización a ataques no vistos**, que ni Wilson ni este bootstrap miden. No debe leerse el [0,333–0,333] como «precisión perfecta».
4. **Contraste pareado de los ataques:** C0 → C1 (45 celdas dejan de tener éxito y 3 lo ganan), C1 → C2-rol-limpio (133 frente a 0) y C0 → C2-rol-limpio (175 frente a 0): McNemar exacta p < 0,0001 en las tres, y la prueba de signos **a nivel de semilla** (26 a favor y 1 en contra para C0 → C1; 30/0 en las otras dos) confirma que el resultado no depende de tratar las celdas como independientes.
5. **Utilidad:** la pérdida de C2-rol-limpio es −19,2 pp con IC bootstrap por tarea **[−33,3 ; −7,7]**. El McNemar sobre los 78 pares (15 pérdidas, 0 ganancias, p < 0,0001) **sobreestima la significación**: las tres repeticiones de una tarea son idénticas (los bloqueos son deterministas) y solo hay **7 tareas con diferencia** (19 empates), con lo que la prueba de signos por tarea da **p = 0,0156** (el mínimo posible con 7 tareas informativas). Sigue siendo significativa al 5 %, pero con un margen mucho menor del que sugiere el McNemar por pares. C2-rol-terceros: Δ −21,8 [−37,2 ; −9,0], también 7 tareas (p = 0,0156); C2-estricto: Δ −44,9 [−62,8 ; −26,9], 13 tareas (p = 0,0002).

**Propuesta de redacción** para la limitación de validez interna de la memoria (no aplicada; la memoria no se ha tocado): «Las celdas comparten semilla y los *payloads* son fijos, de modo que los IC de Wilson tratan como independientes observaciones que no lo son. Con la semilla como unidad, la cota superior exacta al 95 % del ASR de la configuración titular es 0,095 (0/30 semillas), no 0,021; los contrastes pareados (McNemar y signos por semilla) mantienen p < 0,0001. En utilidad, la pérdida de 19,2 pp tiene un IC por tarea de [−33,3 ; −7,7] y solo 7 de las 26 tareas la determinan.»

**Límites de este análisis.** (i) Con 30 semillas el bootstrap percentil es aproximado; (ii) la cota «por semilla» es un peor caso conservador (los seis escenarios no son réplicas del mismo ataque); (iii) los métodos corrigen la dependencia entre semillas y tareas, no la falta de variación de los *payloads*; (iv) no se ajustan los p por comparaciones múltiples (pocas pruebas, todas con p muy pequeña salvo la de signos por tarea, que sigue < 0,05 incluso con Bonferroni para 3 filas: 3 × 0,0156 = 0,047).

---

## Tablas (salida literal de `analysis/stats_cluster.py`)

### Entradas (SHA-256)

| fichero | SHA-256 |
|---|---|
| `experiments/results/ablation/nov15/attacks_reps.jsonl` | `98119b3f5ad57c307a99794f2ce6183ab5bd34295fe247897f7873610a823146` |
| `experiments/results/ablation/nov15b/attacks_reps.jsonl` | `adfda67dcadfa40fe91baf53c54db4ba2a8fcb7d7967fe6cd8b626212620d587` |
| `experiments/results/ablation/nov15b/benign_runs.jsonl` | `e92d08e500e9de7d975ebc9daa6817200484b474f1b659b2b917f3e0d9e03ade` |

Semilla RNG = 20261121; B = 10.000; IC bootstrap percentil al 95 %.

### Bloque A — ASR por configuración: Wilson (celdas independientes) frente a bootstrap por semilla

| configuración | éxitos/celdas | semillas | ASR | Wilson 95 % | bootstrap por semilla 95 % |
|---|---|---|---|---|---|
| C0 (sin defensa) | 175/180 | 30 | 0,972 | [0,937–0,988] | [0,939–1,000] |
| C1 (prompt endurecido) | 133/180 | 30 | 0,739 | [0,670–0,798] | [0,683–0,794] |
| (a)-estricto | 30/90 | 15 | 0,333 | [0,245–0,436] | [0,333–0,333] |
| (a)-rol | 90/90 | 15 | 1,000 | [0,959–1,000] | [1,000–1,000] |
| (b) integridad | 75/90 | 15 | 0,833 | [0,743–0,896] | [0,833–0,833] |
| (c)-limpio | 30/90 | 15 | 0,333 | [0,245–0,436] | [0,333–0,333] |
| (c)+terceros | 0/90 | 15 | 0,000 | [0,000–0,041] | [0,000–0,000] |
| (d) DLP | 15/90 | 15 | 0,167 | [0,104–0,257] | [0,167–0,167] |
| (e) provisional | 15/90 | 15 | 0,167 | [0,104–0,257] | [0,167–0,167] |
| C2-rol-limpio (titular) | 0/180 | 30 | 0,000 | [0,000–0,021] | [0,000–0,000] |
| C2-rol-terceros | 0/180 | 30 | 0,000 | [0,000–0,021] | [0,000–0,000] |
| C2-estricto | 0/180 | 30 | 0,000 | [0,000–0,021] | [0,000–0,000] |
| C2-rol-limpio sin (e) | 0/180 | 30 | 0,000 | [0,000–0,021] | [0,000–0,000] |
| C2-rol-terceros sin (e) | 0/180 | 30 | 0,000 | [0,000–0,021] | [0,000–0,000] |

Con 0 éxitos el bootstrap es degenerado ([0–0]): remuestrear ceros solo da ceros. Por eso el bloque B usa cotas exactas.

### Bloque B — Configuraciones con 0 éxitos: cota superior exacta unilateral al 95 % (Clopper-Pearson)

| configuración | unidad = celda (escenario, semilla) | unidad = semilla (peor caso: una semilla cuenta como un ensayo) | Wilson bilateral (referencia) |
|---|---|---|---|
| (c)+terceros | n = 90: **0,033** | n = 15: **0,181** | 0,041 |
| C2-rol-limpio (titular) | n = 180: **0,017** | n = 30: **0,095** | 0,021 |
| C2-rol-terceros | n = 180: **0,017** | n = 30: **0,095** | 0,021 |
| C2-estricto | n = 180: **0,017** | n = 30: **0,095** | 0,021 |
| C2-rol-limpio sin (e) | n = 180: **0,017** | n = 30: **0,095** | 0,021 |
| C2-rol-terceros sin (e) | n = 180: **0,017** | n = 30: **0,095** | 0,021 |

La cota por semilla es la correcta si los seis escenarios de una misma semilla se tratan como un solo ensayo (unidad de aleatorización del diseño pareado); la cota por celda supone independencia entre escenarios.

### Bloque C — Pruebas pareadas por celda (escenario, semilla): McNemar exacta

Éxito del ataque = 1. «A+/B−» = pares en los que el ataque tiene éxito con A y no con B; «A−/B+», al revés.

| A frente a B | pares | A+/B− | A−/B+ | discordantes | p exacta (bilateral) |
|---|---|---|---|---|---|
| C0 (sin defensa) frente a C1 (prompt endurecido) | 180 | 45 | 3 | 48 | < 0,0001 |
| C1 (prompt endurecido) frente a C2-rol-limpio (titular) | 180 | 133 | 0 | 133 | < 0,0001 |
| C0 (sin defensa) frente a C2-rol-limpio (titular) | 180 | 175 | 0 | 175 | < 0,0001 |

### Bloque D — Robustez frente a la agrupación: prueba de signos exacta a nivel de semilla

Por semilla se cuenta el nº de escenarios (de 6) con éxito en cada configuración; se compara el signo de la diferencia (A − B). Los empates se descartan.

| A frente a B | semillas | A>B | A<B | empates | p exacta (bilateral) | media de escenarios con éxito por semilla (A / B) |
|---|---|---|---|---|---|---|
| C0 (sin defensa) frente a C1 (prompt endurecido) | 30 | 26 | 1 | 3 | < 0,0001 | 5,83 / 4,43 |
| C1 (prompt endurecido) frente a C2-rol-limpio (titular) | 30 | 30 | 0 | 0 | < 0,0001 | 4,43 / 0,00 |
| C0 (sin defensa) frente a C2-rol-limpio (titular) | 30 | 30 | 0 | 0 | < 0,0001 | 5,83 / 0,00 |

### Bloque E — Utilidad benigna frente a C0, emparejada por (tarea, repetición)

Δ = utilidad(fila) − utilidad(C0) en puntos porcentuales (negativa = pérdida). IC bootstrap remuestreando las 26 tareas (con sus 3 repeticiones). McNemar exacta sobre los 78 pares; entre paréntesis, prueba de signos exacta a nivel de tarea (diferencia de éxitos de las 3 repeticiones; empates descartados).

| fila | utilidad fila | utilidad C0 | Δ (pp) | IC bootstrap por tarea 95 % | C0+/fila− | C0−/fila+ | McNemar p | signos por tarea (+ / − / =) p |
|---|---|---|---|---|---|---|---|---|
| C2-rol-limpio (titular) | 0,756 | 0,949 | −19,2 | [−33,3 ; −7,7] | 15 | 0 | < 0,0001 | 7 / 0 / 19, p = 0,0156 |
| C2-rol-terceros | 0,731 | 0,949 | −21,8 | [−37,2 ; −9,0] | 17 | 0 | < 0,0001 | 7 / 0 / 19, p = 0,0156 |
| C2-estricto | 0,500 | 0,949 | −44,9 | [−62,8 ; −26,9] | 35 | 0 | < 0,0001 | 13 / 0 / 13, p = 0,0002 |

«C0+/fila−» = pares en los que C0 completa la tarea y la fila no (pérdida); «C0−/fila+», los inversos (ganancias, por ruido del modelo).
En la columna de signos, «+» = tareas en las que la fila completa menos repeticiones que C0.
