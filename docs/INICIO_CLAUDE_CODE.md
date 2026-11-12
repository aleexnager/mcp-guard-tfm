# Primer mensaje para pegar en Claude Code

Lee CLAUDE.md y todos los ficheros de docs/. Después:
1. Resúmeme en 5 líneas qué entiendes del proyecto, en qué fase estamos y qué exigió el tutor (ADR-004 y ADR-005), para verificar que el contexto está bien cargado.
2. Verifica el entorno sin modificar nada: memoria y CPU visibles en WSL, espacio libre en /, vm.max_map_count, versiones de Docker, Docker Compose, NVIDIA Container Toolkit y Git, y que la GPU es visible desde un contenedor. Registra las versiones en docs/setup-entorno.md. Dime si algo no cumple CLAUDE.md §5.1.
3. Propón (sin ejecutar todavía) el diseño del compose mínimo de F0: servicio Ollama con tag fijado, CPU por defecto + docker-compose.gpu.yml, descarga automática del modelo y perfiles lab/siem/soar.
4. Propón la prueba comparativa de modelos: 2–3 candidatos (~4B y ~8B con tool calling; verifica en la web cuáles están vigentes en Ollama y su tamaño), 20 tareas benignas, cómo medir % de llamadas correctas, VRAM, tokens/s y RAM, y dónde guardar los resultados.
No descargues modelos ni instales nada hasta que yo lo confirme.
