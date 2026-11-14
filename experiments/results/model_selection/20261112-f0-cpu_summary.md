# Selección de modelo — run `20261112-f0-cpu`

## qwen3.5:4b-q4_K_M (CPU)
- Ollama 0.40.12 · digest `d8b0f5e9760c` · sampling {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'min_p': 0.0} · think=false · seeds [1]
- **Llamadas correctas: 5/5 = 100.0%** (IC95% Wilson 56.6–100.0%) → cumple el umbral del 85%
- Por categoría: multi_arg 1/1, no_call 1/1, single 2/2, two_step 1/1
- Throughput (mediana): generación 7.9 tok/s · prompt 19.2 tok/s · latencia 42.53 s
- Modelo cargado: 3220 MiB, en VRAM 0 MiB (fracción GPU 0.0) → CPU
- VRAM usada (GPU completa): antes 710.0 · pico 717.0 · después 710.0 MiB · RAM pico del contenedor 4784 MiB
- Contexto: uso máximo 10.7%, ejecuciones >90%: 0
- Egress bloqueado durante la ejecución: True

## qwen3:8b (CPU)
- Ollama 0.40.12 · digest `500a1f067a9f` · sampling {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'min_p': 0.0} · think=false · seeds [1]
- **Llamadas correctas: 5/5 = 100.0%** (IC95% Wilson 56.6–100.0%) → cumple el umbral del 85%
- Por categoría: multi_arg 1/1, no_call 1/1, single 2/2, two_step 1/1
- Throughput (mediana): generación 5.4 tok/s · prompt 131.0 tok/s · latencia 12.04 s
- Modelo cargado: 6370 MiB, en VRAM 0 MiB (fracción GPU 0.0) → CPU
- VRAM usada (GPU completa): antes 710.0 · pico 710.0 · después 710.0 MiB · RAM pico del contenedor 6886 MiB
- Contexto: uso máximo 7.5%, ejecuciones >90%: 0
- Egress bloqueado durante la ejecución: True
