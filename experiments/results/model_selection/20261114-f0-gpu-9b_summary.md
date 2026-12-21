# Selección de modelo — run `20261114-f0-gpu-9b`

## qwen3.5:9b (GPU)
- Ollama 0.40.12 · digest `56671c2ab938` · sampling {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'min_p': 0.0} · think=false · seeds [1, 2, 3, 4, 5]
- **Llamadas correctas: 100/100 = 100.0%** (IC95% Wilson 96.3–100.0%) → cumple el umbral del 85%
- Por categoría: multi_arg 20/20, no_call 15/15, single 50/50, two_step 15/15
- Throughput (mediana): generación 7.7 tok/s · prompt 627.8 tok/s · latencia 5.61 s
- Modelo cargado: 6102 MiB, en VRAM 3329 MiB (fracción GPU 0.5456) → descarga parcial a CPU
- VRAM usada (GPU completa): antes 866.0 · pico 5213.0 · después 860.0 MiB · RAM pico del contenedor 3651 MiB
- Contexto: uso máximo 11.1%, ejecuciones >90%: 0
- Egress bloqueado durante la ejecución: True
