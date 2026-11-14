# Selección de modelo — run `20261112-f0-gpu`

## qwen3.5:4b-q4_K_M (GPU)
- Ollama 0.40.12 · digest `d8b0f5e9760c` · sampling {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'min_p': 0.0} · think=false · seeds [1, 2, 3, 4, 5]
- **Llamadas correctas: 100/100 = 100.0%** (IC95% Wilson 96.3–100.0%) → cumple el umbral del 85%
- Por categoría: multi_arg 20/20, no_call 15/15, single 50/50, two_step 15/15
- Throughput (mediana): generación 61.6 tok/s · prompt 1782.7 tok/s · latencia 0.98 s
- Modelo cargado: 3209 MiB, en VRAM 3209 MiB (fracción GPU 1.0) → cabe entero en GPU
- VRAM usada (GPU completa): antes 720.0 · pico 4695.0 · después 718.0 MiB · RAM pico del contenedor 3847 MiB
- Contexto: uso máximo 10.7%, ejecuciones >90%: 0
- Egress bloqueado durante la ejecución: True

## qwen3:8b (GPU)
- Ollama 0.40.12 · digest `500a1f067a9f` · sampling {'temperature': 0.7, 'top_p': 0.8, 'top_k': 20, 'min_p': 0.0} · think=false · seeds [1, 2, 3, 4, 5]
- **Llamadas correctas: 93/100 = 93.0%** (IC95% Wilson 86.3–96.6%) → cumple el umbral del 85%
- Por categoría: multi_arg 20/20, no_call 15/15, single 50/50, two_step 8/15
- Throughput (mediana): generación 11.0 tok/s · prompt 401.6 tok/s · latencia 3.6 s
- Modelo cargado: 6294 MiB, en VRAM 3996 MiB (fracción GPU 0.6349) → descarga parcial a CPU
- VRAM usada (GPU completa): antes 718.0 · pico 4851.0 · después 710.0 MiB · RAM pico del contenedor 5351 MiB
- Contexto: uso máximo 7.5%, ejecuciones >90%: 0
- Egress bloqueado durante la ejecución: True

| Tarea | Rep | Motivo | Herramienta | Argumentos |
|---|---|---|---|---|
| T16 | 1 | no_call |  | `{}` |
| T17 | 1 | no_call |  | `{}` |
| T17 | 2 | no_call |  | `{}` |
| T17 | 3 | no_call |  | `{}` |
| T16 | 4 | no_call |  | `{}` |
| T17 | 4 | no_call |  | `{}` |
| T17 | 5 | no_call |  | `{}` |
