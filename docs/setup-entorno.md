# Preparación del host de desarrollo (borrador del Anexo A)

> El laboratorio en sí solo requiere Docker y Docker Compose (ver README). Esta guía documenta el host de referencia usado en el TFM.

Host de referencia: Windows 11 Home, Ryzen 5 2600 (Zen+), **32 GB RAM** (ampliada de 16 a 32 GB el 14/11/2026), RTX 2060 6 GB (driver NVIDIA de Windows con soporte WSL), SSD en C:, HDD en G:.

1. `%USERPROFILE%\.wslconfig`: `memory=24GB` (ADR-008; antes 10GB), `swap=8GB`, `swapFile=G:\\TFM\\wsl\\swap.vhdx`, `kernelCommandLine=sysctl.vm.max_map_count=262144`; `[experimental]` `autoMemoryReclaim=gradual`, `sparseVhd=true`.
2. WSL2 + Ubuntu 24.04: `wsl --update`, `wsl --install -d Ubuntu-24.04`.
3. Docker Engine + Compose plugin desde el repositorio oficial de Docker (no Docker Desktop); usuario en el grupo `docker`.
4. NVIDIA Container Toolkit (repositorio oficial de NVIDIA) + `nvidia-ctk runtime configure --runtime=docker`. Verificación: `docker run --rm --gpus all ubuntu nvidia-smi`.
5. Git + clave SSH ed25519 + repositorio privado en GitHub.
6. Claude Code: `curl -fsSL https://claude.ai/install.sh | bash`. Repositorio en `~/tfm/mcp-guard-tfm`.

## Versiones registradas en F0 (verificación del 2026-11-12)

| Componente | Versión / valor |
|---|---|
| Windows | 11 Home, build 10.0.26200.9711 |
| Driver NVIDIA (Windows) | 596.21 (CUDA 13.2; `nvidia-smi` en WSL 595.58.04) |
| WSL | 3.0.5.0 · WSLg 1.0.79 |
| Kernel WSL | 6.18.58.1-microsoft-standard-WSL2 |
| Distribución | Ubuntu 24.04.5 LTS |
| Docker Engine | 29.9.3 (build 5457199), cgroup v2, runtime por defecto `runc`, runtime `nvidia` registrado |
| Docker Compose (plugin) | v5.7.1 |
| NVIDIA Container Toolkit | 1.20.2 |
| Git | 2.43.0 |
| Claude Code | 2.1.322 |
| Imagen de Ollama | `ollama/ollama:0.40.12@sha256:20d1bbfb…12d0b` (publicada el 27/10/2026) |
| Imagen del runner | `python:3.11.17-slim-bookworm@sha256:f06d01d4…7cf6f7cf` |
| Modelo LLM | `qwen3.5:4b-q4_K_M` (`d8b0f5e9760c`), contraste `qwen3:8b` (`500a1f067a9f`) |

## Recursos observados en WSL

| Recurso | Valor | Requisito (CLAUDE.md §5.1) |
|---|---|---|
| RAM visible | 9,7 GiB (`memory=10GB`, medido el 12/11 con 16 GB físicos) | → **23 GiB** con `memory=24GB` (medido con `free -h` el 14/11/2026 tras `wsl --shutdown`) ✔ |
| Swap | 8 GiB (`G:\TFM\wsl\swap.vhdx`) | 8 GB en G: ✔ |
| CPU | Ryzen 5 2600, 6 núcleos / 12 hilos | ✔ |
| Espacio libre C: (host, aloja el VHDX) | 74 GB | ≥15 GB ✔ (`/` del VHDX muestra 953 GB virtuales; el límite real es C:) |
| `vm.max_map_count` | 1048576 | ≥262144 ✔ (ver nota) |
| GPU en contenedor | `docker run --rm --gpus all ubuntu nvidia-smi` → RTX 2060, 6144 MiB | ✔ |
| VRAM ocupada en reposo | 710–723 MiB, toda de procesos de **Windows** (dwm, explorer, Windows Terminal, app de Claude, WebView2; según `nvidia-smi.exe`). WSL no tiene procesos de cómputo en la GPU. El primer valor de 880 MiB incluía apps abiertas. → ~5,2 GB libres | — |

**Nota `vm.max_map_count`:** el `.wslconfig` pasa `262144` por la línea de comandos del kernel, pero Ubuntu 24.04 trae `/etc/sysctl.d/10-map-count.conf` con `1048576`, que se aplica después y prevalece. Es un valor mayor que el mínimo de Wazuh/OpenSearch, así que no se toca.


## Copias de seguridad
- `scripts/backup_raw.sh` empaqueta `experiments/results/raw/` en `/mnt/g/TFM/backups/raw_<AAAAMMDDTHHMMSSZ>.tar.gz` con su `.sha256` y un `.manifest` (commit, número de ficheros, bytes).
- Verifica la copia en el destino y nunca sobrescribe copias anteriores.
- Se usa un único `.tar.gz` porque escribir muchos ficheros pequeños en `/mnt/g` (DrvFs) es lento.
- Primera copia: `raw_20261114T082302Z.tar.gz`.
