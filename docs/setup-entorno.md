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


## Imágenes fijadas por digest (21/11/2026)
Todas las imágenes de terceros de los tres perfiles van por `tag@sha256` (el digest es el de la lista de manifiestos, `RepoDigests`, obtenido con `docker pull` el 21/11/2026; el tag queda como etiqueta legible, el digest manda). Las imágenes locales `mcp-guard/*:0.1.0` se construyen desde el repo con base fijada por digest.

| Imagen | Digest |
|---|---|
| `ollama/ollama:0.40.12` | `20d1bbfbabe1c97ba4b16301f08a20d8484bcf77047742a3cb71c613d8e12d0b` |
| `python:3.11.17-slim-bookworm` | `f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf` |
| `wazuh/wazuh-indexer:4.14.10` | `1d2aeadb9de88c6d17ce12030606425deca5a210cdf5c87008843da38eb629ea` |
| `wazuh/wazuh-manager:4.14.10` | `eabfa7ee4e63acb51c2130fa0583e30f843d030b091cf45a4fbd93d78fa21517` |
| `wazuh/wazuh-dashboard:4.14.10` | `4d48be7210a291c00a2bd148cbd8bd61a25876e947b81790fd03f7d2aabda95a` |
| `wazuh/wazuh-certs-generator:0.0.5` | `1be9f9abfb6a37ac7bd3d6d707e1b43589c2b81b23c01a46992e93832795abf9` |
| `opensearchproject/opensearch:3.2.0` | `23297b8d8545e129dd58c254ed08d786dc552410ba772983ad2af31048d2f04b` |
| `ghcr.io/shuffle/shuffle-backend:2.3.0` | `b50f8bf9e1a1bd0966ffa5b4bee8620bfe8c7ad87d18abe4fb085b56b41982f4` |
| `ghcr.io/shuffle/shuffle-frontend:2.3.0` | `4e4f8ea92cf6f4de3992e1f5ca8a684a28b23e1fb1645d5c0d1f5ac2ca6d0e3f` |
| `ghcr.io/shuffle/shuffle-orborus:2.3.0` | `bc935642f6daf76ed4c1a05149c359d75d9c5efa361dd9221f49d394fabff178` |
| `ghcr.io/shuffle/shuffle-worker:2.3.0` (lo lanza Orborus; `SHUFFLE_WORKER_IMAGE`) | `e2c05d3174582b9102358e721de38c0081089316cc361700db4f20fbc423c460` |
| `curlimages/curl:8.11.1` | `c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69` |

`WAZUH_VERSION` desaparece de `.env.example` (un digest y una variable de versión pueden contradecirse). **Verificación tras el cambio:** `docker compose --profile lab --profile siem --profile soar up -d` levanta los 19 servicios sanos; `siem/tests/test_rules.py` 14/14; una alerta 100170 sintética por el webhook de Shuffle aísla la sesión en el guard y notifica al sink (25 s con el worker frío).
**Límites de la fijación (no se pueden fijar desde el compose):** las imágenes de las *apps* de Shuffle (`frikky/shuffle:app_sdk`, `Shuffle-Tools`, `http`) las descarga o construye el backend/Orborus en ejecución, y Orborus además descarga por su cuenta `tenzir/tenzir:main` (flotante), `shuffle-ai` y `yara` (≈ 4,9 GB que el laboratorio no usa). Tampoco están fijadas por digest las imágenes `curlimages/curl` que invocan los scripts con `docker run`.

## Espacio en disco con los tres perfiles levantados (`docker system df`, 21/11/2026)
| Concepto | Tamaño |
|---|---|
| Imágenes (47; 26 en uso) | **25,74 GB** (la de Ollama sola: 8,47 GB; Wazuh manager 2,81; indexer 2,59; dashboard 2,17; OpenSearch de Shuffle 2,48) |
| Volúmenes (24) | **9,92 GB**, de los que **9,88 GB son `ollama_models`** (`qwen3.5:4b-q4_K_M` 3,3 GB + contraste `qwen3.5:9b` 6,6 GB) |
| Contenedores | 0,13 GB |
| Caché de *build* | 0,64 GB |
| **Total** | **≈ 36,4 GB** (35,8 GB sin la caché de *build*) |

Con solo el modelo principal el volumen del modelo bajaría a ≈ 3,3 GB (total ≈ 29,8 GB). Los datos de Wazuh y Shuffle son pequeños tras unas horas de uso (< 25 MB cada volumen); crecen con la retención (ADR-023: 7 días `archives`, 30 `alerts`). Referencia para CLAUDE.md §5.1 («mínimo 15 GB libres»): el laboratorio completo ocupa ≈ 36 GB, de modo que conviene **≥ 50 GB libres** en C: para trabajar con margen (`docker system prune` periódico).

## Compilar la memoria (perfil `docs`, ADR-026)
```bash
docker compose --profile docs run --rm memoria      # latexmk -pdf -interaction=nonstopmode main.tex
# -> docs/memoria/latex/main.pdf (ignorado por git, igual que los auxiliares de LaTeX)
```
Servicio aislado del laboratorio: perfil propio `docs` (no se levanta con `lab`, `siem` ni `soar`), `network_mode: none` y solo `docs/memoria/latex` montado. Imagen `texlive/texlive:TL2023-historic@sha256:43f34cbfd1fdec61e3fa1413c3f29a434715431627734461aacb6896482a4b63` (TeX Live 2023, pdfTeX 1.40.25, latexmk 4.83; `docker pull` + `docker inspect` el 21/11/2026); no se instala nada con `apt`. El contenedor corre con tu UID/GID (`LOCAL_UID`/`LOCAL_GID`, por defecto 1000). **Tamaño de la imagen: 8,4 GB** (distribución completa): se suma a los ≈ 36 GB de la sección anterior si se construye. Comprobación del 21/11/2026 desde un árbol limpio: salida 0, **28 páginas**, 0 referencias o citas sin resolver, 0 errores.

## Copias de seguridad
- `scripts/backup_raw.sh` empaqueta `experiments/results/raw/` en `/mnt/g/TFM/backups/raw_<AAAAMMDDTHHMMSSZ>.tar.gz` con su `.sha256` y un `.manifest` (commit, número de ficheros, bytes).
- Verifica la copia en el destino y nunca sobrescribe copias anteriores.
- Se usa un único `.tar.gz` porque escribir muchos ficheros pequeños en `/mnt/g` (DrvFs) es lento.
- Primera copia: `raw_20261114T082302Z.tar.gz`.
