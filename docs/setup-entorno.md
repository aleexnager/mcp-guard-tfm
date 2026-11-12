# Preparación del host de desarrollo (borrador del Anexo A)

> El laboratorio en sí solo requiere Docker y Docker Compose (ver README). Esta guía documenta el host de referencia usado en el TFM.

Host de referencia: Windows 11 Home, Ryzen Zen+, 16 GB RAM, RTX 2060 6 GB (driver NVIDIA de Windows con soporte WSL), SSD en C:, HDD en G:.

1. `%USERPROFILE%\.wslconfig`: `memory=10GB`, `swap=8GB`, `swapFile=G:\\TFM\\wsl\\swap.vhdx`, `kernelCommandLine=sysctl.vm.max_map_count=262144`; `[experimental]` `autoMemoryReclaim=gradual`, `sparseVhd=true`.
2. WSL2 + Ubuntu 24.04: `wsl --update`, `wsl --install -d Ubuntu-24.04`.
3. Docker Engine + Compose plugin desde el repositorio oficial de Docker (no Docker Desktop); usuario en el grupo `docker`.
4. NVIDIA Container Toolkit (repositorio oficial de NVIDIA) + `nvidia-ctk runtime configure --runtime=docker`. Verificación: `docker run --rm --gpus all ubuntu nvidia-smi`.
5. Git + clave SSH ed25519 + repositorio privado en GitHub.
6. Claude Code: `curl -fsSL https://claude.ai/install.sh | bash`. Repositorio en `~/tfm/mcp-guard-tfm`.

Versiones registradas en F0: (pendiente: Windows, driver NVIDIA, WSL, kernel, Ubuntu, Docker, Compose, NVIDIA Container Toolkit, imagen de Ollama, modelo, Claude Code).
