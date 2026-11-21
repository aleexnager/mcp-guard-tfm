# Memoria build environment (ADR-026): TeX Live 2023, the release the memoria was written and checked against.
# Pinned by digest (checked with `docker pull` + `docker inspect`, 21/11/2026). No packages are installed:
# the "texlive/texlive" image is the full TeX Live distribution, so the build needs no network at all.
FROM texlive/texlive:TL2023-historic@sha256:43f34cbfd1fdec61e3fa1413c3f29a434715431627734461aacb6896482a4b63
WORKDIR /w
CMD ["latexmk", "-pdf", "-interaction=nonstopmode", "main.tex"]
