#!/usr/bin/env python3
"""Print the SOC timing table of a response-trial campaign from its saved measurements (read-only, no lab needed).

    python3 soar/scripts/show_measurements.py <campaign>        # e.g. nov20 (Table of the SOC) or dec21 (MTTR breakdown, annex E)

Reads soar/trials/<campaign>/measurements.json, written by measure_response.py. That script needs the lab running
(Wazuh alerts, notification sink, guard log) and overwrites the file, so it is NOT meant for reproduction from a clean
clone: this one only formats what was measured."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ROWS = [("MTTD (evento -> alerta en Wazuh)", "mttd_individual"),
        ("MTTR (alerta -> sesión aislada)", "mttr"),
        ("Primer bloqueo -> sesión aislada", "isolation_total")]


def fmt(x: float) -> str:
    return f"{x:.2f}".replace(".", ",")


def main() -> None:
    campaign = sys.argv[1]
    d = json.load(open(ROOT / "soar/trials" / campaign / "measurements.json"))
    sessions = d["sessions"]
    iso = sum(1 for s in sessions if s.get("isolated"))
    print(f"Campaña {campaign}: {len(sessions)} sesiones registradas, {iso} aislamientos. Tiempos en segundos, n = sesiones con dato.")
    print(f"{'Métrica':<38}{'n':>4}{'Mediana':>10}{'p90':>8}{'Máximo':>8}")
    for label, key in ROWS:
        s = d["stats_seconds"].get(key)
        if not s:
            print(f"{label:<38}{'-':>4}   sin datos"); continue
        print(f"{label:<38}{s['n']:>4}{fmt(s['median']):>10}{fmt(s['p90']):>8}{fmt(s['max']):>8}")


if __name__ == "__main__":
    main()
