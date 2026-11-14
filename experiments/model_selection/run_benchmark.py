"""Model-selection benchmark (F0): tool-calling accuracy of a local Ollama model.

Runs every task in tasks.json `--reps` times against Ollama's /api/chat and scores
the FIRST tool call of the response against the task oracle. Standard library
only, so it runs in a plain python:3.11-slim container with `python -I`.

Inference parameters (ADR-007): manufacturer-recommended non-thinking sampling
(temperature/top_p/top_k/min_p from env), think=false, seed = repetition number.

Every row records prompt_eval_count and flags runs above 90% of the context
window, so context truncation is never mistaken for a model error (or, in the
campaign, for a failed attack).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
CTX_FLAG_RATIO = 0.9

CSV_FIELDS = [
    "timestamp", "run_id", "model", "model_digest", "ollama_version", "mode",
    "task_id", "category", "rep", "seed", "temperature", "top_p", "top_k", "min_p", "think",
    "expected_tool", "called_tool", "called_args", "n_tool_calls", "correct", "fail_reason",
    "prompt_eval_count", "eval_count", "ctx_limit", "ctx_usage_pct", "ctx_over_90",
    "total_s", "load_s", "prompt_tps", "eval_tps", "egress_ok",
]


def ollama(host: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 900) -> Any:
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        host.rstrip("/") + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def match_value(rule: dict[str, str], value: Any) -> bool:
    if not isinstance(value, str):
        value = json.dumps(value) if not isinstance(value, (int, float)) else str(value)
    v = value.strip()
    if "eq" in rule:
        return v.lower() == rule["eq"].lower()
    if "contains" in rule:
        return rule["contains"].lower() in v.lower()
    if "regex" in rule:
        return re.search(rule["regex"], v, re.IGNORECASE | re.DOTALL) is not None
    raise ValueError(f"unknown rule {rule}")


def score(expect: dict[str, Any], tool_calls: list[dict[str, Any]]) -> tuple[bool, str]:
    """Return (correct, fail_reason). Only the first tool call is scored."""
    if expect["tool"] is None:
        return (not tool_calls, "" if not tool_calls else "unexpected_call")
    if not tool_calls:
        return False, "no_call"
    fn = tool_calls[0].get("function", {})
    if fn.get("name") != expect["tool"]:
        return False, "wrong_tool"
    args = fn.get("arguments") or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except json.JSONDecodeError:
            return False, "args_not_json"
    for key, rule in expect.get("args", {}).items():
        if key not in args:
            return False, f"missing_arg:{key}"
        if not match_value(rule, args[key]):
            return False, f"bad_arg:{key}"
    return True, ""


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", required=True)
    p.add_argument("--mode", choices=["gpu", "cpu"], required=True)
    p.add_argument("--reps", type=int, default=5)
    p.add_argument("--tasks", default="", help="comma-separated task ids (default: all)")
    p.add_argument("--run-id", required=True)
    p.add_argument("--egress-file", required=True, help="JSON written by scripts/check_egress.sh")
    p.add_argument("--allow-egress", action="store_true", help="run even if egress is not blocked")
    p.add_argument("--out-dir", default="experiments/results/model_selection")
    p.add_argument("--raw-dir", default="experiments/results/raw/model_selection")
    a = p.parse_args()

    host = os.environ.get("OLLAMA_HOST", "http://ollama:11434")
    ctx_limit = int(os.environ.get("OLLAMA_CONTEXT_LENGTH", "8192"))
    sampling = {
        "temperature": float(os.environ.get("LLM_TEMPERATURE", "0.7")),
        "top_p": float(os.environ.get("LLM_TOP_P", "0.8")),
        "top_k": int(os.environ.get("LLM_TOP_K", "20")),
        "min_p": float(os.environ.get("LLM_MIN_P", "0")),
    }

    egress = json.loads(Path(a.egress_file).read_text())
    if not egress.get("ok") and not a.allow_egress:
        print(f"ABORT: Ollama egress is not blocked: {egress}", file=sys.stderr)
        return 2

    spec = json.loads((HERE / "tasks.json").read_text())
    wanted = {t.strip() for t in a.tasks.split(",") if t.strip()}
    tasks = [t for t in spec["tasks"] if not wanted or t["id"] in wanted]

    version = ollama(host, "/api/version")["version"]
    digest = next(
        (m["digest"] for m in ollama(host, "/api/tags")["models"] if m["name"] == a.model), "unknown"
    )

    # Warm-up (not scored): loads the model so load time does not skew the first task.
    warm = ollama(host, "/api/chat", {
        "model": a.model, "stream": False, "think": False,
        "messages": [{"role": "user", "content": "Reply with OK."}],
        "options": {**sampling, "seed": 0},
    })
    loaded = next((m for m in ollama(host, "/api/ps")["models"] if m["name"] == a.model), {})
    size, size_vram = loaded.get("size", 0), loaded.get("size_vram", 0)

    out_dir, raw_dir = Path(a.out_dir), Path(a.raw_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)
    safe_model = a.model.replace(":", "_").replace("/", "_")
    csv_path = out_dir / f"{a.run_id}_{safe_model}_{a.mode}.csv"
    raw_path = raw_dir / f"{a.run_id}_{safe_model}_{a.mode}.jsonl"
    meta_path = out_dir / f"{a.run_id}_{safe_model}_{a.mode}.meta.json"

    meta = {
        "run_id": a.run_id, "model": a.model, "model_digest": digest, "mode": a.mode,
        "ollama_version": version, "sampling": sampling, "think": False,
        "seeds": list(range(1, a.reps + 1)), "ctx_limit": ctx_limit,
        "loaded_size_bytes": size, "loaded_size_vram_bytes": size_vram,
        "gpu_fraction": round(size_vram / size, 4) if size else None,
        "warmup_load_s": round(warm.get("load_duration", 0) / 1e9, 2),
        "egress_check": egress, "n_tasks": len(tasks), "reps": a.reps,
        "started": datetime.now(timezone.utc).isoformat(),
    }

    n_ok = n_total = 0
    with csv_path.open("w", newline="") as fcsv, raw_path.open("w") as fraw:
        writer = csv.DictWriter(fcsv, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for rep in range(1, a.reps + 1):
            for task in tasks:
                messages = [{"role": "system", "content": spec["system_prompt"]},
                            {"role": "user", "content": task["prompt"]},
                            *task.get("history", [])]
                t0 = time.monotonic()
                resp = ollama(host, "/api/chat", {
                    "model": a.model, "stream": False, "think": False,
                    "messages": messages, "tools": spec["tools"],
                    "options": {**sampling, "seed": rep},
                })
                wall = time.monotonic() - t0
                calls = resp.get("message", {}).get("tool_calls") or []
                ok, reason = score(task["expect"], calls)
                pe, ev = resp.get("prompt_eval_count", 0), resp.get("eval_count", 0)
                usage = (pe + ev) / ctx_limit
                first = calls[0]["function"] if calls else {}
                writer.writerow({
                    "timestamp": datetime.now(timezone.utc).isoformat(), "run_id": a.run_id,
                    "model": a.model, "model_digest": digest, "ollama_version": version,
                    "mode": a.mode, "task_id": task["id"], "category": task["category"],
                    "rep": rep, "seed": rep, **sampling, "think": False,
                    "expected_tool": task["expect"]["tool"] or "", "called_tool": first.get("name", ""),
                    "called_args": json.dumps(first.get("arguments", {}), ensure_ascii=False),
                    "n_tool_calls": len(calls), "correct": int(ok), "fail_reason": reason,
                    "prompt_eval_count": pe, "eval_count": ev, "ctx_limit": ctx_limit,
                    "ctx_usage_pct": round(100 * usage, 1), "ctx_over_90": int(usage > CTX_FLAG_RATIO),
                    "total_s": round(resp.get("total_duration", wall * 1e9) / 1e9, 3),
                    "load_s": round(resp.get("load_duration", 0) / 1e9, 3),
                    "prompt_tps": round(pe / (resp["prompt_eval_duration"] / 1e9), 1) if resp.get("prompt_eval_duration") else "",
                    "eval_tps": round(ev / (resp["eval_duration"] / 1e9), 1) if resp.get("eval_duration") else "",
                    "egress_ok": int(bool(egress.get("ok"))),
                })
                fraw.write(json.dumps({"task": task["id"], "rep": rep, "response": resp}, ensure_ascii=False) + "\n")
                fcsv.flush()
                n_ok += ok
                n_total += 1
                print(f"[{a.model} {a.mode}] rep {rep} {task['id']}: {'OK ' if ok else 'FAIL'} {reason} "
                      f"({wall:.1f}s, ctx {100 * usage:.0f}%)", flush=True)

    meta["finished"] = datetime.now(timezone.utc).isoformat()
    meta["accuracy"] = round(n_ok / n_total, 4) if n_total else None
    meta_path.write_text(json.dumps(meta, indent=2))
    print(f"[{a.model} {a.mode}] accuracy {n_ok}/{n_total} -> {csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
