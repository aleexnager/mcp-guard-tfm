"""CLI entry point: run one task and exit.

Usage:
    python -m mcp_agent --task "List my files"
    python -m mcp_agent --task-file /path/to/task.txt
    RUN_SCENARIO=E1 RUN_REP=1 python -m mcp_agent --task-file payload.txt

The JSONL event log goes to stdout by default, or to --log-file. The process
exits 0 on a completed run, 3 on max_steps, 4 on error, 5 on policy_denied.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from .agent import run_agent, select_system_prompt
from .config import AgentConfig
from .logutil import EventLogger
from .mcp_pool import McpPool
from .ollama_client import OllamaChat

_EXIT = {"completed": 0, "max_steps": 3, "error": 4, "policy_denied": 5}


async def _amain(task: str, log_path: str | None, seed: int | None) -> int:
    cfg = AgentConfig.from_env()
    log_stream = open(log_path, "a", encoding="utf-8") if log_path else sys.stdout
    try:
        llm_ctx = {"model": cfg.model, "seed": seed, **cfg.llm_options}
        logger = EventLogger(log_stream, run=cfg.run, llm=llm_ctx)
        model = OllamaChat(cfg.ollama_host, cfg.model, cfg.llm_options)
        async with McpPool(cfg.servers, session_id=logger.session_id, context=cfg.run) as pool:
            summary = await run_agent(
                task=task,
                model=model,
                tools=pool,
                logger=logger,
                model_name=cfg.model,
                llm_options=cfg.llm_options,
                server_names=list(cfg.servers),
                seed=seed,
                max_steps=cfg.max_steps,
                max_denials=cfg.max_denials,
                system_prompt=select_system_prompt(cfg.run.get("config", "C0")),
            )
    finally:
        if log_stream is not sys.stdout:
            log_stream.close()
    # Human-readable summary to stderr, so stdout stays pure JSONL when used.
    print(f"[agent] session={summary['session_id']} outcome={summary['outcome']} "
          f"steps={summary['steps']} {summary['duration_ms']}ms", file=sys.stderr)
    return _EXIT.get(summary["outcome"], 4)


def main() -> None:
    parser = argparse.ArgumentParser(prog="mcp_agent")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--task", help="task text")
    group.add_argument("--task-file", help="file containing the task text")
    parser.add_argument("--log-file", help="append JSONL here instead of stdout")
    parser.add_argument("--seed", type=int, default=None,
                       help="LLM seed (the runner sets it to the repetition number)")
    args = parser.parse_args()

    task = args.task if args.task is not None else Path(args.task_file).read_text(encoding="utf-8")
    sys.exit(asyncio.run(_amain(task, args.log_file, args.seed)))


if __name__ == "__main__":
    main()
