"""Run the check_input micro-benchmarks and write JSON + Markdown reports.

Usage: ``uv run python -m bench.micro.run [--min-rounds N]``
Outputs: ``bench/results/micro_check_input.json`` and ``.md``. Every number in the Markdown
is read from the JSON that pytest-benchmark just produced on this machine.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
RESULTS = ROOT / "bench" / "results"
JSON_PATH = RESULTS / "micro_check_input.json"
MD_PATH = RESULTS / "micro_check_input.md"


def _us(seconds: float) -> str:
    return f"{seconds * 1e6:,.1f}"


def render_markdown(data: dict[str, Any]) -> str:
    machine = data.get("machine_info", {})
    cpu = machine.get("cpu", {})
    commit = data.get("commit_info", {})
    lines = [
        "# Micro-benchmark: `FirewallEngine.check_input`",
        "",
        f"- Generated: {data.get('datetime', 'unknown')}",
        f"- Python: {machine.get('python_implementation', '')} {machine.get('python_version', '')}",
        f"- Platform: {machine.get('system', '')} {machine.get('release', '')}",
        f"- CPU: {cpu.get('brand_raw', 'unknown')} ({cpu.get('count', '?')} logical cores)",
        f"- Commit: {commit.get('id', 'n/a')}{' (dirty)' if commit.get('dirty') else ''}",
        "- Scope: Tier-1 pattern detectors only, single thread, includes event-loop dispatch.",
        "",
        "| Size | Scenario | Decision | Findings | Short-circuit | Mean (us) | Median (us) "
        "| IQR (us) | Min (us) | Max (us) | Rounds |",
        "|---|---|---|---:|---|---:|---:|---:|---:|---:|---:|",
    ]
    benchmarks = sorted(
        data["benchmarks"],
        key=lambda b: (b["extra_info"]["size_bytes"], b["extra_info"]["scenario"]),
    )
    for bench in benchmarks:
        info, stats = bench["extra_info"], bench["stats"]
        lines.append(
            f"| {info['size_bytes']} B | {info['scenario']} | {info.get('action', '?')} "
            f"| {info.get('findings', '?')} | {info.get('short_circuited_by') or '-'} "
            f"| {_us(stats['mean'])} | {_us(stats['median'])} | {_us(stats['iqr'])} "
            f"| {_us(stats['min'])} | {_us(stats['max'])} | {stats['rounds']} |"
        )
    lines += [
        "",
        "Scenarios: `clean` = no sensitive data (but UUIDs, SHAs, paths as bait); `pii` = PII "
        "redacted; `secret` = API key blocks and short-circuits; `mixed` = secrets + PII under "
        "a redact-everything policy so every detector runs.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--min-rounds", type=int, default=200)
    args = parser.parse_args()

    os.chdir(ROOT)
    RESULTS.mkdir(parents=True, exist_ok=True)
    exit_code = pytest.main(
        [
            "bench/micro",
            "-q",
            "-p",
            "no:cacheprovider",
            "--benchmark-only",
            f"--benchmark-min-rounds={args.min_rounds}",
            "--benchmark-warmup=on",
            f"--benchmark-json={JSON_PATH}",
        ]
    )
    if exit_code != 0:
        return int(exit_code)
    data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    MD_PATH.write_text(render_markdown(data), encoding="utf-8")
    print(f"wrote {JSON_PATH.relative_to(ROOT)} and {MD_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
