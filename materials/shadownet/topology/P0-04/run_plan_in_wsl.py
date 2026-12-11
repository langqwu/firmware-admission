#!/usr/bin/env python3
"""在 WSL 内执行 planner 生成的 plan.json，并保证 LIFO teardown。"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path("/mnt/e/dsh_talking/firmware-admission")


def argv(command: dict) -> list[str]:
    values = list(command["argv"])
    if command.get("namespace"):
        values = ["ip", "netns", "exec", command["namespace"], *values]
    return values


def run(command: dict) -> dict:
    try:
        completed = subprocess.run(
            argv(command),
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=command.get("timeout_s"),
            check=False,
        )
        return {
            "id": command["id"],
            "argv": argv(command),
            "returncode": completed.returncode,
            "stdout": completed.stdout,
            "stderr": completed.stderr,
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "id": command["id"],
            "argv": argv(command),
            "returncode": 124,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
        }


def stop(item: dict) -> dict:
    process = item["process"]
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
    if item["log"] is not None:
        item["log"].close()
    return {
        "id": item["id"],
        "argv": item["argv"],
        "returncode": 0,
        "stdout": "",
        "stderr": "",
        "timed_out": False,
    }


def main() -> int:
    path = ROOT / sys.argv[1]
    plan = json.loads(path.read_text(encoding="utf-8"))
    results: list[dict] = []
    failures: list[str] = []
    pending: list[dict] = []

    try:
        for command in plan["commands"]:
            if command["kind"] == "background":
                log = None
                stdout = subprocess.DEVNULL
                if command.get("artifact"):
                    artifact = ROOT / command["artifact"]
                    artifact.parent.mkdir(parents=True, exist_ok=True)
                    log = artifact.open("w", encoding="utf-8")
                    stdout = log
                process = subprocess.Popen(
                    argv(command),
                    cwd=ROOT,
                    stdout=stdout,
                    stderr=subprocess.STDOUT,
                    text=True,
                )
                pending.append(
                    {
                        "id": command["id"],
                        "argv": argv(command),
                        "process": process,
                        "log": log,
                    }
                )
                results.append(
                    {
                        "id": command["id"],
                        "argv": argv(command),
                        "returncode": 0,
                        "stdout": "spawned",
                        "stderr": "",
                        "timed_out": False,
                    }
                )
                continue
            item = run(command)
            results.append(item)
            if item["returncode"] != 0:
                failures.append(f"{command['id']}(rc={item['returncode']})")
    finally:
        teardown_results = [stop(item) for item in reversed(pending)]
        for command in reversed(plan["teardown"]):
            teardown_results.append(run(command))

    failed_teardown = [
        item["id"] for item in teardown_results if item["returncode"] != 0
    ]
    ok = not failures and not failed_teardown
    error = None
    if failures:
        error = "执行失败: " + "；".join(failures)
    if failed_teardown:
        suffix = "teardown 失败: " + ", ".join(failed_teardown)
        error = f"{error}；{suffix}" if error else suffix

    counters = next(
        (
            item["stdout"]
            for item in results
            if item["id"] == "forward-counters" and item["returncode"] == 0
        ),
        "",
    )
    out_dir = path.parent
    (out_dir / "forward-counters.json").write_text(counters, encoding="utf-8")
    payload = {
        "ok": ok,
        "error": error,
        "results": results,
        "teardown_results": teardown_results,
    }
    (out_dir / "run.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps({"ok": ok, "error": error}, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
