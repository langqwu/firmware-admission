"""命令执行器、后台进程句柄与 LIFO teardown（SN-2）。"""

from __future__ import annotations

import os
import shlex
import signal
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, TextIO

from src.shadownet.model import (
    CommandPlan,
    CommandResult,
    ExecutionResult,
    PlannedCommand,
)

__all__ = [
    "DryRunRunner",
    "ProcessHandle",
    "Runner",
    "SubprocessRunner",
    "TeardownStack",
    "execute_plan",
]


class Runner(Protocol):
    def run(self, command: PlannedCommand) -> CommandResult: ...

    def spawn(self, command: PlannedCommand) -> "ProcessHandle": ...


@dataclass
class ProcessHandle:
    id: str
    argv: tuple[str, ...]
    process: subprocess.Popen | None = None
    dry_run: bool = False
    log_handle: TextIO | None = None

    def alive(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def stop(self, grace_s: float = 3.0) -> CommandResult:
        """主动停止后台进程。

        区分两种情况：我们自己把它停掉（不管它退 0 还是 5，都是成功收工），
        和它在我们动手前就已经死了（那才是异常，保留退出码供排查）。
        """
        process = self.process
        returncode = 0
        was_running = process is not None and process.poll() is None
        try:
            if process is not None:
                if was_running:
                    try:
                        if os.name == "posix":
                            process.send_signal(signal.SIGINT)
                        else:
                            process.terminate()
                        process.wait(timeout=grace_s)
                    except Exception:
                        try:
                            process.kill()
                            process.wait(timeout=grace_s)
                        except Exception:
                            pass
                if was_running:
                    returncode = 0
                else:
                    code = process.returncode if process.returncode is not None else 0
                    returncode = code if code >= 0 else 0
        finally:
            if self.log_handle is not None:
                self.log_handle.close()
                self.log_handle = None
        return CommandResult(
            id=self.id,
            argv=self.argv,
            returncode=returncode,
            dry_run=self.dry_run,
        )


def _argv(command: PlannedCommand) -> list[str]:
    argv = list(command.argv)
    if command.namespace:
        argv = ["ip", "netns", "exec", command.namespace, *argv]
    return argv


def _env(command: PlannedCommand) -> dict[str, str] | None:
    if not command.env:
        return None
    env = dict(os.environ)
    env.update(command.env)
    return env


def _text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


class SubprocessRunner:
    """真实执行器；只在 Linux/WSL 的 netns 场景下使用。"""

    def run(self, command: PlannedCommand) -> CommandResult:
        argv = _argv(command)
        try:
            completed = subprocess.run(
                argv,
                cwd=command.cwd,
                env=_env(command),
                capture_output=True,
                text=True,
                timeout=command.timeout_s,
                check=False,
            )
            return CommandResult(
                id=command.id,
                argv=tuple(argv),
                returncode=completed.returncode,
                stdout=completed.stdout or "",
                stderr=completed.stderr or "",
            )
        except subprocess.TimeoutExpired as exc:
            return CommandResult(
                id=command.id,
                argv=tuple(argv),
                returncode=124,
                stdout=_text(exc.stdout),
                stderr=_text(exc.stderr),
                timed_out=True,
            )
        except FileNotFoundError as exc:
            return CommandResult(
                id=command.id, argv=tuple(argv), returncode=127, stderr=str(exc)
            )
        except OSError as exc:
            return CommandResult(
                id=command.id, argv=tuple(argv), returncode=126, stderr=str(exc)
            )

    def spawn(self, command: PlannedCommand) -> ProcessHandle:
        argv = _argv(command)
        log_handle: TextIO | None = None
        stdout: int | TextIO = subprocess.DEVNULL
        if command.artifact:
            artifact = Path(command.artifact)
            artifact.parent.mkdir(parents=True, exist_ok=True)
            log_handle = artifact.open("w", encoding="utf-8")
            stdout = log_handle
        try:
            process = subprocess.Popen(
                argv,
                cwd=command.cwd,
                env=_env(command),
                stdout=stdout,
                stderr=subprocess.STDOUT,
                text=True,
            )
        except Exception:
            if log_handle is not None:
                log_handle.close()
            raise
        return ProcessHandle(
            id=command.id,
            argv=tuple(argv),
            process=process,
            log_handle=log_handle,
        )


class DryRunRunner:
    """只记录命令，不执行；用于 Windows 单测与 dry-run 后端。"""

    def __init__(self) -> None:
        self.calls: list[PlannedCommand] = []
        self.handles: list[ProcessHandle] = []

    def run(self, command: PlannedCommand) -> CommandResult:
        self.calls.append(command)
        return CommandResult(
            id=command.id,
            argv=command.argv,
            returncode=0,
            stdout=f"DRY_RUN {shlex.join(command.argv)}",
            dry_run=True,
        )

    def spawn(self, command: PlannedCommand) -> ProcessHandle:
        self.calls.append(command)
        handle = ProcessHandle(
            id=command.id,
            argv=command.argv,
            process=None,
            dry_run=True,
        )
        self.handles.append(handle)
        return handle


class TeardownStack:
    """LIFO 清理栈；无论是命令还是后台句柄，失败都继续执行后续清理。"""

    def __init__(self, commands: tuple[PlannedCommand, ...] | list[PlannedCommand] = ()) -> None:
        self._items: list[PlannedCommand | ProcessHandle] = list(commands)

    def register(self, command: PlannedCommand) -> None:
        self._items.append(command)

    def register_handle(self, handle: ProcessHandle) -> None:
        self._items.append(handle)

    def run_all(self, runner: Runner) -> list[CommandResult]:
        results: list[CommandResult] = []
        for item in reversed(self._items):
            if hasattr(item, "stop"):
                try:
                    results.append(item.stop())
                except Exception as exc:
                    results.append(
                        CommandResult(
                            id=item.id,
                            argv=getattr(item, "argv", ()),
                            returncode=1,
                            stderr=str(exc),
                        )
                    )
            else:
                try:
                    results.append(runner.run(item))
                except Exception as exc:
                    results.append(
                        CommandResult(
                            id=item.id,
                            argv=item.argv,
                            returncode=1,
                            stderr=str(exc),
                        )
                    )
        return results


def execute_plan(plan: CommandPlan, runner: Runner) -> ExecutionResult:
    """按顺序执行 plan.commands；任何失败都保证执行 plan.teardown。"""
    stack = TeardownStack(plan.teardown)
    results: list[CommandResult] = []
    ok = True
    error: str | None = None
    for command in plan.commands:
        try:
            if command.kind == "background":
                handle = runner.spawn(command)
                stack.register_handle(handle)
                results.append(
                    CommandResult(
                        id=command.id,
                        argv=command.argv,
                        returncode=0,
                        stdout="spawned",
                        dry_run=getattr(handle, "dry_run", False),
                    )
                )
            else:
                result = runner.run(command)
                results.append(result)
                if result.returncode != 0:
                    ok = False
                    error = f"{command.id} 失败，returncode={result.returncode}"
                    break
        except Exception as exc:
            ok = False
            error = f"{command.id} 异常: {exc}"
            break
    teardown_results = stack.run_all(runner)
    failed = [result for result in teardown_results if result.returncode != 0]
    if failed:
        ok = False
        suffix = "；".join(f"{result.id}={result.returncode}" for result in failed)
        error = f"{error}；teardown 失败: {suffix}" if error else f"teardown 失败: {suffix}"
    return ExecutionResult(
        run_id=plan.run_id,
        ok=ok,
        results=tuple(results),
        teardown_results=tuple(teardown_results),
        error=error,
    )
