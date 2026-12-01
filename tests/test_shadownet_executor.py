from __future__ import annotations

import sys

import pytest

from src.shadownet.executor import (
    DryRunRunner,
    SubprocessRunner,
    TeardownStack,
    execute_plan,
)
from src.shadownet.model import CommandPlan, CommandResult, PlannedCommand


def _cmd(cid, *argv, kind="foreground", **kwargs):
    return PlannedCommand(id=cid, argv=tuple(argv), kind=kind, **kwargs)


class FakeHandle:
    def __init__(self, cid):
        self.id = cid
        self.argv = ()
        self.stopped = False

    def stop(self, grace_s=3.0):
        self.stopped = True
        return CommandResult(id=self.id, argv=self.argv, returncode=0)


class BadHandle:
    id = "bad-handle"
    argv = ()

    def stop(self, grace_s=3.0):
        raise RuntimeError("stop failed")


class FakeRunner:
    def __init__(self, fail_ids=(), spawn_fail=()):
        self.calls = []
        self.handles = []
        self.fail_ids = set(fail_ids)
        self.spawn_fail = set(spawn_fail)

    def run(self, command):
        self.calls.append(command.id)
        return CommandResult(
            id=command.id,
            argv=command.argv,
            returncode=1 if command.id in self.fail_ids else 0,
        )

    def spawn(self, command):
        self.calls.append(command.id)
        if command.id in self.spawn_fail:
            raise RuntimeError(f"spawn {command.id} failed")
        handle = FakeHandle(command.id)
        self.handles.append(handle)
        return handle


def _plan():
    return CommandPlan(
        run_id="run-1",
        commands=(
            _cmd("setup", "ip", "netns", "add", "admission"),
            _cmd(
                "capture",
                "tcpdump",
                "-i",
                "tap0",
                kind="background",
                namespace="admission",
                artifact="/tmp/cap.pcap",
            ),
            _cmd("apply", "nft", "add", "table", "inet", "spike", namespace="admission"),
        ),
        teardown=(
            _cmd("del-table", "nft", "delete", "table", "inet", "spike", namespace="admission"),
            _cmd("del-ns", "ip", "netns", "del", "admission"),
        ),
    )


def test_plan_render_contains_namespace_background_and_teardown():
    text = _plan().render()
    assert "# run_id=run-1" in text
    assert "ip netns exec admission tcpdump" in text
    assert " &" in text
    assert "# teardown" in text
    assert "ip netns exec admission nft delete table inet spike" in text


def test_execute_plan_runs_in_order_and_stops_background():
    runner = FakeRunner()
    result = execute_plan(_plan(), runner)
    assert result.ok is True
    assert runner.calls == ["setup", "capture", "apply", "del-ns", "del-table"]
    assert runner.handles[0].stopped is True
    assert [item.id for item in result.teardown_results] == [
        "capture",
        "del-ns",
        "del-table",
    ]


def test_failure_stops_later_commands_and_runs_teardown():
    runner = FakeRunner(fail_ids={"setup"})
    result = execute_plan(_plan(), runner)
    assert result.ok is False
    assert "setup" in (result.error or "")
    assert runner.calls == ["setup", "del-ns", "del-table"]


def test_teardown_is_lifo():
    runner = FakeRunner()
    plan = CommandPlan(
        run_id="run-lifo",
        commands=(_cmd("setup", "true"),),
        teardown=(_cmd("t1", "true"), _cmd("t2", "true")),
    )
    result = execute_plan(plan, runner)
    assert result.ok is True
    assert runner.calls == ["setup", "t2", "t1"]


def test_teardown_continues_after_failure():
    runner = FakeRunner(fail_ids={"t2"})
    plan = CommandPlan(
        run_id="run-teardown-fail",
        commands=(_cmd("setup", "true"),),
        teardown=(_cmd("t1", "true"), _cmd("t2", "true")),
    )
    result = execute_plan(plan, runner)
    assert result.ok is False
    assert "teardown" in (result.error or "")
    assert runner.calls == ["setup", "t2", "t1"]


def test_spawn_failure_still_runs_teardown():
    runner = FakeRunner(spawn_fail={"capture"})
    result = execute_plan(_plan(), runner)
    assert result.ok is False
    assert "capture" in (result.error or "")
    assert runner.calls == ["setup", "capture", "del-ns", "del-table"]


def test_teardown_stack_continues_after_handle_stop_error():
    stack = TeardownStack([_cmd("del-ns", "true")])
    stack.register_handle(BadHandle())
    results = stack.run_all(FakeRunner())
    assert len(results) == 2
    assert results[0].returncode == 1
    assert results[1].returncode == 0


def test_dry_run_runner_records_without_execution():
    runner = DryRunRunner()
    result = execute_plan(_plan(), runner)
    assert result.ok is True
    assert [command.id for command in runner.calls] == [
        "setup",
        "capture",
        "apply",
        "del-ns",
        "del-table",
    ]
    assert runner.handles[0].process is None
    assert result.results[0].dry_run is True
    assert result.results[1].stdout == "spawned"
    assert result.results[1].dry_run is True


def test_subprocess_runner_missing_command_returns_127():
    result = SubprocessRunner().run(
        _cmd("missing", "definitely-not-a-real-command-xyz")
    )
    assert result.returncode == 127
    assert result.timed_out is False


def test_subprocess_runner_timeout_returns_124():
    result = SubprocessRunner().run(
        _cmd(
            "sleep",
            sys.executable,
            "-c",
            "import time; time.sleep(3)",
            timeout_s=1,
        )
    )
    assert result.returncode == 124
    assert result.timed_out is True


def test_planned_command_validation():
    with pytest.raises(ValueError):
        PlannedCommand(id="", argv=("echo",))
    with pytest.raises(ValueError):
        PlannedCommand(id="x", argv=())
    with pytest.raises(ValueError):
        PlannedCommand(id="x", argv=("echo",), kind="weird")


class _FakeProcess:
    def __init__(self, running: bool, code: int):
        self._running = running
        self.returncode = code
        self.signals = []

    def poll(self):
        return None if self._running else self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)
        self._running = False

    def terminate(self):
        self.send_signal("terminate")

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.send_signal("kill")


def test_stop_running_process_is_not_failure_even_with_nonzero_exit():
    """dnsmasq 被 SIGINT 停掉会退 5；这是我们主动收工，不能判成失败。"""
    from src.shadownet.executor import ProcessHandle

    process = _FakeProcess(running=True, code=5)
    handle = ProcessHandle(id="dnsmasq", argv=("dnsmasq",), process=process)
    result = handle.stop()
    assert result.returncode == 0
    assert process.signals  # POSIX 下是 SIGINT，Windows 下是 terminate


def test_stop_already_dead_process_keeps_exit_code():
    from src.shadownet.executor import ProcessHandle

    process = _FakeProcess(running=False, code=1)
    handle = ProcessHandle(id="http", argv=("python3",), process=process)
    assert handle.stop().returncode == 1


class _FakeProcess:
    def __init__(self, running: bool, code: int):
        self._running = running
        self.returncode = code
        self.signals = []

    def poll(self):
        return None if self._running else self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)
        self._running = False

    def terminate(self):
        self.send_signal("terminate")

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.send_signal("kill")


def test_stop_running_process_is_not_failure_even_with_nonzero_exit():
    """dnsmasq 被 SIGINT 停掉会退 5；这是我们主动收工，不能判成失败。"""
    from src.shadownet.executor import ProcessHandle

    process = _FakeProcess(running=True, code=5)
    handle = ProcessHandle(id="dnsmasq", argv=("dnsmasq",), process=process)
    result = handle.stop()
    assert result.returncode == 0
    assert process.signals  # POSIX 下是 SIGINT，Windows 下是 terminate


def test_stop_already_dead_process_keeps_exit_code():
    from src.shadownet.executor import ProcessHandle

    process = _FakeProcess(running=False, code=1)
    handle = ProcessHandle(id="http", argv=("python3",), process=process)
    assert handle.stop().returncode == 1
