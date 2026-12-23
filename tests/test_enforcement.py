from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from citadel.config import EnforcementConfig
from citadel.enforcement import DryRunEnforcer, EnforcementError, PfEnforcer


class FakeRunner:
    def __init__(self, returncode: int = 0, stderr: str = ""):
        self.calls = []
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, command, **kwargs):
        self.calls.append((list(command), dict(kwargs)))
        return SimpleNamespace(returncode=self.returncode, stdout="", stderr=self.stderr)


def _pf_enforcer(tmp_path: Path, runner: FakeRunner, *, euid: int = 0) -> PfEnforcer:
    conf = tmp_path / "pf.conf"
    conf.write_text(
        'set skip on lo0\ndummynet-anchor "com.apple/*"\nanchor "com.citadel"\nload anchor "com.citadel" from "/etc/pf.anchors/com.citadel"\n',
        encoding="utf-8",
    )
    anchors = tmp_path / "pf.anchors"
    anchors.mkdir(exist_ok=True)
    (anchors / "com.citadel").write_text(
        "table <citadel_blocklist> persist\nblock drop in quick from <citadel_blocklist> to any\n",
        encoding="utf-8",
    )
    pfctl = tmp_path / "pfctl"
    pfctl.write_text("#!/bin/sh\n", encoding="utf-8")
    return PfEnforcer(
        EnforcementConfig(mode="pf", pf_anchor="com.citadel", pf_table="citadel_blocklist"),
        runner=runner,
        pf_conf=str(conf),
        anchor_dir=str(anchors),
        pfctl=str(pfctl),
        euid=euid,
    )


def test_dry_run_never_claims_kernel_blocking():
    result = DryRunEnforcer().apply(["8.8.8.8", "1.1.1.1"])
    assert result.mode == "dry_run"
    assert result.applied == 0
    assert result.would_apply == 2
    assert DryRunEnforcer().describe()["kernel_blocking"] is False


def test_pf_preflight_requires_root_and_anchor_reference(tmp_path) -> None:
    runner = FakeRunner()
    non_root = _pf_enforcer(tmp_path, runner, euid=501)
    assert non_root.preflight()["ok"] is False
    assert "root" in non_root.preflight()["message"]
    ready = _pf_enforcer(tmp_path, runner, euid=0)
    assert ready.preflight()["ok"] is True
    ready.pf_conf_path = str(tmp_path / "pf.conf")
    Path(ready.pf_conf_path).write_text("pass in all\n", encoding="utf-8")
    assert ready.preflight()["ok"] is False


def test_pf_apply_replaces_table_with_only_global_ips(tmp_path) -> None:
    runner = FakeRunner()
    enforcer = _pf_enforcer(tmp_path, runner, euid=0)
    result = enforcer.apply(["8.8.8.8", "203.0.113.8", "192.168.1.3", "1.1.1.1"])
    assert result.mode == "pf"
    assert result.applied == 2
    assert result.skipped == 2
    assert len(runner.calls) == 1
    command, kwargs = runner.calls[0]
    assert command[1:7] == ["-a", "com.citadel", "-t", "citadel_blocklist", "-T", "replace"]
    assert command[7:9] == ["-f", "-"]
    assert kwargs["input"] == "8.8.8.8\n1.1.1.1\n"
    assert kwargs["check"] is False
    assert kwargs["timeout"] == 10

    empty = enforcer.apply(["192.168.0.2"])
    assert empty.applied == 0
    assert runner.calls[-1][0][-2:] == ["-T", "flush"]
    assert runner.calls[-1][1]["input"] is None


def test_pf_failure_surfaces_operator_facing_error(tmp_path) -> None:
    runner = FakeRunner(returncode=1, stderr="pfctl: table not found")
    enforcer = _pf_enforcer(tmp_path, runner, euid=0)
    with pytest.raises(EnforcementError) as error:
        enforcer.apply(["8.8.8.8"])
    assert "table not found" in str(error.value)
