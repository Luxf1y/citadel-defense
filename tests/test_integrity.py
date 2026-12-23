from __future__ import annotations

from pathlib import Path

from citadel.service import Citadel
from tests.helpers import FakeClock, make_config


def _setup(tmp_path: Path):
    watched = tmp_path / "watched"
    (watched / "nested").mkdir(parents=True)
    (watched / "app.txt").write_text("trusted-v1", encoding="utf-8")
    (watched / "nested" / "policy.txt").write_text("allow-all", encoding="utf-8")
    config = make_config(tmp_path)
    config.integrity.enabled = True
    config.integrity.watch_paths = [watched]
    clock = FakeClock()
    service = Citadel(config, clock=clock)
    return service, watched, clock


def test_baseline_then_clean_check(tmp_path) -> None:
    service, watched, clock = _setup(tmp_path)
    try:
        baseline = service.integrity.build_baseline(now=clock())
        assert baseline["status"] == "baseline"
        assert baseline["files"] == 2
        clean = service.run_integrity_check()
        assert clean["status"] == "clean"
        assert clean["files"] == 2
        assert clean["added"] == [] and clean["modified"] == [] and clean["removed"] == []
        kinds = [event["type"] for event in service.list_events(limit=500)]
        assert "integrity.baseline" in kinds
        assert "integrity.changed" not in kinds
        assert service.integrity.ensure_baseline() is False
        for path in watched.rglob("*"):
            if path.is_file():
                assert path.stat().st_mode & 0o777
    finally:
        service.close()


def test_modified_file_raises_changed_event_once(tmp_path) -> None:
    service, watched, clock = _setup(tmp_path)
    try:
        service.integrity.build_baseline(now=clock())
        (watched / "app.txt").write_text("tampered-v2", encoding="utf-8")
        result = service.run_integrity_check()
        assert result["status"] == "changed"
        assert "watched/app.txt" in result["modified"]
        events = [e for e in service.list_events(limit=500) if e["type"] == "integrity.changed"]
        assert len(events) == 1
        assert events[0]["severity"] == "critical"
        assert events[0]["layer"] == "inner_wall"
        again = service.run_integrity_check()
        assert again["status"] == "changed"
        events = [e for e in service.list_events(limit=500) if e["type"] == "integrity.changed"]
        assert len(events) == 1
        (watched / "new.txt").write_text("attacker dropped this", encoding="utf-8")
        added = service.run_integrity_check()
        assert added["status"] == "changed"
        assert "watched/new.txt" in added["added"]
        events = [e for e in service.list_events(limit=500) if e["type"] == "integrity.changed"]
        assert len(events) == 2
    finally:
        service.close()


def test_removed_file_is_reported(tmp_path) -> None:
    service, watched, clock = _setup(tmp_path)
    try:
        service.integrity.build_baseline(now=clock())
        (watched / "nested" / "policy.txt").unlink()
        result = service.run_integrity_check()
        assert result["status"] == "changed"
        assert "watched/nested/policy.txt" in result["removed"]
    finally:
        service.close()


def test_initialize_creates_missing_baseline(tmp_path) -> None:
    service, _watched, _clock = _setup(tmp_path)
    try:
        assert service.integrity.load_baseline() is None
        result = service.initialize()
        assert result["integrity"] == "baseline_created"
        assert service.integrity.load_baseline() is not None
    finally:
        service.close()


def test_disabled_integrity_does_nothing(tmp_path) -> None:
    service = Citadel(make_config(tmp_path), clock=FakeClock())
    try:
        result = service.run_integrity_check()
        assert result["status"] == "disabled"
        assert service.list_events(limit=100, types=["integrity.changed"]) == []
    finally:
        service.close()
