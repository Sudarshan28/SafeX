"""Unit tests for honest ProcessTracker attribution."""

from __future__ import annotations

from core.process_tracker import ProcessTracker


def test_unknown_attribution_when_no_open_handle(tmp_path):
    sample = tmp_path / "closed_file.txt"
    sample.write_text("test", encoding="utf-8")

    tracker = ProcessTracker(timeout_sec=0.2)
    result = tracker.attribute_file_event(sample)

    # Must NEVER fabricate user or process when no handle is open
    assert result.username == "UNKNOWN"
    assert result.process_name == "UNKNOWN"
    assert result.process_pid is None
    assert result.confidence == "NONE"
    assert "UNKNOWN" in result.note


def test_open_handle_attribution_when_process_holds_file(tmp_path):
    sample = tmp_path / "open_file.txt"
    sample.write_text("active handle", encoding="utf-8")

    tracker = ProcessTracker(timeout_sec=1.0)
    with sample.open("r", encoding="utf-8"):
        result = tracker.attribute_file_event(sample)

    # Current Python test process holds an open descriptor to sample
    assert result.process_pid is not None
    assert result.process_name != "UNKNOWN"
    assert result.confidence == "HIGH"
