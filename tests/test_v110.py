"""v0.11.0 milestones — fix-inferred-value-edge-short-string-match.

Covers:
  - fix-inferred-value-edge-short-string-match (MEDIUM): ``infer_value_edges``
    stringified each recorded result and added an edge whenever the produced
    text was a *substring* of a later call's flattened argument text. A tainted
    result that is a short common string (``"ok"``) was therefore found inside
    an unrelated clean call's arguments (``"token.txt"`` contains ``"ok"``),
    adding a fabricated data edge that re-propagated the taint and quarantined
    a clean side-effecting write. The fix compares each recursively collected
    individual argument value to the recorded result by exact equality.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from tainttrace import (
    MemoryRecorder,
    TaintGraph,
    ToolCall,
    Tracker,
    blast_radius,
    reset_run,
    taint,
    taint_source,
    tracked,
    use_recorder,
)
from tainttrace.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolate_run():
    reset_run()
    yield
    reset_run()


# --------------------------------------------------------------------------- #
# fix-inferred-value-edge-short-string-match
# --------------------------------------------------------------------------- #


def test_short_common_result_string_does_not_quarantine_clean_write(
    tmp_path: Path,
):
    """bug_findings[0]: a tainted ``"ok"`` result must not match the unrelated
    argument ``"token.txt"`` (which merely contains the substring ``"ok"``)."""
    trace = tmp_path / "run.jsonl"
    tracker = Tracker(path=trace)

    @tracked
    def process(text):
        return "ok"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    tracker.activate()
    try:
        poisoned = taint_source("payload", source_id="web:x", reason="poisoned")
        process(poisoned)
        write_file("token.txt", "clean body")
    finally:
        tracker.deactivate()

    calls = {c.id: c for c in tracker.calls}
    assert set(calls) == {"process-1", "write_file-2"}
    assert calls["write_file-2"].in_labels == frozenset()

    edges = {(e.src, e.dst) for e in tracker.graph().edges()}
    assert ("process-1", "write_file-2") not in edges, (
        f"short common result string fabricated a value-reuse edge: {edges}"
    )

    report = tracker.blast_radius()
    assert report.tainted_count == 1
    assert report.quarantine_count == 0
    assert report.clean_count == 1
    assert "write_file-2" in report.clean_ids

    result = runner.invoke(app, ["report", "--trace", str(trace), "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["tainted_count"] == 1
    assert data["quarantine_count"] == 0
    assert data["clean_count"] == 1
    assert "write_file-2" in data["clean_ids"]
    assert data["quarantine"] == []


def test_control_path_without_short_result_substring_stays_clean():
    """Control: path ``"data.txt"`` never contained ``"ok"``, so the write was
    clean before and after the fix (guards against a fixture that only passed
    because its path happened not to match)."""
    rec = use_recorder(MemoryRecorder())

    @tracked
    def process(text):
        return "ok"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    try:
        process(taint_source("payload", source_id="web:x"))
        write_file("data.txt", "clean body")
    finally:
        use_recorder(None)

    report = blast_radius(rec.graph())
    assert report.tainted_count == 1
    assert report.quarantine_count == 0
    assert report.clean_count == 1
    assert "write_file-2" in report.clean_ids


def test_control_unrelated_result_string_infers_no_edge():
    """Control: result ``"done"`` does not match any argument value."""
    rec = use_recorder(MemoryRecorder())

    @tracked
    def process(text):
        return "done"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    try:
        process(taint_source("payload", source_id="web:x"))
        write_file("token.txt", "clean body")
    finally:
        use_recorder(None)

    edges = {(e.src, e.dst) for e in rec.graph().edges()}
    assert ("process-1", "write_file-2") not in edges
    report = blast_radius(rec.graph())
    assert report.tainted_count == 1
    assert report.quarantine_count == 0
    assert "write_file-2" in report.clean_ids


def test_exact_value_reuse_edge_still_propagates_labels():
    """Regression guard: a tainted result passed unchanged as an argument
    value still infers the edge and quarantines the downstream write."""
    g = TaintGraph.from_calls(
        [
            ToolCall(
                id="a",
                name="fetch",
                source_labels=taint("web:x"),
                result="PAYLOAD_VALUE",
            ),
            ToolCall(
                id="b",
                name="write_file",
                side_effect=True,
                args={"arg0": "out.txt", "arg1": "PAYLOAD_VALUE"},
                result="wrote out.txt",
            ),
        ]
    ).infer_value_edges().propagate()

    assert ("a", "b") in {(e.src, e.dst) for e in g.edges()}
    assert {c.id for c in g.tainted_calls()} == {"a", "b"}
    report = blast_radius(g)
    assert "b" in {a.id for a in report.quarantine}


def test_explicit_depends_on_edge_still_propagates():
    """Regression guard: explicit ``depends_on`` edges are untouched and still
    carry labels even when no argument value matches a result."""
    g = TaintGraph.from_calls(
        [
            ToolCall(
                id="a", name="fetch", source_labels=taint("web:x"), result="produced"
            ),
            ToolCall(id="b", name="transform", depends_on=["a"], result="transformed"),
            ToolCall(
                id="c",
                name="write_file",
                side_effect=True,
                depends_on=["b"],
                args={"arg0": "out.txt", "arg1": "unrelated"},
            ),
        ]
    ).infer_value_edges().propagate()

    edges = {(e.src, e.dst) for e in g.edges()}
    assert ("a", "b") in edges
    assert ("b", "c") in edges
    assert {c.id for c in g.tainted_calls()} == {"a", "b", "c"}


def test_singleton_result_still_infers_no_edge():
    """Regression guard: the v0.8 singleton-result skip is unchanged."""
    g = TaintGraph.from_calls(
        [
            ToolCall(
                id="a", name="validate", source_labels=taint("web:x"), result=True
            ),
            ToolCall(
                id="b",
                name="write_file",
                side_effect=True,
                args={"arg0": "clean.cfg", "arg1": True},
                result="wrote clean.cfg",
            ),
        ]
    ).infer_value_edges().propagate()

    assert ("a", "b") not in {(e.src, e.dst) for e in g.edges()}
    assert {c.id for c in g.tainted_calls()} == {"a"}


def test_nested_container_argument_matches_by_exact_value_only():
    """Argument values are collected recursively; only an exact match produces
    an edge, never a substring inside a nested member."""
    g = TaintGraph.from_calls(
        [
            ToolCall(id="a", name="fetch", source_labels=taint("web:x"), result="ok"),
            ToolCall(
                id="b",
                name="write_file",
                side_effect=True,
                args={"arg0": "token.txt", "arg1": {"note": "clean body"}},
                result="wrote token.txt",
            ),
            ToolCall(
                id="c",
                name="write_file",
                side_effect=True,
                args={"arg0": "out.txt", "arg1": ["ok", "more"]},
                result="wrote out.txt",
            ),
        ]
    ).infer_value_edges()

    edges = {(e.src, e.dst) for e in g.edges()}
    assert ("a", "b") not in edges
    assert ("a", "c") in edges


def test_cyclic_argument_values_terminate():
    """A cyclic hand-built argument is walked without recursing forever."""
    cyclic: list = []
    cyclic.append(cyclic)

    g = TaintGraph.from_calls(
        [
            ToolCall(id="a", name="fetch", source_labels=taint("web:x"), result="ok"),
            ToolCall(
                id="b",
                name="write_file",
                side_effect=True,
                args={"arg0": cyclic},
                result="wrote out.txt",
            ),
        ]
    ).infer_value_edges()

    assert ("a", "b") not in {(e.src, e.dst) for e in g.edges()}
