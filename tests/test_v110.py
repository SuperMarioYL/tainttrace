"""v0.11.0 milestones.

Covers:
  - fix-inferred-value-edge-short-string-match (MEDIUM): ``infer_value_edges``
    stringified each recorded result and added an edge whenever the produced
    text was a *substring* of a later call's flattened argument text. A tainted
    result that is a short common string (``"ok"``) was therefore found inside
    an unrelated clean call's arguments (``"token.txt"`` contains ``"ok"``),
    adding a fabricated data edge that re-propagated the taint and quarantined
    a clean side-effecting write. The fix compares each recursively collected
    individual argument value to the recorded result by exact equality.
  - fix-append-mode-call-id-collision (HIGH): ``Tracker(reset=False)`` reset the
    id counter to 0 and skipped the parent-directory mkdir, so appending a run
    that reused a tool name wrote duplicate ids (rejected by the loader as
    malformed) and a new trace directory failed on the first record.
  - fix-record-persistence-failure-isolation (HIGH): an ``OSError`` writing the
    trace escaped ``@tracked`` after the tool had already run, masking the
    tool's return value or original exception and leaving in-memory calls
    disagreeing with the rows on disk.
  - fix-falsy-nonlist-label-fields (MEDIUM): ``""``/``0``/``False``/``{}`` in a
    label field was treated as "no labels" (silent all-clear) instead of
    malformed, while truthy malformed values exited 2.
  - fix-empty-trace-library-all-clear (HIGH): the shared report layer reported
    a zero-action trace as ``is_clean`` with a "0 of 0 actions tainted" headline
    even though the CLI rejected it, so library/CI consumers saw a crashed run
    as clean.
  - fix-surrogate-label-report-crash (MEDIUM): a lone surrogate in a recorded
    label reason crashed ``report --json`` (zero bytes, exit 1) and text
    rendering with an uncaught ``UnicodeEncodeError``.
"""

from __future__ import annotations

import json
import os
from io import StringIO
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from tainttrace import (
    MemoryRecorder,
    TaintGraph,
    ToolCall,
    Tracker,
    blast_radius,
    load_report,
    reset_run,
    taint,
    taint_source,
    tracked,
    use_recorder,
)
from tainttrace.cli import app, render_report
from tainttrace.tracker import (
    _labels_from_json,
    call_from_json,
    load_graph,
)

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


# --------------------------------------------------------------------------- #
# fix-append-mode-call-id-collision
# --------------------------------------------------------------------------- #


def test_append_mode_mints_unique_ids_and_combined_report_quarantines(
    tmp_path: Path,
):
    """Two runs appended to one trace must get distinct ids and load together."""
    trace = tmp_path / "run.jsonl"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    first = Tracker(path=trace)
    first.activate()
    try:
        write_file("notes.md", taint_source("poisoned", source_id="web:x"))
    finally:
        first.deactivate()

    second = Tracker(path=trace, reset=False)
    second.activate()
    try:
        write_file("clean.txt", "clean body")
    finally:
        second.deactivate()

    rows = [
        json.loads(line)
        for line in trace.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [row["id"] for row in rows] == ["write_file-1", "write_file-2"]

    graph = load_graph(trace)
    assert [c.id for c in graph.calls] == ["write_file-1", "write_file-2"]

    report = load_report(trace)
    assert report.total_actions == 2
    assert report.quarantine_count == 1
    assert [a.id for a in report.quarantine] == ["write_file-1"]

    result = runner.invoke(app, ["report", "--trace", str(trace), "--json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["total_actions"] == 2
    assert data["quarantine_count"] == 1
    assert data["quarantine"][0]["id"] == "write_file-1"

    text_result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert text_result.exit_code == 1, text_result.output
    assert "1 of 2 actions tainted" in text_result.output
    assert "write_file-1" in text_result.output


def test_reset_true_on_second_tracker_still_truncates(tmp_path: Path):
    """Control: the default reset=True run still starts a fresh trace."""
    trace = tmp_path / "run.jsonl"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    first = Tracker(path=trace)
    first.activate()
    try:
        write_file("notes.md", "body")
    finally:
        first.deactivate()

    second = Tracker(path=trace)
    second.activate()
    try:
        write_file("notes.md", "body")
    finally:
        second.deactivate()

    rows = [
        line
        for line in trace.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 1
    graph = load_graph(trace)
    assert [c.id for c in graph.calls] == ["write_file-1"]


def test_append_mode_distinct_tool_names_still_load(tmp_path: Path):
    """Control: reset=False with distinct tool names still loads both calls."""
    trace = tmp_path / "run.jsonl"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    @tracked
    def read_file(path):
        return "contents"

    first = Tracker(path=trace)
    first.activate()
    try:
        write_file("notes.md", "body")
    finally:
        first.deactivate()

    second = Tracker(path=trace, reset=False)
    second.activate()
    try:
        read_file("notes.md")
    finally:
        second.deactivate()

    graph = load_graph(trace)
    assert [c.id for c in graph.calls] == ["write_file-1", "read_file-2"]


def test_append_mode_creates_missing_parent_directory(tmp_path: Path):
    """Tracker(path=<newdir>/run.jsonl, reset=False) must mkdir before writing."""
    trace = tmp_path / "nested" / "deeper" / "run.jsonl"
    tracker = Tracker(path=trace, reset=False)

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    tracker.activate()
    try:
        assert write_file("notes.md", "body") == "wrote notes.md"
    finally:
        tracker.deactivate()

    assert trace.exists()
    rows = [
        line
        for line in trace.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 1


# --------------------------------------------------------------------------- #
# fix-record-persistence-failure-isolation
# --------------------------------------------------------------------------- #


def test_unwritable_trace_does_not_escape_a_successful_tool(tmp_path: Path):
    """A read-only trace must not raise PermissionError out of @tracked."""
    trace = tmp_path / "run.jsonl"
    tracker = Tracker(path=trace)

    @tracked
    def read_file(path):
        return "contents"

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    tracker.activate()
    try:
        read_file("notes.md")  # priming call: one row on disk
    finally:
        tracker.deactivate()

    trace.chmod(0o444)
    try:
        if os.access(trace, os.W_OK):  # pragma: no cover - e.g. running as root
            pytest.skip("cannot make the trace read-only in this environment")
        tracker.activate()
        try:
            result = write_file("notes.md", "clean body")
        finally:
            tracker.deactivate()
    finally:
        trace.chmod(0o644)  # let tmp_path cleanup remove the file

    assert result == "wrote notes.md"
    rows = [
        line
        for line in trace.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 1, "the unwritable row must not appear on disk"
    assert len(tracker.calls) == 1, "in-memory calls must match rows on disk"
    assert isinstance(tracker.persistence_error, OSError)


def test_unwritable_trace_preserves_the_tools_original_exception(tmp_path: Path):
    """A raising tool must surface its original exception, not PermissionError."""
    trace = tmp_path / "run.jsonl"
    tracker = Tracker(path=trace)

    @tracked
    def read_file(path):
        return "contents"

    @tracked(side_effect=True)
    def write_file(path):
        raise ValueError("original failure")

    tracker.activate()
    try:
        read_file("notes.md")  # priming call: one row on disk
    finally:
        tracker.deactivate()

    trace.chmod(0o444)
    try:
        if os.access(trace, os.W_OK):  # pragma: no cover - e.g. running as root
            pytest.skip("cannot make the trace read-only in this environment")
        tracker.activate()
        try:
            with pytest.raises(ValueError, match="original failure"):
                write_file("notes.md")
        finally:
            tracker.deactivate()
    finally:
        trace.chmod(0o644)

    assert len(tracker.calls) == 1
    assert isinstance(tracker.persistence_error, OSError)


def test_writable_trace_records_success_and_failure_unchanged(tmp_path: Path):
    """Control: with a writable trace the v0.6/v0.10 behavior is unchanged."""
    trace = tmp_path / "run.jsonl"
    tracker = Tracker(path=trace)

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    @tracked(side_effect=True)
    def explode(path):
        raise ValueError("original failure")

    tracker.activate()
    try:
        assert write_file("notes.md", "clean body") == "wrote notes.md"
        with pytest.raises(ValueError, match="original failure"):
            explode("notes.md")
    finally:
        tracker.deactivate()

    rows = [
        line
        for line in trace.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 2
    assert len(tracker.calls) == 2
    assert tracker.persistence_error is None


# --------------------------------------------------------------------------- #
# fix-falsy-nonlist-label-fields
# --------------------------------------------------------------------------- #


def _label_row(field: str, value) -> str:
    """One tainted side-effecting row with ``field`` overridden to ``value``."""
    row = {
        "id": "w",
        "name": "write_file",
        "args": {"arg0": "notes.md"},
        "result": "wrote notes.md",
        "in_labels": [
            {"source_id": "web:x", "origin": "untrusted", "reason": "poisoned"}
        ],
        "source_labels": [],
        "out_labels": [
            {"source_id": "web:x", "origin": "untrusted", "reason": "poisoned"}
        ],
        "depends_on": [],
        "side_effect": True,
        "ts": None,
    }
    row[field] = value
    return json.dumps(row)


@pytest.mark.parametrize("field", ["in_labels", "source_labels", "out_labels"])
@pytest.mark.parametrize("bad", ["", 0, False, {}])
def test_falsy_nonlist_label_fields_are_malformed(tmp_path: Path, field, bad):
    """``""``/``0``/``False``/``{}`` is malformed, not 'no labels'."""
    trace = tmp_path / "bad.jsonl"
    trace.write_text(_label_row(field, bad) + "\n", encoding="utf-8")

    result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert result.exit_code == 2, result.output
    assert "trace malformed" in result.output.lower()
    assert "traceback" not in result.output.lower()
    assert f"{trace}:1:" in result.output
    assert f"field '{field}'" in result.output

    json_result = runner.invoke(app, ["report", "--trace", str(trace), "--json"])
    assert json_result.exit_code == 2, json_result.output
    assert "tainted_count" not in json_result.output

    with pytest.raises(ValueError):
        call_from_json(json.loads(_label_row(field, bad)))


@pytest.mark.parametrize("bad", ["", 0, False, {}])
def test_labels_from_json_rejects_falsy_nonlist(bad):
    """Direct callers get ValueError for every falsy non-list label field."""
    with pytest.raises(ValueError):
        _labels_from_json(bad)


@pytest.mark.parametrize("field", ["in_labels", "source_labels", "out_labels"])
@pytest.mark.parametrize("value", [[], None])
def test_empty_list_and_null_label_fields_remain_valid(tmp_path: Path, field, value):
    """``[]`` and ``null`` still mean 'no labels' (no malformed error)."""
    row = json.loads(_label_row(field, value))
    call = call_from_json(row)
    assert call.id == "w"

    trace = tmp_path / "ok.jsonl"
    trace.write_text(json.dumps(row) + "\n", encoding="utf-8")
    result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert result.exit_code in (0, 1), result.output
    assert "trace malformed" not in result.output.lower()


@pytest.mark.parametrize("field", ["in_labels", "source_labels", "out_labels"])
def test_nonempty_malformed_label_field_still_rejected(tmp_path: Path, field):
    """A truthy non-list label field keeps its existing malformed rejection."""
    trace = tmp_path / "bad.jsonl"
    trace.write_text(_label_row(field, "web:x") + "\n", encoding="utf-8")

    result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert result.exit_code == 2, result.output
    assert "trace malformed" in result.output.lower()

    with pytest.raises(ValueError):
        call_from_json(json.loads(_label_row(field, "web:x")))


# --------------------------------------------------------------------------- #
# fix-empty-trace-library-all-clear
# --------------------------------------------------------------------------- #


def test_empty_trace_library_report_is_not_clean(tmp_path: Path):
    """A zero-action report is not an all-clear through the library layer."""
    for name, content in (("empty.jsonl", ""), ("blank.jsonl", "\n\n   \n")):
        trace = tmp_path / name
        trace.write_text(content, encoding="utf-8")

        report = load_report(trace)
        assert report.total_actions == 0
        assert report.is_clean is False
        assert "0 of 0" not in report.headline()
        assert "0 of 0" not in report.to_dict()["headline"]
        assert blast_radius(load_graph(trace)).is_clean is False

    empty_report = Tracker().blast_radius()
    assert empty_report.total_actions == 0
    assert empty_report.is_clean is False
    assert "0 of 0" not in empty_report.headline()


def test_one_clean_call_library_report_stays_clean(tmp_path: Path):
    """Control: a recorded clean call still reports an all-clear."""
    trace = tmp_path / "clean.jsonl"
    tracker = Tracker(path=trace)

    @tracked
    def read_file(path):
        return "contents"

    tracker.activate()
    try:
        read_file("notes.md")
    finally:
        tracker.deactivate()

    report = load_report(trace)
    assert report.total_actions == 1
    assert report.is_clean is True
    assert report.headline() == "0 of 1 actions tainted, 1 proven clean"
    assert report.to_dict()["headline"] == report.headline()

    result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert result.exit_code == 0, result.output
    assert "all clear" in result.output.lower()


def test_tainted_trace_library_report_is_not_clean(tmp_path: Path):
    """Control: a tainted side-effecting call keeps is_clean False, exit 1."""
    trace = tmp_path / "tainted.jsonl"
    tracker = Tracker(path=trace)

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    tracker.activate()
    try:
        write_file("notes.md", taint_source("poisoned", source_id="web:x"))
    finally:
        tracker.deactivate()

    report = load_report(trace)
    assert report.is_clean is False
    assert report.quarantine_count == 1

    result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert result.exit_code == 1, result.output


def test_empty_trace_render_report_omits_green_no_quarantine_line(tmp_path: Path):
    """render_report returns early on a zero-action report: no green
    "nothing to quarantine" line under the "No recorded actions" headline."""
    trace = tmp_path / "empty.jsonl"
    trace.write_text("", encoding="utf-8")

    buf = StringIO()
    render_report(load_report(trace), target=Console(file=buf, width=100))
    output = buf.getvalue()
    assert "No recorded actions" in output
    assert "No side-effecting action was tainted" not in output
    assert "All clear" not in output


# --------------------------------------------------------------------------- #
# fix-surrogate-label-report-crash
# --------------------------------------------------------------------------- #


def _record_surrogate_label_trace(trace: Path, reason: str) -> None:
    tracker = Tracker(path=trace)

    @tracked(side_effect=True)
    def write_file(path, body):
        return "wrote " + path

    tracker.activate()
    try:
        write_file(
            "notes.md", taint_source("poisoned", source_id="web:x", reason=reason)
        )
    finally:
        tracker.deactivate()


def test_surrogate_label_renders_cleanly_in_json_and_text(tmp_path: Path):
    """A lone surrogate in a label reason must not crash either render path."""
    trace = tmp_path / "run.jsonl"
    bad = b"bad \xff".decode("utf-8", "surrogateescape")
    _record_surrogate_label_trace(trace, bad)

    # The persisted trace stays valid UTF-8 JSONL and round-trips unchanged.
    raw = trace.read_bytes()
    row = json.loads(raw.decode("utf-8").splitlines()[0])
    assert row["in_labels"][0]["reason"] == bad

    json_result = runner.invoke(app, ["report", "--trace", str(trace), "--json"])
    assert json_result.exit_code == 0, json_result.output
    assert "traceback" not in json_result.output.lower()
    data = json.loads(json_result.stdout)
    assert data["quarantine_count"] == 1
    assert data["quarantine"][0]["id"] == "write_file-1"

    text_result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert text_result.exit_code == 1, text_result.output
    assert "Quarantine list" in text_result.output
    assert "write_file-1" in text_result.output
    assert "UnicodeEncodeError" not in text_result.output
    assert "traceback" not in text_result.output.lower()


def test_plain_label_reason_output_is_unchanged(tmp_path: Path):
    """Control: a normal reason renders the same JSON shape/values and table."""
    trace = tmp_path / "run.jsonl"
    _record_surrogate_label_trace(trace, "bad x")

    json_result = runner.invoke(app, ["report", "--trace", str(trace), "--json"])
    assert json_result.exit_code == 0, json_result.output
    data = json.loads(json_result.stdout)
    assert data["quarantine_count"] == 1
    assert data["quarantine"][0]["reasons"] == ["bad x"]

    text_result = runner.invoke(app, ["report", "--trace", str(trace)])
    assert text_result.exit_code == 1, text_result.output
    assert "write_file-1" in text_result.output
    assert "bad x" in text_result.output
