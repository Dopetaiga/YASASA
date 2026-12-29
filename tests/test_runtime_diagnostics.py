"""Offline checks for the independent diagnostics attachment."""

import json
import sys
from pathlib import Path

import pytest
from pydantic import ValidationError
from test_cli import _seed_repo
from test_eval_cli import _make_manifest, _make_sim_yasa

from yasasa.cli import execute_audit, execute_eval
from yasasa.runtime_diagnostics import (
    FILENAME,
    MAX_BYTES,
    ComparisonProvenance,
    DiagnosticsCollector,
    RuntimeDiagnostics,
    read_runtime_diagnostics,
    serialize_diagnostics,
)

RUN = "0123456789abcdef"
ROOT = Path(__file__).resolve().parents[1]


def test_contract_and_capacity(tmp_path):
    collector = DiagnosticsCollector("audit")
    sample = collector.build(RUN, 105, 100)
    path = tmp_path / RUN / FILENAME
    path.parent.mkdir()
    path.write_text(serialize_diagnostics(sample, RUN, "audit"))
    assert read_runtime_diagnostics(path) == sample
    assert sample.unattributed_ms == 5
    for patch in (
        dict(schema_version="1.1"),
        dict(sampled_ms=True),
        dict(dropped_records=-1),
        dict(private="raw"),
        dict(run_id="a" * 16),
        dict(unattributed_ms=1),
    ):
        path.write_text(json.dumps(sample.model_dump() | patch))
        with pytest.raises(ValueError, match="Invalid runtime diagnostics"):
            read_runtime_diagnostics(path)
    path.write_bytes(b" " * (MAX_BYTES + 1))
    with pytest.raises(ValueError):
        read_runtime_diagnostics(path)
    link = path.with_suffix(".link")
    link.symlink_to(path)
    with pytest.raises(ValueError):
        read_runtime_diagnostics(link)
    with pytest.raises(ValueError):
        serialize_diagnostics(sample, RUN, "audit", ["0123456789"])
    with pytest.raises(ValidationError):
        RuntimeDiagnostics.model_validate(
            sample.model_dump()
            | dict(cache_events=[dict(stage="OTHER", session_id=9, event="MISS", error_class=None)])
        )
    assert collector.size == 128 + len(collector.build(RUN, 0, 0).model_dump_json().encode())
    for _ in range(4107):
        collector.add(
            "cache_events", stage="OTHER", event="MISS", error_class=None, session_id=None
        )
    full = collector.build(RUN, 1, 1)
    assert full.dropped_records == 11 and len(full.cache_events) == 4096


def test_eval_byte_boundary_and_recheck():
    data = DiagnosticsCollector("eval")
    sample = ComparisonProvenance(
        baseline="pure_yasa_default",
        workload_hash=None,
        config_hash=None,
        routes_hash=None,
        layout="legacy",
        reuse=False,
        notes=False,
        cache_state="unknown",
        usage_status="none",
        requests=0,
        retries=0,
        result_hits=0,
        result_misses=0,
        physical_reads=0,
        bytes_read=0,
        read_hits=0,
        observation_hits=0,
        known_cache_requests=0,
        cached_tokens=None,
    )
    data.add("comparisons", **sample.model_dump())
    assert data.build(RUN, 0, None).comparisons == [sample]
    for _ in range(4095):
        data.add(
            "comparisons",
            **(
                sample.model_dump()
                | dict(workload_hash="0" * 64, config_hash="1" * 64, routes_hash="2" * 64)
            ),
        )
    full = data.build(RUN, 9, None)
    assert 0 < full.dropped_records < 4096 and full.dropped_records + len(full.comparisons) == 4096
    encoded = serialize_diagnostics(full, RUN, "eval").encode()
    assert MAX_BYTES - 1024 < len(encoded) <= MAX_BYTES
    # A counter that grows by more than the reserved headroom requires a final tail eviction.
    huge = data.build(RUN, 10**1000, None)
    assert (
        huge.dropped_records > full.dropped_records
        and len(huge.model_dump_json().encode()) <= MAX_BYTES
    )


def test_audit_opt_in_and_failed_attachment(tmp_path, monkeypatch):
    import yasasa.report as report

    repo = _seed_repo(tmp_path)
    out = tmp_path / "out"

    def run(enabled):
        return execute_audit(
            repo,
            output_dir=out,
            base_dir=ROOT,
            offline=True,
            runtime_diagnostics=enabled,
            skip_binary_check=True,
            command_builder=lambda s, r, o: [
                sys.executable,
                "-c",
                "import pathlib,sys; "
                "(pathlib.Path(sys.argv[1])/'report.sarif').write_text('{\"runs\":[{\"results\":[]}]}')",
                str(o),
            ],
        )

    _, _, plain = run(False)
    assert not (out / plain.run_id / FILENAME).exists()
    original = report._stage_and_replace
    order = []

    def track(path, content):
        order.append(path.name)
        original(path, content)

    monkeypatch.setattr(report, "_stage_and_replace", track)
    _, lines, audit = run(True)
    assert order == ["audit_report.md", "audit_report.html", FILENAME, "audit_report.json"]
    data = read_runtime_diagnostics(out / audit.run_id / FILENAME)
    assert data.sessions == data.requests == []
    assert data.stage_sum_ms == sum(audit.telemetry.stage_timings_ms.values()) <= data.sampled_ms
    assert any("ElapsedMs=" in line for line in lines)
    old = tmp_path / "old"
    old.write_text("unchanged")

    def inject(path, content):
        if path.name == FILENAME:
            path.symlink_to(old)
        original(path, content)

    monkeypatch.setattr(report, "_stage_and_replace", inject)
    code, _, failed = run(True)
    assert code == 5 and not (out / failed.run_id / "audit_report.json").exists()
    assert old.read_text() == "unchanged"


def test_eval_pure_workload(tmp_path):
    manifest = _make_manifest(tmp_path)
    sim = _make_sim_yasa(tmp_path)
    out = tmp_path / "out"
    code, _, result = execute_eval(
        manifest,
        output_dir=out,
        base_dir=ROOT,
        offline=True,
        baselines=("pure_yasa_default",),
        runtime_diagnostics=True,
        skip_binary_check=True,
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code == 0
    data = read_runtime_diagnostics(out / result.run_id / FILENAME)
    assert data.stage_sum_ms is data.unattributed_ms is None
    (row,) = data.comparisons
    assert row.workload_hash and row.config_hash and row.routes_hash is None
    assert row.requests == row.known_cache_requests == 0 and row.cached_tokens is None


def test_baseline_intervals_and_sandbox_counts(tmp_path):
    import httpx
    from test_eval_baselines import _make_mini_manifest, _make_sim_yasa

    from yasasa.config import Endpoint, Settings
    from yasasa.eval.baselines import run_benchmark_evaluation
    from yasasa.eval.config import ExperimentSettings
    from yasasa.eval.dataset import load_benchmark_manifest
    from yasasa.runtime_diagnostics import capture

    bench = load_benchmark_manifest(_make_mini_manifest(tmp_path))
    sim = _make_sim_yasa(tmp_path)
    collector = DiagnosticsCollector("eval")
    settings = Settings(
        strong=[Endpoint(base_url="http://localhost/v1", model="fixed")],
        cache_path=tmp_path / "test.db",
    )

    def handler(req):
        if len(json.loads(req.content)["messages"]) == 1:
            call = dict(
                id="id",
                function=dict(
                    name="read_file_lines",
                    arguments=json.dumps(dict(file_path="app/helper.py", start_line=1, end_line=2)),
                ),
            )
            msg = dict(tool_calls=[call])
        else:
            msg = dict(
                content=json.dumps(
                    dict(
                        status="FALSE_POSITIVE",
                        confidence=0.4,
                        falsification_summary="Fixed response for testing.",
                        remediation_suggestion="No action required.",
                    )
                )
            )
        return httpx.Response(
            200,
            json=dict(
                choices=[dict(message=msg)],
                usage=dict(
                    total_tokens=7, prompt_tokens=4, prompt_tokens_details=dict(cached_tokens=2)
                ),
            ),
        )

    with capture(collector):
        report = run_benchmark_evaluation(
            bench,
            ExperimentSettings(audit=settings),
            baselines=("yasa_agent_round_0", "pure_yasa_default"),
            base_dir=ROOT,
            skip_prefilter=True,
            transport=httpx.MockTransport(handler),
            skip_binary_check=True,
            yasa_version_override="sim",
            command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(o)],
        )
    data = collector.build(report.run_id, 100, None)
    agent, pure = data.comparisons
    assert agent.workload_hash == pure.workload_hash
    assert (
        agent.routes_hash
        and agent.requests == agent.known_cache_requests == report.total_llm_calls > 0
    )
    assert agent.cached_tokens == agent.requests * 2
    assert agent.physical_reads > 0 and agent.bytes_read > 0 and agent.read_hits == 0
    assert (
        pure.cached_tokens is None and pure.physical_reads == pure.bytes_read == pure.requests == 0
    )


def test_sampling_after_views_and_submillisecond_floor(tmp_path, monkeypatch):
    import time

    from test_run_metadata import _audit_dict

    import yasasa.report as report
    from yasasa.cli import _elapsed_ms_since
    from yasasa.models import AuditReport
    from yasasa.pipeline import AuditPipeline

    now = 4_700_000
    monkeypatch.setattr(time, "monotonic_ns", lambda: now)
    assert _elapsed_ms_since(0) == 4
    assert DiagnosticsCollector("audit").build(RUN, 4, 2).unattributed_ms == 2
    now = 0

    def run(*args, **kwargs):
        nonlocal now
        now += 180_000_000
        sample = AuditReport.model_validate(_audit_dict())
        sample.telemetry.stage_timings_ms = {"CRITIC": 153, "VERIFY_EVIDENCE": 7, "SCAN": 20}
        return sample

    monkeypatch.setattr(AuditPipeline, "run", run)
    publish = report._stage_and_replace

    def timed(path, content):
        nonlocal now
        now += {
            "audit_report.html": 5_000_000,
            FILENAME: 2_000_000,
            "audit_report.json": 2_000_000,
        }.get(path.name, 0)
        publish(path, content)

    monkeypatch.setattr(report, "_stage_and_replace", timed)
    _, lines, report_data = execute_audit(
        _seed_repo(tmp_path),
        base_dir=ROOT,
        output_dir=tmp_path / "out",
        offline=True,
        runtime_diagnostics=True,
    )
    data = read_runtime_diagnostics(tmp_path / "out" / report_data.run_id / FILENAME)
    assert (data.sampled_ms, data.stage_sum_ms, data.unattributed_ms) == (185, 180, 5)
    assert "ElapsedMs=189" in lines[-1]
