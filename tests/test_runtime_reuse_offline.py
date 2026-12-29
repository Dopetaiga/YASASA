"""Fixed response v1. Only in-memory HTTP and a local synthetic SARIF fixture."""

import json
import os
import sys
import time
from collections import Counter
from statistics import median
from types import SimpleNamespace

import httpx
import pytest
from test_audit_pipeline import (
    REPO_ROOT,
    _chat_ok,
    _make_sim_engine_script,
    _seed_vulnerable_repo,
    _settings,
)

from yasasa.gateway import TieredModelGateway
from yasasa.pipeline import AuditPipeline
from yasasa.runtime_diagnostics import DiagnosticsCollector, capture
from yasasa.tools import StagingFileSandbox, ToolDispatcher
from yasasa.tools.runtime_memory import RuntimeOptions, SnapshotMemory
from yasasa.tools.sandbox import SandboxAccessError

DOMAIN = ("http", "localhost", 80)
OPTIONS = {
    "legacy": RuntimeOptions(),
    "stable": RuntimeOptions("stable"),
    "reuse": RuntimeOptions(reuse=True),
    "notes": RuntimeOptions(notes=True),
    "combined": RuntimeOptions("stable", True, True),
}


@pytest.fixture
def workload(tmp_path):
    repo = _seed_vulnerable_repo(tmp_path)
    engine = _make_sim_engine_script(tmp_path, "two_findings")

    def run(
        name, cache, *, limit=30, offline=False, skip_prefilter=False, mode="agent", degrade=False
    ):
        settings = _settings(tmp_path, max_calls=limit)
        settings.cache_path = tmp_path / f"{cache}.db"
        settings.audit_mode = mode
        settings.enable_fast_locator = degrade
        if degrade:
            settings.fast[0] = settings.fast[0].model_copy(
                update={"base_url": "http://localhost:1234/v1"}
            )
        collector = DiagnosticsCollector("audit")
        reads = Counter()
        prompts = []

        def count_read(kind, n):
            reads[kind] += n

        def handler(req):
            assert not offline
            body = json.loads(req.content)
            if body["model"] == "fast-model":
                return _chat_ok(dict(drop_as_false_positive=False, confidence=0.1, reason="fixed"))
            messages = body["messages"]
            if len(messages) == 1 and mode == "agent":
                assert messages[0]["role"] == "user"
                prompts.append(messages[0]["content"])
                args = dict(file_path="app/helper.py", start_line=3, end_line=7)
                tool = "read_file_lines"
                if degrade:
                    args = dict(question="sample")
                    tool = "locate_code_context"
                call = dict(id="private-call", function=dict(name=tool, arguments=json.dumps(args)))
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {"message": {"tool_calls": [call]}, "finish_reason": "tool_calls"}
                        ],
                        "usage": {
                            "total_tokens": 20,
                            "prompt_tokens": 15,
                            "prompt_tokens_details": {"cached_tokens": 0},
                        },
                    },
                )
            valid = mode != "agent" or len(messages) > 3
            return _chat_ok(
                dict(
                    status="HIGH_CONFIDENCE",
                    confidence=0.8,
                    falsification_summary="Verified the fixed sample.",
                    remediation_suggestion="Use a fixed constant.",
                    evidence=[
                        dict(
                            file_path="app/helper.py" if valid else "absent.py",
                            start_line=3,
                            end_line=3,
                            symbol_or_quote="run_cmd",
                            reason="sample",
                        )
                    ],
                )
            )

        start = time.monotonic_ns()
        with (
            capture(collector),
            TieredModelGateway(
                settings, transport=httpx.MockTransport(handler), offline=offline
            ) as gw,
        ):
            report = AuditPipeline(
                settings, gateway=gw, runtime_options=OPTIONS[name], read_counter=count_read
            ).run(
                repo,
                base_dir=REPO_ROOT,
                offline=offline,
                skip_prefilter=skip_prefilter,
                skip_binary_check=True,
                yasa_version_override="sim",
                command_builder=lambda s, r, o: [sys.executable, str(engine), str(o)],
            )
        elapsed = (time.monotonic_ns() - start) // 1_000_000
        data = collector.build(
            report.run_id, elapsed, sum(report.telemetry.stage_timings_ms.values())
        )
        assert len(data.requests) == report.telemetry.llm_calls_used and not data.dropped_records
        return data, reads, prompts

    return repo, run


def test_cold_warm_offline_matrix(workload):
    _, run = workload
    metrics = {}
    for name, opt in OPTIONS.items():
        timings = []
        for trial in range(3):
            cache = f"{name}-{trial}"
            cold, reads, prompts = run(name, cache)
            warm, warm_reads, warm_prompts = run(name, cache)
            timings.append((cold.sampled_ms, warm.sampled_ms))
            for data in [cold, warm]:
                assert len(data.sessions) == 2
                assert all(
                    s.status == "HIGH_CONFIDENCE"
                    and s.verification_status == "PASSED"
                    and s.hallucination_rejected
                    and s.verifier_rejected_once
                    for s in data.sessions
                )
                assert (
                    sum(
                        e.stage == "PRE_FILTER" and e.event in ("HIT", "MISS")
                        for e in data.cache_events
                    )
                    == 2
                )
            assert all(s.attempted_turns == 3 and not s.cache_hit for s in cold.sessions)
            assert len(cold.requests) == 8 and sum(r.session_id is None for r in cold.requests) == 2
            assert sum(r.cached_tokens == 0 for r in cold.requests) == 2
            assert not any(r.retry_index for r in cold.requests + warm.requests)
            assert reads["physical_reads"] == 2 - opt.reuse
            assert reads["observation_hits"] == reads["read_hits"] == int(opt.reuse)
            assert warm.sessions[0].cache_hit and warm.sessions[1].cache_hit != opt.notes
            assert len(warm.requests) == (3 if opt.notes else 0)
            assert all(r.session_id == 2 for r in warm.requests)
            assert warm_reads["physical_reads"] == int(opt.notes)
            assert len(warm.observations) == int(opt.notes)
            assert sum(e.event == "MISS" for e in warm.cache_events) == int(opt.notes)
            if opt.notes:
                marker = (
                    "## Untrusted read coordinates (metadata only)\nread_file_lines #1 3-7 (5)\n\n"
                )
                assert marker in prompts[1] and prompts[1].replace(marker, "") == warm_prompts[0]
                assert run(name, cache)[0].requests == []
        prefix = len(os.path.commonprefix([p.encode() for p in prompts]))
        metrics[name] = (prefix, reads["bytes_read"])
        print(
            name,
            "median ms",
            *[median(pair) for pair in zip(*timings, strict=True)],
            "prefix",
            prefix,
            "cold",
            dict(reads),
            "warm",
            dict(warm_reads),
            "requests",
            len(cold.requests),
            len(warm.requests),
        )
    assert metrics["stable"][0] > metrics["legacy"][0]
    assert metrics["reuse"][1] < metrics["legacy"][1]


def test_notes_budget_offline_and_changed_snapshot(workload):
    repo, run = workload
    run("notes", "db", skip_prefilter=True)
    blocked, _, _ = run("notes", "db", limit=0, skip_prefilter=True)
    assert (
        blocked.sessions[0].cache_hit and blocked.sessions[1].terminated_reason == "BUDGET_EXCEEDED"
    )
    assert blocked.requests == [] and blocked.sessions[1].attempted_turns == 1
    offline, _, _ = run("notes", "db", offline=True)
    assert not offline.sessions and not offline.requests
    with (repo / "app/helper.py").open("a") as f:
        f.write("# changed\n")
    changed, _, _ = run("notes", "db", skip_prefilter=True)
    assert not any(s.cache_hit for s in changed.sessions)
    single, _, _ = run("legacy", "single", mode="single_shot")
    assert (
        not single.sessions
        and single.requests
        and all(r.session_id is None for r in single.requests)
    )
    degraded, _, _ = run("combined", "loc", skip_prefilter=True, degrade=True)
    assert len(degraded.locators) == 2 and all(
        loc.degraded and loc.requests == 0 for loc in degraded.locators
    )
    assert [e.event for e in degraded.cache_events] == ["MISS", "EXCLUDED"] * 2


def test_sandbox_identity_policy_and_quota(tmp_path, monkeypatch):
    path = tmp_path / "sample.py"
    path.write_text("one\ntwo\n")
    memory = SnapshotMemory("run", "snap", "fp", "python", OPTIONS["combined"])
    counts = Counter()

    def count(kind, n):
        counts[kind] += n

    sandbox = StagingFileSandbox(tmp_path, [path.name], memory=memory, counter=count)

    def call(domain=DOMAIN, rel="sample.py", box=sandbox):
        return ToolDispatcher(box).execute_readonly(
            tool_name="read_file_lines",
            tool_call_id="local",
            step_index=2,
            trust_domain=domain,
            arguments=dict(file_path=rel, start_line=1, end_line=2),
        )

    first = call()
    assert call(rel="./sample.py").observation_json == first.observation_json
    assert counts["read_hits"] == counts["observation_hits"] == 1
    assert call(None).trace_step.ok
    assert call(("http", "localhost", 81)).trace_step.ok
    other = StagingFileSandbox(tmp_path, [path.name, "extra.py"], memory=memory, counter=count)
    assert call(box=other).trace_step.ok
    assert counts["physical_reads"] == 4
    probe = sandbox.probe(DOMAIN, (1, 2))
    with pytest.raises(SandboxAccessError, match="budget"):
        sandbox.read_text(path.name, probe=probe, max_remaining_scan_bytes=7)
    assert sandbox.read_text(path.name, probe=probe, max_remaining_scan_bytes=8)[2] == 8
    with pytest.raises(SandboxAccessError, match="timeout"):
        sandbox.read_text(path.name, probe=probe, deadline=-1)
    assert counts["read_hits"] == 2
    replacement = tmp_path / "other.py"
    replacement.write_text("changed\n")
    replacement.replace(path)
    assert "changed" in call().observation_json
    real = os.fstat
    for field in ["st_ino", "st_mtime_ns", "st_ctime_ns"]:
        for invalid in (0, None):

            def fake(fd, attr=field, bad=invalid):
                st = real(fd)
                return SimpleNamespace(
                    **(
                        {
                            key: getattr(st, key)
                            for key in (
                                "st_mode",
                                "st_dev",
                                "st_size",
                                "st_ino",
                                "st_mtime_ns",
                                "st_ctime_ns",
                            )
                        }
                        | {attr: bad}
                    )
                )

            with monkeypatch.context() as patch:
                patch.setattr(os, "fstat", fake)
                assert call().trace_step.ok
    assert counts["read_hits"] == 2
    path.rename(replacement)
    path.symlink_to(replacement)
    assert call().trace_step.status_code == "DENIED_POLICY"
    assert not memory.render(DOMAIN, sandbox.sorted_files, frozenset())
    memory.clear()
    assert not memory.entries and not memory.notes and memory.size == 0


def test_lru_notes_and_truncation(tmp_path):
    mem = SnapshotMemory("r", "s", "f", "python", OPTIONS["combined"])
    for i in range(100):
        mem.put((i,), b"x")
        mem.remember(DOMAIN, 0, (i + 1, i + 2), 2)
    assert len(mem.entries) == 64 and len(mem.notes) == 32
    rendered = mem.render(DOMAIN, ("file",), frozenset(["file"]))
    assert rendered.startswith("read_file_lines #1 69-70 (2)") and len(rendered) <= 512
    assert rendered.endswith("\n") and "source" not in rendered
    mem.put(("large",), b"x" * (2 * 1024 * 1024))
    assert len(mem.entries) == 1 and mem.size == 2 * 1024 * 1024
    mem.clear()
    (tmp_path / "file").write_text("z" * 5000)
    sandbox = StagingFileSandbox(tmp_path, ["file"], memory=mem)
    result = ToolDispatcher(sandbox).execute_readonly(
        tool_name="read_file_lines",
        tool_call_id="1",
        step_index=1,
        trust_domain=DOMAIN,
        arguments=dict(file_path="file", start_line=1, end_line=2),
    )
    assert result.trace_step.truncated and not mem.entries and not mem.notes


def test_submillisecond_stages_accumulate_before_floor(workload, monkeypatch):
    from yasasa.pipeline import EvidenceVerifier
    from yasasa.runner import YasaPythonRunner

    _, run = workload
    now = 0
    monkeypatch.setattr(time, "monotonic_ns", lambda: now)
    scan = YasaPythonRunner.run_scan
    verify = EvidenceVerifier.verify
    init_sandbox = StagingFileSandbox.__init__

    def timed_scan(*args, **kwargs):
        nonlocal now
        now += 1_900_000
        return scan(*args, **kwargs)

    def timed_verify(*args, **kwargs):
        nonlocal now
        now += 450_000
        return verify(*args, **kwargs)

    def between_scan_and_slice(*args, **kwargs):
        nonlocal now
        now += 1_000_000
        return init_sandbox(*args, **kwargs)

    monkeypatch.setattr(YasaPythonRunner, "run_scan", timed_scan)
    monkeypatch.setattr(EvidenceVerifier, "verify", timed_verify)
    monkeypatch.setattr(StagingFileSandbox, "__init__", between_scan_and_slice)
    data, _, _ = run("legacy", "time")
    assert [s.verifier_ms for s in data.sessions] == [0, 0]
    assert (data.stage_sum_ms, data.sampled_ms, data.unattributed_ms) == (2, 4, 2)
