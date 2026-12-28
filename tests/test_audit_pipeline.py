"""Tests for immutable AuditPipeline state machine, retries, downgrades, and failure modes."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import httpx

from yasa_agent.config import Endpoint, Settings
from yasa_agent.gateway import TieredModelGateway
from yasa_agent.pipeline import AuditPipeline
from yasa_agent.runner import YasaPythonRunner

REPO_ROOT = Path(__file__).resolve().parent.parent


def _seed_vulnerable_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text(
        "\n".join(
            [
                "from app.helper import run_cmd, read_doc",
                "",
                "def api_ping(host: str):",
                "    return run_cmd(host)",
                "",
                "def api_doc(name: str):",
                "    return read_doc(name)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "app" / "helper.py").write_text(
        "\n".join(
            [
                "import os",
                "",
                "def run_cmd(host: str):",
                "    return os.system(host)",
                "",
                "def read_doc(name: str):",
                "    return open(name).read()",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    return repo


def _sarif_hop(msg: str, uri: str, line: int, text: str) -> dict[str, object]:
    return {
        "location": {
            "message": {"text": msg},
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {"startLine": line, "endLine": line, "snippet": {"text": text}},
            },
        }
    }


def _make_sim_engine_script(tmp_path: Path, mode: str) -> Path:
    script = tmp_path / f"sim_{mode}.py"
    if mode == "zero_ok":
        body = """
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
(out / "report.sarif").write_text(json.dumps({"version": "2.1.0", "runs": [{"results": []}]}))
(out / "scan_summary.json").write_text(json.dumps({"filesScanned": 2, "findingsCount": 0}))
"""
    elif mode == "invalid_output":
        body = """
import pathlib, sys
# Exit 0 but write neither report.sarif nor scan_summary.json
"""
    elif mode == "two_findings":
        sarif_doc = {
            "version": "2.1.0",
            "runs": [
                {
                    "results": [
                        {
                            "ruleId": "CWE-78:CommandInjection",
                            "properties": {
                                "checkerId": "taint_flow_python_input",
                                "ruleName": "cmd_inj",
                                "cweTag": "CWE-78:CommandInjection",
                                "entrypoint": {
                                    "filePath": "app/routes.py",
                                    "functionName": "api_ping",
                                    "attribute": "HTTP",
                                },
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/helper.py"},
                                        "region": {
                                            "startLine": 4,
                                            "endLine": 4,
                                            "snippet": {"text": "return os.system(host)"},
                                        },
                                    }
                                }
                            ],
                            "codeFlows": [
                                {
                                    "threadFlows": [
                                        {
                                            "locations": [
                                                _sarif_hop(
                                                    "Source",
                                                    "app/routes.py",
                                                    3,
                                                    "def api_ping(host: str):",
                                                ),
                                                _sarif_hop(
                                                    "Sink",
                                                    "app/helper.py",
                                                    4,
                                                    "return os.system(host)",
                                                ),
                                            ]
                                        }
                                    ]
                                }
                            ],
                        },
                        {
                            "ruleId": "CWE-22:PathTraversal",
                            "properties": {
                                "checkerId": "taint_flow_python_input",
                                "ruleName": "path_trav",
                                "cweTag": "CWE-22:PathTraversal",
                                "entrypoint": {
                                    "filePath": "app/routes.py",
                                    "functionName": "api_doc",
                                    "attribute": "HTTP",
                                },
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/helper.py"},
                                        "region": {
                                            "startLine": 7,
                                            "endLine": 7,
                                            "snippet": {"text": "return open(name).read()"},
                                        },
                                    }
                                }
                            ],
                            "codeFlows": [
                                {
                                    "threadFlows": [
                                        {
                                            "locations": [
                                                _sarif_hop(
                                                    "Source",
                                                    "app/routes.py",
                                                    6,
                                                    "def api_doc(name: str):",
                                                ),
                                                _sarif_hop(
                                                    "Sink",
                                                    "app/helper.py",
                                                    7,
                                                    "return open(name).read()",
                                                ),
                                            ]
                                        }
                                    ]
                                }
                            ],
                        },
                    ]
                }
            ],
        }
        sarif_file = tmp_path / "two_findings_fixture.sarif"
        sarif_file.write_text(json.dumps(sarif_doc), encoding="utf-8")
        body = (
            "import json, pathlib, shutil, sys\n"
            "out = pathlib.Path(sys.argv[1])\n"
            f"shutil.copyfile({str(sarif_file)!r}, out / 'report.sarif')\n"
            "(out / 'scan_summary.json').write_text("
            "json.dumps({'filesScanned': 2, 'findingsCount': 2}))\n"
        )
    else:
        raise ValueError(mode)
    script.write_text(body, encoding="utf-8")
    return script


def _settings(tmp_path: Path, *, max_calls: int = 20, max_tokens: int = 100_000) -> Settings:
    return Settings(
        fast=[Endpoint(base_url="http://127.0.0.1:9999/v1", model="fast-model")],
        strong=[Endpoint(base_url="http://127.0.0.1:9999/v1", model="strong-model")],
        max_llm_calls=max_calls,
        max_total_tokens=max_tokens,
        cache_path=tmp_path / "cache" / "gw.db",
    )


def _chat_ok(payload: dict[str, object], tokens: int = 100) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": tokens // 2,
                "completion_tokens": tokens - tokens // 2,
                "total_tokens": tokens,
            },
        },
    )


def test_zero_findings_short_circuits_with_zero_llm_calls(tmp_path: Path) -> None:
    repo = _seed_vulnerable_repo(tmp_path)
    script = _make_sim_engine_script(tmp_path, "zero_ok")
    calls = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(500)

    settings = _settings(tmp_path)
    with TieredModelGateway(
        settings, target=repo, transport=httpx.MockTransport(handler), sleep=lambda _: None
    ) as gw:
        pipeline = AuditPipeline(settings, runner=YasaPythonRunner(settings), gateway=gw)
        report = pipeline.run(
            repo,
            base_dir=REPO_ROOT,
            skip_binary_check=True,
            yasa_version_override="0.2.30-sim",
            command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
        )

    assert report.run_status == "COMPLETED"
    assert report.findings == []
    assert report.verdicts == []
    assert report.telemetry.llm_calls_used == 0
    assert calls == 0


def test_invalid_output_never_short_circuits_as_completed(tmp_path: Path) -> None:
    repo = _seed_vulnerable_repo(tmp_path)
    script = _make_sim_engine_script(tmp_path, "invalid_output")
    settings = _settings(tmp_path)
    pipeline = AuditPipeline(settings, runner=YasaPythonRunner(settings))
    report = pipeline.run(
        repo,
        base_dir=REPO_ROOT,
        skip_binary_check=True,
        command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
    )
    assert report.run_status == "INVALID_OUTPUT"
    assert report.scan_diagnostics.run_status == "INVALID_OUTPUT"
    assert report.telemetry.llm_calls_used == 0


def test_hallucination_retry_recovery_and_second_failure_downgrade(tmp_path: Path) -> None:
    repo = _seed_vulnerable_repo(tmp_path)
    script = _make_sim_engine_script(tmp_path, "two_findings")
    strong_calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal strong_calls
        body = json.loads(req.content)
        model = body["model"]
        if model == "fast-model":
            return _chat_ok(
                {"drop_as_false_positive": False, "confidence": 0.4, "reason": "Needs critic"}
            )
        strong_calls += 1
        # Finding 1: attempt 1 hallucinates path, attempt 2 passes (hallucination_rejected=True)
        if strong_calls == 1:
            return _chat_ok(
                {
                    "status": "HIGH_CONFIDENCE",
                    "confidence": 0.9,
                    "falsification_summary": "No sanitizer found.",
                    "evidence": [
                        {
                            "file_path": "app/fabricated.py",
                            "start_line": 4,
                            "end_line": 4,
                            "symbol_or_quote": "os.system",
                            "reason": "Wrong path",
                        }
                    ],
                    "checklist": [],
                    "remediation_suggestion": "Use subprocess.run([...], shell=False).",
                }
            )
        if strong_calls == 2:
            return _chat_ok(
                {
                    "status": "HIGH_CONFIDENCE",
                    "confidence": 0.92,
                    "falsification_summary": "Direct os.system call without sanitizer.",
                    "evidence": [
                        {
                            "file_path": "app/helper.py",
                            "start_line": 4,
                            "end_line": 4,
                            "symbol_or_quote": "os.system(host)",
                            "reason": "Direct shell sink",
                        }
                    ],
                    "checklist": [
                        {
                            "question": "Is api_ping reachable by untrusted callers?",
                            "file_path": "app/routes.py",
                            "line": 3,
                            "expected_if_vulnerable": "YES",
                        }
                    ],
                    "remediation_suggestion": "Use subprocess.run([...], shell=False).",
                }
            )
        # Finding 2: both attempts hallucinate symbol -> forced NEEDS_REVIEW_UNVERIFIED
        return _chat_ok(
            {
                "status": "HIGH_CONFIDENCE",
                "confidence": 0.85,
                "falsification_summary": "Unvalidated file open.",
                "evidence": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 7,
                        "end_line": 7,
                        "symbol_or_quote": "nonexistent_call()",
                        "reason": "Fabricated",
                    }
                ],
                "checklist": [],
                "remediation_suggestion": "Validate Path.resolve() prefix.",
            }
        )

    settings = _settings(tmp_path)
    with TieredModelGateway(
        settings, target=repo, transport=httpx.MockTransport(handler), sleep=lambda _: None
    ) as gw:
        pipeline = AuditPipeline(settings, runner=YasaPythonRunner(settings), gateway=gw)
        report = pipeline.run(
            repo,
            base_dir=REPO_ROOT,
            skip_binary_check=True,
            command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
        )

    assert report.run_status == "COMPLETED"
    assert len(report.verdicts) == 2
    v1, v2 = report.verdicts
    assert v1.status == "HIGH_CONFIDENCE"
    assert v1.verification_status == "PASSED"
    assert v1.hallucination_rejected is True  # Rejected once before recovery
    assert v2.status == "NEEDS_REVIEW_UNVERIFIED"
    assert v2.verification_status == "FAILED"
    assert v2.hallucination_rejected is True
    assert report.telemetry.hallucination_rejected_count == 2


def test_llm_error_and_budget_skipped_use_nullable_fields_and_partial_run(tmp_path: Path) -> None:
    repo = _seed_vulnerable_repo(tmp_path)
    script = _make_sim_engine_script(tmp_path, "two_findings")
    call_num = 0

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal call_num
        call_num += 1
        # Finding 1 fails with 400 -> LLM_ERROR; budget (max_calls=1) trips -> BUDGET_SKIPPED
        return httpx.Response(400, json={"error": "bad request"})

    settings = _settings(tmp_path, max_calls=1)
    with TieredModelGateway(
        settings,
        target=repo,
        transport=httpx.MockTransport(handler),
        sleep=lambda _: None,
        max_retries=0,
    ) as gw:
        pipeline = AuditPipeline(settings, runner=YasaPythonRunner(settings), gateway=gw)
        report = pipeline.run(
            repo,
            base_dir=REPO_ROOT,
            skip_prefilter=True,
            skip_binary_check=True,
            command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
        )

    assert report.run_status == "PARTIAL"
    assert report.telemetry.budget_tripped is True
    assert len(report.verdicts) == 2

    v_err, v_skip = report.verdicts
    assert v_err.status == "LLM_ERROR"
    assert v_err.error_reason is not None
    assert v_err.confidence is None
    assert v_err.model_used is None
    assert v_err.falsification_summary is None
    assert v_err.verification_status == "NOT_APPLICABLE"

    assert v_skip.status == "BUDGET_SKIPPED"
    assert v_skip.error_reason is not None
    assert v_skip.confidence is None
    assert v_skip.model_used is None
    assert v_skip.verification_status == "NOT_APPLICABLE"


def test_single_shot_defers_cache_until_substance_and_evidence_verified(tmp_path: Path) -> None:
    import sqlite3

    repo = _seed_vulnerable_repo(tmp_path)
    script = _make_sim_engine_script(tmp_path, "two_findings")
    calls = 0

    def always_stub(_req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return _chat_ok(
            {
                "status": "HIGH_CONFIDENCE",
                "confidence": 0.9,
                "falsification_summary": "placeholder",
                "remediation_suggestion": "placeholder",
                "evidence": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 4,
                        "end_line": 4,
                        "symbol_or_quote": "os.system",
                        "reason": "Direct sink",
                    }
                ],
                "checklist": [],
            }
        )

    settings = _settings(tmp_path).model_copy(update={"audit_mode": "single_shot"})
    with TieredModelGateway(
        settings, target=repo, transport=httpx.MockTransport(always_stub), sleep=lambda _: None
    ) as gw:
        pipeline = AuditPipeline(settings, runner=YasaPythonRunner(settings), gateway=gw)
        report = pipeline.run(
            repo,
            base_dir=REPO_ROOT,
            skip_prefilter=True,
            skip_binary_check=True,
            command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
        )

    assert calls == 4  # 2 findings * (initial + 1 repair attempt)
    v = report.verdicts[0]
    assert v.status == "NEEDS_REVIEW_UNVERIFIED"
    assert v.verification_status == "FAILED"
    assert v.hallucination_rejected is False  # Pure stub rejection must NOT pollute hallucination
    # Unverified stub MUST NOT be written into SQLite cache!
    if settings.cache_path.exists():
        with sqlite3.connect(settings.cache_path) as db:
            assert db.execute("SELECT count(*) FROM gateway_cache").fetchone()[0] == 0

    # Now verify recovery caches ONLY the passing repaired response and keeps hallucination=False
    calls_ok = 0

    def stub_then_ok(_req: httpx.Request) -> httpx.Response:
        nonlocal calls_ok
        calls_ok += 1
        is_stub = calls_ok in {1, 3}
        is_second_finding = calls_ok >= 3
        return _chat_ok(
            {
                "status": "HIGH_CONFIDENCE",
                "confidence": 0.92,
                "falsification_summary": (
                    "placeholder"
                    if is_stub
                    else "User input flows directly into sink without guard."
                ),
                "remediation_suggestion": (
                    "placeholder" if is_stub else "Use strict allowlist and safe API."
                ),
                "evidence": [
                    {
                        "file_path": "app/helper.py",
                        "start_line": 7 if is_second_finding else 4,
                        "end_line": 7 if is_second_finding else 4,
                        "symbol_or_quote": "open(name)" if is_second_finding else "os.system",
                        "reason": "Direct sink",
                    }
                ],
                "checklist": [
                    {
                        "question": "Confirm route is externally reachable?",
                        "file_path": "app/routes.py",
                        "line": 6 if is_second_finding else 3,
                        "expected_if_vulnerable": "YES",
                    }
                ],
            }
        )

    settings2 = _settings(tmp_path / "ok_run").model_copy(update={"audit_mode": "single_shot"})
    with TieredModelGateway(
        settings2, target=repo, transport=httpx.MockTransport(stub_then_ok), sleep=lambda _: None
    ) as gw2:
        pipeline2 = AuditPipeline(settings2, runner=YasaPythonRunner(settings2), gateway=gw2)
        report2 = pipeline2.run(
            repo,
            base_dir=REPO_ROOT,
            skip_prefilter=True,
            skip_binary_check=True,
            command_builder=lambda _s, _r, out: [sys.executable, str(script), str(out)],
        )
    assert report2.verdicts[0].status == "HIGH_CONFIDENCE"
    assert report2.verdicts[0].verification_status == "PASSED"
    assert report2.verdicts[0].hallucination_rejected is False
    assert report2.verdicts[1].status == "HIGH_CONFIDENCE"
    assert report2.verdicts[1].verification_status == "PASSED"
    assert report2.verdicts[1].hallucination_rejected is False
    with sqlite3.connect(settings2.cache_path) as db:
        assert db.execute("SELECT count(*) FROM gateway_cache").fetchone()[0] == 2
