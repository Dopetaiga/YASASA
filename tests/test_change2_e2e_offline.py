"""Task 6.1 Required Gate: Offline deterministic Change 2 E2E regression."""

from __future__ import annotations

import json
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path

import httpx
import yaml

from yasa_agent.cli import execute_eval, execute_evolve
from yasa_agent.eval.dataset import load_benchmark_manifest
from yasa_agent.eval.models import EvalReport, EvolutionRunReport
from yasa_agent.rsi.attribution import HoldoutLeakageError, assert_train_cases_only

REPO_ROOT = Path(__file__).resolve().parent.parent
OFFLINE_MANIFEST = REPO_ROOT / "benchmarks" / "offline_mvp_pairs" / "manifest.yaml"


class _SvgInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.svg_count = 0
        self.script_count = 0
        self.event_attrs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "svg":
            self.svg_count += 1
        if tag == "script":
            self.script_count += 1
        for name, _ in attrs:
            if name.lower().startswith("on"):
                self.event_attrs.append(name)


def _make_offline_sim_yasa(tmp_path: Path) -> Path:
    script = tmp_path / "sim_e2e_yasa.py"
    script.write_text(
        """
import json, pathlib, sys
src_dir = pathlib.Path(sys.argv[1])
rule_file = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
rules = json.loads(rule_file.read_text(encoding="utf-8"))
sinks = rules[0].get("sinks", {}).get("FuncCallTaintSink", [])
results = []
parse_failed = False

for py_file in sorted(src_dir.rglob("*.py")):
    rel = py_file.relative_to(src_dir).as_posix()
    text = py_file.read_text(encoding="utf-8")
    if "except ValueError, KeyError:" in text:
        print(f"Failed to parse file: {py_file}")
        parse_failed = True
        continue
    safe_markers = (
        "ALLOWED", "COMMANDS =", "FILES =", "ENDPOINTS =", "JOBS =", "REPORTS =", "URLS ="
    )
    if any(m in text for m in safe_markers):
        continue
    for sink in sinks:
        fsig = sink["fsig"]
        if f"{fsig}(" in text:
            for idx, line in enumerate(text.splitlines(), 1):
                if f"{fsig}(" in line:
                    loc = {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"file:///{rel}"},
                            "region": {"startLine": idx, "endLine": idx, "snippet": {"text": line}},
                        }
                    }
                    hop = {"location": {"message": {"text": "Sink"}, **loc}}
                    ep = {"filePath": f"/{rel}", "functionName": "handler", "attribute": "HTTP"}
                    results.append({
                        "ruleId": sink["attribute"],
                        "entrypoint": ep,
                        "sinkInfo": {"sinkRule": fsig, "sinkAttribute": [sink["attribute"]]},
                        "locations": [loc],
                        "codeFlows": [{"threadFlows": [{"locations": [hop]}]}],
                    })

sarif = {"version": "2.1.0", "runs": [{"results": results}]}
summary = {"fileCount": 1, "findingCount": len(results)}
(out_dir / "report.sarif").write_text(json.dumps(sarif))
(out_dir / "scan_summary.json").write_text(json.dumps(summary))
""",
        encoding="utf-8",
    )
    return script


def _mock_gateway_handler(req: httpx.Request) -> httpx.Response:
    prompt = json.loads(req.content)["messages"][0]["content"]
    if "single-pass static review" in prompt.lower():
        vuln = not any(
            k in prompt
            for k in (
                "ALLOWED",
                "COMMANDS =",
                "FILES =",
                "ENDPOINTS =",
                "JOBS =",
                "REPORTS =",
                "URLS =",
            )
        )
        payload = {
            "vulnerable": vuln,
            "confidence": 0.85,
            "summary": "Single-pass review",
            "line": 4,
            "symbol": "sink",
        }
    else:
        # Match actual symbol present in helper.py snippet
        sym = "os.system"
        line = 5
        for cand in (
            "shell_exec_tool",
            "urllib.request.urlopen",
            "requests.get",
            "io.open",
            "open(",
            "os.system",
        ):
            if cand in prompt:
                sym = cand.rstrip("(")
                break
        for raw_line in prompt.splitlines():
            if sym in raw_line and raw_line.startswith("L000"):
                line = int(raw_line[1:5])
                break
        payload = {
            "status": "HIGH_CONFIDENCE",
            "confidence": 0.93,
            "falsification_summary": "Untrusted input reaches sink directly.",
            "evidence": [
                {
                    "file_path": "app/helper.py",
                    "start_line": line,
                    "end_line": line,
                    "symbol_or_quote": sym,
                    "reason": "Direct sink call",
                }
            ],
            "checklist": [],
            "remediation_suggestion": "Validate against an allowlist.",
        }
    return httpx.Response(
        200,
        json={
            "choices": [{"message": {"content": json.dumps(payload)}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 60, "completion_tokens": 30, "total_tokens": 90},
        },
    )


def test_change2_offline_e2e_four_baselines_rsi_and_svg_reports(tmp_path: Path) -> None:
    work = tmp_path / "work"
    shutil.copytree(REPO_ROOT / "artifacts" / "rules", work / "artifacts" / "rules")
    shutil.copytree(REPO_ROOT / "artifacts" / "playbooks", work / "artifacts" / "playbooks")
    sim = _make_offline_sim_yasa(tmp_path)

    # Holdout guard verification on bundled 7/3 manifest
    bench = load_benchmark_manifest(OFFLINE_MANIFEST)
    try:
        assert_train_cases_only(bench, bench.holdout_cases)
        raise AssertionError("Holdout should have been rejected")
    except HoldoutLeakageError:
        pass

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        yaml.safe_dump(
            {
                "strong": [{"base_url": "http://127.0.0.1:3425/v1", "model": "mock-strong"}],
                "eval_max_llm_calls": 100,
                "evolve_max_llm_calls": 100,
                "proposer_mode": "deterministic",
                "cache_path": str(tmp_path / "cache" / "e2e2.db"),
            }
        ),
        encoding="utf-8",
    )

    # 1. Run 3-baseline eval -> verifies SVG bar chart & EvalReport round-trip
    eval_out = tmp_path / "eval_out"
    code_e, _lines_e, eval_rep = execute_eval(
        OFFLINE_MANIFEST,
        output_dir=eval_out,
        config_path=cfg,
        baselines=("pure_yasa_default", "single_pass_llm", "yasa_agent_round_0"),
        base_dir=work,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_gateway_handler),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code_e in {0, 4}  # PARTIAL due to train-engine-parse-gap
    assert eval_rep is not None
    eval_dir = eval_out / eval_rep.run_id
    EvalReport.model_validate_json((eval_dir / "eval_report.json").read_text(encoding="utf-8"))
    eval_html = (eval_dir / "eval_report.html").read_text(encoding="utf-8")
    inspector = _SvgInspector()
    inspector.feed(eval_html)
    assert inspector.svg_count >= 1
    assert inspector.script_count == 0
    assert inspector.event_attrs == []

    # 2. Run controlled RSI evolve -> Round 1 adds shell_exec_tool & improves BOTH train & holdout!
    evo_out = tmp_path / "evo_out"
    code_r, _lines_r, evo_rep = execute_evolve(
        OFFLINE_MANIFEST,
        output_dir=evo_out,
        config_path=cfg,
        max_rounds=2,
        dry_run=False,
        base_dir=work,
        skip_prefilter=True,
        transport=httpx.MockTransport(_mock_gateway_handler),
        skip_binary_check=True,
        yasa_version_override="0.2.30-sim",
        command_builder=lambda s, r, o: [sys.executable, str(sim), str(s), str(r), str(o)],
    )
    assert code_r in {0, 4}
    assert evo_rep is not None
    assert evo_rep.initial_baseline is not None
    assert evo_rep.final_baseline is not None
    assert evo_rep.final_baseline.train.f1 > evo_rep.initial_baseline.train.f1
    assert evo_rep.final_baseline.holdout.f1 > evo_rep.initial_baseline.holdout.f1
    assert evo_rep.rounds[0].decision == "ACCEPTED"
    assert evo_rep.rounds[0].committed is True
    assert any(lead.case_id == "train-engine-parse-gap" for lead in evo_rep.upstream_leads)

    evo_dir = evo_out / evo_rep.run_id
    EvolutionRunReport.model_validate_json(
        (evo_dir / "evolution_report.json").read_text(encoding="utf-8")
    )
    leads_md = (evo_dir / "yasa_engine_leads.md").read_text(encoding="utf-8")
    assert "train-engine-parse-gap" in leads_md
    evo_html = (evo_dir / "evolution_report.html").read_text(encoding="utf-8")
    inspector2 = _SvgInspector()
    inspector2.feed(evo_html)
    assert inspector2.svg_count >= 1
    assert inspector2.script_count == 0
    assert inspector2.event_attrs == []
