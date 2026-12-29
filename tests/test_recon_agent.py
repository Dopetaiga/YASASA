"""Unit tests for BoundedRepoReconAgent, recon_v1 playbook, cache reverify & Fail-Closed."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest

from yasasa.artifacts import DEFAULT_PLAYBOOK_RELATIVE_PATHS, load_playbooks, load_rule_bundle
from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.recon.agent import BoundedRepoReconAgent, load_recon_playbook
from yasasa.runner import create_staging_view
from yasasa.security import RedactionError, Redactor
from yasasa.tools import StagingFileSandbox

REPO_ROOT = Path(__file__).resolve().parent.parent


def _tool_reply(
    tool_name: str,
    args: dict[str, Any],
    *,
    call_id: str = "call_1",
    tokens: int = 120,
) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": call_id,
                                "type": "function",
                                "function": {
                                    "name": tool_name,
                                    "arguments": json.dumps(args),
                                },
                            }
                        ],
                    },
                }
            ],
            "usage": {
                "prompt_tokens": tokens // 2,
                "completion_tokens": tokens // 2,
                "total_tokens": tokens,
            },
        },
    )


def _mock_transport(
    handler: Callable[[int, dict[str, Any]], httpx.Response],
) -> httpx.MockTransport:
    calls = {"n": 0}

    def _fn(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        body = json.loads(request.content.decode("utf-8"))
        return handler(calls["n"], body)

    return httpx.MockTransport(_fn)


def _make_settings(
    tmp_path: Path, *, max_calls: int = 20, strong: list[Endpoint] | None = None
) -> Settings:
    return Settings(
        strong=(
            [Endpoint(base_url="http://127.0.0.1:8000/v1", model="strong-mock")]  # type: ignore[arg-type]
            if strong is None
            else strong
        ),
        max_llm_calls=max_calls,
        max_total_tokens=50_000,
        cache_path=tmp_path / "cache.db",
    )


def _make_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "deploy" / "docker").mkdir(parents=True)
    (repo / "pyproject.toml").write_text('[project]\nname = "demo"\ndependencies = ["httpx"]\n')
    (repo / "deploy" / "docker" / "mcp_bridge.py").write_text(
        "\n".join(
            [
                "import httpx",
                "",
                "async def fetch_url(url: str):",
                "    async with httpx.AsyncClient() as client:",
                "        return await client.get(url)",
            ]
        )
        + "\n"
    )
    return repo


def _valid_submission(line: int = 5, quote: str = "client.get(url)") -> dict[str, Any]:
    return {
        "sources": [],
        "sinks": [
            {
                "yasa_kind": "FuncCallTaintSink",
                "fsig": "httpx.AsyncClient.get",
                "args": [0],
                "cwe_tag": "CWE-918:SSRF",
                "rationale": "Async HTTP client fetches dynamic URL in MCP bridge",
                "anchor_file": "deploy/docker/mcp_bridge.py",
                "anchor_line": line,
                "anchor_symbol_or_quote": quote,
            }
        ],
        "sanitizers": [],
        "entrypoints": [],
    }


def test_recon_playbook_loads_without_changing_default_playbook_hashes() -> None:
    text, digest = load_recon_playbook(base_dir=REPO_ROOT)
    assert "rule_overlay_v1" in text
    assert len(digest) == 64

    default_pbs = load_playbooks(DEFAULT_PLAYBOOK_RELATIVE_PATHS, base_dir=REPO_ROOT)
    assert set(default_pbs.hashes.keys()) == {"prefilter", "critic"}


def test_recon_agent_converges_and_caches_with_anchor_reverify(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base_bundle = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    pb_text, pb_hash = load_recon_playbook(base_dir=REPO_ROOT)
    settings = _make_settings(tmp_path)

    def handler(n: int, _body: dict[str, Any]) -> httpx.Response:
        if n == 1:
            return _tool_reply("read_project_manifest", {"file_path": "pyproject.toml"})
        return _tool_reply("submit_rule_overlay", _valid_submission(), call_id="call_2")

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        with TieredModelGateway(
            settings, target=repo, transport=_mock_transport(handler), sleep=lambda _: None
        ) as gw:
            agent = BoundedRepoReconAgent(gw, max_steps=6)
            out1 = agent.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out1.status == "APPLIED"
            assert out1.cache_hit is False
            assert out1.overlay is not None
            assert out1.overlay.sinks[0].fsig == "httpx.AsyncClient.get"
            assert gw.budget.llm_calls_used == 2

            # Second run hits RULE_RECON cache with 0 LLM requests and re-verifies anchor
            out2 = agent.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out2.status == "CACHE_HIT"
            assert out2.cache_hit is True
            assert gw.budget.llm_calls_used == 2

        # Corrupt staged source file so anchor re-verification MUST fail on cache hit!
        (staging.staging_dir / "deploy" / "docker" / "mcp_bridge.py").write_text("pass\n")
        with TieredModelGateway(
            settings, target=repo, transport=_mock_transport(handler), sleep=lambda _: None
        ) as gw:
            agent = BoundedRepoReconAgent(gw, max_steps=6)
            out3 = agent.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out3.status == "FALLBACK_BASE"
            assert out3.overlay is None
            assert out3.fallback_reason == "CACHE_REVERIFY_FAILED"
            assert gw.budget.llm_calls_used == 0


def test_recon_agent_anchor_repair_once_and_double_fail_fallback(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base_bundle = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    pb_text, pb_hash = load_recon_playbook(base_dir=REPO_ROOT)
    settings = _make_settings(tmp_path)

    # First hallucinated anchor -> repaired on second attempt -> APPLIED
    def repair_ok(n: int, _body: dict[str, Any]) -> httpx.Response:
        if n == 1:
            return _tool_reply(
                "submit_rule_overlay", _valid_submission(line=5, quote="wrong_quote")
            )
        return _tool_reply(
            "submit_rule_overlay", _valid_submission(line=5, quote="client.get(url)"), call_id="c2"
        )

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        with TieredModelGateway(
            settings, target=repo, transport=_mock_transport(repair_ok), sleep=lambda _: None
        ) as gw:
            out = BoundedRepoReconAgent(gw, max_steps=6).run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out.status == "APPLIED"
            assert out.verifier_rejected_once is True

    # Two consecutive hallucinated anchors -> FALLBACK_BASE, not cached!
    settings2 = _make_settings(tmp_path / "run2")

    def repair_fail(n: int, _body: dict[str, Any]) -> httpx.Response:
        return _tool_reply(
            "submit_rule_overlay", _valid_submission(line=5, quote="never_here"), call_id=f"c{n}"
        )

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        with TieredModelGateway(
            settings2, target=repo, transport=_mock_transport(repair_fail), sleep=lambda _: None
        ) as gw:
            out = BoundedRepoReconAgent(gw, max_steps=6).run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out.status == "FALLBACK_BASE"
            assert out.overlay is None
            assert out.fallback_reason == "VERIFIER_FAILED"
            assert gw.cache.excluded == 1


def test_recon_agent_no_strong_max_steps_budget_and_redaction_fail_closed(tmp_path: Path) -> None:
    repo = _make_repo(tmp_path)
    base_bundle = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=REPO_ROOT)
    pb_text, pb_hash = load_recon_playbook(base_dir=REPO_ROOT)

    with create_staging_view(repo) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)

        # Missing strong endpoint -> FALLBACK_BASE without calling LLM
        no_strong = _make_settings(tmp_path / "ns", strong=[])
        with TieredModelGateway(no_strong, target=repo, sleep=lambda _: None) as gw:
            out = BoundedRepoReconAgent(gw, max_steps=6).run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out.status == "FALLBACK_BASE"
            assert out.fallback_reason == "NO_STRONG_ENDPOINT"

        # Budget tripped -> FALLBACK_BASE + budget_tripped=True
        tiny_budget = _make_settings(tmp_path / "tb", max_calls=0)
        with TieredModelGateway(
            tiny_budget,
            target=repo,
            transport=_mock_transport(lambda n, _: _tool_reply("list_repo_files", {})),
            sleep=lambda _: None,
        ) as gw:
            out = BoundedRepoReconAgent(gw, max_steps=6).run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out.status == "FALLBACK_BASE"
            assert out.fallback_reason == "BUDGET_EXCEEDED"
            assert out.budget_tripped is True

        # Max steps exceeded -> FALLBACK_BASE
        s_steps = _make_settings(tmp_path / "ms")
        with TieredModelGateway(
            s_steps,
            target=repo,
            transport=_mock_transport(
                lambda n, _: _tool_reply("list_repo_files", {}, call_id=f"c{n}")
            ),
            sleep=lambda _: None,
        ) as gw:
            out = BoundedRepoReconAgent(gw, max_steps=1).run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=base_bundle,
                language="python",
                playbook_text=pb_text,
                playbook_hash=pb_hash,
            )
            assert out.status == "FALLBACK_BASE"
            assert out.overlay is None

        # RedactionError MUST propagate Fail-Closed immediately!
        s_red = _make_settings(tmp_path / "rd")
        orig = Redactor.text
        Redactor.text = lambda self, v: (_ for _ in ()).throw(RedactionError("boom"))  # type: ignore[method-assign]
        try:
            with TieredModelGateway(
                s_red,
                target=repo,
                transport=_mock_transport(
                    lambda n, _: _tool_reply(
                        "read_project_manifest", {"file_path": "pyproject.toml"}
                    )
                ),
                sleep=lambda _: None,
            ) as gw:
                with pytest.raises(RedactionError):
                    BoundedRepoReconAgent(gw, max_steps=6).run(
                        staging=staging,
                        sandbox=sandbox,
                        base_bundle=base_bundle,
                        language="python",
                        playbook_text=pb_text,
                        playbook_hash=pb_hash,
                    )
        finally:
            Redactor.text = orig  # type: ignore[method-assign]
