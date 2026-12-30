"""Tests for Stage 2 MAP agent tier routing, cache isolation, and graceful fallback."""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from yasasa.artifacts import load_rule_bundle
from yasasa.config import Endpoint, Settings
from yasasa.gateway import TieredModelGateway
from yasasa.recon.map_agent import BoundedMapAgent
from yasasa.runner.staging import create_staging_view
from yasasa.tools import StagingFileSandbox


def _tool_reply(name: str, args: dict[str, object]) -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {"name": name, "arguments": json.dumps(args)},
                            }
                        ],
                    },
                    "finish_reason": "tool_calls",
                }
            ],
            "usage": {"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
        },
    )


def _setup_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "routes.py").write_text("def fetch(url):\n    return url\n", encoding="utf-8")
    return repo


def test_map_agent_tier_routing_and_cache_isolation(tmp_path: Path) -> None:
    repo = _setup_repo(tmp_path)
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        base_dir = Path(__file__).resolve().parent.parent
        bundle = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=base_dir)
        models_seen: list[str] = []

        def _handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content)
            models_seen.append(body["model"])
            return _tool_reply(
                "submit_map_profile",
                {
                    "repo_archetype": "web_api",
                    "entry_surfaces": [
                        {
                            "id": "e1",
                            "file_path": "app/routes.py",
                            "line_start": 1,
                            "line_end": 2,
                            "kind": "http_route",
                            "auth_note": "public",
                        }
                    ],
                    "trust_boundaries": [
                        {
                            "id": "tb1",
                            "name": "HTTP input",
                            "untrusted_source": "query.url",
                            "privileged_sink": "fetch",
                        }
                    ],
                    "sources": [],
                    "sinks": [],
                    "sanitizers": [],
                    "entrypoints": [],
                },
            )

        settings = Settings(
            fast=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="fast-m")],  # type: ignore[arg-type]
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=10,
            max_total_tokens=20_000,
        )
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(_handler),
            sleep=lambda _: None,
        ) as gw:
            agent_strong = BoundedMapAgent(gw, tier="strong", max_steps=4)
            res_strong = agent_strong.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=bundle,
                language="python",
                playbook_text="MAP playbook",
                playbook_hash="a" * 64,
            )
            assert res_strong.repo_archetype == "web_api"
            assert res_strong.tier_used == "strong"
            assert models_seen[-1] == "strong-m"

            agent_fast = BoundedMapAgent(gw, tier="fast", max_steps=4)
            res_fast = agent_fast.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=bundle,
                language="python",
                playbook_text="MAP playbook",
                playbook_hash="a" * 64,
            )
            assert res_fast.repo_archetype == "web_api"
            assert res_fast.tier_used == "fast"
            assert res_fast.cache_hit is False  # Distinct cache key per tier
            assert models_seen[-1] == "fast-m"
    finally:
        staging.cleanup()


def test_map_agent_failure_falls_back_to_mixed_and_base_rules(tmp_path: Path) -> None:
    repo = _setup_repo(tmp_path)
    staging = create_staging_view(repo, excluded_dirs=(), allowed_extensions=(".py",))
    try:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        base_dir = Path(__file__).resolve().parent.parent
        bundle = load_rule_bundle(["artifacts/rules/python_mvp_cwe.json"], base_dir=base_dir)

        def _timeout(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timeout")

        settings = Settings(
            strong=[Endpoint(base_url="http://127.0.0.1:9001/v1", model="strong-m")],  # type: ignore[arg-type]
            cache_path=tmp_path / "cache.db",
            max_llm_calls=10,
            max_total_tokens=20_000,
        )
        with TieredModelGateway(
            settings,
            target=repo,
            transport=httpx.MockTransport(_timeout),
            sleep=lambda _: None,
        ) as gw:
            agent = BoundedMapAgent(gw, tier="strong", max_steps=4)
            res = agent.run(
                staging=staging,
                sandbox=sandbox,
                base_bundle=bundle,
                language="python",
                playbook_text="MAP playbook",
                playbook_hash="b" * 64,
            )
            assert res.repo_archetype == "mixed"
            assert res.overlay_status == "FALLBACK_BASE"
            assert res.overlay is None
            assert res.fallback_reason is not None
    finally:
        staging.cleanup()
