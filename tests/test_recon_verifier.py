"""Unit tests for RuleOverlayVerifier source-anchor anti-hallucination guard."""

from __future__ import annotations

from pathlib import Path

from yasasa.recon.schemas import (
    OverlayEntrypointRule,
    OverlaySinkRule,
    RuleOverlaySubmission,
)
from yasasa.recon.verifier import RuleOverlayVerifier
from yasasa.runner.staging import create_staging_view


def test_verifier_accepts_real_anchor_within_tolerance(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "deploy" / "docker").mkdir(parents=True)
    bridge = repo / "deploy" / "docker" / "mcp_bridge.py"
    bridge.write_text(
        "\n".join(
            [
                "import httpx",
                "",
                "async def fetch(url: str):",
                "    async with httpx.AsyncClient() as client:",
                "        resp = await client.get(url)",
                "        return resp.text",
            ]
        )
        + "\n"
    )
    with create_staging_view(repo) as staging:
        verifier = RuleOverlayVerifier(line_tolerance=2)
        sub = RuleOverlaySubmission(
            sinks=[
                OverlaySinkRule(
                    fsig="httpx.AsyncClient.get",
                    args=[0],
                    cwe_tag="CWE-918:SSRF",
                    rationale="Async HTTP client fetches dynamic URL in bridge",
                    anchor_file="deploy/docker/mcp_bridge.py",
                    anchor_line=3,  # exact line is 5, within ±2 tolerance
                    anchor_symbol_or_quote="client.get(url)",
                )
            ],
            entrypoints=[
                OverlayEntrypointRule(
                    kind="HTTP",
                    file_path="deploy/docker/mcp_bridge.py",
                    func_name="fetch",
                    rationale="Exposed fetch handler accepts caller URL",
                    anchor_file="deploy/docker/mcp_bridge.py",
                    anchor_line=3,
                    anchor_symbol_or_quote="async def fetch",
                )
            ],
        )
        res = verifier.verify(
            sub,
            root_dir=staging.staging_dir,
            allowed_files=staging.model_accessible_files,
        )
        assert res.passed is True
        assert res.checked_count == 2
        assert res.failures == ()


def test_verifier_rejects_hallucinated_path_oob_line_mismatch_and_unauthorized_file(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import httpx\n\ndef go(u):\n    return httpx.get(u)\n")
    (repo / "notes.txt").write_text("httpx.get(u)\n")

    with create_staging_view(repo) as staging:
        verifier = RuleOverlayVerifier(line_tolerance=2)
        sub = RuleOverlaySubmission(
            sinks=[
                OverlaySinkRule(
                    fsig="a.b",
                    args=[0],
                    cwe_tag="CWE-918:SSRF",
                    rationale="Missing file anchor test case",
                    anchor_file="missing.py",
                    anchor_line=1,
                    anchor_symbol_or_quote="a.b",
                ),
                OverlaySinkRule(
                    fsig="c.d",
                    args=[0],
                    cwe_tag="CWE-918:SSRF",
                    rationale="Out of bounds line number test case",
                    anchor_file="app.py",
                    anchor_line=99,
                    anchor_symbol_or_quote="httpx.get",
                ),
                OverlaySinkRule(
                    fsig="e.f",
                    args=[0],
                    cwe_tag="CWE-918:SSRF",
                    rationale="Mismatched symbol quote test case",
                    anchor_file="app.py",
                    anchor_line=1,
                    anchor_symbol_or_quote="nonexistent_call",
                ),
                OverlaySinkRule(
                    fsig="g.h",
                    args=[0],
                    cwe_tag="CWE-918:SSRF",
                    rationale="Non-authorized txt file test case",
                    anchor_file="notes.txt",
                    anchor_line=1,
                    anchor_symbol_or_quote="httpx.get",
                ),
            ],
            entrypoints=[
                OverlayEntrypointRule(
                    kind="HTTP",
                    file_path="notes.txt",
                    func_name="go",
                    rationale="Entrypoint outside authorized source files",
                    anchor_file="app.py",
                    anchor_line=3,
                    anchor_symbol_or_quote="def go",
                )
            ],
        )
        res = verifier.verify(
            sub,
            root_dir=staging.staging_dir,
            allowed_files=staging.model_accessible_files,
        )
        assert res.passed is False
        assert res.checked_count == 5
        assert len(res.failures) == 5
