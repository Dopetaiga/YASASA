"""Unit tests for Channel B 0-Token deterministic Sink fallback scanner."""

from __future__ import annotations

from pathlib import Path

from yasasa.artifacts import default_rule_path_for_language, load_rule_bundle
from yasasa.languages import JAVASCRIPT_PROFILE, PYTHON_PROFILE
from yasasa.models import NormalizedFinding, TraceHop, compute_finding_id
from yasasa.runner import create_staging_view
from yasasa.runner.sink_fallback import (
    FALLBACK_CHECKER_ID,
    scan_deterministic_sink_fallback,
)
from yasasa.tools import StagingFileSandbox

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_python_sink_fallback_resolves_aliases_filters_constants_and_dict_get(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "py_fb"
    (repo / "src").mkdir(parents=True)
    (repo / ".env").write_text("SECRET=EnvShouldNeverBeScanned123\n", encoding="utf-8")
    (repo / "src" / "app.py").write_text(
        "\n".join(
            [
                "import subprocess as sp",
                "",
                "def safe_status(mapping: dict[str, str], key: str) -> str:",
                "    sp.run(['git', 'status'], shell=False)",
                "    return mapping.get(key, '')",
                "",
                "def danger_run(user_cmd: str):",
                "    return sp.run(user_cmd, shell=True)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)

    assert len(res.findings) == 1
    f = res.findings[0]
    assert f.checker_id == FALLBACK_CHECKER_ID
    assert f.entrypoint_attr == "SinkFallback"
    assert f.sink_file == "src/app.py"
    assert f.sink_line == 8
    assert f.sink_rule == "subprocess.run"
    assert f.entrypoint_func == "danger_run"


def test_jsts_sink_fallback_aliases_templates_regex_exclusion_and_dedup_priority(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "ts_fb"
    (repo / "packages" / "host" / "src").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "openspec" / "harness").mkdir(parents=True)
    (repo / "packages" / "host" / "src" / "secrets.ts").write_text(
        "import { exec } from 'child_process'; export const x = exec(secret);\n",
        encoding="utf-8",
    )
    (repo / "packages" / "host" / "src" / "exec.ts").write_text(
        "\n".join(
            [
                "import { exec as runCmd } from 'node:child_process';",
                "export function safeStuff(line: string) {",
                "  const m = /foo/.exec(line);",
                "  runCmd(`git status`);",
                "  return m;",
                "}",
                "export function runUser(arg: string) {",
                "  return runCmd(`git ${arg}`);",
                "}",
                "export function alreadyFoundByA(arg: string) {",
                "  return runCmd('echo ' + arg);",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "dev.ts").write_text(
        "import { exec } from 'child_process';\nexport function dev(a: string) { exec(a); }\n",
        encoding="utf-8",
    )
    (repo / "openspec" / "harness" / "check.ts").write_text(
        "import { exec } from 'child_process';\nexport function h(a: string) { exec(a); }\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("javascript")], base_dir=REPO_ROOT
    ).merged_rules

    existing_a = [
        NormalizedFinding(
            finding_id=compute_finding_id(
                "packages/host/src/route.ts",
                "handler",
                "packages/host/src/exec.ts",
                11,
                "child_process.exec",
            ),
            cwe_tag="CWE-78:CommandInjection",
            rule_name="child_process.exec",
            sink_rule="child_process.exec",
            checker_id="taint_flow_js_input",
            entrypoint_file="packages/host/src/route.ts",
            entrypoint_func="handler",
            entrypoint_attr="HTTP",
            sink_file="packages/host/src/exec.ts",
            sink_line=11,
            hops=[
                TraceHop(
                    role="SINK",
                    file_path="packages/host/src/exec.ts",
                    start_line=11,
                    end_line=11,
                    snippet="return runCmd('echo ' + arg);",
                )
            ],
        )
    ]

    with create_staging_view(
        repo, allowed_extensions=JAVASCRIPT_PROFILE.source_extensions
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(
            sandbox,
            rules,
            existing_channel_a=existing_a,
            max_candidates=2,
        )

    # Under model_access_v3, ordinary `.ts` files including secrets.ts are accessible
    # (content-redacted by redaction_v4). Regex .exec, static template & Channel A line 11
    # remain excluded; packages/host/src/exec.ts:8 prioritized over scripts/ & openspec/.
    assert res.total_matched_before_cap == 4
    assert res.truncated_by_cap is True
    assert len(res.findings) == 2
    assert res.findings[0].sink_file == "packages/host/src/exec.ts"
    assert res.findings[0].sink_line == 8
    assert res.findings[0].entrypoint_func == "runUser"


def test_python_http_receiver_blacklist_preserves_pathlib_and_unconventional_http_client(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "py_http_recv"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "web.py").write_text(
        "\n".join(
            [
                "import aiohttp",
                "from pathlib import Path",
                "",
                "async def handle(handlers, headers, s, url, cfg_path):",
                "    h = handlers.get(url)",
                "    hdr = headers.get('x-test')",
                "    resp = await s.get(url)",
                "    with Path(cfg_path).open('w') as f:",
                "        f.write('ok')",
                "    return h, hdr, resp",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)

    hit_lines = {(f.sink_file, f.sink_line, f.sink_rule) for f in res.findings}
    # handlers.get & headers.get filtered out; s.get & Path.open('w') preserved!
    assert ("app/web.py", 5, "aiohttp.ClientSession.get") not in hit_lines
    assert ("app/web.py", 6, "aiohttp.ClientSession.get") not in hit_lines
    assert ("app/web.py", 7, "aiohttp.ClientSession.get") in hit_lines
    assert any(ln == 8 and rule == "pathlib.Path.open" for _, ln, rule in hit_lines)


def test_soft_risk_tiering_surface_ranking_and_layered_diversity_quota(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "dulwich_like"
    (repo / "pkg").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)

    # Alphabetically early non-network file with 4 Tier-3 shell=False list calls
    (repo / "pkg" / "filters.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "def f1(a): subprocess.run(['git', a], shell=False)",
                "def f2(a): subprocess.run(['git', a], shell=False)",
                "def f3(a): subprocess.run(['git', a], shell=False)",
                "def f4(a): subprocess.run(['git', a], shell=False)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Non-surface file with 'auth'/'view'/'server' substrings -> MUST NOT be promoted
    (repo / "pkg" / "author_review_observer.py").write_text(
        "def read_note(p): return open(p).read()\n",
        encoding="utf-8",
    )
    # Alphabetically late high-surface network file with 3 high-risk sinks (Tier 0 + Tier 1)
    (repo / "pkg" / "web.py").write_text(
        "\n".join(
            [
                "import subprocess, urllib.request",
                "def run_sh(cmd): subprocess.run(['/bin/sh', '-c', cmd])",
                "def fetch_remote(u): urllib.request.urlopen(u)",
                "def save_file(p): open(p, 'w')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Second high-surface file with Tier 0 dynamic shell=var
    (repo / "pkg" / "client.py").write_text(
        "\n".join(
            [
                "import subprocess",
                "def run_dyn(cmd, flag): subprocess.run(['git', cmd], shell=flag)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    # Low-priority script that must NEVER displace production 3rd hit
    (repo / "scripts" / "web_dev.py").write_text(
        "import os\ndef dev(c): os.system(c)\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=5)

    files = [f.sink_file for f in res.findings]
    # First 3 hits must come from high-surface client.py & web.py (with per-file cap=2 in Pass 1!)
    assert files[:3] == ["pkg/client.py", "pkg/web.py", "pkg/web.py"]
    # scripts/web_dev.py must NOT displace production hits when cap=5
    assert "scripts/web_dev.py" not in files
    # author_review_observer.py is surface_rank=1 (Tier 2 read) and ranks ahead of Tier-3 filters.py
    assert "pkg/author_review_observer.py" in files


def test_jsts_spawn_shell_string_vs_const_binary_and_writefile_risk_tiers(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "js_tiers"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "server.ts").write_text(
        "\n".join(
            [
                "import { spawn } from 'node:child_process';",
                "import fs from 'node:fs';",
                "export function safeBin(arg: string) { spawn('git', [arg]); }",
                "export function writeOut(p: string) { fs.promises.writeFile(p, 'x'); }",
                "export function shSpawn(a: string) { spawn('git', [a], { shell: '/bin/sh' }); }",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rules = load_rule_bundle(
        [default_rule_path_for_language("javascript")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(
        repo, allowed_extensions=JAVASCRIPT_PROFILE.source_extensions
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=3, max_per_file=3)

    lines = [f.sink_line for f in res.findings]
    # Tier 0 (shSpawn L5) > Tier 1 (writeOut L4) > Tier 3 (safeBin L3)
    assert lines == [5, 4, 3]


def test_fallback_respects_cumulative_scan_byte_budget_and_timeout(
    tmp_path: Path,
    monkeypatch,
) -> None:
    from yasasa.runner import sink_fallback as sf

    repo = tmp_path / "budget_repo"
    (repo / "src").mkdir(parents=True)
    pad = "# " + ("a" * 1800) + "\n"
    for i in range(4):
        (repo / "src" / f"m{i}.py").write_text(
            f"import os\n{pad}def f(x): os.system(x)\n",
            encoding="utf-8",
        )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules

    monkeypatch.setattr(sf, "MAX_FALLBACK_SCAN_BYTES", 3000)
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)
    assert res.scan_limit_hit is True
    assert len(res.findings) == 1  # 2nd file would exceed 3000-byte pre-read budget

    # Cooperative timeout via expired deadline
    monkeypatch.setattr(sf, "MAX_FALLBACK_SCAN_BYTES", 2 * 1024 * 1024)
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res_to = scan_deterministic_sink_fallback(
            sandbox, rules, max_candidates=10, timeout_seconds=-0.1
        )
    assert res_to.scan_limit_hit is True
    assert res_to.findings == []


def test_python_httpx2_ssrf_sinks_match_module_and_client_instances(tmp_path: Path) -> None:
    repo = tmp_path / "py_httpx2"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "oidc.py").write_text(
        "\n".join(
            [
                "import httpx2",
                "",
                "async def fetch_metadata(url: str, client, headers):",
                "    a = httpx2.get(url)",
                "    b = httpx2.request('GET', url)",
                "    c = await client.post(url)",
                "    d = httpx2.get('https://example.com/static')",
                "    e = headers.get(url)",
                "    return a, b, c, d, e",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)

    hits = {(f.sink_line, f.sink_rule, f.cwe_tag) for f in res.findings}
    assert (4, "httpx2.get", "CWE-918:SSRF") in hits
    assert (5, "httpx2.request", "CWE-918:SSRF") in hits
    assert any(
        ln == 6 and rule.endswith(".post") and cwe == "CWE-918:SSRF" for ln, rule, cwe in hits
    )
    assert all(ln not in {7, 8} for ln, _, _ in hits)


def test_python_dict_receiver_blacklist_suppresses_fastmcp_false_positives(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "py_dict_recv"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "oauth.py").write_text(
        "\n".join(
            [
                "import httpx2",
                "",
                "GOOGLE_SCOPE_ALIASES = {}",
                "",
                "class Provider:",
                "    async def refresh(",
                "        self, key, scope, kid, keys,",
                "        client, http_client, s, session, api_client, url,",
                "    ):",
                "        _a = self._refresh_locks.get(key)",
                "        _b = self._discovery_failures.get(key)",
                "        _c = GOOGLE_SCOPE_ALIASES.get(scope)",
                "        _d = keys.get(kid)",
                "        r1 = await client.get(url)",
                "        r2 = await http_client.post(url)",
                "        r3 = await self._client.post(url)",
                "        r4 = await s.get(url)",
                "        r5 = await session.get(url)",
                "        r6 = await api_client.get(url)",
                "        return r1, r2, r3, r4, r5, r6",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(
            sandbox,
            rules,
            max_candidates=20,
            max_per_file=20,
        )

    hit_lines = {f.sink_line for f in res.findings}
    assert hit_lines.isdisjoint({10, 11, 12, 13})
    assert hit_lines == {14, 15, 16, 17, 18, 19}
    assert all(f.cwe_tag == "CWE-918:SSRF" for f in res.findings)


def test_python_dict_receiver_blacklist_suppresses_verifiers_and_tokens(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "py_verifiers_tokens"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "auth.py").write_text(
        "\n".join(
            [
                "import httpx2",
                "",
                "class AuthService:",
                "    async def verify(self, issuer, token, client, url):",
                "        v = self._verifiers.get(issuer)",
                "        t = self.tokens.get(token)",
                "        r = await client.get(url)",
                "        return v, t, r",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("python")], base_dir=REPO_ROOT
    ).merged_rules
    with create_staging_view(repo, allowed_extensions=PYTHON_PROFILE.source_extensions) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)

    hit_lines = {f.sink_line for f in res.findings}
    assert hit_lines == {7}
    assert all(f.cwe_tag == "CWE-918:SSRF" for f in res.findings)


def test_dunder_tests_dir_excluded_by_default_and_deprioritized_when_staged(
    tmp_path: Path,
) -> None:
    from yasasa.config import Settings
    from yasasa.runner.staging import DEFAULT_EXCLUDED_DIRS

    assert "__tests__" in Settings().excluded_dirs
    assert "__tests__" in DEFAULT_EXCLUDED_DIRS

    repo = tmp_path / "ts_dunder_tests"
    (repo / "__tests__").mkdir(parents=True)
    (repo / "packages" / "core" / "__tests__").mkdir(parents=True)
    (repo / "src").mkdir(parents=True)
    (repo / "__tests__" / "helpers.ts").write_text(
        "import { exec } from 'child_process';\nexport function h(a: string) { exec(a); }\n",
        encoding="utf-8",
    )
    (repo / "packages" / "core" / "__tests__" / "util.ts").write_text(
        "import { exec } from 'child_process';\nexport function u(a: string) { exec(a); }\n",
        encoding="utf-8",
    )
    (repo / "src" / "app.ts").write_text(
        "import { exec } from 'child_process';\nexport function run(a: string) { exec(a); }\n",
        encoding="utf-8",
    )

    rules = load_rule_bundle(
        [default_rule_path_for_language("javascript")], base_dir=REPO_ROOT
    ).merged_rules

    # Default staging excludes __tests__ completely
    with create_staging_view(
        repo, allowed_extensions=JAVASCRIPT_PROFILE.source_extensions
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res_default = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=10)
    assert [f.sink_file for f in res_default.findings] == ["src/app.ts"]

    # Even when excluded_dirs=() lets __tests__/ into staging, it is demoted below src/app.ts
    with create_staging_view(
        repo,
        excluded_dirs=(),
        allowed_extensions=JAVASCRIPT_PROFILE.source_extensions,
    ) as staging:
        sandbox = StagingFileSandbox(staging.staging_dir, staging.model_accessible_files)
        res_forced = scan_deterministic_sink_fallback(sandbox, rules, max_candidates=1)
    assert [f.sink_file for f in res_forced.findings] == ["src/app.ts"]
