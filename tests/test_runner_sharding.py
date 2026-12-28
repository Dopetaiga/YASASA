"""Tests for monorepo/subdir sharding, partial timeout isolation, and PDEATHSIG orphan guard."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from yasa_agent.artifacts import default_rule_path_for_language
from yasa_agent.config import Settings
from yasa_agent.languages import JAVASCRIPT_PROFILE, PYTHON_PROFILE
from yasa_agent.runner import (
    YasaPythonRunner,
    compute_directory_fingerprint,
    create_staging_view,
    discover_source_shards,
    run_sharded_scan,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_discover_source_shards_expands_monorepo_packages_and_skips_node_modules(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "monorepo"
    (repo / "packages" / "cli" / "src").mkdir(parents=True)
    (repo / "packages" / "host" / "src").mkdir(parents=True)
    (repo / "apps" / "desktop" / "src").mkdir(parents=True)
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "packages" / "cli" / "src" / "main.ts").write_text("export const a = 1;\n")
    (repo / "packages" / "host" / "src" / "server.ts").write_text("export const b = 2;\n")
    (repo / "apps" / "desktop" / "src" / "app.tsx").write_text("export const c = 3;\n")
    (repo / "node_modules" / "dep" / "index.js").write_text("module.exports = 1;\n")

    shards = discover_source_shards(
        repo,
        profile=JAVASCRIPT_PROFILE,
        excluded_dirs=Settings().excluded_dirs,
    )
    labels = [s.label for s in shards]
    assert labels == ["apps/desktop", "packages/cli", "packages/host"]


def test_sharded_scan_isolates_single_shard_timeout_into_partial_and_merges_findings(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "multi_pkg"
    for pkg in ("pkg_a", "pkg_b", "pkg_hang"):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "mod.py").write_text(
            "import os\ndef run(x: str):\n    return os.system(x)\n",
            encoding="utf-8",
        )
    before_fp = compute_directory_fingerprint(repo)

    sim_script = tmp_path / "sim_shard_yasa.py"
    sim_script.write_text(
        "import json, pathlib, sys, time\n"
        "staging = pathlib.Path(sys.argv[1])\n"
        "out = pathlib.Path(sys.argv[2])\n"
        "if (staging / 'pkg_hang').exists():\n"
        "    time.sleep(5)\n"
        "results = []\n"
        "for pkg in ('pkg_a', 'pkg_b'):\n"
        "    if (staging / pkg / 'mod.py').is_file():\n"
        "        uri = f'file:///{pkg}/mod.py'\n"
        "        loc = {'artifactLocation': {'uri': uri}, 'region': {'startLine': 3}}\n"
        "        snip = {'startLine': 3, 'snippet': {'text': 'return os.system(x)'}}\n"
        "        hop = {'physicalLocation': {**loc, 'region': snip}}\n"
        "        results.append({\n"
        "            'ruleId': 'os.system',\n"
        "            'entrypoint': {\n"
        "                'filePath': f'/{pkg}/mod.py',\n"
        "                'functionName': 'run',\n"
        "                'attribute': 'HTTP',\n"
        "            },\n"
        "            'sinkInfo': {\n"
        "                'sinkRule': 'os.system',\n"
        "                'sinkAttribute': ['CWE-78:CommandInjection'],\n"
        "            },\n"
        "            'locations': [{'physicalLocation': loc}],\n"
        "            'codeFlows': [{'threadFlows': [{'locations': [{'location': hop}]}]}],\n"
        "        })\n"
        "sarif_doc = {'version': '2.1.0', 'runs': [{'results': results}]}\n"
        "(out / 'report.sarif').write_text(json.dumps(sarif_doc))\n"
        "summary = {'filesScanned': 1, 'findingsCount': len(results)}\n"
        "(out / 'scan_summary.json').write_text(json.dumps(summary))\n",
        encoding="utf-8",
    )

    settings = Settings(yasa_timeout_seconds=1, cache_path=tmp_path / "cache" / "gw.db")
    runner = YasaPythonRunner(settings, term_grace_seconds=0.5)
    with create_staging_view(
        repo,
        excluded_dirs=settings.excluded_dirs,
        allowed_extensions=PYTHON_PROFILE.source_extensions,
    ) as full_staging:
        result = run_sharded_scan(
            runner,
            repo,
            full_staging=full_staging,
            rule_paths=[default_rule_path_for_language("python")],
            base_dir=REPO_ROOT,
            command_builder=lambda s, _r, out: [sys.executable, str(sim_script), str(s), str(out)],
            skip_binary_check=True,
            yasa_version_override="mock-0.2",
            profile=PYTHON_PROFILE,
        )

    assert result.diagnostics.run_status == "PARTIAL"
    assert result.diagnostics.timed_out is True
    assert [s.label for s in result.timed_out_shards] == ["pkg_hang"]
    assert any("pkg_hang" in w and "TIMED_OUT" in w for w in result.diagnostics.warnings)
    assert len(result.findings) == 2
    assert {f.sink_file for f in result.findings} == {"pkg_a/mod.py", "pkg_b/mod.py"}
    assert compute_directory_fingerprint(repo) == before_fp


def test_select_files_for_shards_respects_root_and_component_boundaries() -> None:
    from yasa_agent.runner import SourceShard, select_files_for_shards

    accessible = frozenset(
        {
            "app.ts",
            "other.ts",
            "packages/host/src/exec.ts",
            "packages/host-utils/src/helper.ts",
            "packages/cli/src/main.ts",
        }
    )
    selected = select_files_for_shards(
        accessible,
        [
            SourceShard(label="<root>", include_paths=("app.ts",)),
            SourceShard(label="packages/host", include_paths=("packages/host",)),
        ],
    )
    assert selected == ("app.ts", "packages/host/src/exec.ts")


def test_sharded_scan_all_timed_out_returns_timed_out(tmp_path: Path) -> None:
    repo = tmp_path / "all_hang"
    for pkg in ("a", "b"):
        (repo / pkg).mkdir(parents=True)
        (repo / pkg / "mod.py").write_text("x = 1\n", encoding="utf-8")

    hang_script = tmp_path / "hang.py"
    hang_script.write_text("import time; time.sleep(5)\n", encoding="utf-8")

    settings = Settings(yasa_timeout_seconds=1, cache_path=tmp_path / "cache" / "gw.db")
    runner = YasaPythonRunner(settings, term_grace_seconds=0.3)
    with create_staging_view(repo, excluded_dirs=settings.excluded_dirs) as full_staging:
        result = run_sharded_scan(
            runner,
            repo,
            full_staging=full_staging,
            rule_paths=[default_rule_path_for_language("python")],
            base_dir=REPO_ROOT,
            command_builder=lambda _s, _r, _out: [sys.executable, str(hang_script)],
            skip_binary_check=True,
            profile=PYTHON_PROFILE,
        )
    assert result.diagnostics.run_status == "TIMED_OUT"
    assert result.findings == []


def test_linux_pdeathsig_reaps_grandchild_when_parent_sigkilled(tmp_path: Path) -> None:
    if not sys.platform.startswith("linux"):
        pytest.skip("PR_SET_PDEATHSIG is Linux-only")

    pid_file = tmp_path / "grandchild.pid"
    parent_script = tmp_path / "parent_driver.py"
    parent_script.write_text(
        "import pathlib, sys\n"
        "from yasa_agent.runner.executor import run_isolated_subprocess\n"
        f"pid_file = pathlib.Path({str(pid_file)!r})\n"
        "child_code = (\n"
        "    'import os, pathlib, time; '\n"
        "    f'pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid())); '\n"
        "    'time.sleep(30)'\n"
        ")\n"
        "run_isolated_subprocess(\n"
        "    [sys.executable, '-c', child_code],\n"
        "    cwd=pid_file.parent,\n"
        "    env={'PATH': '/usr/bin:/bin'},\n"
        "    timeout_seconds=30.0,\n"
        ")\n",
        encoding="utf-8",
    )

    parent = subprocess.Popen([sys.executable, str(parent_script)])
    try:
        deadline = time.monotonic() + 5.0
        while not pid_file.is_file() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert pid_file.is_file(), "Grandchild failed to record PID"
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())

        # Hard-kill the parent -> Linux PR_SET_PDEATHSIG(SIGKILL) MUST terminate grandchild!
        os.kill(parent.pid, signal.SIGKILL)
        parent.wait(timeout=5.0)

        reap_deadline = time.monotonic() + 3.0
        alive = True
        while time.monotonic() < reap_deadline:
            try:
                os.kill(grandchild_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            status_path = Path(f"/proc/{grandchild_pid}/status")
            try:
                status_text = status_path.read_text(encoding="utf-8", errors="ignore")
                if "State:\tZ" in status_text:
                    alive = False
                    break
            except OSError:
                alive = False
                break
            time.sleep(0.05)
        assert not alive, f"Grandchild PID {grandchild_pid} survived parent SIGKILL!"
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=5.0)
