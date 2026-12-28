"""Offline packaging of historical, synthetic report documents."""

import hashlib
import json
import os
import socket
from pathlib import Path

import pytest

from yasa_agent.report import (
    DisclosureConfigError,
    DisclosurePackageResult,
    ReportWriteError,
    _disclosure,
    package_disclosure_bundle,
)
from yasa_agent.security import RedactionError, Redactor

_RUN = dict(
    run_id="fixture-run",
    created_at="2026-01-01T00:00:00Z",
    app_version="test",
    yasa_version=None,
    config_fingerprint="config",
    run_status="COMPLETED",
)
_USAGE = dict(tokens_by_tier={}, usage_status="none", cache_hits=0, cache_misses=0)
_ID = "0123456789abcdef"


def _audit(count: int = 1, version: str = "1.1") -> dict:
    findings, verdicts = [], []
    for n in range(count):
        fid = f"{int(_ID, 16) + n:016x}"
        findings.append(
            dict(
                finding_id=fid,
                checker_id="fixture",
                rule_name="review",
                cwe_tag="sample",
                entrypoint_file="app.py",
                entrypoint_func="main",
                entrypoint_attr="local",
                sink_file="app.py",
                sink_line=7,
                hops=[],
            )
        )
        verdicts.append(
            dict(
                finding_id=fid,
                status="HIGH_CONFIDENCE",
                verification_status="PASSED",
                confidence=0.9,
                model_used="test",
                falsification_summary="核对 sk-first",
                remediation_suggestion="复核输入 private<&>value",
                checklist=[],
                evidence=[
                    dict(
                        file_path="app.py",
                        start_line=7,
                        end_line=7,
                        verified=True,
                        symbol_or_quote="review(value)",
                        reason="行号一致",
                    )
                ],
            )
        )
    return dict(
        **_RUN,
        schema_version=version,
        target_repo_name="示例",
        repo_fingerprint="repo",
        rule_manifest=None,
        playbook_hashes={},
        findings=findings,
        verdicts=verdicts,
        slices_summary=[],
        scan_diagnostics=dict(
            run_status="COMPLETED",
            yasa_exit_code=0,
            yasa_version=None,
            excluded_dirs=[],
            skipped_symlinks={},
            parse_failures={},
            files_scanned=1,
            entrypoints_count=1,
            sources_count=1,
            sinks_count=1,
            mem_limit_env_mb=512,
            timeout_seconds=10,
            timed_out=False,
            log_excerpt="",
            warnings=["覆盖有限 sk-index"],
        ),
        telemetry=dict(
            **_USAGE,
            stage_timings_ms={},
            llm_calls_used=0,
            llm_calls_limit=1,
            hallucination_rejected_count=0,
            budget_tripped=False,
        ),
    )


def _eval(version: str = "1.0") -> dict:
    metrics = dict(
        **_USAGE,
        total_cases=2,
        tp=1,
        fn=1,
        tn_patched=2,
        post_patch_fp=0,
        eval_error_count=0,
        budget_skipped_count=0,
        recall=0.5,
        precision=1.0,
        post_patch_fp_elimination_rate=1.0,
        f1=0.667,
        total_tokens=0,
        llm_calls_used=0,
    )
    return dict(
        **_RUN,
        **_USAGE,
        schema_version=version,
        dataset_name="sk-dataset",
        dataset_fingerprint=None,
        total_tokens=0,
        total_llm_calls=0,
        warnings=[],
        baselines=[
            dict(
                **_USAGE,
                baseline="pure_yasa_default",
                rule_bundle_hash=None,
                playbook_hashes={},
                train=metrics,
                holdout=metrics,
                overall=metrics,
                case_outcomes=[],
                total_tokens=0,
                llm_calls_used=0,
            )
        ],
    )


def _write(path: Path, value: dict) -> Path:
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


@pytest.fixture
def audit(tmp_path: Path) -> Path:
    return _write(tmp_path / "reports" / "audit.json", _audit())


def test_eligibility_and_atomic_bundle(tmp_path: Path, monkeypatch) -> None:
    report = _audit(7)
    findings, verdicts = report["findings"], report["verdicts"]
    verdicts[0]["evidence"].insert(
        0, dict(verdicts[0]["evidence"][0], verified=False, symbol_or_quote="unused citation")
    )
    findings[1]["checker_id"] = "single_pass_llm"
    findings[2]["entrypoint_attr"] = "single_pass_llm"
    verdicts[3]["hallucination_rejected"] = True
    verdicts[4]["evidence"][0]["verified"] = False
    verdicts[5]["status"] = "FALSE_POSITIVE"
    verdicts.pop()
    verdicts.reverse()
    audit_path = _write(tmp_path / "audit" / "report.json", report)
    evaluation = _write(tmp_path / "eval" / "eval.json", _eval())
    leads = tmp_path / "leads"
    leads.mkdir()
    original = "Authorization: Token 'quoted credential'\npassword = \"mock-secret\"\n"
    (leads / "说明.md").write_text(original)
    target = tmp_path / "target"
    target.mkdir()
    dest = tmp_path / "bundle"
    rename = os.rename
    publications = []

    def publish(src, dst, *, src_dir_fd, dst_dir_fd):
        assert src_dir_fd == dst_dir_fd
        assert not dest.exists()
        stage = dest.parent / src
        assert (stage / "manifest.json").is_file()
        assert (stage / "advisories" / f"{_ID}.md").is_file()
        publications.append(dst)
        rename(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    monkeypatch.setattr(os, "rename", publish)
    monkeypatch.setattr(socket.socket, "connect", lambda *_: pytest.fail("network access"))
    result = package_disclosure_bundle(
        audit_path,
        dest,
        eval_report_path=evaluation,
        target_root=target,
        upstream_leads_dir=leads,
        extra_secrets=("private<&>value",),
    )
    assert isinstance(result, DisclosurePackageResult)
    assert publications == ["bundle"]
    assert result.output_dir == dest and result.target_root_checked
    assert (result.eligible_count, result.excluded_count) == (1, 6)
    assert result.advisory_paths == (dest / "advisories" / f"{_ID}.md",)
    assert result.upstream_lead_paths == (dest / "upstream_leads" / "说明.md",)
    assert result.ablation_summary_path == dest / "ablation_summary.md"
    summary = result.ablation_summary_path.read_text()
    assert "pure_yasa_default" in summary and "0.667" in summary
    assert result.index_path == dest / "DISCLOSURE_INDEX.md"
    index = result.index_path.read_text()
    for item in (
        "已校验 --target-root",
        "覆盖有限",
        "2 分钟",
        "严禁自动提交，需人工独立审阅",
        "single_pass_llm：2",
        "hallucination_rejected：1",
        "缺少 verdict：1",
        "无已验真引文：1",
        "非 HIGH_CONFIDENCE：1",
        f"advisories/{_ID}.md",
    ):
        assert item in index
    assert "review(value)" in result.advisory_paths[0].read_text()
    assert (leads / "说明.md").read_text() == original
    assert json.loads(audit_path.read_text()) == report
    assert not list(target.iterdir())
    files = [p for p in dest.rglob("*") if p.is_file()]
    assert len(files) == 5
    for path in files:
        for token in (
            "sk-first",
            "private",
            "sk-index",
            "sk-dataset",
            "quoted credential",
            "mock-secret",
            "unused citation",
        ):
            assert token not in path.read_text()
    assert result.manifest_path == dest / "manifest.json"
    expected = {
        p.relative_to(dest).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in files
        if p != result.manifest_path
    }
    assert json.loads(result.manifest_path.read_text())["file_sha256"] == expected
    assert result.file_sha256 == expected


@pytest.mark.parametrize("version", ["1.0", "1.1"])
def test_eligibility_empty(tmp_path: Path, version: str) -> None:
    path = _write(tmp_path / "audit" / "a", _audit(0, version))
    dest = tmp_path / "out"
    result = package_disclosure_bundle(path, dest)
    assert set(dest.iterdir()) == {result.index_path, result.manifest_path}
    assert not result.target_root_checked
    assert not result.advisory_paths and not result.upstream_lead_paths
    assert result.ablation_summary_path is None
    assert result.eligible_count == result.excluded_count == 0
    index = result.index_path.read_text()
    assert "无合格披露条目" in index and "未提供 --target-root" in index


@pytest.mark.parametrize("kind", ["findings", "verdicts", "orphan", "bad_id", "draft", "bad_json"])
def test_validation_before_filtering(tmp_path: Path, kind: str) -> None:
    report = _audit()
    if kind in {"findings", "verdicts"}:
        report["verdicts"][0]["status"] = "FALSE_POSITIVE"
        report[kind].append(report[kind][0])
    elif kind == "orphan":
        report["verdicts"][0]["hallucination_rejected"] = True
        report["findings"].clear()
    elif kind == "bad_id":
        for field in ("findings", "verdicts"):
            report[field][0]["finding_id"] = "../invalid"
    elif kind == "draft":
        report["schema_version"] = "1.2-draft"
    path = _write(tmp_path / "audit" / "a", report)
    if kind == "bad_json":
        path.write_bytes(b"sk-first\xff")
    with pytest.raises(DisclosureConfigError) as error:
        package_disclosure_bundle(path, tmp_path / "out")
    assert "sk-first" not in str(error.value)
    assert list(tmp_path.iterdir()) == [path.parent]


@pytest.mark.parametrize("role", ["audit", "eval", "leads", "target", "output"])
@pytest.mark.parametrize("ancestor", [False, True])
def test_validation_symlinks(tmp_path: Path, audit: Path, role: str, ancestor: bool) -> None:
    paths = dict(
        audit=audit,
        eval=_write(tmp_path / "eval" / "e", _eval()),
        leads=tmp_path / "leads",
        target=tmp_path / "repo",
        output=tmp_path / "out",
    )
    paths["leads"].mkdir()
    paths["target"].mkdir()
    link = tmp_path / "alias"
    path = paths[role]
    link.symlink_to(path.parent if ancestor else path)
    paths[role] = link / path.name if ancestor else link
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(
            paths["audit"],
            paths["output"],
            eval_report_path=paths["eval"],
            upstream_leads_dir=paths["leads"],
            target_root=paths["target"],
        )
    assert link.is_symlink() and not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "kind", ["audit", "eval", "leads", "target", "exists", "missing", "dotdot", "double_slash"]
)
def test_validation_output(tmp_path: Path, audit: Path, kind: str) -> None:
    eval_path = _write(tmp_path / "eval" / "e", _eval())
    leads, target = tmp_path / "leads", tmp_path / "target"
    leads.mkdir()
    target.mkdir()
    (target / "sub").mkdir()
    paths = dict(
        audit=audit.parent / "out",
        eval=eval_path.parent / "out",
        leads=leads / "out",
        target=target / "sub" / "out",
        exists=tmp_path,
        missing=tmp_path / "absent" / "out",
        dotdot=target / "sub" / ".." / ".." / "reports" / "out",
        double_slash=Path(f"/{audit.parent}/out"),
    )
    before = set(tmp_path.rglob("*"))
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(
            audit,
            paths[kind],
            eval_report_path=eval_path,
            upstream_leads_dir=leads,
            target_root=target,
        )
    assert set(tmp_path.rglob("*")) == before


def test_validation_limits_inclusive(tmp_path: Path, audit: Path) -> None:
    audit.write_bytes(audit.read_bytes().ljust(16 * 1024 * 1024))
    leads = tmp_path / "leads"
    leads.mkdir()
    for n in range(20):
        (leads / f"{n}.md").touch()
    (leads / "0.md").write_bytes(b" " * (256 * 1024))
    result = package_disclosure_bundle(audit, tmp_path / "out", upstream_leads_dir=leads)
    assert len(result.upstream_lead_paths) == 20
    assert result.upstream_lead_paths[0].stat().st_size == 256 * 1024


@pytest.mark.parametrize("kind", ["draft", "audit_large", "eval_large", "fifo", "directory"])
def test_validation_reports(tmp_path: Path, audit: Path, kind: str) -> None:
    evaluation = _write(tmp_path / "eval" / "e", _eval("1.1-draft" if kind == "draft" else "1.0"))
    if kind.endswith("large"):
        with (audit if kind == "audit_large" else evaluation).open("ab") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
    elif kind == "fifo":
        evaluation.unlink()
        os.mkfifo(evaluation)
    elif kind == "directory":
        audit = audit.parent
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(audit, tmp_path / "out", eval_report_path=evaluation)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "item",
    ["note.txt", ".hidden.md", "x\\y.md", "dir", "link", "fifo", "large", "count", "invalid"],
)
def test_validation_leads(tmp_path: Path, audit: Path, item: str) -> None:
    leads = tmp_path / "leads"
    leads.mkdir()
    md = leads / "lead.md"
    if item == "dir":
        md.mkdir()
    elif item == "link":
        md.symlink_to(audit)
    elif item == "fifo":
        os.mkfifo(md)
    elif item == "large":
        md.write_bytes(b" " * (256 * 1024 + 1))
    elif item == "count":
        for i in range(21):
            (leads / f"{i}.md").touch()
    elif item == "invalid":
        md.write_bytes(b"\xff")
    else:
        (leads / item).touch()
    with pytest.raises(DisclosureConfigError):
        package_disclosure_bundle(audit, tmp_path / "out", upstream_leads_dir=leads)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("failure", ["redactor", "recheck", "filename"])
def test_redaction_before_staging(tmp_path: Path, audit: Path, monkeypatch, failure: str) -> None:
    leads = tmp_path / "leads"
    leads.mkdir()
    (leads / ("sk-first.md" if failure == "filename" else "note.md")).write_text("sentinel")

    def fail(*args, **kwargs):
        raise RedactionError("sk-first")

    if failure == "redactor":
        monkeypatch.setattr(Redactor, "text", fail)
    elif failure == "recheck":
        monkeypatch.setattr(
            _disclosure, "contains_unredacted_credential", lambda text, **kw: "sentinel" in text
        )
    monkeypatch.setattr(os, "mkdir", lambda *a, **kw: pytest.fail("premature staging"))
    with pytest.raises(ReportWriteError) as error:
        package_disclosure_bundle(audit, tmp_path / "out", upstream_leads_dir=leads)
    assert "sk-first" not in str(error.value)
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("failure", ["write", "rename"])
def test_cleanup_after_failure(tmp_path: Path, audit: Path, monkeypatch, failure: str) -> None:
    original = os.open
    writes = []

    def checked_open(path, flags, *args, **kwargs):
        if flags & os.O_CREAT:
            assert flags & os.O_NOFOLLOW and flags & os.O_EXCL and "dir_fd" in kwargs
            writes.append(path)
            if failure == "write" and path == "manifest.json":
                raise OSError("sk-first")
        return original(path, flags, *args, **kwargs)

    def fail(*args, **kwargs):
        raise OSError("sk-first")

    monkeypatch.setattr(os, "open", checked_open)
    monkeypatch.setattr(os, "rename", fail)
    with pytest.raises(ReportWriteError) as error:
        package_disclosure_bundle(audit, tmp_path / "out")
    assert "sk-first" not in str(error.value)
    assert f"{_ID}.md" in writes and writes[-1] == "manifest.json"
    assert list(tmp_path.iterdir()) == [audit.parent]
