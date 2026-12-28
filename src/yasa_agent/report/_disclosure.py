"""Read frozen reports offline and publish one redacted, human-review-only directory."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import stat
from collections import Counter
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path

from ..eval.models import AnyEvalReport, parse_eval_report_json
from ..eval.scorer import FROZEN_AUDIT_REPORT_VERSIONS
from ..models import AnyAuditReport, AuditVerdictV1, NormalizedFindingV1, parse_audit_report_json
from ..security import RedactionError, Redactor, contains_unredacted_credential
from ._advisory import render_advisory_markdown
from ._markdown import _inline, _rows
from ._sanitize import sanitize_report
from ._view import REVIEW_NOTE, WARNING_NOTE, ReportView

FROZEN_EVAL_REPORT_VERSIONS = frozenset({"1.0", "1.1"})
_REPORT_LIMIT = 16 * 1024 * 1024
_LEAD_LIMIT = 256 * 1024
_DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_INDEX = "DISCLOSURE_INDEX.md"
_SUMMARY = "ablation_summary.md"
_MANIFEST = "manifest.json"


class DisclosureConfigError(ValueError):
    """The supplied documents or directory boundaries do not permit packaging."""


@dataclass(frozen=True, slots=True)
class DisclosurePackageResult:
    output_dir: Path
    index_path: Path
    manifest_path: Path
    advisory_paths: tuple[Path, ...]
    ablation_summary_path: Path | None
    upstream_lead_paths: tuple[Path, ...]
    eligible_count: int
    excluded_count: int
    target_root_checked: bool
    file_sha256: dict[str, str]


@contextmanager
def _directory(path: Path) -> Iterator[int]:
    # Check even components preceding "..". Resolving first could hide symlinks.
    fd = os.open("/", _DIRECTORY)
    try:
        for name in path.absolute().parts[1:]:
            if not stat.S_ISDIR(os.lstat(name, dir_fd=fd).st_mode):
                raise DisclosureConfigError("路径分量必须是非链接目录")
            child = os.open(name, _DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _require_absent(parent: int, name: str) -> None:
    try:
        os.lstat(name, dir_fd=parent)
    except FileNotFoundError:
        return
    raise DisclosureConfigError("披露包输出目录必须尚不存在")


def _read_text(parent: int, name: str, limit: int) -> str:
    if not stat.S_ISREG(os.lstat(name, dir_fd=parent).st_mode):
        raise DisclosureConfigError("输入必须是非链接普通文件")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise DisclosureConfigError("输入类型或文件大小超出限制")
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise DisclosureConfigError("输入文件超出大小限制")
        return data.decode("utf-8")


def _read_report(path: Path) -> str:
    with _directory(path.parent) as parent:
        return _read_text(parent, path.name, _REPORT_LIMIT)


def _read_leads(path: Path) -> dict[str, str]:
    leads = {}
    with _directory(path) as parent, os.scandir(parent) as entries:
        for entry in entries:
            if len(leads) >= 20 or not re.fullmatch(r"\w[\w.-]*\.md", entry.name):
                raise DisclosureConfigError("线索目录仅允许最多 20 个安全命名的 .md 文件")
            leads[f"upstream_leads/{entry.name}"] = _read_text(parent, entry.name, _LEAD_LIMIT)
    return dict(sorted(leads.items()))


def _check_boundaries(output: Path, inputs: Sequence[Path]) -> None:
    def normalized(path: Path) -> Path:
        # After the no-follow walk, fold ".." and Linux's equivalent / and // roots.
        return Path("/" + os.path.abspath(path).lstrip("/"))

    dest = normalized(output)
    for path in inputs:
        root = normalized(path)
        if dest.is_relative_to(root) or root.is_relative_to(dest):
            raise DisclosureConfigError("输出目录不得与输入目录或目标仓重叠")


def _exclusion(finding: NormalizedFindingV1, verdict: AuditVerdictV1) -> str | None:
    if "single_pass_llm" in (finding.checker_id, finding.entrypoint_attr):
        return "single_pass_llm"
    if verdict.hallucination_rejected:
        return "hallucination_rejected"
    if verdict.status != "HIGH_CONFIDENCE":
        return "非 HIGH_CONFIDENCE"
    if verdict.verification_status != "PASSED":
        return "验真未 PASSED"
    if not any(item.verified for item in verdict.evidence):
        return "无已验真引文"
    return None


def _select(report: AnyAuditReport) -> tuple[list[tuple[int, int]], Counter[str]]:
    """Keep original positions so sanitization can never change eligibility or join keys."""
    ids = {f.finding_id for f in report.findings}
    if len(ids) != len(report.findings):
        raise DisclosureConfigError("findings 中的 finding_id 重复")
    verdicts: dict[str, int] = {}
    for i, verdict in enumerate(report.verdicts):
        if verdict.finding_id in verdicts or verdict.finding_id not in ids:
            raise DisclosureConfigError("verdict 的 finding_id 重复或未关联 finding")
        verdicts[verdict.finding_id] = i

    selected = []
    exclusions: Counter[str] = Counter()
    for i, finding in enumerate(report.findings):
        j = verdicts.get(finding.finding_id)
        if j is None:
            exclusions["缺少 verdict"] += 1
            continue
        if reason := _exclusion(finding, report.verdicts[j]):
            exclusions[reason] += 1
            continue
        if not re.fullmatch("[0-9a-fA-F]{16}", finding.finding_id):
            raise DisclosureConfigError("披露条目 finding_id 必须为 16 位十六进制")
        selected.append((i, j))
    return selected, exclusions


def _index(
    report: AnyAuditReport, links: list[str], exclusions: Counter[str], checked: bool
) -> str:
    view = ReportView(report)
    boundary = (
        "已校验 --target-root 与输出目录不重叠，未读取目标仓源码。"
        if checked
        else "未提供 --target-root，未校验目标仓边界。"
    )
    return "\n".join(
        [
            "# 防御性披露人工审阅包",
            "",
            "仅供授权范围内的防御性修复与协调披露。禁止添加攻击载荷或利用脚本。",
            "",
            "## 运行元数据",
            "",
            *_rows(view.summary),
            f"- {boundary}",
            "",
            "## 覆盖度警示",
            "",
            WARNING_NOTE,
            *_rows(view.coverage),
            *(f"- {_inline(alert)}" for alert in view.alerts),
            "",
            f"## 合格条目（{len(links)}）",
            "",
            *(links or ["无合格披露条目。"]),
            "",
            f"## 排除原因（共 {exclusions.total()} 条，每条只计首个原因）",
            "",
            *_rows(exclusions),
            "",
            "## 2 分钟人工核对清单",
            "",
            REVIEW_NOTE,
            "",
            "- [ ] 核实授权、仓库版本及每条引文的位置和上下文。",
            "- [ ] 核对草稿中的前置条件、现有防护和修复建议。",
            "- [ ] 检查附件、文件名和正文是否仍含敏感信息，确认私密披露渠道。",
            "- [ ] 严禁自动提交，需人工独立审阅。",
            "",
        ]
    )


def _summary(report: AnyEvalReport, redactor: Redactor) -> str:
    lines = [
        "# 离线消融摘要",
        "",
        f"- run_id：{_inline(redactor.text(report.run_id))}",
        f"- schema_version：{report.schema_version}",
        f"- 数据集：{_inline(redactor.text(report.dataset_name or '未知'))}",
        f"- 运行状态：{report.run_status}，Token 统计口径：{report.usage_status}",
        "",
        "| 基线 | 总样本 | Recall | Precision | F1 | 错误 | 预算跳过 | Token |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for baseline in report.baselines:
        m = baseline.overall
        lines.append(
            f"| {baseline.baseline} | {m.total_cases} | {m.recall} | {m.precision} | {m.f1} "
            f"| {m.eval_error_count} | {m.budget_skipped_count} | {baseline.total_tokens} |"
        )
    if not report.baselines:
        lines.extend(["", "无基线数据。"])
    return "\n".join(lines) + "\n"


def _documents(
    report: AnyAuditReport,
    selected: list[tuple[int, int]],
    exclusions: Counter[str],
    evaluation: AnyEvalReport | None,
    leads: dict[str, str],
    checked: bool,
    extra_secrets: Sequence[str],
) -> tuple[dict[str, bytes], dict[str, str]]:
    # Redact fields before Markdown escaping can split sensitive literals.
    cleaned = sanitize_report(report, extra_secrets=extra_secrets)
    redactor = Redactor((), extra_secrets=extra_secrets)
    texts = {}
    links = []
    for i, j in selected:
        finding = cleaned.findings[i]
        name = f"advisories/{report.findings[i].finding_id}.md"
        links.append(f"- [{finding.finding_id}]({name}) · {_inline(finding.cwe_tag)}")
        texts[name] = render_advisory_markdown(finding, cleaned.verdicts[j], cleaned)
    texts[_INDEX] = _index(cleaned, links, exclusions, checked)
    if evaluation is not None:
        texts[_SUMMARY] = _summary(evaluation, redactor)
    texts.update(leads)

    documents = {}
    for path, text in texts.items():
        safe = redactor.text(text)
        if contains_unredacted_credential(safe, extra_secrets=extra_secrets):
            raise RedactionError("披露文本脱敏复检失败")
        documents[path] = safe.encode("utf-8")

    hashes = {path: hashlib.sha256(data).hexdigest() for path, data in documents.items()}
    # A filename or digest that needs redaction would invalidate the manifest.
    manifest = (
        json.dumps({"file_sha256": hashes}, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    )
    if redactor.text(manifest) != manifest or contains_unredacted_credential(
        manifest, extra_secrets=extra_secrets
    ):
        raise RedactionError("披露清单脱敏复检失败")
    documents[_MANIFEST] = manifest.encode("utf-8")
    return documents, hashes


def _publish(parent: int, name: str, documents: dict[str, bytes]) -> None:
    stage = f".disclosure-{secrets.token_hex(16)}"
    os.mkdir(stage, 0o700, dir_fd=parent)
    published = False
    try:
        with ExitStack() as stack:
            root = os.open(stage, _DIRECTORY, dir_fd=parent)
            stack.callback(os.close, root)
            dirs = {"": root}
            for relative, content in documents.items():
                folder, filename = os.path.split(relative)
                if folder not in dirs:
                    os.mkdir(folder, 0o700, dir_fd=root)
                    dirs[folder] = os.open(folder, _DIRECTORY, dir_fd=root)
                    stack.callback(os.close, dirs[folder])
                flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL
                fd = os.open(filename, flags, 0o600, dir_fd=dirs[folder])
                with os.fdopen(fd, "wb") as stream:
                    stream.write(content)
        _require_absent(parent, name)
        os.rename(stage, name, src_dir_fd=parent, dst_dir_fd=parent)
        published = True
    finally:
        if not published:
            shutil.rmtree(stage, dir_fd=parent)


def package_disclosure_bundle(
    report_path: Path,
    output_dir: Path,
    *,
    eval_report_path: Path | None = None,
    upstream_leads_dir: Path | None = None,
    target_root: Path | None = None,
    extra_secrets: Sequence[str] = (),
) -> DisclosurePackageResult:
    """Validate and stage local review materials without re-running any audit or evaluation."""
    from . import ReportWriteError

    checked = target_root is not None
    with ExitStack() as stack:
        try:
            parent = stack.enter_context(_directory(output_dir.parent))
            if not output_dir.name:
                raise DisclosureConfigError("披露包输出路径无效")
            _require_absent(parent, output_dir.name)
            inputs = [report_path.parent]
            report = parse_audit_report_json(_read_report(report_path))
            if report.schema_version not in FROZEN_AUDIT_REPORT_VERSIONS:
                raise DisclosureConfigError("仅接受冻结版 AuditReport")
            selected, exclusions = _select(report)
            evaluation = None
            if eval_report_path is not None:
                inputs.append(eval_report_path.parent)
                evaluation = parse_eval_report_json(_read_report(eval_report_path))
                if evaluation.schema_version not in FROZEN_EVAL_REPORT_VERSIONS:
                    raise DisclosureConfigError("仅接受冻结版 EvalReport")
            leads = {}
            if upstream_leads_dir is not None:
                inputs.append(upstream_leads_dir)
                leads = _read_leads(upstream_leads_dir)
            if target_root is not None:
                inputs.append(target_root)
                stack.enter_context(_directory(target_root))
            _check_boundaries(output_dir, inputs)
        except DisclosureConfigError:
            raise
        except (OSError, ValueError, RecursionError, OverflowError):
            raise DisclosureConfigError("披露输入路径、编码或报告格式无效") from None

        try:
            documents, hashes = _documents(
                report, selected, exclusions, evaluation, leads, checked, extra_secrets
            )
            _publish(parent, output_dir.name, documents)
        except RedactionError:
            raise ReportWriteError("披露包脱敏或复检失败") from None
        except (OSError, UnicodeError):
            raise ReportWriteError("披露包写入或发布失败") from None

    return DisclosurePackageResult(
        output_dir=output_dir,
        index_path=output_dir / _INDEX,
        manifest_path=output_dir / _MANIFEST,
        advisory_paths=tuple(output_dir / p for p in hashes if p.startswith("advisories/")),
        ablation_summary_path=output_dir / _SUMMARY if evaluation is not None else None,
        upstream_lead_paths=tuple(output_dir / p for p in leads),
        eligible_count=len(selected),
        excluded_count=exclusions.total(),
        target_root_checked=checked,
        file_sha256=hashes,
    )
