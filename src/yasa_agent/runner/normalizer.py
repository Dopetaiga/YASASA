"""SARIF normalization, deterministic deduplication, and scan diagnostic parsing."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..models import NormalizedFinding, RunStatus, TraceHop, compute_finding_id
from .staging import StagingView

_PARSE_FAILURE_PATTERNS = (
    re.compile(r"Failed to parse file:\s*(?P<path>[^\s,;]+)(?:\s*[-:]\s*(?P<reason>.*))?$", re.I),
    re.compile(r"Syntax error in file\s+(?P<path>[^\s:,;]+)(?:[:\-\s]+(?P<reason>.*))?$", re.I),
)

_ENTRYPOINT_PRIORITY: dict[str, int] = {
    "HTTP": 100,
    "MCPTool": 95,
    "FunctionTool": 90,
    "FastAPI": 88,
    "Flask": 86,
    "Django": 84,
    "Gradio": 82,
    "Tornado": 80,
    "AgentTool": 78,
    "fullCallGraphMade": 10,
}


@dataclass(frozen=True, slots=True)
class SummaryCounts:
    files_scanned: int | None = None
    entrypoints_count: int | None = None
    sources_count: int | None = None
    sinks_count: int | None = None
    findings_count: int | None = None


def _attr_priority(attr: str) -> int:
    if attr in _ENTRYPOINT_PRIORITY:
        return _ENTRYPOINT_PRIORITY[attr]
    if not attr or attr.lower() in {"unknown", "default"}:
        return 1
    return 50


def _map_path(raw_path: str, staging: StagingView | None) -> str | None:
    if staging is not None:
        return staging.resolve_to_relative(raw_path)
    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("file://"):
        cleaned = cleaned.removeprefix("file://")
    if not cleaned or cleaned.startswith("/") or ".." in Path(cleaned).parts:
        return None
    return cleaned


def parse_parse_failures(log_text: str, *, staging: StagingView | None = None) -> dict[str, str]:
    """Extract uast4py/YASA file parse failures from stdout/stderr logs."""
    failures: dict[str, str] = {}
    for line in log_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        for pattern in _PARSE_FAILURE_PATTERNS:
            match = pattern.search(stripped)
            if not match:
                continue
            raw_path = match.group("path").strip().strip("'\"")
            reason = (match.group("reason") or "parse error").strip() or "parse error"
            mapped = _map_path(raw_path, staging)
            key = mapped if mapped is not None else raw_path
            failures[key] = reason
            break
    return dict(sorted(failures.items()))


def _extract_optional_int(data: dict[str, Any], keys: tuple[str, ...]) -> int | None:
    for key in keys:
        if key not in data or data[key] is None:
            continue
        val = data[key]
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise ValueError(f"Invalid non-negative integer for '{key}': {val!r}")
        return val
    return None


def parse_scan_summary(summary_path: Path) -> tuple[SummaryCounts | None, str | None]:
    """Parse scan_summary.json without fabricating zero for missing fields."""
    if not summary_path.is_file():
        return None, None
    try:
        raw = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return None, f"Invalid scan_summary.json: {exc}"
    if not isinstance(raw, dict):
        return None, "Invalid scan_summary.json: top-level JSON must be an object"

    try:
        counts = SummaryCounts(
            files_scanned=_extract_optional_int(
                raw, ("files_scanned", "filesScanned", "fileCount", "totalFiles")
            ),
            entrypoints_count=_extract_optional_int(
                raw,
                ("entrypoints_count", "entrypointsCount", "entryPointCount", "entrypointCount"),
            ),
            sources_count=_extract_optional_int(
                raw, ("sources_count", "sourcesCount", "markedSourceCount", "sourcesMarked")
            ),
            sinks_count=_extract_optional_int(
                raw, ("sinks_count", "sinksCount", "matchedSinkCount", "sinksMatched")
            ),
            findings_count=_extract_optional_int(
                raw,
                (
                    "findings_count",
                    "findingsCount",
                    "findingCount",
                    "resultsCount",
                    "totalFindings",
                ),
            ),
        )
    except ValueError as exc:
        return None, f"Invalid scan_summary.json: {exc}"
    return counts, None


def _extract_location(
    loc_obj: dict[str, Any], staging: StagingView | None
) -> tuple[str, int, int, str] | None:
    phys = loc_obj.get("physicalLocation")
    if not isinstance(phys, dict):
        return None
    artifact = phys.get("artifactLocation")
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    if not isinstance(uri, str):
        return None
    mapped = _map_path(uri, staging)
    if mapped is None:
        return None
    region = phys.get("region") if isinstance(phys.get("region"), dict) else {}
    start_line = region.get("startLine", 1)
    end_line = region.get("endLine", start_line)
    if (
        isinstance(start_line, bool)
        or not isinstance(start_line, int)
        or start_line < 1
        or isinstance(end_line, bool)
        or not isinstance(end_line, int)
    ):
        return None
    if end_line < start_line:
        end_line = start_line
    snippet_obj = region.get("snippet")
    snippet = snippet_obj.get("text", "") if isinstance(snippet_obj, dict) else ""
    if not isinstance(snippet, str):
        snippet = str(snippet)
    return mapped, start_line, end_line, snippet


def _infer_hop_role(
    msg_text: str,
    snippet_text: str,
    props: dict[str, Any],
    *,
    index: int,
    total: int,
) -> str:
    explicit = props.get("role")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip().upper()
    combined = f"{msg_text}\n{snippet_text}".lower()
    if "arg pass" in combined or "arg_pass" in combined:
        return "ARG_PASS"
    if "var pass" in combined or "var_pass" in combined:
        return "VAR_PASS"
    if "sink:" in combined or "sink" in msg_text.lower() or index == total - 1:
        return "SINK"
    if "source:" in combined or "source" in msg_text.lower() or index == 0:
        return "SOURCE"
    if "call:" in combined or "call" in msg_text.lower():
        return "CALL"
    return "UNKNOWN"


def merge_dedup_findings(findings: Sequence[NormalizedFinding]) -> list[NormalizedFinding]:
    """Deterministically deduplicate findings by canonical key, preferring semantic entrypoints."""
    dedup_map: dict[tuple[str, str, str, int, str], NormalizedFinding] = {}
    for candidate in findings:
        dedup_key = (
            candidate.entrypoint_file,
            candidate.entrypoint_func,
            candidate.sink_file,
            candidate.sink_line,
            candidate.rule_name,
        )
        existing = dedup_map.get(dedup_key)
        if existing is None:
            dedup_map[dedup_key] = candidate
        else:
            merged_count = existing.duplicate_count + candidate.duplicate_count
            winner = (
                candidate
                if _attr_priority(candidate.entrypoint_attr)
                > _attr_priority(existing.entrypoint_attr)
                else existing
            )
            dedup_map[dedup_key] = winner.model_copy(update={"duplicate_count": merged_count})
    return sorted(
        dedup_map.values(),
        key=lambda f: (f.sink_file, f.sink_line, f.rule_name, f.finding_id),
    )


def normalize_sarif(
    sarif_path: Path,
    *,
    staging: StagingView | None = None,
    default_checker_id: str = "taint_flow_python_input",
) -> tuple[list[NormalizedFinding] | None, str | None, list[str]]:
    """Parse SARIF into deduplicated NormalizedFinding records with strict path validation."""
    warnings: list[str] = []
    if not sarif_path.is_file():
        return None, None, warnings

    try:
        doc = json.loads(sarif_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return None, f"Invalid report.sarif: {exc}", warnings

    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        return None, "Invalid report.sarif: missing 'runs' list", warnings

    dedup_map: dict[tuple[str, str, str, int, str], NormalizedFinding] = {}

    for run in doc["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            return None, "Invalid report.sarif: each run must contain a 'results' list", warnings

        rule_meta: dict[str, dict[str, Any]] = {}
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), dict) else {}
        if isinstance(driver, dict) and isinstance(driver.get("rules"), list):
            for rule in driver["rules"]:
                if isinstance(rule, dict) and isinstance(rule.get("id"), str):
                    rule_meta[rule["id"]] = rule

        for res_idx, result in enumerate(run["results"]):
            if not isinstance(result, dict):
                return (
                    None,
                    f"Invalid report.sarif: result[{res_idx}] must be an object",
                    warnings,
                )

            props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
            sink_info = result.get("sinkInfo") if isinstance(result.get("sinkInfo"), dict) else {}
            raw_sink_rule = sink_info.get("sinkRule")
            sink_rule = (
                str(raw_sink_rule).strip()
                if isinstance(raw_sink_rule, str) and raw_sink_rule.strip()
                else None
            )
            sink_attrs = sink_info.get("sinkAttribute")
            first_sink_attr = (
                str(sink_attrs[0]).strip()
                if isinstance(sink_attrs, list) and sink_attrs
                else (str(sink_attrs).strip() if isinstance(sink_attrs, str) else "")
            )
            rule_name = str(
                props.get("ruleName")
                or result.get("ruleId")
                or sink_info.get("sinkRule")
                or first_sink_attr
                or "unknown_rule"
            ).strip()
            meta = rule_meta.get(str(result.get("ruleId", "")), {})
            meta_props = meta.get("properties") if isinstance(meta.get("properties"), dict) else {}

            checker_id = str(
                props.get("checkerId") or meta_props.get("checkerId") or default_checker_id
            ).strip()
            cwe_tag = str(
                props.get("cweTag")
                or props.get("cwe")
                or props.get("attribute")
                or first_sink_attr
                or meta_props.get("cwe")
                or rule_name
            ).strip()

            hops: list[TraceHop] = []
            code_flows = result.get("codeFlows")
            if isinstance(code_flows, list) and code_flows:
                first_cf = code_flows[0]
                thread_flows = first_cf.get("threadFlows") if isinstance(first_cf, dict) else None
                if isinstance(thread_flows, list) and thread_flows:
                    raw_locs = (
                        thread_flows[0].get("locations")
                        if isinstance(thread_flows[0], dict)
                        else None
                    )
                    if isinstance(raw_locs, list):
                        total = len(raw_locs)
                        for hop_idx, tf_loc in enumerate(raw_locs):
                            if not isinstance(tf_loc, dict):
                                continue
                            loc_obj = tf_loc.get("location")
                            if not isinstance(loc_obj, dict):
                                continue
                            extracted = _extract_location(loc_obj, staging)
                            if extracted is None:
                                warnings.append(
                                    f"Skipped out-of-scope or invalid hop in result[{res_idx}]"
                                )
                                continue
                            h_file, h_start, h_end, h_snippet = extracted
                            msg_obj = loc_obj.get("message")
                            msg_text = msg_obj.get("text", "") if isinstance(msg_obj, dict) else ""
                            loc_props = (
                                tf_loc.get("properties")
                                if isinstance(tf_loc.get("properties"), dict)
                                else {}
                            )
                            role = _infer_hop_role(
                                str(msg_text), h_snippet, loc_props, index=hop_idx, total=total
                            )
                            hops.append(
                                TraceHop(
                                    file_path=h_file,
                                    start_line=h_start,
                                    end_line=h_end,
                                    snippet=h_snippet,
                                    role=role,
                                )
                            )

            # Determine sink location from primary result.locations or last hop
            sink_loc: tuple[str, int, int, str] | None = None
            locations = result.get("locations")
            if isinstance(locations, list) and locations and isinstance(locations[0], dict):
                sink_loc = _extract_location(locations[0], staging)

            if sink_loc is not None:
                sink_file, sink_line, sink_end, sink_snippet = sink_loc
                if not hops:
                    hops.append(
                        TraceHop(
                            file_path=sink_file,
                            start_line=sink_line,
                            end_line=sink_end,
                            snippet=sink_snippet,
                            role="SINK",
                        )
                    )
            elif hops:
                sink_file = hops[-1].file_path
                sink_line = hops[-1].start_line
            else:
                warnings.append(f"Skipped result[{res_idx}] with no in-scope sink location")
                continue

            top_ep = result.get("entrypoint") if isinstance(result.get("entrypoint"), dict) else {}
            prop_ep = props.get("entrypoint") if isinstance(props.get("entrypoint"), dict) else {}
            ep_info = top_ep or prop_ep
            raw_ep_file = ep_info.get("filePath") or props.get("entrypointFile")
            mapped_ep_file = (
                _map_path(str(raw_ep_file), staging) if isinstance(raw_ep_file, str) else None
            )
            entrypoint_file = mapped_ep_file or (hops[0].file_path if hops else sink_file)
            entrypoint_func = str(
                ep_info.get("functionName")
                or props.get("entrypointFunc")
                or ep_info.get("name")
                or "<module>"
            ).strip()
            entrypoint_attr = str(
                ep_info.get("attribute")
                or props.get("entrypointAttr")
                or props.get("entrypointAttribute")
                or "unknown"
            ).strip()

            dedup_key = (entrypoint_file, entrypoint_func, sink_file, sink_line, rule_name)
            finding_id = compute_finding_id(*dedup_key)
            candidate = NormalizedFinding(
                finding_id=finding_id,
                checker_id=checker_id,
                rule_name=rule_name,
                sink_rule=sink_rule,
                cwe_tag=cwe_tag,
                entrypoint_file=entrypoint_file,
                entrypoint_func=entrypoint_func,
                entrypoint_attr=entrypoint_attr,
                sink_file=sink_file,
                sink_line=sink_line,
                duplicate_count=1,
                hops=hops,
            )

            existing = dedup_map.get(dedup_key)
            if existing is None:
                dedup_map[dedup_key] = candidate
            else:
                merged_count = existing.duplicate_count + 1
                if _attr_priority(candidate.entrypoint_attr) > _attr_priority(
                    existing.entrypoint_attr
                ):
                    winner = candidate
                else:
                    winner = existing
                dedup_map[dedup_key] = winner.model_copy(update={"duplicate_count": merged_count})

    findings = sorted(
        dedup_map.values(),
        key=lambda f: (f.sink_file, f.sink_line, f.rule_name, f.finding_id),
    )
    return findings, None, warnings


def evaluate_scan_outputs(
    *,
    exit_code: int,
    timed_out: bool,
    sarif_path: Path,
    summary_path: Path,
    log_text: str,
    staging: StagingView | None = None,
    default_checker_id: str = "taint_flow_python_input",
) -> tuple[RunStatus, list[NormalizedFinding], SummaryCounts, dict[str, str], list[str]]:
    """Determine authoritative scan RunStatus and normalized findings per design Section 4."""
    parse_failures = parse_parse_failures(log_text, staging=staging)
    warnings: list[str] = []

    if timed_out:
        return "TIMED_OUT", [], SummaryCounts(), parse_failures, warnings

    if exit_code != 0:
        return "ENGINE_ERROR", [], SummaryCounts(), parse_failures, warnings

    sarif_exists = sarif_path.is_file()
    summary_exists = summary_path.is_file()

    findings, sarif_err, sarif_warnings = normalize_sarif(
        sarif_path,
        staging=staging,
        default_checker_id=default_checker_id,
    )
    warnings.extend(sarif_warnings)
    summary, summary_err = parse_scan_summary(summary_path)

    if sarif_err is not None:
        warnings.append(sarif_err)
        return "INVALID_OUTPUT", [], summary or SummaryCounts(), parse_failures, warnings

    if summary_err is not None:
        warnings.append(summary_err)
        return "INVALID_OUTPUT", [], SummaryCounts(), parse_failures, warnings

    if not sarif_exists and not summary_exists:
        warnings.append("Engine exited 0 but produced neither report.sarif nor scan_summary.json")
        return "INVALID_OUTPUT", [], SummaryCounts(), parse_failures, warnings

    effective_summary = summary or SummaryCounts()

    if not sarif_exists:
        # Allowed to confirm zero findings ONLY when valid scan_summary explicitly reports 0
        if effective_summary.findings_count == 0:
            status: RunStatus = "PARTIAL" if parse_failures else "COMPLETED"
            return status, [], effective_summary, parse_failures, warnings
        warnings.append(
            "report.sarif is missing and scan_summary.json does not explicitly confirm 0 findings"
        )
        return "INVALID_OUTPUT", [], effective_summary, parse_failures, warnings

    assert findings is not None
    # Check contradiction between SARIF and summary if summary specifies findings_count
    if effective_summary.findings_count is not None:
        if effective_summary.findings_count == 0 and len(findings) > 0:
            warnings.append(
                "Contradictory outputs: scan_summary reports 0 findings "
                "but report.sarif is non-empty"
            )
            return "INVALID_OUTPUT", [], effective_summary, parse_failures, warnings
        if effective_summary.findings_count > 0 and len(findings) == 0:
            warnings.append(
                "Contradictory outputs: scan_summary reports findings > 0 but report.sarif is empty"
            )
            return "INVALID_OUTPUT", [], effective_summary, parse_failures, warnings

    status = "PARTIAL" if parse_failures else "COMPLETED"
    return status, findings, effective_summary, parse_failures, warnings
