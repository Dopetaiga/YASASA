"""Deterministic YASA Python runner, physical staging, and SARIF normalizer."""

from .executor import (
    CommandBuilder,
    RunResult,
    SubprocessOutcome,
    YasaPythonRunner,
    build_minimal_subprocess_env,
    redact_log_text,
    run_isolated_subprocess,
)
from .normalizer import (
    SummaryCounts,
    evaluate_scan_outputs,
    merge_dedup_findings,
    normalize_sarif,
    parse_parse_failures,
    parse_scan_summary,
)
from .sharding import (
    SourceShard,
    discover_source_shards,
    run_sharded_scan,
    select_files_for_shards,
)
from .sink_fallback import (
    FALLBACK_CHECKER_ID,
    FALLBACK_ENTRYPOINT_ATTR,
    FallbackScanResult,
    scan_deterministic_sink_fallback,
)
from .staging import (
    ACCESS_POLICY_VERSION,
    CONFIG_SENSITIVE_BASENAME_PATTERNS,
    MODEL_ACCESS_MAX_BYTES,
    SENSITIVE_BASENAME_PATTERNS,
    StagingView,
    compute_directory_fingerprint,
    create_staging_view,
    evaluate_model_access,
    is_sensitive_basename,
    validate_output_dir,
)

__all__ = [
    "ACCESS_POLICY_VERSION",
    "CONFIG_SENSITIVE_BASENAME_PATTERNS",
    "FALLBACK_CHECKER_ID",
    "FALLBACK_ENTRYPOINT_ATTR",
    "MODEL_ACCESS_MAX_BYTES",
    "SENSITIVE_BASENAME_PATTERNS",
    "CommandBuilder",
    "FallbackScanResult",
    "RunResult",
    "SourceShard",
    "StagingView",
    "SubprocessOutcome",
    "SummaryCounts",
    "YasaPythonRunner",
    "build_minimal_subprocess_env",
    "compute_directory_fingerprint",
    "create_staging_view",
    "discover_source_shards",
    "evaluate_model_access",
    "evaluate_scan_outputs",
    "is_sensitive_basename",
    "merge_dedup_findings",
    "normalize_sarif",
    "parse_parse_failures",
    "parse_scan_summary",
    "redact_log_text",
    "run_isolated_subprocess",
    "run_sharded_scan",
    "scan_deterministic_sink_fallback",
    "select_files_for_shards",
    "validate_output_dir",
]
