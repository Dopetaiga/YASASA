"""Controlled RSI failure attribution, path-whitelisted patcher, gatekeeper, and engine."""

from .attribution import (
    AttributionResult,
    HoldoutLeakageError,
    assert_train_cases_only,
    attribute_train_failures,
)
from .engine import PatchProposerFn, run_controlled_evolution
from .gatekeeper import CommitAbortError, commit_accepted_patch, evaluate_gate_decision
from .patcher import (
    ArtifactFileSnapshot,
    ArtifactsSnapshot,
    CandidateWorkspace,
    ImmutableCoreViolationError,
    apply_and_precheck_candidate,
    create_candidate_workspace,
    make_unified_diff,
    propose_candidate_patch,
    snapshot_mutable_artifacts,
    validate_mutable_artifact_path,
)

__all__ = [
    "ArtifactFileSnapshot",
    "ArtifactsSnapshot",
    "AttributionResult",
    "CandidateWorkspace",
    "CommitAbortError",
    "HoldoutLeakageError",
    "ImmutableCoreViolationError",
    "PatchProposerFn",
    "apply_and_precheck_candidate",
    "assert_train_cases_only",
    "attribute_train_failures",
    "commit_accepted_patch",
    "create_candidate_workspace",
    "evaluate_gate_decision",
    "make_unified_diff",
    "propose_candidate_patch",
    "run_controlled_evolution",
    "snapshot_mutable_artifacts",
    "validate_mutable_artifact_path",
]
