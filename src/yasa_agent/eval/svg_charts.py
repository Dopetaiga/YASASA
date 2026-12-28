"""Numeric layout for the offline experiment charts."""

import math
from collections.abc import Sequence
from dataclasses import dataclass

from .models import BaselineResult, GateDecision, RoundRecord, SplitMetrics

# Both charts use the same 0–100% scale, from y=224 to y=24.
_FLOOR = 224
_SCALE = 200


def _height(ratio: float) -> float:
    if not math.isfinite(ratio) or not 0 <= ratio <= 1:
        raise ValueError("Expected a finite metric between zero and one")
    return round(_SCALE * ratio, 6)


@dataclass(frozen=True)
class Bar:
    label: str
    value: float
    x: int
    y: float
    width: int
    height: float


@dataclass(frozen=True)
class BarGroup:
    label: str
    x: int
    tokens: int
    bars: tuple[Bar, ...]


@dataclass(frozen=True)
class BaselineBarChart:
    width: int
    groups: tuple[BarGroup, ...]


def build_baseline_bar_chart(baselines: Sequence[BaselineResult]) -> BaselineBarChart:
    groups = []
    for index, baseline in enumerate(baselines):
        center = 152 + 200 * index
        metrics = baseline.overall
        values = (
            ("Recall", metrics.recall),
            ("Post-Patch FP 消除率", metrics.post_patch_fp_elimination_rate),
            ("F1", metrics.f1),
        )
        bars = []
        for offset, (label, value) in enumerate(values, start=-1):
            height = _height(value)
            bars.append(Bar(label, value, center + 52 * offset - 21, _FLOOR - height, 42, height))
        if not math.isfinite(baseline.total_tokens) or baseline.total_tokens < 0:
            raise ValueError("Expected a finite nonnegative token count")
        groups.append(BarGroup(baseline.baseline, center, baseline.total_tokens, tuple(bars)))
    return BaselineBarChart(64 + 200 * len(groups), tuple(groups))


@dataclass(frozen=True)
class Point:
    x: int
    y: float
    f1: float


@dataclass(frozen=True)
class RoundNode:
    index: int
    x: int
    decision: GateDecision | None
    train: Point | None
    holdout: Point | None


type Segment = tuple[Point, ...]


@dataclass(frozen=True)
class EvolutionLineChart:
    width: int
    nodes: tuple[RoundNode, ...]
    train_segments: tuple[Segment, ...]
    holdout_segments: tuple[Segment, ...]


def _point(x: int, metrics: SplitMetrics | None) -> Point | None:
    if metrics is None:
        return None
    return Point(x, _FLOOR - _height(metrics.f1), metrics.f1)


def _segments(points: Sequence[Point | None]) -> tuple[Segment, ...]:
    """Only connect adjacent measurements. Isolated samples still get a marker."""
    segments = []
    current = []
    for point in points:
        if point is None:
            if len(current) > 1:
                segments.append(tuple(current))
            current = []
        else:
            current.append(point)
    if len(current) > 1:
        segments.append(tuple(current))
    return tuple(segments)


def build_evolution_line_chart(
    initial: BaselineResult | None, rounds: Sequence[RoundRecord]
) -> EvolutionLineChart:
    nodes = []
    if initial is not None:
        nodes.append(
            RoundNode(0, 132, None, _point(132, initial.train), _point(132, initial.holdout))
        )
    for record in rounds:
        x = 132 + 176 * len(nodes)
        nodes.append(
            RoundNode(
                record.round_index,
                x,
                record.decision,
                _point(x, record.train_metrics),
                _point(x, record.holdout_metrics),
            )
        )
    return EvolutionLineChart(
        56 + 176 * len(nodes),
        tuple(nodes),
        _segments([node.train for node in nodes]),
        _segments([node.holdout for node in nodes]),
    )
