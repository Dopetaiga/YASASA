import math
from html.parser import HTMLParser

import pytest
from test_eval_reporting import example_eval, example_evolution

from yasa_agent.eval.reporting import render_eval_html, render_evolution_html
from yasa_agent.eval.svg_charts import build_baseline_bar_chart, build_evolution_line_chart

PAYLOAD = '<script>alert(1)</script><img src="x" onerror="alert(1)">" onload="run()'


class ChartParser(HTMLParser):
    """Collect actual SVG descendants, ignoring escaped text and non-chart elements."""

    def __init__(self, page: str):
        super().__init__()
        self.svg_count = 0
        self.in_svg = False
        self.elements: dict[str, list[dict]] = {}
        self.text = []
        self.feed(page)
        self.close()
        assert self.svg_count == 1 and not self.in_svg
        assert "http://" not in page.lower() and "https://" not in page.lower()
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert PAYLOAD in "".join(self.text)
        assert self.elements["text"]

    def handle_starttag(self, tag, attrs):
        assert tag not in {"script", "link", "iframe", "img", "object", "embed", "image", "use"}
        for key, _value in attrs:
            assert not key.startswith("on")
            assert key not in {"src", "href", "xlink:href", "srcset"}
        if tag == "svg":
            self.svg_count += 1
            self.in_svg = True
        if self.in_svg:
            self.elements.setdefault(tag, []).append(dict(attrs))
            for key, value in attrs:
                if key in {"x", "y", "width", "height", "cx", "cy", "r", "x1", "x2", "y1", "y2"}:
                    assert math.isfinite(float(value))
                if key == "points":
                    assert all(math.isfinite(float(n)) for n in value.replace(",", " ").split())

    def handle_endtag(self, tag):
        if tag == "svg":
            self.in_svg = False

    def handle_data(self, data):
        self.text.append(data)


def test_four_baselines_render_finite_grouped_bars() -> None:
    report = example_eval()
    report.baselines[0].case_outcomes[0].notes = [PAYLOAD]
    report.baselines[0].overall.recall = 0.25
    report.baselines[0].overall.post_patch_fp_elimination_rate = 0.5
    report.baselines[0].overall.f1 = 0.75
    names = ["pure_yasa_default", "single_pass_llm", "yasa_agent_round_0", "yasa_agent_round_n"]
    report.baselines = [
        report.baselines[0].model_copy(update={"baseline": name, "total_tokens": i * 123})
        for i, name in enumerate(names)
    ]
    parsed = ChartParser(render_eval_html(report))
    bars = parsed.elements["rect"]
    assert len(bars) == 12
    assert [float(b["height"]) for b in bars[:3]] == [50, 100, 150]
    assert all(float(b["height"]) + float(b["y"]) == 224 for b in bars)
    assert len({b["x"] for b in bars}) == 12
    content = "".join(parsed.text)
    assert all(name in content for name in names)
    assert "369 Token" in content and "0 Token" in content
    assert "Post-Patch FP 消除率" in content


def test_candidates_break_both_lines_and_zero_is_a_real_measurement() -> None:
    report = example_evolution()
    report.upstream_leads[0].summary = PAYLOAD
    rolled_back = report.rounds[0].model_copy(
        deep=True, update={"round_index": 4, "decision": "ROLLED_BACK"}
    )
    rolled_back.train_metrics.f1 = 0.0
    report.rounds.extend([rolled_back, rolled_back.model_copy(update={"round_index": 5})])
    chart = build_evolution_line_chart(report.initial_baseline, report.rounds)
    assert [node.index for node in chart.nodes] == list(range(6))
    assert [node.decision for node in chart.nodes] == [
        None,
        "ACCEPTED",
        "REJECTED_PRECHECK",
        "NO_CANDIDATE",
        "ROLLED_BACK",
        "ROLLED_BACK",
    ]
    assert all(node.train is node.holdout is None for node in chart.nodes[2:4])
    parsed = ChartParser(render_evolution_html(report))
    circles = parsed.elements["circle"]
    assert len(circles) == 8
    assert len([c for c in circles if float(c["cy"]) == 224]) == 2
    missing = {chart.nodes[i].x for i in (2, 3)}
    assert missing.isdisjoint(float(c["cx"]) for c in circles)
    segments = parsed.elements["polyline"]
    assert len(segments) == 4
    for series in ("series1", "series2"):
        lines = [s["points"] for s in segments if s["class"] == series]
        xs = [[float(point.split(",")[0]) for point in line.split()] for line in lines]
        assert xs == [[chart.nodes[i].x for i in pair] for pair in [(0, 1), (4, 5)]]
    labels = {element.get("class") for element in parsed.elements["text"]}
    assert {"ACCEPTED", "ROLLED_BACK", "NO_CANDIDATE", "REJECTED_PRECHECK"} <= labels
    assert "缺失" in "".join(parsed.text)


def test_interrupted_round_keeps_the_available_split() -> None:
    report = example_evolution()
    report.warnings = [PAYLOAD]
    report.rounds = report.rounds[:1]
    report.rounds[0].decision = None
    report.rounds[0].holdout_metrics = None
    parsed = ChartParser(render_evolution_html(report))
    assert [line["class"] for line in parsed.elements["polyline"]] == ["series1"]
    assert [c["data-series"] for c in parsed.elements["circle"]] == ["Train", "Holdout", "Train"]
    assert "Holdout 缺失" in "".join(parsed.text)
    assert not build_evolution_line_chart(None, []).nodes


@pytest.mark.parametrize("invalid", [float("nan"), float("inf"), -float("inf"), -1.0, 1.1])
def test_builders_reject_nonfinite_or_out_of_range_values(invalid: float) -> None:
    report = example_evolution()
    report.initial_baseline.overall.recall = invalid
    with pytest.raises(ValueError):
        build_baseline_bar_chart([report.initial_baseline])
    report.rounds[0].train_metrics.f1 = invalid
    with pytest.raises(ValueError):
        build_evolution_line_chart(report.initial_baseline, report.rounds)
