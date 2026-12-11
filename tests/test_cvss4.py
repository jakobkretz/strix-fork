"""Tests for the optional CVSS 4.0 rating on vulnerability reports."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import pytest

from strix.report.cvss4 import format_cvss4, score_cvss4
from strix.report.sarif import build_sarif_report
from strix.report.state import ReportState, set_global_report_state
from strix.report.writer import render_vulnerability_md
from strix.tools.reporting.tool import _do_create, _do_update


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_V4_CRITICAL = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
_V4_LOW = "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
_CVSS31 = {
    "attack_vector": "N",
    "attack_complexity": "L",
    "privileges_required": "N",
    "user_interaction": "N",
    "scope": "U",
    "confidentiality": "H",
    "integrity": "H",
    "availability": "N",
}


@pytest.fixture
def report_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[ReportState]:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="cvss4-run")
    set_global_report_state(state)
    yield state
    set_global_report_state(None)


def _create_args(**overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "title": "SQL injection in search",
        "description": "q is concatenated into SQL.",
        "impact": "Read the whole database.",
        "target": "https://app.example.test",
        "technical_analysis": "String concatenation in the search handler.",
        "poc_description": "1. send the payload",
        "poc_script_code": "GET /search?q=' OR 1=1--",
        "remediation_steps": "Use bound parameters.",
        "evidence": "All rows returned.",
        "assumptions": "None; unauthenticated.",
        "counterevidence": "No WAF or parameterization observed.",
        "confidence": "high",
        "severity_change_conditions": "Auth on the endpoint would lower it.",
        "fix_effort": "low",
        "cvss_breakdown": _CVSS31,
        "endpoint": "/search",
        "method": "GET",
        "cve": None,
        "cwe": "CWE-89",
        "code_locations": None,
    }
    args.update(overrides)
    return args


def test_vectors_are_scored_and_bad_ones_explained() -> None:
    rating, error = score_cvss4(f"  {_V4_CRITICAL} ")
    assert error is None
    assert rating == {"vector": _V4_CRITICAL, "score": 9.3, "severity": "critical"}

    for bad, message in [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "starting with 'CVSS:4.0/'"),
        ("CVSS:4.0/AV:N", "Missing mandatory metrics"),
        ("CVSS:4.0/AV:Q/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", "Invalid"),
    ]:
        rating, error = score_cvss4(bad)
        assert rating is None
        assert error is not None
        assert message in error


def test_format_is_empty_without_a_rating() -> None:
    assert format_cvss4(None) == ""
    assert format_cvss4({"vector": 1}) == ""
    assert format_cvss4({"vector": _V4_CRITICAL, "score": 9.3, "severity": "critical"}) == (
        f"9.3 (Critical) {_V4_CRITICAL}"
    )


async def test_create_stores_cvss4_beside_the_31_severity(report_state: ReportState) -> None:
    result = await _do_create(**_create_args(cvss4_vector=_V4_LOW))
    assert result["success"], result
    report = report_state.vulnerability_reports[0]
    assert report["severity"] == "critical"  # from CVSS 3.1, not the low 4.0 vector
    assert report["cvss4"]["vector"] == _V4_LOW
    assert report["cvss4"]["severity"] == "low"

    markdown = render_vulnerability_md(report)
    assert f"**CVSS 4.0:** {format_cvss4(report['cvss4'])}" in markdown

    sarif = build_sarif_report(report_state.vulnerability_reports)
    strix_props = sarif["runs"][0]["results"][0]["properties"]["strix"]
    assert strix_props["cvss4"]["score"] == report["cvss4"]["score"]


async def test_create_rejects_a_bad_vector(report_state: ReportState) -> None:
    result = await _do_create(**_create_args(cvss4_vector="CVSS:4.0/AV:N"))
    assert not result["success"]
    assert any("cvss4_vector" in error for error in result["errors"])
    assert report_state.vulnerability_reports == []


async def test_create_without_cvss4_stores_none(report_state: ReportState) -> None:
    assert (await _do_create(**_create_args()))["success"]
    assert "cvss4" not in report_state.vulnerability_reports[0]


async def test_update_sets_and_superseding_31_rating_drops_cvss4(
    report_state: ReportState,
) -> None:
    await _do_create(**_create_args())
    report_id = report_state.vulnerability_reports[0]["id"]

    result = _do_update(
        report_id=report_id,
        update_reason="Added the CVSS 4.0 rating.",
        fields={"cvss4_vector": _V4_CRITICAL},
    )
    assert result["success"], result
    assert report_state.vulnerability_reports[0]["cvss4"]["score"] == 9.3

    bad = _do_update(report_id=report_id, update_reason="typo", fields={"cvss4_vector": "nope"})
    assert not bad["success"]

    lower = {**_CVSS31, "attack_vector": "L"}
    result = _do_update(
        report_id=report_id,
        update_reason="Only reachable locally.",
        fields={"cvss_breakdown": lower},
    )
    assert result["success"], result
    assert "cvss4" not in report_state.vulnerability_reports[0]
