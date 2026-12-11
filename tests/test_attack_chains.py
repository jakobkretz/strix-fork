"""Tests for attack chains: the root agent's ledger and the report artifacts."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, cast

import pytest
from agents.tool_context import ToolContext

from strix.agents import factory
from strix.agents.prompt import render_system_prompt
from strix.report.attack_chains import (
    build_attack_chain_document,
    render_attack_chains_markdown,
    validate_chain,
)
from strix.report.state import ReportState, set_global_report_state
from strix.tools.attack_chains import tools as ledger


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_KNOWN = {"vuln-0001", "vuln-0002", "vuln-0003"}
_REPORTS: list[dict[str, Any]] = [
    {
        "id": "vuln-0001",
        "title": "User e-mails leak via /api/users",
        "severity": "medium",
        "timestamp": "2026-12-11T10:00:00+00:00",
    },
    {
        "id": "vuln-0002",
        "title": "Password reset trusts Host header",
        "severity": "medium",
        "timestamp": "2026-12-11T10:00:00+00:00",
    },
    {
        "id": "vuln-0003",
        "title": "Verbose errors",
        "severity": "low",
        "timestamp": "2026-12-11T10:00:00+00:00",
    },
]


def _chain(**overrides: Any) -> dict[str, Any]:
    args: dict[str, Any] = {
        "title": "Account takeover",
        "steps": [
            "Enumerate e-mails through vuln-0001.",
            "Send a reset for each with a forged Host header (vuln-0002).",
        ],
        "report_ids": ["vuln-0001", "vuln-0002"],
        "impact": "Takeover of any account.",
        "severity": "critical",
    }
    args.update(overrides)
    return args


@pytest.fixture(autouse=True)
def _fresh_ledger() -> Iterator[None]:
    ledger.hydrate_attack_chains(None)
    yield
    ledger.hydrate_attack_chains(None)
    set_global_report_state(None)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"title": " "}, "title is required"),
        ({"report_ids": ["vuln-0001"]}, "at least two"),
        ({"report_ids": ["vuln-0001", "vuln-0001"]}, "at least two"),
        ({"report_ids": ["vuln-0001", "vuln-0009"]}, "Unknown report id(s): vuln-0009"),
        ({"steps": ["only one"]}, "at least two steps"),
        ({"impact": ""}, "impact is required"),
        ({"severity": "urgent"}, "severity must be one of"),
    ],
)
def test_invalid_chains_are_rejected(overrides: dict[str, Any], message: str) -> None:
    chain, error = validate_chain(**_chain(**overrides), known_report_ids=_KNOWN)
    assert chain is None
    assert error is not None
    assert message in error


def test_valid_chain_is_normalized() -> None:
    chain, error = validate_chain(
        **_chain(severity=" High ", steps=[" a ", "", "b"]), known_report_ids=_KNOWN
    )
    assert error is None
    assert chain is not None
    assert chain["severity"] == "high"
    assert chain["steps"] == ["a", "b"]


def test_ledger_records_revises_and_persists(tmp_path: Path) -> None:
    ledger.hydrate_attack_chains(tmp_path)
    first = ledger.record_chain(**_chain(), known_report_ids=_KNOWN)
    assert first == {"success": True, "chain_id": "chain-001", "replaced": False}

    duplicate = ledger.record_chain(**_chain(title="Same links"), known_report_ids=_KNOWN)
    assert not duplicate["success"]
    assert "chain-001 already links" in duplicate["error"]

    revised = ledger.record_chain(
        **_chain(severity="high"), chain_id="chain-001", known_report_ids=_KNOWN
    )
    assert revised["replaced"]
    unknown = ledger.record_chain(**_chain(), chain_id="chain-404", known_report_ids=_KNOWN)
    assert not unknown["success"]

    second = ledger.record_chain(
        **_chain(report_ids=["vuln-0003", "vuln-0001"]), known_report_ids=_KNOWN
    )
    assert second["chain_id"] == "chain-002"

    stored = json.loads((tmp_path / "attack_chains.json").read_text())
    assert [c["id"] for c in stored] == ["chain-001", "chain-002"]
    assert stored[0]["severity"] == "high"

    ledger.hydrate_attack_chains(tmp_path)
    assert [c["id"] for c in ledger.get_attack_chains()] == ["chain-001", "chain-002"]
    third = ledger.record_chain(
        **_chain(report_ids=["vuln-0002", "vuln-0003"]), known_report_ids=_KNOWN
    )
    assert third["chain_id"] == "chain-003"


def test_document_resolves_findings_flags_escalation_and_missing() -> None:
    chains = [
        {**_chain(), "id": "chain-001"},
        {**_chain(severity="low", report_ids=["vuln-0003", "vuln-0007"]), "id": "chain-002"},
    ]
    document = build_attack_chain_document(chains, _REPORTS)
    first, second = document["chains"]
    assert first["id"] == "chain-001"
    assert first["escalates"] is True
    assert first["findings"][1]["title"] == "Password reset trusts Host header"
    assert second["escalates"] is False
    assert second["findings"][1] == {"id": "vuln-0007", "missing": True}

    markdown = render_attack_chains_markdown(document)
    assert "## Attack Chains" in markdown
    assert "### chain-001: Account takeover (CRITICAL)" in markdown
    assert "_Rated higher than any single finding in it._" in markdown
    assert "1. Enumerate e-mails through vuln-0001." in markdown
    assert "- vuln-0007 (finding no longer in the report)" in markdown
    assert render_attack_chains_markdown({"chains": []}) == ""


def test_report_state_writes_chain_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    ledger.hydrate_attack_chains(tmp_path / "state")
    state = ReportState(run_name="chain-run")
    state.vulnerability_reports = [dict(r) for r in _REPORTS]
    state.final_scan_result = "# Executive Summary\n\nTwo mediums."
    ledger.record_chain(**_chain(), known_report_ids=_KNOWN)
    state.save_run_data(mark_complete=True)

    run_dir = state.get_run_dir()
    document = json.loads((run_dir / "attack_chains.json").read_text())
    assert document["total"] == 1
    report = (run_dir / "penetration_test_report.md").read_text()
    assert "Two mediums." in report
    assert "### chain-001: Account takeover (CRITICAL)" in report


def test_report_state_without_chains_writes_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="plain-run")
    state.save_run_data(mark_complete=True)
    assert not (state.get_run_dir() / "attack_chains.json").exists()


async def test_tool_checks_ids_against_filed_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    state = ReportState(run_name="tool-run")
    state.vulnerability_reports = [dict(r) for r in _REPORTS[:2]]
    set_global_report_state(state)

    async def _invoke(tool: Any, args: dict[str, Any]) -> dict[str, Any]:
        ctx: ToolContext[Any] = ToolContext(
            context={}, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}"
        )
        return cast("dict[str, Any]", json.loads(await tool.on_invoke_tool(ctx, json.dumps(args))))

    ok = await _invoke(ledger.record_attack_chain, _chain())
    assert ok["chain_id"] == "chain-001"
    bad = await _invoke(ledger.record_attack_chain, _chain(report_ids=["vuln-0001", "vuln-0003"]))
    assert "vuln-0003" in bad["error"]
    listed = await _invoke(ledger.list_attack_chains, {})
    assert [c["id"] for c in listed["chains"]] == ["chain-001"]


def test_only_the_root_agent_gets_chain_tools() -> None:
    root = {tool.name for tool in factory.build_strix_agent(is_root=True).tools}
    child = {tool.name for tool in factory.build_strix_agent(is_root=False).tools}
    assert {"record_attack_chain", "list_attack_chains"} <= root
    assert not {"record_attack_chain", "list_attack_chains"} & child


def test_chain_without_surviving_findings_does_not_escalate() -> None:
    chains = [{**_chain(report_ids=["vuln-0098", "vuln-0099"]), "id": "chain-001"}]
    (chain,) = build_attack_chain_document(chains, _REPORTS)["chains"]
    assert chain["escalates"] is False


def test_corrupt_ledger_is_kept_aside(tmp_path: Path) -> None:
    (tmp_path / "attack_chains.json").write_text("{not json", encoding="utf-8")
    ledger.hydrate_attack_chains(tmp_path)
    assert ledger.get_attack_chains() == []
    assert (tmp_path / "attack_chains.json.corrupt").read_text(encoding="utf-8") == "{not json"


def test_attack_chain_rule_only_in_root_prompt() -> None:
    assert "record_attack_chain" in render_system_prompt(is_root=True)
    assert "record_attack_chain" not in render_system_prompt(is_root=False)
