"""DOCX export: a user's Word template filled from a run, safely and deterministically."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any

import pytest
from docx import Document

from strix.interface.report_cli import run_report
from strix.report import docx_report
from strix.report.docx_report import (
    MAX_FIELD_CHARS,
    DocxTemplateError,
    build_template_context,
    clean_text,
    markdown_paragraphs,
    render_docx,
    validate_template,
)
from strix.report.html_report import ReportDataError
from strix.report.run_data import load_run


_FINDINGS = [
    {"id": "vuln-0002", "title": "Verbose banner", "severity": "low"},
    {
        "id": "vuln-0001",
        "title": 'IDOR on orders A & B <x> "q"\x07',
        "severity": "high",
        "method": "GET",
        "endpoint": "/api/orders/1",
        "cwe": "CWE-639",
        "description": "Any user can read **other** orders.\n\n- step one\n- step two",
        "poc_script_code": "```python\nprint('poc')\n```",
        "affected_locations": [
            {"method": "GET", "endpoint": "/api/invoices/1", "title": "IDOR on invoices"}
        ],
    },
]


def _run(tmp_path: Path, findings: list[dict[str, Any]] | None = None, **record: Any) -> Path:
    run_dir = tmp_path / "strix_runs" / "run-1"
    run_dir.mkdir(parents=True)
    base = {"run_name": "run-1", "status": "completed", "targets_info": [{"original": "app.test"}]}
    (run_dir / "run.json").write_text(json.dumps({**base, **record}), encoding="utf-8")
    payload = json.dumps(_FINDINGS if findings is None else findings)
    (run_dir / "vulnerabilities.json").write_text(payload, encoding="utf-8")
    return run_dir


def _template(path: Path, *lines: str) -> Path:
    document = Document()
    for line in lines:
        document.add_paragraph(line)
    document.save(str(path))
    return path


def _text(path: Path) -> list[str]:
    return [p.text for p in Document(str(path)).paragraphs]


def _render(tmp_path: Path, *lines: str, **kwargs: Any) -> tuple[list[str], list[str]]:
    context = build_template_context(load_run(_run(tmp_path)), generated_at="now")
    template = _template(tmp_path / "t.docx", *lines)
    out = tmp_path / "out.docx"
    warnings = render_docx(template, context, out, **kwargs)
    return _text(out), warnings


def test_findings_loop_renders_in_severity_order_with_locations(tmp_path: Path) -> None:
    text, warnings = _render(
        tmp_path,
        "{{ scan.run_name }}: {{ counts.total }} findings, {{ counts.high }} high",
        "{%p for f in findings %}",
        "{{ f.number }} {{ f.severity_upper }} {{ f.title }}",
        "{%p for loc in f.affected_locations %}",
        "- {{ loc.label }}{% if loc.original %} (original){% endif %}",
        "{%p endfor %}",
        "{%p endfor %}",
    )

    assert warnings == []
    assert text == [
        "run-1: 2 findings, 1 high",
        '1 HIGH IDOR on orders A & B <x> "q"',
        "- GET /api/orders/1 (original)",
        "- GET /api/invoices/1",
        "2 LOW Verbose banner",
        "- unspecified location (original)",
    ]


def test_tag_split_across_runs_still_renders(tmp_path: Path) -> None:
    document = Document()
    paragraph = document.add_paragraph("Run: {{ scan.")
    paragraph.add_run("run_name").bold = True
    paragraph.add_run(" }}")
    document.save(str(tmp_path / "t.docx"))
    context = build_template_context(load_run(_run(tmp_path)))

    render_docx(tmp_path / "t.docx", context, tmp_path / "out.docx")

    assert _text(tmp_path / "out.docx") == ["Run: run-1"]


def test_unknown_fields_warn_and_strict_fails(tmp_path: Path) -> None:
    text, warnings = _render(tmp_path, "A{{ scan.titel }}B{% for x in nothing %}x{% endfor %}")
    assert text == ["AB"]
    assert warnings == ["template references unknown field(s): nothing, titel"]

    with pytest.raises(DocxTemplateError, match="titel"):
        render_docx(
            tmp_path / "t.docx",
            build_template_context(load_run(tmp_path / "strix_runs" / "run-1")),
            tmp_path / "strict.docx",
            strict=True,
        )
    assert not (tmp_path / "strict.docx").exists()


@pytest.mark.parametrize(
    "line",
    [
        "{{ ''.__class__ }}{{ ''.__class__.__mro__ }}",
        "{{ cycler.__init__.__globals__ }}",
        "{{ scan.__class__.__base__.__subclasses__ }}",
    ],
)
def test_sandbox_blocks_python_internals(tmp_path: Path, line: str) -> None:
    text, warnings = _render(tmp_path, f"[{line}]")

    assert text == ["[]"]
    assert any("blocked attribute" in w for w in warnings)


def test_sandbox_blocks_calling_internals(tmp_path: Path) -> None:
    with pytest.raises(DocxTemplateError, match="template error"):
        _render(tmp_path, "{{ ''.__class__.__mro__[1].__subclasses__() }}")


@pytest.mark.parametrize(
    "line", ["{% for i in range(10**9) %}x{% endfor %}", "{{ 1 / 0 }}", "{{ scan + 1 }}"]
)
def test_runtime_errors_in_template_are_clean_errors(tmp_path: Path, line: str) -> None:
    with pytest.raises(DocxTemplateError, match=r"could not be rendered|template error"):
        _render(tmp_path, line)


def test_syntax_error_names_the_problem(tmp_path: Path) -> None:
    with pytest.raises(DocxTemplateError, match="template error"):
        _render(tmp_path, "{{ scan.run_name ")


def _zip(path: Path, members: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return path


def test_rejects_unsafe_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    plain = _template(tmp_path / "plain.docx", "x")
    with zipfile.ZipFile(plain) as archive:
        parts = {name: archive.read(name) for name in archive.namelist()}

    cases = {
        "macro.docm": plain.read_bytes(),
        "not-a-zip.docx": b"hello",
        "no-document.docx": _zip(tmp_path / "a.zip", {"x.txt": b"x"}).read_bytes(),
        "vba.docx": _zip(tmp_path / "b.zip", {**parts, "word/vbaProject.bin": b"x"}).read_bytes(),
        "bomb.docx": _zip(
            tmp_path / "c.zip", {**parts, "word/media/big.bin": b"\0" * (5 * 1024 * 1024)}
        ).read_bytes(),
    }
    for name, data in cases.items():
        (tmp_path / name).write_bytes(data)
        with pytest.raises(DocxTemplateError):
            validate_template(tmp_path / name)

    monkeypatch.setattr(docx_report, "MAX_TEMPLATE_BYTES", 100)
    with pytest.raises(DocxTemplateError, match="larger than"):
        validate_template(plain)


def test_values_are_cleaned_and_capped() -> None:
    assert clean_text("a\x00b\x07c\td\ne") == "abc\td\ne"
    capped = clean_text("x" * (MAX_FIELD_CHARS + 50))
    assert len(capped) == MAX_FIELD_CHARS
    assert capped.endswith("[truncated]")


def test_markdown_becomes_plain_paragraphs() -> None:
    paragraphs = markdown_paragraphs(
        "Intro with **bold** and `code`.\n\n- one\n- two\n\n```\nraw  code\n```"
    )
    assert paragraphs == ["Intro with bold and code.", "• one", "• two", "raw  code"]


def test_context_is_plain_json_and_flags_incomplete_runs(tmp_path: Path) -> None:
    run_dir = _run(tmp_path, artifact_errors={"report.html": "OSError: disk full"})
    context = build_template_context(load_run(run_dir), generated_at="now")

    assert json.loads(json.dumps(context)) == context
    finding = context["findings"][0]
    assert finding["description_paragraphs"] == [
        "Any user can read other orders.",
        "• step one",
        "• step two",
    ]
    assert finding["poc_code"] == "print('poc')"
    assert finding["poc_language"] == "python"
    assert finding["owasp"].startswith("A01")
    assert finding["has_multiple_locations"] is True
    assert context["scan"]["targets"] == ["app.test"]
    assert context["scan"]["incomplete"] is True
    assert context["scan"]["artifact_errors"] == ["report.html: OSError: disk full"]


def test_empty_run_renders_zero_counts(tmp_path: Path) -> None:
    context = build_template_context(load_run(_run(tmp_path, findings=[])))
    assert context["counts"]["total"] == 0
    assert context["has_findings"] is False
    assert context["compliance"] is None


def test_corrupt_findings_file_raises(tmp_path: Path) -> None:
    run_dir = _run(tmp_path)
    (run_dir / "vulnerabilities.json").write_text("[{broken", encoding="utf-8")
    with pytest.raises(ReportDataError):
        load_run(run_dir)


def test_cli_exports_docx_and_reports_problems(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run_dir = _run(tmp_path, artifact_errors={"findings.sarif": "ValueError: x"})
    template = _template(tmp_path / "t.docx", "{{ scan.run_name }} {{ typo }}")

    assert run_report([str(run_dir), "--format", "docx", "--template", str(template)]) == 0
    assert _text(run_dir / "report-run-1.docx") == ["run-1 "]
    captured = capsys.readouterr()
    assert "unknown field(s): typo" in captured.err
    assert "findings.sarif" in captured.err
    assert "unencrypted" in captured.out

    args = [str(run_dir), "--format", "docx", "--template", str(template)]
    assert run_report([*args, "--strict", "-o", str(tmp_path / "s.docx")]) == 1
    assert run_report([*args, "-o", str(template)]) == 1
    assert "template itself" in capsys.readouterr().err
    assert run_report([*args[:4], str(tmp_path / "missing.docx")]) == 1

    with pytest.raises(SystemExit) as excinfo:
        run_report([str(run_dir), "--format", "docx"])
    assert excinfo.value.code == 2


def test_documented_example_template_renders_without_warnings(tmp_path: Path) -> None:
    docs = Path(__file__).resolve().parent.parent / "docs" / "usage" / "docx-templates.mdx"
    example = docs.read_text(encoding="utf-8").split("```text\n", 1)[1].split("```", 1)[0]

    text, warnings = _render(tmp_path, *example.strip().splitlines())

    assert warnings == []
    assert text[0] == "Findings (2: 0 critical, 1 high)"
    assert "• GET /api/invoices/1" in text
