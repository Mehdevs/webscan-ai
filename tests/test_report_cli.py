from __future__ import annotations

import json

import pytest

from webscan_ai import cli
from webscan_ai.ai import AIFinding, AIReview, AIReviewError
from webscan_ai.report import (
    build_report,
    render_html,
    render_markdown,
    rule_based_summary,
    write_reports,
)

from .conftest import good_tls, transport_for
from .vulnapp import BASE_URL


def test_rule_based_report_contents(vuln_scan, tmp_path):
    result, _ = vuln_scan
    report = build_report(result)
    assert report["summary_source"] == "rules"
    assert "Fix first:" in report["summary"] and "SQL injection" in report["summary"]
    paths = write_reports(report, tmp_path)
    assert sorted(p.name for p in paths) == ["report.html", "report.json", "report.md"]
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    html = (tmp_path / "report.html").read_text(encoding="utf-8")
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert "[CRITICAL] SQL injection in `id`" in md
    assert data["scan"]["counts"]["critical"] >= 3
    for text in (md, html, json.dumps(data)):
        assert "abc123secret" not in text and "hunter2" not in text
    assert html.startswith("<!DOCTYPE html>") and "<script" not in html.split("<main>", 1)[0]
    assert "&lt;" in html and "<link" not in html


def test_html_escapes_attacker_controlled_content(vuln_scan):
    result, _ = vuln_scan
    html = render_html(build_report(result))
    assert "</textarea><" not in html
    assert "wsaiend" in html


def test_ai_section_rendered(safe_scan, vuln_scan):
    result, _ = vuln_scan
    review = AIReview(
        model="claude-sonnet-5-5",
        executive_summary="One real issue.",
        findings=[
            AIFinding(["x"], "SQLi", "critical", "high", "DB dump", "easy", "params", "pre-auth")
        ],
        discarded=[{"id": "y", "reason": "noise"}],
    )
    report = build_report(result, review)
    assert report["summary"] == "One real issue." and report["summary_source"] == "ai"
    md = render_markdown(report)
    assert "## AI triage (claude-sonnet-5-5)" in md and "Discarded" in md
    assert "(raw scanner output)" in md
    assert "AI triage" in render_html(report)
    errored = render_markdown(build_report(result, None, "no credentials"))
    assert "AI triage unavailable: no credentials" in errored


def test_summaries_for_clean_and_passive_scans(safe_scan):
    result, _ = safe_scan
    assert rule_based_summary(result).startswith("No findings in active mode")
    md = render_markdown(build_report(result))
    assert "No findings." in md


@pytest.fixture
def patched_scan(monkeypatch):
    real = cli.scan

    async def fake_scan(config, progress=None):
        return await real(
            config,
            transport=transport_for(True),
            extras={"tls_prober": good_tls},
            progress=progress,
        )

    monkeypatch.setattr(cli, "scan", fake_scan)


def test_cli_full_run_with_fail_on(patched_scan, tmp_path, capsys):
    code = cli.main(
        [
            BASE_URL,
            "--i-have-authorization",
            "--rate",
            "0",
            "-o",
            str(tmp_path),
            "--fail-on",
            "critical",
        ]
    )
    assert code == 2
    assert (tmp_path / "report.html").exists()
    captured = capsys.readouterr()
    assert "only scan systems you own" in captured.err
    assert "Fix first:" in captured.out


def test_cli_passive_by_default(patched_scan, tmp_path, capsys):
    code = cli.main(
        [
            BASE_URL,
            "--rate",
            "0",
            "-q",
            "-o",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on",
            "critical",
        ]
    )
    assert code == 0
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert data["scan"]["mode"] == "passive"
    assert capsys.readouterr().out == ""


def test_cli_ai_fallback_when_review_fails(patched_scan, tmp_path, monkeypatch):
    def failing_review(self, result):
        raise AIReviewError("no valid Anthropic credentials")

    monkeypatch.setattr(cli.AIReviewer, "review", failing_review)
    code = cli.main(
        [
            BASE_URL,
            "--rate",
            "0",
            "--i-have-authorization",
            "--ai",
            "-q",
            "-o",
            str(tmp_path),
            "--format",
            "json",
        ]
    )
    assert code == 0
    data = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert data["ai"] is None and "credentials" in data["ai_error"]


def test_cli_ai_success(patched_scan, tmp_path, monkeypatch):
    seen = {}

    def ok_review(self, result):
        seen["model"] = self.model
        return AIReview(self.model, "AI summary", [], [])

    monkeypatch.setattr(cli.AIReviewer, "review", ok_review)
    cli.main(
        [
            BASE_URL,
            "--rate",
            "0",
            "--ai",
            "--model",
            "claude-opus-5-5",
            "-q",
            "-o",
            str(tmp_path),
            "--format",
            "md",
        ]
    )
    assert seen["model"] == "claude-opus-5-5"
    assert "AI summary" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_cli_validation_errors(capsys):
    assert cli.main(["https://a.test/", "--format", "pdf"]) == 1
    assert cli.main(["https://a.test/", "--only", "nmap"]) == 1
    assert cli.main(["not-a-url", "-q"]) == 1
    assert "unknown format/check" in capsys.readouterr().err


def test_cli_list_checks(capsys):
    assert cli.main(["--list-checks"]) == 0
    out = capsys.readouterr().out
    assert "sqli" in out and "active" in out and "passive" in out
