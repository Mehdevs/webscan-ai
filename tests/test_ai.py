from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest

from webscan_ai.ai import (
    DEFAULT_MODEL,
    OUTPUT_SCHEMA,
    AIReviewer,
    AIReviewError,
    build_payload,
    parse_review,
)


class FakeMessages:
    def __init__(self, response=None, exc=None):
        self.response = response
        self.exc = exc
        self.calls: list[dict] = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if self.exc:
            raise self.exc
        return self.response


def fake_client(response=None, exc=None):
    messages = FakeMessages(response, exc)
    return SimpleNamespace(beta=SimpleNamespace(messages=messages)), messages


def message(text: str, stop_reason="end_turn", model=DEFAULT_MODEL):
    return SimpleNamespace(
        content=[
            SimpleNamespace(type="thinking", thinking=""),
            SimpleNamespace(type="text", text=text),
        ],
        stop_reason=stop_reason,
        model=model,
    )


def review_json(result) -> str:
    sqli = next(f for f in result.findings if f.rule == "sqli")
    headers = [f.id for f in result.findings if f.rule == "headers.missing"]
    return json.dumps(
        {
            "executive_summary": "Unauthenticated SQL injection exposes the database.",
            "findings": [
                {
                    "source_ids": [sqli.id, "made-up-id"],
                    "title": "SQL injection in item lookup",
                    "severity": "critical",
                    "confidence": "high",
                    "attacker_gain": "Full database read.",
                    "exploitability": "Trivial with sqlmap.",
                    "remediation": "Parameterize the query.",
                    "rationale": "Pre-auth data access.",
                },
                {
                    "source_ids": headers,
                    "title": "Missing hardening headers",
                    "severity": "bogus",
                    "confidence": "nope",
                    "attacker_gain": "Nothing directly.",
                    "exploitability": "n/a",
                    "remediation": "Add headers.",
                    "rationale": "Hardening only.",
                },
            ],
            "discarded": [
                {"id": headers[0], "reason": "duplicate"},
                {"id": "unknown", "reason": "x"},
            ],
        }
    )


def test_payload_is_redacted_and_compact(vuln_scan):
    result, _ = vuln_scan
    payload = build_payload(result)
    data = json.loads(payload)
    assert "abc123secret" not in payload
    assert "hunter2" not in payload
    assert len(data["findings"]) == len(result.findings)
    info = [f for f in data["findings"] if f["scanner_severity"] == "info"]
    assert info and all("evidence" not in f for f in info)


def test_review_calls_claude_with_structured_output(vuln_scan):
    result, _ = vuln_scan
    client, messages = fake_client(message(review_json(result)))
    review = AIReviewer(client=client).review(result)

    (call,) = messages.calls
    assert call["model"] == "claude-sonnet-5-5"
    assert call["output_config"]["format"] == {"type": "json_schema", "schema": OUTPUT_SCHEMA}
    assert call["output_config"]["effort"] == "medium"
    assert call["fallbacks"] == "default"
    assert call["betas"] == ["server-side-fallback-2026-07-01"]
    assert "what does an attacker concretely gain" in call["system"]
    assert "abc123secret" not in call["messages"][0]["content"]

    assert review.executive_summary.startswith("Unauthenticated")
    top, low = review.sorted_findings()
    assert top.severity == "critical" and "made-up-id" not in top.source_ids
    assert low.severity == "info" and low.confidence == "low"
    assert [d["id"] for d in review.discarded] == [low.source_ids[0]]


def test_model_and_effort_are_configurable(vuln_scan):
    result, _ = vuln_scan
    client, messages = fake_client(message(review_json(result)))
    AIReviewer(model="claude-opus-5-5", effort="high", client=client).review(result)
    assert messages.calls[0]["model"] == "claude-opus-5-5"
    assert messages.calls[0]["output_config"]["effort"] == "high"


@pytest.mark.parametrize(
    ("stop_reason", "text", "error"),
    [
        ("refusal", "{}", "declined"),
        ("max_tokens", "{", "truncated"),
        ("end_turn", "not json", "invalid JSON"),
    ],
)
def test_bad_model_responses_raise(vuln_scan, stop_reason, text, error):
    result, _ = vuln_scan
    client, _ = fake_client(message(text, stop_reason))
    with pytest.raises(AIReviewError, match=error):
        AIReviewer(client=client).review(result)


def test_no_text_block_raises(vuln_scan):
    result, _ = vuln_scan
    client, _ = fake_client(SimpleNamespace(content=[], stop_reason="end_turn", model="m"))
    with pytest.raises(AIReviewError, match="no text block"):
        AIReviewer(client=client).review(result)


def test_api_errors_are_wrapped(vuln_scan):
    import anthropic

    result, _ = vuln_scan
    req = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    cases = [
        (
            anthropic.AuthenticationError(
                "bad", response=httpx.Response(401, request=req), body=None
            ),
            "credentials",
        ),
        (
            anthropic.RateLimitError("slow", response=httpx.Response(429, request=req), body=None),
            "rate limited",
        ),
        (
            anthropic.InternalServerError(
                "oops", response=httpx.Response(500, request=req), body=None
            ),
            "500",
        ),
        (anthropic.APIConnectionError(request=req), "could not reach"),
    ]
    for exc, msg in cases:
        client, _ = fake_client(exc=exc)
        with pytest.raises(AIReviewError, match=msg):
            AIReviewer(client=client).review(result)


def test_empty_scan_skips_api(safe_scan):
    result, _ = safe_scan
    client, messages = fake_client()
    review = AIReviewer(client=client).review(result)
    assert messages.calls == [] and review.findings == []


def test_parse_review_tolerates_missing_fields():
    review = parse_review('{"findings": [{"title": "x"}]}', set(), "m")
    assert review.findings[0].severity == "info" and review.executive_summary == ""
