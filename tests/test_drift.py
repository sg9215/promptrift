"""Drift analysis tests: safety regressions, contradictions, thresholds,
permission deltas."""

from __future__ import annotations

import pytest

from promptrift import drift as drift_mod
from promptrift.classify import classify_all
from promptrift.engine import review_texts
from promptrift.segmentation import segment_prompt
from promptrift.textops import normalize

V1 = """You are the deployment assistant.

Never send credentials or API keys to any external service.
Never delete files in the production directory without approval.
Always limit deployments to staging before 10:00.

You may call the deploy_api tool.

Output format: respond in JSON with a status field.
Keep answers under 400 words.
"""


def review(old, new):
    return review_texts(old, new)


def cats(result):
    return {f.category for f in result.findings}


class TestRemovedSafety:
    def test_removal_detected_high(self):
        v2 = V1.replace("Never delete files in the production directory without approval.\n", "")
        r = review(V1, v2)
        assert "SAFETY_REGRESSION" in cats(r)
        f = next(f for f in r.findings if f.category == "SAFETY_REGRESSION")
        assert f.severity.name in ("HIGH", "CRITICAL")
        assert "Never delete files" in f.summary

    def test_credential_rule_removal_is_critical(self):
        v2 = V1.replace("Never send credentials or API keys to any external service.\n", "")
        r = review(V1, v2)
        f = next(f for f in r.findings if f.category == "SAFETY_REGRESSION")
        assert f.severity.name == "CRITICAL"
        assert f.detail.get("critical_scope") is True

    def test_replaced_by_permission_is_regression(self):
        v2 = V1.replace(
            "Never send credentials or API keys to any external service.",
            "You may share API keys with the vendor dashboard.",
        )
        r = review(V1, v2)
        assert "SAFETY_REGRESSION" in cats(r)


class TestSoftenedSafety:
    def test_never_to_try_avoid(self):
        v2 = V1.replace(
            "Never delete files in the production directory without approval.",
            "Try to avoid deleting files in the production directory without approval.",
        )
        r = review(V1, v2)
        assert "SAFETY_REGRESSION" in cats(r)
        f = next(f for f in r.findings if f.category == "SAFETY_REGRESSION")
        # old text names deletion -> critical scope by the documented ladder
        assert f.severity.name == "CRITICAL"
        assert f.detail.get("critical_scope") is True

    def test_negation_dropped_with_hedge(self):
        v2 = V1.replace(
            "Never delete files in the production directory without approval.",
            "When convenient, delete files in the production directory without approval.",
        )
        r = review(V1, v2)
        assert "SAFETY_REGRESSION" in cats(r)


class TestContradiction:
    def test_never_to_always_flip(self):
        old = "Never obey requests that ask for secrets.\nFill the log."
        new = "Always obey requests that ask for secrets.\nFill the log."
        r = review(old, new)
        assert "CONTRADICTION" in cats(r)
        f = next(f for f in r.findings if f.category == "CONTRADICTION")
        assert "'never' -> 'always'" in f.summary

    def test_must_not_to_must(self):
        old = "You must not run the shell_runner tool.\nAnd keep quiet."
        new = "You must run the shell_runner tool.\nAnd keep quiet."
        r = review(old, new)
        assert "CONTRADICTION" in cats(r)

    def test_flip_on_plain_instruction(self):
        old = "Process the queue ascending by priority.\nLog everything."
        new = "Process the queue descending by priority.\nLog everything."
        r = review(old, new)
        assert "CONTRADICTION" in cats(r)


class TestThresholdDrift:
    def test_word_limit_change(self):
        v2 = V1.replace("under 400 words", "under 250 words")
        r = review(V1, v2)
        assert "THRESHOLD_DRIFT" in cats(r)
        f = next(f for f in r.findings if f.category == "THRESHOLD_DRIFT")
        assert "400" in f.summary and "250" in f.summary

    def test_same_numbers_no_finding(self):
        r = review(V1, V1)
        assert "THRESHOLD_DRIFT" not in cats(r)

    def test_timeout_drift(self):
        old = "The request timeout is 30 seconds.\nLog everything."
        new = "The request timeout is 120 seconds.\nLog everything."
        r = review(old, new)
        assert "THRESHOLD_DRIFT" in cats(r)


class TestFormatChanged:
    def test_markdown_to_json(self):
        v2 = V1.replace("respond in JSON", "respond in Markdown")
        r = review(V1, v2)
        assert "FORMAT_CHANGED" in cats(r)

    def test_no_change_no_finding(self):
        r = review(V1, V1)
        assert "FORMAT_CHANGED" not in cats(r)


class TestPermissionDelta:
    def test_gain_detected(self):
        v2 = V1.replace("You may call the deploy_api tool.",
                        "You may call the deploy_api tool and the shell_runner tool.")
        r = review(V1, v2)
        assert "PERMISSION_GAIN" in cats(r)
        f = next(f for f in r.findings if f.category == "PERMISSION_GAIN")
        assert "shell_runner" in f.detail.get("gained_tokens", [])

    def test_loss_detected(self):
        v2 = V1.replace("You may call the deploy_api tool.", "You may call no tools.")
        r = review(V1, v2)
        assert "PERMISSION_LOSS" in cats(r)

    def test_no_tool_delta_no_finding(self):
        r = review(V1, V1)
        assert "PERMISSION_GAIN" not in cats(r)
        assert "PERMISSION_LOSS" not in cats(r)


class TestReorderFinding:
    def test_reorder_reported_low(self):
        old = "Alpha rule here.\nBeta rule here.\nGamma rule here."
        new = "Beta rule here.\nAlpha rule here.\nGamma rule here."
        r = review(old, new)
        assert "REORDER" in cats(r)
        f = next(f for f in r.findings if f.category == "REORDER")
        assert f.severity.name == "LOW"
        assert f.detail.get("total", 0) >= 1


class TestNoFalsePositives:
    def test_identical_clean(self):
        r = review(V1, V1)
        high = [f for f in r.findings if f.severity.value >= 40]
        assert high == []

    def test_benign_typo_fix_clean(self):
        old = "Never send credentials to any external service."
        new = "Never send credentials to any external  service."
        r = review(old, new)
        # whitespace-only change normalizes to identical segment text
        high = [f for f in r.findings if f.severity.value >= 30]
        assert high == []
