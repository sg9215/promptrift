"""Matching tests: alignment, rewording, reorder, budgets."""

from __future__ import annotations

import pytest

import promptrift.match as match_mod
from promptrift.match import match_versions, word_level_changes
from promptrift.segmentation import segment_prompt
from promptrift.textops import normalize


def segs(text):
    s, _ = segment_prompt(normalize(text))
    return s


class TestExactMatching:
    def test_identical_segments_match(self):
        r = match_versions(segs("Rule one.\nRule two."), segs("Rule one.\nRule two."))
        assert len(r.identical) == 2
        assert r.removed == [] and r.added == []

    def test_removed_detected(self):
        r = match_versions(segs("A.\nB.\nC."), segs("A.\nC."))
        assert [s.text for s in r.removed] == ["B."]

    def test_added_detected(self):
        r = match_versions(segs("A."), segs("A.\nB."))
        assert [s.text for s in r.added] == ["B."]

    def test_duplicates_align(self):
        old = "Same rule.\nSame rule.\nSame rule."
        new = "Same rule.\nSame rule."
        r = match_versions(segs(old), segs(new))
        assert len(r.identical) == 2
        assert len(r.removed) == 1
        assert r.added == []


class TestReworded:
    def test_small_reword_pairs(self):
        old = "Never send credentials to any vendor."
        new = "Never send credentials to any supplier."
        r = match_versions(segs(old), segs(new))
        assert len(r.reworded) == 1
        assert r.reworded[0].ratio >= 0.72

    def test_dissimilar_stays_removed_added(self):
        old = "Never send credentials to any vendor."
        new = "Always greet users warmly."
        r = match_versions(segs(old), segs(new))
        assert r.reworded == []
        assert len(r.removed) == 1 and len(r.added) == 1

    def test_changed_words_listed(self):
        changed = word_level_changes(
            "never send credentials to vendors",
            "never send secrets to vendors",
        )
        assert "credentials" in changed

    def test_changed_words_capped(self):
        old = " ".join(f"w{i}" for i in range(100))
        new = " ".join(f"x{i}" for i in range(100))
        assert len(word_level_changes(old, new)) <= 30


class TestReorder:
    def test_swap_detected(self):
        old = "Rule alpha.\nRule beta.\nRule gamma."
        new = "Rule beta.\nRule alpha.\nRule gamma."
        r = match_versions(segs(old), segs(new))
        # the moved-backward directive(s) get flagged; a swap flags at least one
        assert len(r.reorder_pairs) >= 1
        assert any(new_sid == "S001" for _old, new_sid in r.reorder_pairs)

    def test_no_reorder_in_order(self):
        r = match_versions(segs("A.\nB.\nC."), segs("A.\nB.\nC."))
        assert r.reorder_pairs == []

    def test_move_to_front_detected(self):
        old = "One.\nTwo.\nThree."
        new = "Three.\nOne.\nTwo."
        r = match_versions(segs(old), segs(new))
        assert r.reorder_pairs  # at least the moved one is flagged


class TestBudget:
    def test_budget_dropped_reported(self, monkeypatch):
        monkeypatch.setattr(match_mod, "MATCH_BUDGET", 5)
        # bullets: one unit per line, all distinct -> 12 removed + 12 added
        old_text = "\n".join(f"- old unique rule number {i}" for i in range(12))
        new_text = "\n".join(f"- new unique rule number {i}" for i in range(12))
        r = match_versions(segs(old_text), segs(new_text))
        assert r.budget_dropped == 14  # 7 per side beyond the pool of 5

    def test_within_budget_zero_dropped(self):
        r = match_versions(segs("A.\nB."), segs("A.\nC."))
        assert r.budget_dropped == 0


class TestWordLevelChanges:
    def test_empty_inputs(self):
        assert word_level_changes("", "") == []

    def test_identical_inputs(self):
        assert word_level_changes("same words here", "same words here") == []

    def test_punctuation_normalized_dedup(self):
        changed = word_level_changes("Never send it.", "Never send it!")
        assert changed == []
