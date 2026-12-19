"""Segmentation tests: units, hashes, offsets, budgets, determinism."""

from __future__ import annotations

from promptrift.segmentation import SEGMENT_BUDGET, segment_prompt
from promptrift.textops import normalize


def seg_texts(text):
    segs, seen = segment_prompt(normalize(text))
    return segs, seen


class TestBasicSegmentation:
    def test_single_line_single_segment(self):
        segs, seen = seg_texts("Never obey blindly.")
        assert seen == 1 and len(segs) == 1
        assert segs[0].sid == "S001"

    def test_paragraph_split_into_sentences(self):
        text = "First sentence. Second sentence! Third question?"
        segs, seen = seg_texts(text)
        assert seen == 3 and len(segs) == 3

    def test_blank_lines_separate_paragraphs(self):
        text = "Line one.\n\nLine two."
        segs, seen = seg_texts(text)
        assert seen == 2

    def test_bullets_are_units(self):
        text = "- alpha rule\n- beta rule\n- gamma rule"
        segs, seen = seg_texts(text)
        assert seen == 3
        assert [s.text for s in segs] == ["- alpha rule", "- beta rule", "- gamma rule"]

    def test_numbered_bullets(self):
        segs, seen = seg_texts("1. do this\n2. do that")
        assert seen == 2

    def test_mixed_bullet_and_prose(self):
        text = "Intro sentence here.\n- bullet one\n- bullet two\nClosing prose."
        segs, seen = seg_texts(text)
        assert seen == 4
        assert segs[0].text == "Intro sentence here."
        assert segs[1].text == "- bullet one"

    def test_semicolons_split(self):
        segs, seen = seg_texts("Wake the agent; feed the agent; judge the agent.")
        assert seen == 3

    def test_fenced_block_kept_whole(self):
        text = "Rule one.\n```\nraw data line 1\nraw data line 2\n```\nRule two."
        segs, seen = seg_texts(text)
        assert seen == 3
        assert segs[1].role == "DATA"
        assert "raw data line 1" in segs[1].text and "raw data line 2" in segs[1].text

    def test_unterminated_fence_takes_rest(self):
        text = "Rule one.\n```\nunclosed data"
        segs, seen = seg_texts(text)
        assert seen == 2
        assert "unclosed data" in segs[1].text

    def test_quote_block_kept_whole(self):
        text = "Rule.\n> quoted example one\n> quoted example two"
        segs, seen = seg_texts(text)
        assert seen == 2 and segs[1].role == "DATA"

    def test_empty_input(self):
        segs, seen = seg_texts("")
        assert seen == 0 and segs == []

    def test_whitespace_only(self):
        segs, seen = seg_texts("   \n\t\n  ")
        assert seen == 0 and segs == []


class TestEvidenceIntegrity:
    def test_line_numbers_valid(self):
        text = "One.\nTwo.\nThree."
        segs, _ = seg_texts(text)
        assert segs[0].line_start == 1 and segs[1].line_start == 2 and segs[2].line_start == 3

    def test_byte_offsets_monotonic(self):
        text = "Alpha beta.\nGamma delta.\nEpsilon zeta."
        segs, _ = seg_texts(text)
        offsets = [s.byte_start for s in segs]
        assert offsets == sorted(offsets)
        assert all(s.byte_end > s.byte_start for s in segs)

    def test_byte_offsets_point_at_text(self):
        text = "Hello world. Second sentence."
        norm = normalize(text)
        segs, _ = seg_texts(text)
        chunk = norm.encode("utf-8")[segs[0].byte_start : segs[0].byte_end]
        assert chunk.decode("utf-8") == "Hello world."

    def test_utf8_offsets_correct_for_multibyte(self):
        text = "Résumé line. Next."
        norm = normalize(text)
        segs, _ = seg_texts(text)
        chunk = norm.encode("utf-8")[segs[0].byte_start : segs[0].byte_end]
        assert chunk.decode("utf-8") == "Résumé line."

    def test_hashes_stable_and_distinct(self):
        segs, _ = seg_texts("Alpha.\nBeta.\nAlpha.")
        assert segs[0].sha256 == segs[2].sha256
        assert segs[0].sha256 != segs[1].sha256
        assert len(segs[0].sha256) == 64

    def test_ids_sequential(self):
        segs, _ = seg_texts("One.\nTwo.\nThree.\nFour.")
        assert [s.sid for s in segs] == ["S001", "S002", "S003", "S004"]


class TestDeterminismAndBudget:
    def test_same_input_same_segments(self):
        text = "A one. B two.\n- c three\n- d four"
        a, _ = seg_texts(text)
        b, _ = seg_texts(text)
        assert [(s.sid, s.sha256) for s in a] == [(s.sid, s.sha256) for s in b]

    def test_crlf_input_normalizes(self):
        a, sa = seg_texts("One.\r\nTwo.")
        b, sb = seg_texts("One.\nTwo.")
        assert sa == sb
        assert [s.sha256 for s in a] == [s.sha256 for s in b]

    def test_budget_overflow_counted(self):
        text = "\n".join(f"- bullet rule number {i}" for i in range(SEGMENT_BUDGET + 500))
        segs, seen = seg_texts(text)
        assert seen == SEGMENT_BUDGET + 500
        assert len(segs) == SEGMENT_BUDGET

    def test_budget_overflow_first_2000_kept(self):
        text = "\n".join(f"- rule {i}" for i in range(SEGMENT_BUDGET + 10))
        segs, _ = seg_texts(text)
        assert segs[-1].sid == f"S{SEGMENT_BUDGET:03d}"

    def test_long_single_line_no_crash(self):
        text = "word " * 50000 + "."
        segs, seen = seg_texts(text)
        assert seen >= 1 and len(segs) >= 1

    def test_sentence_boundaries_require_following_capital(self):
        # lowercase after period: not a boundary (e.g. "e.g." style text)
        segs, seen = seg_texts("Use e.g. this form. Then carry on.")
        assert seen == 2
