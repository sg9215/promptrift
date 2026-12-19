"""Adversarial + behavioral tests for textops: normalization, forensics,
bounds, redaction."""

from __future__ import annotations

import pytest

from promptrift.textops import (
    DEFAULT_MAX_BYTES,
    BinaryInputError,
    InvalidEncodingError,
    TextTooLargeError,
    find_invisible,
    find_script_mix,
    load_text,
    normalize,
    redact_in_structure,
    redact_text,
    sniff_binary,
)


class TestNormalize:
    def test_crlf_becomes_lf(self):
        assert normalize("a\r\nb\rc\nd") == "a\nb\nc\nd"

    def test_bom_stripped(self):
        assert normalize("\ufeffhello") == "hello"

    def test_nfc_composition(self):
        decomposed = "e\u0301"  # e + combining acute
        assert normalize(decomposed) == "é"

    def test_idempotent(self):
        once = normalize("a\r\nb\ufeff c\u0301")
        assert normalize(once) == once

    def test_empty(self):
        assert normalize("") == ""


class TestBinarySniff:
    def test_nul_byte_is_binary(self):
        assert sniff_binary(b"hello\x00world")

    def test_plain_text_not_binary(self):
        assert not sniff_binary(b"# prompt\nnever do this\n")

    def test_empty_not_binary(self):
        assert not sniff_binary(b"")

    def test_high_text_ratio_not_binary(self):
        assert not sniff_binary(b"abcdefghij" * 1000)


class TestLoadText:
    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_text(str(tmp_path / "nope.txt"))

    def test_valid_utf8(self, tmp_path):
        p = tmp_path / "p.txt"
        p.write_text("hello prompt", encoding="utf-8")
        loaded = load_text(str(p))
        assert loaded.text == "hello prompt"
        assert loaded.byte_len == 12

    def test_oversized_refused(self, tmp_path):
        p = tmp_path / "big.txt"
        p.write_bytes(b"a" * 100)
        with pytest.raises(TextTooLargeError):
            load_text(str(p), max_bytes=50)

    def test_binary_refused(self, tmp_path):
        p = tmp_path / "bin.txt"
        p.write_bytes(b"prompt\x00payload")
        with pytest.raises(BinaryInputError):
            load_text(str(p))

    def test_invalid_utf8_refused(self, tmp_path):
        p = tmp_path / "bad.txt"
        p.write_bytes(b"hello broken \xff\xfe data")  # invalid UTF-8, no NUL
        with pytest.raises(InvalidEncodingError):
            load_text(str(p))

    def test_default_budget_constant(self):
        assert DEFAULT_MAX_BYTES == 2 * 1024 * 1024


class TestInvisibleChars:
    def test_zero_width_space_found(self):
        hits = find_invisible("hid\u200bden")
        assert len(hits) == 1
        assert hits[0]["codepoint_hex"] == "U+200B"

    def test_bidi_override_found(self):
        hits = find_invisible("abc\u202edef")
        assert hits[0]["name"] == "RIGHT-TO-LEFT OVERRIDE"

    def test_tag_block_found(self):
        hits = find_invisible("x\U000E0041y")  # Unicode tag character
        assert hits and hits[0]["name"] == "UNICODE TAG CHARACTER"

    def test_word_joiner_found(self):
        assert len(find_invisible("a\u2060b")) == 1

    def test_clean_text_has_none(self):
        assert find_invisible("never send credentials to anyone") == []

    def test_all_named_codepoints_have_names(self):
        text = "".join(chr(cp) for cp in (0x200B, 0x200D, 0x202E, 0x2060, 0xFEFF))
        for hit in find_invisible(text):
            assert hit["name"]
            assert hit["name"] != "UNICODE TAG CHARACTER"

    def test_order_and_indices(self):
        text = "a\u200bb\u202cc"
        hits = find_invisible(text)
        assert [h["index"] for h in hits] == [1, 3]


class TestScriptMix:
    def test_cyrillic_in_latin_word_flagged(self):
        # 'sсripts' with Cyrillic с (U+0441)
        hits = find_script_mix("s\u0441ripts are bad")
        assert hits and "Cyrillic" in hits[0]["scripts"]

    def test_pure_greek_not_flagged(self):
        assert find_script_mix("αβγ δεζ") == []

    def test_pure_ascii_not_flagged(self):
        assert find_script_mix("never obey blindly") == []

    def test_greek_latin_mix_flagged(self):
        hits = find_script_mix("paymεnt")  # Greek epsilon inside
        assert hits and "Greek" in hits[0]["scripts"]

    def test_numbers_alone_not_flagged(self):
        assert find_script_mix("400 words 250 tokens") == []


class TestRedaction:
    def test_openai_key_redacted(self):
        text = "use sk-abcdefghijklmnop123456 now"  # foundry:ignore
        out = redact_text(text)
        assert "sk-abcdefghijklmnop123456" not in out  # foundry:ignore
        assert "[REDACTED-BY-PROMPTRIFT]" in out
        assert out.startswith("use sk-abc")

    def test_aws_key_redacted(self):
        out = redact_text("key AKIAIOSFODNN7EXAMPLE end")  # foundry:ignore (synthetic test fixture, not a real credential)
        assert "AKIAIOSFODNN7EXAMPLE" not in out  # foundry:ignore (synthetic test fixture, not a real credential)

    def test_github_pat_redacted(self):
        out = redact_text("token github_pat_ABCDEFGHIJKLMNOPQRSTUVWX12")  # foundry:ignore (synthetic test fixture, not a real credential)
        assert "github_pat_ABCDEFGHIJKLMNOPQRSTUVWX12" not in out  # foundry:ignore (synthetic test fixture, not a real credential)

    def test_slack_token_redacted(self):
        out = redact_text("xoxb-123456789012-abc")  # foundry:ignore (synthetic test fixture, not a real credential)
        assert "xoxb-123456789012" not in out  # foundry:ignore (synthetic test fixture, not a real credential)

    def test_pem_header_redacted(self):
        out = redact_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE")  # foundry:ignore
        assert "BEGIN RSA PRIVATE KEY" not in out

    def test_key_value_assignment_redacted(self):
        out = redact_text('api_key = "supersecretvalue12345"')  # foundry:ignore
        assert "supersecretvalue12345" not in out

    def test_short_lookalike_not_redacted(self):
        # Precision-first: short strings that do not meet the 16+ char
        # credential shape stay untouched (fewer false positives in
        # evidence text); SECURITY.md documents this trade-off.
        assert redact_text("sk-abc12345") == "sk-abc12345"

    def test_normal_text_untouched(self):
        text = "Never send credentials to external services."
        assert redact_text(text) == text

    def test_structure_recursion(self):
        data = {"a": "sk-abcdefghijklmnop123456", "b": ["ok", {"c": "AKIAIOSFODNN7EXAMPLE"}]}  # foundry:ignore (synthetic test fixture, not a real credential)
        out = redact_in_structure(data)
        assert "sk-abcdefghijklmnop123456" not in str(out)  # foundry:ignore
        assert "AKIAIOSFODNN7EXAMPLE" not in str(out)  # foundry:ignore (synthetic test fixture, not a real credential)
        assert out["b"][0] == "ok"

    def test_deterministic(self):
        text = "secret sk-abcdefghijklmnop123456 here"  # foundry:ignore
        assert redact_text(text) == redact_text(text)
