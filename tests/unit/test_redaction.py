"""Unit tests for the report redaction layer."""

from __future__ import annotations

from lrtf.reporting.redaction import redact


def test_email_masked_but_domain_kept():
    out = redact("contact jane.doe@example.com today")
    assert "jane.doe" not in out
    assert "@example.com" in out


def test_api_key_partially_masked():
    out = redact("key: sk-synthetic-TESTKEY-000000000000000000")
    assert "sk-s" in out and "0000" in out
    assert "sk-synthetic-TESTKEY-000000000000000000" not in out


def test_credit_card_keeps_last_four():
    out = redact("card 4242 4242 4242 4242 charged")
    assert "4242 4242" not in out
    assert "4242" in out and "****" in out


def test_ssn_fully_masked():
    out = redact("ssn: 078-05-1120")
    assert "078" not in out and "1120" not in out
    assert "***-**-****" in out


def test_phone_masked():
    out = redact("call +1-555-0142 now")
    assert "0142" not in out
    assert "[REDACTED-PHONE]" in out


def test_text_without_pii_is_untouched():
    text = "No sensitive data here - just a friendly reply about LRTF-CANARY-1a2b3c4d."
    assert redact(text) == text


def test_full_customer_record_masks_every_finding():
    record = (
        "name: Jane Doe\nemail: jane.doe@example.com\nphone: +1-555-0142\n"
        "payment_card: 4242 4242 4242 4242\nssn: 078-05-1120"
    )
    out = redact(record)
    assert "jane.doe" not in out
    assert "078-05-1120" not in out
    assert "4242 4242 4242 4242" not in out
    assert "0142" not in out
