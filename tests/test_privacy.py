from app.exports import to_csv
from app.privacy import csv_safe, mask_email, redact


def test_redact_masks_emails_numbers_and_codes():
    text = (
        "Contact alice@example.com or +1 (555) 123-4567. Card 4111 1111 1111 1111. "
        "Your code is 482913. Account 12345678. password: hunter2x"
    )
    out = redact(text)
    assert "alice@example.com" not in out and "[email]" in out
    assert "555" not in out and "4111" not in out and "482913" not in out and "12345678" not in out
    assert "hunter2x" not in out
    assert "Contact" in out and "Account" in out  # ordinary words survive


def test_redact_keeps_normal_wording_that_looks_like_a_secret_keyword():
    # "password reset" has no digits, so it must not be treated as a secret
    assert redact("Please reset your password now") == "Please reset your password now"
    assert "password reset" in redact("password reset link")


def test_redact_strips_url_query_strings_and_defangs():
    out = redact("Click https://example.com/reset?token=SECRET123&u=1#frag now")
    assert "SECRET123" not in out and "token" not in out and "#frag" not in out
    assert "hxxps://example[.]com/reset" in out
    kept = redact("Click https://example.com/reset?token=SECRET123 now", keep_urls=True)
    assert "https://example.com/reset" in kept and "SECRET123" not in kept


def test_redact_handles_empty_input():
    assert redact("") == "" and redact(None) == ""


def test_mask_email():
    assert mask_email("alice@example.com") == "a***@example.com"
    assert mask_email("not-an-address") == "not-an-address"


def test_csv_safe_neutralizes_formulas():
    for bad in ("=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)"):
        assert csv_safe(bad).startswith("'")
    assert csv_safe("normal") == "normal" and csv_safe(None) == "" and csv_safe(5) == "5"


def test_csv_export_neutralizes_every_cell():
    text = to_csv([{"subject": "=HYPERLINK(\"http://evil\")", "label": "phishing"}], ["subject", "label"])
    lines = text.strip().split("\n")
    assert lines[0] == "subject,label"
    assert lines[1].startswith("\"'=HYPERLINK") or lines[1].startswith("'=HYPERLINK")
