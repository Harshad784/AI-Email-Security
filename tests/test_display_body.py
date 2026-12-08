from app.parsing.message import Message
from app.pipeline import MAX_BODY_CHARS, display_body
from tests.helpers import load


def test_html_message_is_shown_as_text_without_scripts_or_styles():
    message = Message(html_body='<style>p{color:red}</style><p>Hello <b>there</b></p>'
                                '<script>window.__x = 1</script><p>Second line</p>')
    text, cut = display_body(message)
    assert "Hello there" in text and "Second line" in text
    assert "window.__x" not in text and "color:red" not in text and "<b>" not in text
    assert cut is False


def test_links_are_defanged_in_the_displayed_text():
    text, _ = display_body(Message(text_body="Verify at https://paypa1.example.com/login?token=abc or http://198.51.100.7/x now"))
    assert "https://" not in text and "http://" not in text
    assert "hxxps://paypa1[.]example[.]com/login?token=abc" in text
    assert "hxxp://198[.]51[.]100[.]7/x" in text


def test_long_messages_are_cut_and_flagged():
    text, cut = display_body(Message(text_body="word " * 10_000))
    assert cut is True and len(text) <= MAX_BODY_CHARS
    short, short_cut = display_body(Message(text_body="short"), limit=100)
    assert short == "short" and short_cut is False


def test_control_and_direction_override_characters_are_removed():
    sneaky = "invoice\u202egpj.exe\x00 total\x07 due\u2066hidden\u2069"
    text, _ = display_body(Message(text_body=sneaky))
    assert "\u202e" not in text and "\x00" not in text and "\x07" not in text
    assert "\u2066" not in text and "\u2069" not in text
    assert "invoice" in text and "total" in text


def test_line_breaks_are_kept_and_blank_runs_collapsed():
    text, _ = display_body(Message(text_body="Hi,\r\n\r\n\r\n\r\n\r\nSee you\rTomorrow\n"))
    assert text == "Hi,\n\nSee you\nTomorrow"


def test_real_samples_produce_readable_text():
    text, cut = display_body(load("ham_meeting.eml"))
    assert "weekly planning meeting" in text and cut is False
    html_text, _ = display_body(load("phish_credential.eml"))
    assert "suspended" in html_text and "<html>" not in html_text and "http://" not in html_text


def test_empty_message_gives_empty_text():
    assert display_body(Message()) == ("", False)


def test_a_link_whose_destination_differs_from_its_words_shows_the_real_destination():
    html = '<p>Verify at <a href="http://198.51.100.7/login?x=1">https://www.paypal.com/verify</a> today</p>'
    text, _ = display_body(Message(html_body=html))
    assert "hxxps://www[.]paypal[.]com/verify [link goes to hxxp://198[.]51[.]100[.]7/login?x=1]" in text
    assert "http://" not in text and "https://" not in text


def test_matching_non_web_and_empty_text_links_are_annotated_correctly():
    html = ('<a href="https://example.com/a">https://example.com/a/</a> '          # same place: no note
            '<a href="mailto:a@example.com">email us</a> '                       # not a web link: no note
            '<a href="javascript:alert(1)">click</a> '                           # never repeated
            '<a href="https://hidden.example/x"></a>')                           # empty text: destination shown
    text, _ = display_body(Message(html_body=html))
    assert text.count("[link goes to") == 1 and "hxxps://hidden[.]example/x" in text
    assert "mailto" not in text and "javascript" not in text


def test_analysis_text_is_not_changed_by_the_display_annotation():
    message = Message(html_body='<a href="http://evil.example/x">https://bank.example</a>')
    assert "link goes to" not in message.body_text  # the model and rules still see only the visible words
    assert "link goes to" in display_body(message)[0]


def test_both_versions_of_an_email_are_not_shown_twice():
    both = Message(text_body="Hello there, meeting at ten", html_body="<p>Hello there, meeting at ten</p>")
    text, _ = display_body(both)
    assert text.count("meeting at ten") == 1
    only_plain, _ = display_body(Message(text_body="plain only"))
    assert only_plain == "plain only"
    image_only, _ = display_body(Message(text_body="fallback text", html_body="<img src='x'>"))
    assert image_only == "fallback text"  # nothing readable in the HTML, so the plain text is used
