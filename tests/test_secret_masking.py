import json
import logging
import sys
import tracemalloc
from collections.abc import Callable
from io import StringIO

import pytest

from maskerlogger import (
    SKIP_MASK,
    MaskerFormatter,
    MaskerFormatterJson,
    SecretMasker,
    TimeoutException,
)

REDACT_PERCENT = 90
BOTH_FORMATTERS = pytest.mark.parametrize("formatter_class", [MaskerFormatter, MaskerFormatterJson])
FormatterClass = type[MaskerFormatter] | type[MaskerFormatterJson]


@pytest.fixture(scope="module")
def masker() -> SecretMasker:
    return SecretMasker(redact=REDACT_PERCENT)


def make_record(message: object, *args: object) -> logging.LogRecord:
    return logging.LogRecord("test", logging.INFO, __file__, 0, message, args, None)


def make_record_with_traceback(message: str, error: str) -> logging.LogRecord:
    try:
        raise ValueError(error)
    except ValueError:
        return logging.LogRecord("test", logging.ERROR, __file__, 0, message, None, sys.exc_info())


def time_out_on(marker: str, formatter: MaskerFormatter | MaskerFormatterJson) -> Callable:
    match_normally = formatter.regex_matcher.match_regex_to_line

    def match(text: str) -> list | None:
        if marker in text:
            raise TimeoutException("too slow")
        return match_normally(text)

    return match


@pytest.mark.parametrize(
    "message, secret",
    [
        ("password=abc123XYZ", "abc123XYZ"),
        ("password=abc123XYZ0", "abc123XYZ0"),
        ("password: Sup3r!Secret99", "Sup3r!Secret99"),
        ("pwd=P@ssw0rd", "P@ssw0rd"),
        ("db_password: 'P@ss w0rd!'", "P@ss w0rd!"),
        ('{"client_secret": "s3cr!t"}', "s3cr!t"),
        ("api_key=a1b2c3d4e", "a1b2c3d4e"),
        ("auth=short!", "short!"),
        ("credential: P@ss1", "P@ss1"),
        ("creds=a@b!", "a@b!"),
        ("Authorization: Bearer abc!123", "abc!123"),
        ("Authorization: Token abc!123xyz", "abc!123xyz"),
        ("Authorisation: ApiKey abc!123xyz", "abc!123xyz"),
        ("https://target/login?password=Xy7&Q9zR&user=admin", "Xy7&Q9zR"),
        ('password=ab"cdEFGH99', 'ab"cdEFGH99'),
        ("password=ab'cdEFGH99", "ab'cdEFGH99"),
        ('{"password": "ab\\"cdEFGH99"}', 'ab\\"cdEFGH99'),
        ('{\\"password\\":\\"Zq9 kLmN\\"}', "Zq9 kLmN"),
        ("PASSWD=Zq9!kLmN", "Zq9!kLmN"),
        ("Api-Key: Zq9!kLmN", "Zq9!kLmN"),
        ("APIKEY=Zq9!kLmN", "Zq9!kLmN"),
    ],
)
def test_value_after_secret_key_is_masked_whatever_its_length_or_symbols(
    masker: SecretMasker, message: str, secret: str
) -> None:
    masked = masker.mask_text(message)

    assert secret not in masked
    assert "*" * int(len(secret) * REDACT_PERCENT / 100) in masked


@pytest.mark.parametrize(
    "message",
    [
        "contact me at john.doe@example.com",
        "token for user@example.com is ready",
        "author: John Smith",
        "authors: John Smith",
        "author_name=John",
        "max_tokens=4096",
        "output_tokens=88",
        "authenticated: true",
        "401 Unauthorized: invalid credentials",
        "secret_id=prod/db",
        "oauth: enabled",
    ],
)
def test_text_without_a_secret_assignment_is_unchanged(masker: SecretMasker, message: str) -> None:
    assert masker.mask_text(message) == message


@pytest.mark.parametrize(
    "message, expected",
    [
        (
            '{"token":null,"user":"admin","url":"https://a.b/c"}',
            '{"token":***l,"user":"admin","url":"https://a.b/c"}',
        ),
        (
            "https://target/login?password=abc@1&user=admin",
            "https://target/login?password=****1&user=admin",
        ),
        ("token=x1y2,password=Hunter1!,mode=fast", "token=***2,password=*******!,mode=fast"),
        ("token=x1y2;password=Hunter1!;mode=fast", "token=***2;password=*******!;mode=fast"),
        ("password=ab,cd!EF", "password=*******F"),
        ("password=ab;cd!EF", "password=*******F"),
    ],
)
def test_masking_one_value_does_not_swallow_the_next_key(
    masker: SecretMasker, message: str, expected: str
) -> None:
    assert masker.mask_text(message) == expected


def test_every_secret_in_half_a_megabyte_of_text_is_masked(masker: SecretMasker) -> None:
    secrets = [f"Pw{i}!x@" for i in range(6_000)]
    lines = [
        f"[weak-login] [http] https://target.example.com/login?user=admin&password={secret} ok"
        for secret in secrets
    ]
    text = "\n".join(lines)
    assert len(text) > 500_000

    masked = masker.mask_text(text)

    assert [secret for secret in secrets if secret in masked] == []


def test_masking_a_one_megabyte_value_does_not_use_memory_per_character(
    masker: SecretMasker,
) -> None:
    rule = next(iter(masker.regex_matcher.keyword_to_patterns["passw"]))
    text = "password=" + "aB3!" * 250_000

    tracemalloc.start()
    matches = list(rule.finditer(text))
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert matches[0].end() == len(text)
    assert peak_bytes < len(text)


def test_mask_text_raises_when_masking_times_out() -> None:
    with pytest.raises(TimeoutException):
        SecretMasker(timeout_seconds=0.0001).mask_text("password=Hunter1! " * 20_000)


@BOTH_FORMATTERS
@pytest.mark.parametrize(
    "template, args, secret",
    [
        ("trying password=%s", ("Hunter1!",), "Hunter1!"),
        ("password=%s at %s", ("Hunter1!", "50%"), "Hunter1!"),
        ("token=%(token)s", ({"token": "tok@1"},), "tok@1"),
    ],
)
def test_secret_passed_as_argument_is_masked(
    formatter_class: FormatterClass, template: str, args: tuple, secret: str
) -> None:
    output = formatter_class("%(message)s").format(make_record(template, *args))

    assert secret not in output
    assert "*" * len(secret) in output
    assert "%s" not in output


@BOTH_FORMATTERS
def test_secrets_stay_masked_when_arguments_do_not_match_the_message(
    formatter_class: FormatterClass, capsys: pytest.CaptureFixture[str]
) -> None:
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter_class("%(message)s"))

    handler.handle(make_record("password=Hunter1! %s", "first", "S3cond!arg"))

    everything_printed = stream.getvalue() + capsys.readouterr().err
    assert "Hunter1!" not in everything_printed
    assert "S3cond!arg" not in everything_printed
    assert "password=******** %s (log arguments withheld" in stream.getvalue()


@BOTH_FORMATTERS
@pytest.mark.parametrize("message", [ValueError("password=Hunter1!"), {"password": "Hunter1!"}])
def test_message_that_is_not_text_is_masked(
    formatter_class: FormatterClass, message: object, capsys: pytest.CaptureFixture[str]
) -> None:
    stream = StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter_class("%(message)s"))

    handler.handle(make_record(message))

    assert "password" in stream.getvalue()
    assert "********" in stream.getvalue()
    assert "Hunter1!" not in stream.getvalue() + capsys.readouterr().err


@BOTH_FORMATTERS
def test_message_and_arguments_without_secrets_are_kept_for_other_handlers(
    formatter_class: FormatterClass,
) -> None:
    record = make_record("%s logged in from %s", "bob", "127.0.0.1")

    output = formatter_class("%(message)s").format(record)

    assert "bob logged in from 127.0.0.1" in output
    assert record.msg == "%s logged in from %s"
    assert record.args == ("bob", "127.0.0.1")


@BOTH_FORMATTERS
def test_skip_mask_still_fills_in_arguments(formatter_class: FormatterClass) -> None:
    record = make_record("password=%s", "Hunter1!")
    record.__dict__.update(SKIP_MASK)

    assert "password=Hunter1!" in formatter_class("%(message)s").format(record)


@BOTH_FORMATTERS
@pytest.mark.parametrize("withhold_on_timeout", [False, True])
def test_message_that_times_out_is_withheld_only_when_asked(
    formatter_class: FormatterClass, withhold_on_timeout: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    formatter = formatter_class("%(message)s", withhold_on_timeout=withhold_on_timeout)
    monkeypatch.setattr(
        formatter.regex_matcher, "match_regex_to_line", time_out_on("Hunter1!", formatter)
    )

    output = formatter.format(make_record("password=%s", "Hunter1!"))

    assert ("password=Hunter1!" in output) is not withhold_on_timeout
    note = "log message withheld, masking it timed out (17 characters)"
    assert (note in output) is withhold_on_timeout


@BOTH_FORMATTERS
@pytest.mark.parametrize("withhold_on_timeout", [False, True])
def test_traceback_that_times_out_is_withheld_only_when_asked(
    formatter_class: FormatterClass, withhold_on_timeout: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    formatter = formatter_class("%(message)s", withhold_on_timeout=withhold_on_timeout)
    monkeypatch.setattr(
        formatter.regex_matcher, "match_regex_to_line", time_out_on("Hunter1!", formatter)
    )

    output = formatter.format(make_record_with_traceback("scan failed", "password=Hunter1!"))

    assert "scan failed" in output
    assert ("password=Hunter1!" in output) is not withhold_on_timeout
    assert ("traceback withheld, masking it timed out" in output) is withhold_on_timeout


@BOTH_FORMATTERS
def test_traceback_is_still_masked_when_the_message_times_out(
    formatter_class: FormatterClass, monkeypatch: pytest.MonkeyPatch
) -> None:
    formatter = formatter_class("%(message)s")
    monkeypatch.setattr(
        formatter.regex_matcher, "match_regex_to_line", time_out_on("slow message", formatter)
    )

    output = formatter.format(make_record_with_traceback("slow message", "password=Hunter1!"))

    assert "slow message" in output
    assert "Hunter1!" not in output
    assert output.count("Traceback (most recent call last)") == 1


def test_json_message_stays_valid_json_after_masking() -> None:
    output = MaskerFormatterJson("%(message)s").format(make_record("password=%s", 'a"b!c'))

    assert json.loads(output)["message"] == "password=*****"
