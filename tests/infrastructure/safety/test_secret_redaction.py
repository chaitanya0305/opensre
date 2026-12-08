"""Structured redaction must happen before JSON escapes credential delimiters."""

import json

from infrastructure.safety.secret_redaction import redact_text, redact_values


class Diagnostic:
    def __str__(self) -> str:
        return "password=hidden"


def test_redacts_nested_credentials_before_json_with_default_policy() -> None:
    secret = "A" * 40
    source = {"logs": ({"message": "aws_secret_access_key=\n" + secret}, Diagnostic())}
    result = redact_values(source)
    encoded = json.dumps(result)
    assert secret not in encoded
    assert "hidden" not in encoded
    assert json.loads(encoded) == {
        "logs": [
            {"message": "aws_secret_access_key=[REDACTED:aws_secret]"},
            "[REDACTED:password]",
        ]
    }
    assert source["logs"][0]["message"].endswith(secret)


def test_custom_policy_covers_keys_and_nested_values_without_mutation() -> None:
    source = {7: ("sensitive", {"sensitive": [None, True, 2, 1.5]})}

    def policy(text: str) -> str:
        return text.replace("sensitive", "[redacted]")

    assert redact_values(source, redactor=policy) == {
        "7": ["[redacted]", {"[redacted]": [None, True, 2, 1.5]}]
    }
    assert source == {7: ("sensitive", {"sensitive": [None, True, 2, 1.5]})}


def test_identifiers_that_contain_a_token_prefix_are_left_alone() -> None:
    """``sk-``, ``ghp_`` and ``xoxb-`` mark a token only where a word starts."""
    text = (
        "pod task-scheduler-worker-7d9f8b6c4-xk2lp OOMKilled; "
        "node condition disk-pressure-threshold-exceeded; "
        "https://example.com/ask-question-about-billing-service; "
        "job flask_test_" + "a" * 24 + " and maghp_" + "b" * 36
    )

    assert redact_text(text) == text


def test_tokens_still_redacted_after_any_delimiter() -> None:
    openai_key = "sk-proj-" + "a" * 40
    github_pat = "ghp_" + "c" * 36
    text = (
        f"OPENAI_API_KEY={openai_key}\n"
        f'"{openai_key}"\n'
        f"token:{github_pat}\n"
        f"Authorization: token {github_pat}\n"
        "slack xoxb-1234567890-abcdef"
    )

    assert redact_text(text) == (
        "OPENAI_API_KEY=[REDACTED:openai_key]\n"
        '"[REDACTED:openai_key]"\n'
        "token:[REDACTED:github_pat]\n"
        "Authorization: token [REDACTED:github_pat]\n"
        "slack [REDACTED:slack_token]"
    )
