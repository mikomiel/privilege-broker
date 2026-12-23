"""Notification content and transport safety without contacting a provider."""

import traceback
import urllib.error
from unittest.mock import Mock

import pytest

from privilege_broker import notifications as notify


@pytest.mark.parametrize(
    "content", ["@everyone", "**bold** [click](https://other.example.test)", "line\n\rbreak", "x" * 500]
)
def test_untrusted_text_is_inert(content):
    result = notify.neutralise(content)
    assert "@everyone" not in result
    assert "https://" not in result
    assert "\n" not in result and "\r" not in result
    assert "[click]" not in result
    if len(content) > notify.REASON_LIMIT:
        assert result.endswith("…")
        assert len(result) == notify.REASON_LIMIT


def test_fixed_destination_and_explicit_mentions_and_embeds_policy(tmp_path):
    destination = "https://notify.example.test/synthetic-only"
    path = tmp_path / "webhook"
    path.write_text(destination)
    transport = Mock()
    notifier = notify.DiscordNotifier.from_file(str(path), transport)
    assert notifier is not None
    message = notify.approval_message(
        action="ct.reboot",
        ct_id=9001,
        reason="@everyone https://other.example.test/try-to-redirect",
        expires_at=1_800_000_000,
        approval_url="https://broker.example.test/v1/broker/requests/synthetic/approval",
    )
    notifier.send(message)
    url, payload = transport.call_args.args
    assert url == destination
    assert payload["allowed_mentions"] == {"parse": []}
    assert payload["flags"] == 4
    assert "@everyone" not in payload["content"]
    assert "https://other.example.test" not in payload["content"]
    assert "UTC" in payload["content"]
    assert payload["content"].endswith("/synthetic/approval")


def test_unconfigured_missing_and_empty_files_disable_delivery(tmp_path):
    assert notify.DiscordNotifier.from_file("") is None
    assert notify.DiscordNotifier.from_file(str(tmp_path / "missing")) is None
    empty = tmp_path / "empty"
    empty.write_text(" \n")
    assert notify.DiscordNotifier.from_file(str(empty)) is None


@pytest.mark.parametrize("http_error", [True, False], ids=["http-status", "network-error"])
def test_transport_errors_never_expose_a_credential_bearing_destination(monkeypatch, http_error):
    destination = "https://notify.example.test/synthetic-sensitive-path"
    opener = Mock()
    if http_error:
        opener.open.side_effect = urllib.error.HTTPError(destination, 403, destination, {}, None)
    else:
        opener.open.side_effect = urllib.error.URLError(destination)
    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda: opener)
    with pytest.raises(notify.NotificationError) as raised:
        notify.DiscordNotifier(destination).send("synthetic message")
    assert destination not in "".join(traceback.format_exception(raised.value))
    assert destination not in notify.describe_error(raised.value)
    assert raised.value.status == (403 if http_error else None)
    assert opener.open.call_args.kwargs["timeout"] == notify.TIMEOUT_SECONDS


def test_message_limit_and_safe_error_description():
    transport = Mock()
    notify.DiscordNotifier("https://notify.example.test/synthetic-only", transport).send("x" * 2500)
    assert len(transport.call_args.args[1]["content"]) == 2000
    assert notify.describe_error(RuntimeError("must not be exposed")) == "RuntimeError"


def test_pve_approval_message_with_optional_ct_label():
    without_label = notify.approval_message(
        action="ct.start",
        ct_id=9001,
        reason="Start app",
        expires_at=1_800_000_000,
        approval_url="https://broker.example.test/v1/broker/requests/synthetic/approval",
    )
    assert "on CT 9001\n" in without_label

    with_label = notify.approval_message(
        action="ct.start",
        ct_id=9001,
        ct_label="@everyone app-example",
        reason="Start app",
        expires_at=1_800_000_000,
        approval_url="https://broker.example.test/v1/broker/requests/synthetic/approval",
    )
    assert "on CT 9001 (" in with_label
    assert "@everyone" not in with_label
    assert "app\\-example" in with_label


def test_unifi_approval_message_neutralises_dynamic_fields():
    url = "https://broker.example.test/v1/unifi/requests/synthetic/approval"
    message = notify.unifi_approval_message(
        operation="update",
        target_summary="@here Zone A -> https://other.example.test",
        change_summary="**rule**: enabled false -> true",
        reason="Allow @everyone [link](https://evil.example.test)\nnewline",
        expires_at=1_800_000_000,
        approval_url=url,
    )
    assert "@here" not in message
    assert "@everyone" not in message
    assert "https://other.example.test" not in message
    assert "https://evil.example.test" not in message
    assert "[link]" not in message
    assert "UTC" in message
    assert message.endswith(url)


def _messages(reason):
    url = "https://broker.example.test/v1/requests/synthetic/approval"
    common = {"reason": reason, "expires_at": 1_800_000_000, "approval_url": url}
    return [
        notify.approval_message(action="ct.start", ct_id=9001, **common),
        notify.unifi_approval_message(operation="update", target_summary="Zone A", change_summary="Rule", **common),
    ]


def test_reason_shows_special_characters_and_stays_inert():
    for message in _messages("one\ntwo\u00a0three\u202e @\u200beveryone @everyone https:\u200b//a.example.test"):
        assert "Reason: one two three⟦U+202E⟧ @\u200b⟦U+200B⟧everyone @\u200beveryone" in message
        assert "https:⟦U+200B⟧//a.example.test" in message
        assert "@everyone" not in message and "https://a.example.test" not in message


def test_long_reason_of_special_characters_keeps_the_approval_address():
    for message in _messages("\u200b" * 500):
        reason = message.split("Reason: ")[1].split("\n")[0]
        assert reason.endswith("…") and len(reason) == notify.REASON_LIMIT
        assert message[:2000].endswith("https://broker.example.test/v1/requests/synthetic/approval")
