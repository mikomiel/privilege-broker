"""Notification content and transport safety without contacting a provider."""

import threading
import traceback
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


def test_no_path_disables_delivery():
    assert notify.DiscordNotifier.from_file("") is None


@pytest.mark.parametrize(
    ("content", "problem"),
    [(None, "does not exist"), (b" \n", "is empty"), (b"synthetic-secret\xff", "cannot be read as UTF-8 text")],
    ids=["missing", "empty", "not-text"],
)
def test_a_file_that_cannot_be_used_is_an_error_without_its_content(tmp_path, content, problem):
    path = tmp_path / "webhook"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(ValueError, match=problem) as raised:
        notify.DiscordNotifier.from_file(str(path))
    shown = "".join(traceback.format_exception(raised.value))
    assert "synthetic-secret" not in shown
    assert str(path) not in shown


def test_a_file_without_read_permission_is_an_error(tmp_path, monkeypatch):
    path = tmp_path / "webhook"

    # The test can run as root, so the file mode alone does not refuse the read.
    def refuse(*_args, **_kwargs):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(notify.Path, "read_text", refuse)
    with pytest.raises(ValueError, match="cannot be read") as raised:
        notify.DiscordNotifier.from_file(str(path))
    assert str(path) not in "".join(traceback.format_exception(raised.value))


@pytest.mark.parametrize("http_error", [True, False], ids=["http-status", "network-error"])
def test_transport_errors_never_expose_a_credential_bearing_destination(monkeypatch, http_error):
    destination = "https://notify.example.test/synthetic-sensitive-path"
    opener = Mock()
    if http_error:
        opener.open.side_effect = urllib.error.HTTPError(destination, 403, destination, {}, None)
    else:
        opener.open.side_effect = urllib.error.URLError(destination)
    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda *_handlers: opener)
    with pytest.raises(notify.NotificationError) as raised:
        notify.DiscordNotifier(destination).send("synthetic message")
    assert destination not in "".join(traceback.format_exception(raised.value))
    assert destination not in notify.describe_error(raised.value)
    assert raised.value.status == (403 if http_error else None)
    assert opener.open.call_args.kwargs["timeout"] == notify.TIMEOUT_SECONDS


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_a_failed_delivery_and_is_not_followed(monkeypatch, status):
    paths = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.do_POST()

        def do_POST(self):
            paths.append(self.path)
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(status if self.path == "/synthetic-secret" else 204)
            self.send_header("Location", "/target")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_args):
            pass

    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/synthetic-secret"
        try:
            with pytest.raises(notify.NotificationError) as raised:
                notify.DiscordNotifier(url).send("synthetic message")
        finally:
            server.shutdown()
    assert raised.value.status == status
    assert paths == ["/synthetic-secret"]
    assert "synthetic-secret" not in "".join(traceback.format_exception(raised.value))


def test_an_http_destination_does_not_go_through_an_environment_proxy(monkeypatch):
    received: dict[str, list[str]] = {"webhook": [], "proxy": []}

    def listener(name):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                received[name].append(self.rfile.read(int(self.headers["Content-Length"])).decode())
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return server

    with listener("webhook") as webhook, listener("proxy") as proxy:
        monkeypatch.setenv("http_proxy", f"http://127.0.0.1:{proxy.server_port}")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        try:
            url = f"http://127.0.0.1:{webhook.server_port}/synthetic-secret"
            notify.DiscordNotifier(url).send("synthetic message")
        finally:
            webhook.shutdown()
            proxy.shutdown()
    assert received["proxy"] == []
    assert len(received["webhook"]) == 1
    assert "synthetic message" in received["webhook"][0]


@pytest.mark.parametrize(
    "url",
    [
        "http://notify.example.test/synthetic-secret",
        "http://192.0.2.1/synthetic-secret",
        "http://localhost.example.test/synthetic-secret",
        "ftp://notify.example.test/synthetic-secret",
        "notify.example.test/synthetic-secret",
        "https:///synthetic-secret",
        "https://:443/synthetic-secret",
        "https://synthetic-secret@notify.example.test/",
        "https://@notify.example.test/synthetic-secret",
        "https://user%40notify.example.test/synthetic-secret",
        "https://notify.example.test/synthetic secret",
        "https://notify.example.test/synthetic-secret\tmore",
        "https://notify.example.test/synthetic-secret\nmore",
        "https://notify.example.test/synthetic-secret\x00",
        "https://notify.example.test:synthetic-secret/",
        "https://notify.example.test:65536/synthetic-secret",
        "https://notify.example.test:0/synthetic-secret",
        "https://[synthetic-secret/",
    ],
)
def test_a_url_that_is_not_usable_is_an_error_without_the_url(tmp_path, url):
    path = tmp_path / "webhook"
    path.write_text(url)
    with pytest.raises(ValueError, match="needs an https:// URL") as raised:
        notify.DiscordNotifier.from_file(str(path))
    shown = "".join(traceback.format_exception(raised.value))
    assert "synthetic-secret" not in shown
    assert str(path) not in shown


@pytest.mark.parametrize(
    "url",
    [
        "https://notify.example.test:8443/synthetic-only?wait=true",
        "http://localhost:8080/synthetic-only",
        "http://127.8.9.10/synthetic-only",
        "http://[::1]:8080/synthetic-only",
    ],
)
def test_a_usable_url_keeps_working_with_a_trailing_newline(tmp_path, url):
    path = tmp_path / "webhook"
    path.write_bytes(url.encode() + b"\r\n")
    transport = Mock()
    notify.DiscordNotifier.from_file(str(path), transport).send("synthetic message")
    assert transport.call_args.args[0] == url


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
        assert reason == "⟦U+200B⟧" * 37 + "…"
        assert message[:2000].endswith("https://broker.example.test/v1/requests/synthetic/approval")
