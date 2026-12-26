"""Tests for the delivery of the worker reports. The broker and SSH are fakes."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path

import pytest
from test_pve_worker import KEY_ID, NOW, FakeBroker, ScriptedSsh, _reply, _write_input

from privilege_broker.pve import _report_delivery, worker
from privilege_broker.pve._report import REPORTS, SUCCEEDED
from privilege_broker.pve.client import BrokerHTTPError, BrokerUnavailable
from privilege_broker.pve.worker import WorkerConfig, process_pending_once

EXPIRES = NOW + 300
DAY = 86400
DOWN = BrokerUnavailable("synthetic detail")
LIMITED = BrokerUnavailable("synthetic detail", 429, "rate_limited")
OLD_BROKER = BrokerHTTPError(404, "synthetic detail", "route_not_found")
NO_IDENTITY = BrokerHTTPError(403, "synthetic detail", "access_denied")
CONFLICT = BrokerHTTPError(409, "synthetic detail", "result_conflict")


class ResultBroker(FakeBroker):
    """Records each call and answers the reports in order, then accepts all others."""

    def __init__(self, *answers: Exception, status: str = "pending") -> None:
        super().__init__(status)
        self.answers = list(answers)
        self.log: list[str] = []
        self.sent: list[tuple[str, dict]] = []
        self.timeouts: list[float] = []

    def request(self, method, path, payload=None, **options):
        self.log.append(path.removeprefix("/v1/broker/requests/"))
        if not path.endswith("/result"):
            return super().request(method, path, payload, **options)
        assert method == "POST"
        self.sent.append((path.split("/")[-2], payload))
        self.timeouts.append(options["timeout"])
        if self.answers:
            answer = self.answers.pop(0)
            if answer is not None:
                raise answer
        return {"execution_state": payload["state"]}

    @property
    def names(self) -> list[str]:
        return [name for name, _ in self.sent]


@pytest.fixture
def config(tmp_path: Path) -> WorkerConfig:
    (tmp_path / "reports").mkdir()
    return WorkerConfig(tmp_path, ("ops@node-a",), 8922, str(tmp_path / "known_hosts"))


def _store(config, *names: str, **changed: object) -> None:
    for name in names:
        report = {**SUCCEEDED, "expires_at": EXPIRES, **changed}
        (config.state_dir / "reports" / f"{name}.json").write_text(json.dumps(report))


def _left(config) -> list[str]:
    return sorted(path.stem for path in (config.state_dir / "reports").iterdir())


def _poll(broker, config, now: int = NOW, ssh=None) -> None:
    process_pending_once(broker, config, now=now, ssh_runner=ssh or ScriptedSsh([]))


@pytest.mark.parametrize("report", REPORTS, ids=lambda report: report["code"])
def test_a_report_has_only_the_state_and_the_code(config, report) -> None:
    _store(config, "req-1", **report, node="ops@node-a", stdout="output")
    broker = ResultBroker()
    _poll(broker, config)
    assert broker.sent == [("req-1", report)]
    assert broker.timeouts == [5.0]
    assert _left(config) == []


def test_an_operation_is_reported_in_the_same_poll_and_announced(config) -> None:
    _write_input(config, expires_at=EXPIRES)
    broker = ResultBroker(status="approved")
    _poll(broker, config, ssh=ScriptedSsh([(0, _reply(stdout="output"))]))
    assert broker.log == ["req-1", "req-1/lease", "req-1/certificate", "req-1/result"]
    assert broker.cert_options == [{"report_expected": True}]
    assert broker.sent == [("req-1", SUCCEEDED)]
    assert _left(config) == []
    assert "output" in json.loads((config.state_dir / "results" / "req-1.json").read_text())["stdout"]


@pytest.mark.parametrize(
    "refusal",
    [
        CONFLICT,
        BrokerHTTPError(409, "synthetic detail", "request_state_conflict"),
        BrokerHTTPError(409, "synthetic detail", "access_denied"),
        BrokerHTTPError(422, "synthetic detail", "invalid_request"),
        BrokerHTTPError(404, "synthetic detail", "request_not_found"),
    ],
    ids=lambda refusal: f"{refusal.status}-{refusal.code}",
)
def test_a_final_refusal_stops_the_delivery_and_keeps_the_result(config, caplog, refusal) -> None:
    results = config.state_dir / "results"
    results.mkdir()
    (results / "req-1.json").write_text("synthetic result")
    _store(config, "req-1", "req-2")
    broker = ResultBroker(refusal)
    with caplog.at_level(logging.WARNING):
        _poll(broker, config)
        _poll(broker, config, NOW + 1000)
    assert broker.names == ["req-1", "req-2"]
    assert _left(config) == []
    assert (results / "req-1.json").read_text() == "synthetic result"
    (line,) = caplog.messages
    assert "req-1" in line and "the local result stays" in line and "synthetic detail" not in line
    assert ("different report" in line) == (refusal is CONFLICT)


@pytest.mark.parametrize(
    ("failure", "waits"),
    [
        (DOWN, [5, 10, 20, 40, 80, 160, 300, 300]),
        (BrokerUnavailable("synthetic detail", 503), [5, 10, 20, 40, 80, 160, 300, 300]),
        (LIMITED, [60, 120, 240, 300, 300]),
        (OLD_BROKER, [5, 10, 20, 40, 80, 160, 300, 300]),
        (BrokerHTTPError(400, "synthetic detail"), [5, 10, 20]),
        (BrokerHTTPError(403, "synthetic detail"), [5, 10, 20]),
        (NO_IDENTITY, [5, 10, 20]),
        (BrokerHTTPError(404, "synthetic detail"), [5, 10, 20]),
        (BrokerHTTPError(500, "synthetic detail", "internal_error"), [5, 10, 20]),
        (RuntimeError("synthetic detail"), [5, 10, 20]),
    ],
    ids=[
        "network",
        "503",
        "429",
        "old-broker",
        "400-proxy",
        "403-proxy",
        "403-broker",
        "404-proxy",
        "500",
        "unusable-reply",
    ],
)
def test_a_temporary_failure_is_tried_again_after_a_growing_wait(config, caplog, failure, waits) -> None:
    _store(config, "req-1")
    broker = ResultBroker(*[failure] * len(waits))
    now = NOW
    for count, wait in enumerate(waits, start=1):
        _poll(broker, config, now)
        _poll(broker, config, now + wait - 1)
        assert len(broker.sent) == count
        now += wait
    _poll(broker, config, now)
    assert broker.sent == [("req-1", SUCCEEDED)] * (len(waits) + 1)
    assert _left(config) == []
    assert "synthetic detail" not in caplog.text


@pytest.mark.parametrize(
    "failure",
    [DOWN, LIMITED, OLD_BROKER, BrokerHTTPError(403, "synthetic detail")],
    ids=["network", "429", "old-broker", "403-proxy"],
)
def test_one_report_finds_out_when_the_broker_takes_reports_again(config, failure) -> None:
    _store(config, "req-1", "req-2", "req-3")
    broker = ResultBroker(failure, failure)
    _poll(broker, config)
    _store(config, "req-0")
    _poll(broker, config, NOW + 4)
    assert broker.names == ["req-1"]
    _poll(broker, config, NOW + 60)
    assert broker.names == ["req-1"] * 2
    _poll(broker, config, NOW + 200)
    assert sorted(broker.names[2:]) == ["req-0", "req-1", "req-2", "req-3"]
    assert _left(config) == []


def test_a_failure_of_one_report_does_not_stop_the_others(config) -> None:
    _store(config, "req-1", "req-2")
    broker = ResultBroker(BrokerHTTPError(500, "synthetic detail", "internal_error"))
    _poll(broker, config)
    _store(config, "req-3")
    _poll(broker, config, NOW + 1)
    assert broker.names == ["req-1", "req-2", "req-3"]
    assert _left(config) == ["req-1"]


def test_a_poll_sends_at_most_ten_reports(config) -> None:
    names = [f"req-{number:02}" for number in range(23)]
    _store(config, *names)
    broker = ResultBroker()
    counts = []
    for _ in range(4):
        _poll(broker, config)
        counts.append(len(broker.sent))
    assert counts == [10, 20, 23, 23]
    assert broker.names == names


def test_slow_replies_end_the_round_early(config, monkeypatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(_report_delivery.time, "monotonic", lambda: clock[0])

    class SlowBroker(ResultBroker):
        def request(self, method, path, payload=None, **options):
            clock[0] += 2.0
            return super().request(method, path, payload, **options)

    _store(config, *[f"req-{number}" for number in range(9)])
    broker = SlowBroker()
    _poll(broker, config)
    assert len(broker.sent) == 3
    assert clock[0] <= 5.0 + broker.timeouts[0]


def test_pending_requests_come_first_and_continue_during_an_outage_of_the_route(config) -> None:
    _store(config, "req-0")
    _write_input(config, expires_at=EXPIRES)
    broker = ResultBroker(LIMITED, LIMITED)
    for now in (NOW, NOW + 5, NOW + 10):
        _poll(broker, config, now)
    assert broker.log == ["req-1", "req-0/result", "req-1", "req-1"]
    broker._status = "approved"
    _poll(broker, config, NOW + 60, ScriptedSsh([(0, _reply())]))
    assert broker.log[4:] == ["req-1", "req-1/lease", "req-1/certificate", "req-0/result"]
    assert _left(config) == ["req-0", "req-1"]
    _poll(broker, config, NOW + 180)
    assert broker.log[8:] == ["req-0/result", "req-1/result"]


def test_a_broker_without_the_identity_keeps_all_reports_and_the_requests_continue(config) -> None:
    _store(config, "req-1", "req-2", "req-3")
    _write_input(config, "req-9", expires_at=EXPIRES)
    broker = ResultBroker(NO_IDENTITY, NO_IDENTITY)
    for now in (NOW, NOW + 4, NOW + 5):
        _poll(broker, config, now)
    assert broker.log == ["req-9", "req-1/result", "req-9", "req-9", "req-1/result"]
    assert _left(config) == ["req-1", "req-2", "req-3"]
    _poll(broker, config, NOW + 15)
    assert broker.names[2:] == ["req-1", "req-2", "req-3"]
    assert _left(config) == []


@pytest.mark.parametrize("failure", [DOWN, LIMITED, OLD_BROKER, RuntimeError("synthetic detail")])
def test_the_delivery_stops_one_day_after_the_deadline(config, caplog, failure) -> None:
    _store(config, "req-1")
    broker = ResultBroker(*[failure] * 3)
    _poll(broker, config, EXPIRES + DAY - 1)
    _poll(broker, config, EXPIRES + DAY)
    assert _left(config) == ["req-1"]
    caplog.clear()
    _poll(broker, config, EXPIRES + DAY + 1)
    assert broker.names == ["req-1"]
    assert _left(config) == []
    assert caplog.messages == ["request req-1: the report was not delivered in time; the local result stays"]


def test_a_report_that_was_never_sent_gets_one_try_after_the_time_limit(config) -> None:
    _store(config, "req-1", "req-2")
    broker = ResultBroker(None, RuntimeError("synthetic detail"))
    for now in (EXPIRES + 2 * DAY, EXPIRES + 3 * DAY):
        _poll(broker, config, now)
    assert broker.names == ["req-1", "req-2"]
    assert _left(config) == []


@pytest.mark.parametrize(
    "content",
    [
        "{damaged",
        "[]",
        json.dumps(SUCCEEDED),
        json.dumps({"state": "succeeded", "code": "OTHER_TEXT", "expires_at": EXPIRES}),
        json.dumps({"state": "failed", "code": "OPERATION_SUCCEEDED", "expires_at": EXPIRES}),
        json.dumps({**SUCCEEDED, "expires_at": EXPIRES, "tries": "1"}),
        json.dumps({**SUCCEEDED, "expires_at": EXPIRES, "tries": -(10**400)}),
        json.dumps({**SUCCEEDED, "expires_at": EXPIRES, "next_try_at": None}),
    ],
)
def test_an_invalid_report_file_is_never_sent(config, content) -> None:
    (config.state_dir / "reports" / "req-1.json").write_text(content)
    _store(config, "req-2")
    broker = ResultBroker()
    _poll(broker, config)
    assert broker.names == ["req-2"]
    assert _left(config) == []


def test_a_clock_that_was_set_back_does_not_stop_the_delivery(config) -> None:
    _store(config, "req-1")
    broker = ResultBroker(DOWN)
    _poll(broker, config)
    _poll(broker, config, NOW - 10_000)
    assert broker.names == ["req-1"] * 2


@pytest.mark.parametrize(
    ("answer", "sent"),
    [(None, ["req-1", "req-2"]), (DOWN, ["req-1"]), (CONFLICT, ["req-1", "req-2"])],
    ids=["accepted", "network", "conflict"],
)
def test_a_storage_failure_does_not_stop_the_worker(config, monkeypatch, answer, sent) -> None:
    def refuse(*_args, **_options):
        raise PermissionError("synthetic detail")

    _store(config, "req-1", "req-2")
    broker = ResultBroker(answer)
    with monkeypatch.context() as fault:
        fault.setattr(Path, "unlink", refuse)
        fault.setattr(_report_delivery, "write_state_json", refuse)
        _poll(broker, config)
    assert broker.names == sent
    assert _left(config) == ["req-1", "req-2"]


def test_a_report_file_that_cannot_be_deleted_does_not_stop_the_others(config, monkeypatch) -> None:
    unlink = Path.unlink

    def refuse_one(path, *args, **kwargs):
        if path.name == "req-1.json":
            raise PermissionError("synthetic detail")
        unlink(path, *args, **kwargs)

    _store(config, "req-1", "req-2")
    monkeypatch.setattr(Path, "unlink", refuse_one)
    _poll(ResultBroker(), config)
    assert _left(config) == ["req-1"]


@pytest.fixture(params=[f"keys/{KEY_ID}.key", f"keys/{KEY_ID}-cert.pub", "input/req-1.json"])
def undeletable(request, config, monkeypatch):
    """Finish an operation, but keep one of its files until the test ends the fault."""
    unlink = Path.unlink
    fault = [True]

    def refuse_one(path, *args, **kwargs):
        if fault and path == config.state_dir / request.param:
            raise PermissionError("synthetic detail")
        unlink(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", refuse_one)
    _write_input(config, expires_at=EXPIRES)
    return fault


def _operate(broker, config) -> None:
    ssh = ScriptedSsh([(0, _reply())])
    _poll(broker, config, ssh=ssh)
    assert len(ssh.calls) == 1


def _end_fault(broker, config, fault) -> None:
    """The files go at the next poll, without another call or report."""
    calls = list(broker.log)
    fault.clear()
    _poll(broker, config, NOW + 3 * DAY)
    assert broker.log == calls
    assert _left(config) == []
    assert [path for name in ("input", "keys") for path in (config.state_dir / name).iterdir()] == []


def test_a_failed_deletion_does_not_change_the_delivery_during_an_outage(config, undeletable) -> None:
    broker = ResultBroker(*[DOWN] * 500, status="approved")
    _operate(broker, config)
    sent_at = [NOW]
    for now in range(NOW + 1, NOW + 1000):
        _poll(broker, config, now)
        if len(broker.sent) > len(sent_at):
            sent_at.append(now)
    waits = [later - earlier for earlier, later in zip(sent_at, sent_at[1:], strict=False)]
    assert waits == [5, 10, 20, 40, 80, 160, 300, 300]
    tries = len(broker.sent)
    for now in range(EXPIRES + DAY + 1, EXPIRES + DAY + 1000, 100):
        _poll(broker, config, now)
    assert len(broker.sent) == tries
    _end_fault(broker, config, undeletable)


@pytest.mark.parametrize("answer", [None, CONFLICT], ids=["accepted", "refused"])
def test_a_failed_deletion_does_not_repeat_a_finished_report(config, undeletable, answer) -> None:
    broker = ResultBroker(answer, status="approved")
    _operate(broker, config)
    for now in (NOW + 1, NOW + 600, NOW + 2 * DAY):
        _poll(broker, config, now)
    assert broker.sent == [("req-1", SUCCEEDED)]
    _end_fault(broker, config, undeletable)


@pytest.mark.parametrize("name", ["a b", "a?b", "a#b", "a%2Fb", "a.b", "a\nb", "\u0105", "\u0661"], ids=ascii)
@pytest.mark.parametrize("directory", ["reports", "input"])
def test_a_file_with_a_foreign_name_is_never_used_or_deleted(config, caplog, directory, name) -> None:
    _write_input(config, "req-2")
    _store(config, "req-3")
    foreign = config.state_dir / directory / f"{name}.json"
    foreign.write_bytes((config.state_dir / directory / f"req-{2 if directory == 'input' else 3}.json").read_bytes())
    before = foreign.read_bytes()
    broker = ResultBroker(status="denied")
    _poll(broker, config)
    assert broker.log == ["req-2", "req-3/result"]
    assert [path.stem for path in (config.state_dir / "results").iterdir()] == ["req-2"]
    assert foreign.read_bytes() == before
    assert f"{directory}: {foreign.name!a} is not the name of a request" in caplog.text


@pytest.mark.parametrize("directory", ["reports", "input"])
def test_only_an_unreadable_request_directory_stops_the_worker(config, monkeypatch, caplog, directory) -> None:
    _write_input(config, "req-1")
    iterdir = Path.iterdir

    def refuse(path):
        if path.name == directory:
            raise PermissionError("synthetic detail")
        return iterdir(path)

    monkeypatch.setattr(Path, "iterdir", refuse)
    if directory == "input":
        with pytest.raises(PermissionError):
            _poll(ResultBroker(status="denied"), config)
    else:
        _poll(ResultBroker(status="denied"), config)
        assert (config.state_dir / "results" / "req-1.json").exists()
        assert "the directory of the reports cannot be read" in caplog.text


def test_an_older_worker_leaves_the_reports_and_a_newer_one_sends_them(config, monkeypatch) -> None:
    """The older worker reads only input/ and knows neither step for the reports."""
    _store(config, "req-1")
    before = (config.state_dir / "reports" / "req-1.json").read_bytes()
    _write_input(config, "req-2")
    ssh = ScriptedSsh([(0, _reply())])
    broker = ResultBroker(status="approved")
    with monkeypatch.context() as older:
        older.setattr(worker, "send_reports", lambda *_args: None)
        older.setattr(worker, "_store_report", lambda *_args: None)
        _poll(broker, config, ssh=ssh)
    assert not any("req-1" in call for call in broker.log)
    assert [path.stem for path in (config.state_dir / "results").iterdir()] == ["req-2"]
    assert (config.state_dir / "reports" / "req-1.json").read_bytes() == before
    assert _left(config) == ["req-1"]

    _poll(broker, config, ssh=ssh)
    assert broker.names == ["req-1"]
    assert len(ssh.calls) == 1


def test_a_report_after_a_long_operation_uses_the_present_time(config, monkeypatch) -> None:
    clock = [NOW]
    monkeypatch.setattr(time, "time", lambda: clock[0])
    _write_input(config, expires_at=EXPIRES)

    class SlowSsh(ScriptedSsh):
        def __call__(self, argv, **options):
            clock[0] += 200
            return super().__call__(argv, **options)

    ssh = SlowSsh([(0, _reply())])
    process_pending_once(ResultBroker(DOWN, status="approved"), config, ssh_runner=ssh)
    stored = json.loads((config.state_dir / "reports" / "req-1.json").read_text())
    assert stored["next_try_at"] == NOW + 205
    assert len(ssh.calls) == 1
