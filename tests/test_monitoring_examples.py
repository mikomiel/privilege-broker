"""The sample alert rules use only metrics and labels that the broker writes."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from privilege_broker.core.migrations import migrate
from privilege_broker.pve.authorization import LeaseSigner
from privilege_broker.pve.common import Policy
from privilege_broker.pve.service import BrokerStore, create_broker_app

ROOT = Path(__file__).parent.parent
RULES = yaml.safe_load((ROOT / "examples/monitoring/alerts.yaml").read_text(encoding="utf-8"))["groups"][0]["rules"]
GUIDE = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
TOKEN = "synthetic-monitoring-token-000000"
SELECTOR = re.compile(r"(\w+)\{([^}]*)\}")
MATCHER = re.compile(r'(\w+)(=~|!=|=)"([^"]*)"')


@pytest.fixture(scope="module")
def samples(tmp_path_factory) -> list[tuple[str, dict[str, str]]]:
    """Return the name and the labels of each line of a real reply."""
    store = BrokerStore(tmp_path_factory.mktemp("broker") / "broker.sqlite")
    migrate(store)
    app = create_broker_app(store, LeaseSigner.generate(), policy=Policy({}, 7), monitoring_token=TOKEN)
    client = TestClient(app, base_url="https://broker.example.test", headers={"Authorization": f"Bearer {TOKEN}"})
    client.get("/ready")
    text = client.get("/metrics").text
    store.close()
    lines = [line for line in text.splitlines() if not line.startswith("#")]
    return [(re.split(r"[{ ]", line)[0], dict(re.findall(r'(\w+)="([^"]*)"', line))) for line in lines]


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule["alert"])
def test_each_name_and_label_value_exists(rule, samples) -> None:
    selectors = SELECTOR.findall(rule["expr"])
    # No metric may stand without a selector, because this test would not see it.
    assert len(re.findall(r"\bup\b|\bprivilege_broker_\w+", rule["expr"])) == len(selectors) > 0
    for name, text in selectors:
        matchers = MATCHER.findall(text)
        assert len(matchers) == text.count('"') // 2
        assert ("job", "=", "privilege-broker") in matchers
        if name == "up":
            continue
        values = [labels for metric, labels in samples if metric == name]
        assert values, name
        for label, operator, value in matchers:
            if label != "job":
                # An excluded value must exist too, or the exclusion has no effect.
                pattern = value if operator == "=~" else re.escape(value)
                assert any(re.fullmatch(pattern, labels[label]) for labels in values), (name, label, value)


def test_guide_has_a_first_response_for_each_alert() -> None:
    assert re.findall(r"^\| `(PrivilegeBroker\w+)` \| \S.+ \|$", GUIDE, re.M) == [rule["alert"] for rule in RULES]


def test_guide_uses_the_job_name_of_the_rules() -> None:
    assert "  - job_name: privilege-broker\n" in GUIDE
