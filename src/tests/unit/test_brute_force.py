from datetime import datetime, timezone

import pytest

from minisoc.detection.rules.brute_force import BruteForce
from minisoc.models.event import EventSchema


def make_event(
    *,
    event_type: str = "SSH authentication",
    status: str = "Failed",
    source_ip: str | None = "185.220.101.42",
    destination_ip: str | None = "10.0.0.15",
    user: str | None = "admin",
    timestamp: datetime | None = None,
) -> EventSchema:
    return EventSchema(
        timestamp=timestamp or datetime(2026, 11, 30, 17, 0, 0, tzinfo=timezone.utc),
        event_type=event_type,
        status=status,
        source_ip=source_ip,
        destination_ip=destination_ip,
        user=user,
    )


def test_below_threshold_returns_none() -> None:
    rule = BruteForce(login_threshold=5)
    events = [make_event() for _ in range(4)]

    assert rule.evaluate(events) is None


def test_at_threshold_returns_alert_with_expected_fields() -> None:
    rule = BruteForce(login_threshold=5, window_seconds=300)
    t1 = datetime(2026, 11, 30, 17, 0, 10, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 30, 17, 2, 30, tzinfo=timezone.utc)
    t3 = datetime(2026, 11, 30, 17, 1, 20, tzinfo=timezone.utc)
    t4 = datetime(2026, 11, 30, 17, 3, 5, tzinfo=timezone.utc)
    t5 = datetime(2026, 11, 30, 17, 0, 45, tzinfo=timezone.utc)

    events = [
        make_event(timestamp=t1),
        make_event(timestamp=t2),
        make_event(timestamp=t3),
        make_event(timestamp=t4),
        make_event(timestamp=t5),
    ]

    alert = rule.evaluate(events)

    assert alert is not None
    assert alert.rule_id == "RULE-101"
    assert alert.severity == "HIGH"
    assert alert.alert_type == "SSH Brute Force"
    assert alert.source_ip == "185.220.101.42"
    assert alert.destination_ip == "10.0.0.15"
    assert alert.user == "admin"
    assert alert.first_seen == t1
    assert alert.last_seen == t4
    assert len(alert.events) == 5


def test_ignores_successful_and_unrelated_events() -> None:
    rule = BruteForce(login_threshold=3)
    events = [
        make_event(status="Successful"),
        make_event(event_type="Firewall Drop", status="Failed"),
        make_event(status="Failed"),
        make_event(status="Failed"),
    ]

    # Only 2 qualifying failed SSH events -> below threshold of 3
    assert rule.evaluate(events) is None


def test_multiple_users_sets_user_to_none() -> None:
    rule = BruteForce(login_threshold=2)
    events = [
        make_event(user="admin"),
        make_event(user="root"),
    ]

    alert = rule.evaluate(events)

    assert alert is not None
    assert alert.user is None


def test_multiple_different_source_ip() -> None:
    rule = BruteForce(login_threshold=5)
    events = [
        make_event(),
        make_event(),
        make_event(),
        make_event(source_ip="192.168.1.50"),
        make_event(source_ip="192.168.1.50"),
    ]

    alert = rule.evaluate(events)
    assert alert is None


def test_missing_source_ip_ignored() -> None:
    rule = BruteForce(login_threshold=5)
    events = [make_event(source_ip=None) for _ in range(5)]

    assert rule.evaluate(events) is None


def test_above_threshold_returns_all_events() -> None:
    rule = BruteForce(login_threshold=5, window_seconds=120)
    events = [make_event() for _ in range(8)]

    alert = rule.evaluate(events)

    assert alert is not None
    assert len(alert.events) == 8
    assert "120 seconds" in alert.description
    


@pytest.mark.parametrize("bad_threshold", [0, -1, True, False])
def test_invalid_login_threshold_raises(bad_threshold: int | bool) -> None:
    with pytest.raises(ValueError):
        BruteForce(login_threshold=bad_threshold)