from __future__ import annotations

from datetime import datetime, timezone

from minisoc.models.alert import Alert
from minisoc.models.event import EventSchema


class BruteForce:
    def __init__(self, login_threshold: int = 5, window_seconds: int = 300) -> None:
        if isinstance(login_threshold, bool) or not isinstance(login_threshold, int) or login_threshold < 1:
            raise ValueError("login_threshold must be a positive integer")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")

        self.login_threshold = login_threshold
        self.window_seconds = window_seconds

    def evaluate(self, events: list[EventSchema]) -> Alert | None:
        failed_events: list[EventSchema] = []
        for event in events:
            if event.event_type == "SSH Authentication" and event.status == "Failed":
                failed_events.append(event)

        if len(failed_events) < self.login_threshold:
            return None

        first_seen = failed_events[0].timestamp
        last_seen = failed_events[0].timestamp
        
        for event in failed_events:
            if event.timestamp < first_seen:
                first_seen = event.timestamp
            if event.timestamp > last_seen:
                last_seen = event.timestamp

        unique_users: set[str] = set()
        for event in failed_events:
            if event.user:
                unique_users.add(event.user)

        if len(unique_users) == 1:
            user: str | None = unique_users.pop()
        else:
            user = None
            

        source_ip = failed_events[0].source_ip

        destination_ip: str | None = None
        for event in failed_events:
            if getattr(event, "destination_ip", None):
                destination_ip = event.destination_ip
                break

        return Alert(
            rule_id="RULE-101",
            severity="HIGH",
            alert_type="SSH Brute Force",
            description=(
                f"Multiple failed SSH authentication attempts ({len(failed_events)}) "
                f"detected from source IP {source_ip} within {self.window_seconds} seconds."
            ),
            source_ip=source_ip,
            destination_ip=destination_ip,
            user=user,
            timestamp=datetime.now(timezone.utc),
            first_seen=first_seen,
            last_seen=last_seen,
            events=list(failed_events),
        )