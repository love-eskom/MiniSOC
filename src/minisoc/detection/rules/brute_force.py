from __future__ import annotations

from datetime import datetime, timezone

from minisoc.models.alert import Alert
from minisoc.models.event import EventSchema


class BruteForce:
    def __init__(self, login_threshold: int = 5, window_seconds: int = 300) -> None:
        """
        Detect repeated failed SSH authentication attempts indicative of brute-force activity.

        Evaluates normalized security events against a configurable failed-login
        threshold and time-window setting to produce an ``Alert`` when suspicious
        authentication volume is observed.

        Attributes:
            login_threshold: Minimum number of qualifying failed SSH login
                attempts required to trigger an alert (must be greater than or
                equal to 1).
            window_seconds: Time window length in seconds associated with the
                detection policy (must be greater than 0).
        """

        if isinstance(login_threshold, bool) or not isinstance(login_threshold, int) or login_threshold < 1:
            raise ValueError("login_threshold must be a positive integer")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")

        self.login_threshold = login_threshold
        self.window_seconds = window_seconds
        self.rule_id = "RULE-101"

    def evaluate(self, events: list[EventSchema]) -> Alert | None:
        """Evaluate authentication events for SSH brute-force activity.

        Groups failed SSH authentication attempts by non-null source IP, checks
        whether any IP meets ``login_threshold``, and builds an ``Alert`` for
        the qualifying IP.

        Args:
            events: Normalized security events to inspect for brute-force behavior.

        Returns:
            An ``Alert`` instance if a single source IP reaches or exceeds
            ``login_threshold`` failed SSH attempts, otherwise ``None``.
        """
        events_by_ip: dict[str, list[EventSchema]] = {}
        for event in events:
            if (
                event.event_type == "SSH authentication"
                and event.status == "Failed"
                and event.source_ip is not None
            ):
                events_by_ip.setdefault(event.source_ip, []).append(event)

        for source_ip, ip_events in events_by_ip.items():
            if len(ip_events) < self.login_threshold:
                continue

            first_seen = ip_events[0].timestamp
            last_seen = ip_events[0].timestamp

            for event in ip_events:
                if event.timestamp < first_seen:
                    first_seen = event.timestamp
                if event.timestamp > last_seen:
                    last_seen = event.timestamp

            unique_users: set[str] = set()
            for event in ip_events:
                if event.user:
                    unique_users.add(event.user)

            if len(unique_users) == 1:
                user: str | None = unique_users.pop()
            else:
                user = None

            destination_ip: str | None = None
            for event in ip_events:
                if getattr(event, "destination_ip", None):
                    destination_ip = event.destination_ip
                    break

            return Alert(
                rule_id="RULE-101",
                severity="HIGH",
                alert_type="SSH Brute Force",
                description=(
                    f"Multiple failed SSH authentication attempts ({len(ip_events)}) "
                    f"detected from source IP {source_ip} within {self.window_seconds} seconds."
                ),
                source_ip=source_ip,
                destination_ip=destination_ip,
                user=user,
                timestamp=datetime.now(timezone.utc),
                first_seen=first_seen,
                last_seen=last_seen,
                events=list(ip_events),
            )

        return None