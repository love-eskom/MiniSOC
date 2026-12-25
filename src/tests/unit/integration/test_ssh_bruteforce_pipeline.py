from minisoc.parsers.linux_auth import LinuxAuthParser
from minisoc.detection.detection_engine import DetectionEngine
from minisoc.detection.rules.brute_force import BruteForce
from minisoc.detection.state_cache import StateCache


def test_ssh_bruteforce_pipeline():
    parser = LinuxAuthParser()

    engine = DetectionEngine(
        state_cache=StateCache(window_seconds=300),
        rules=[BruteForce(login_threshold=5, window_seconds=300)],
    )

    raw_logs = [
        # Five raw failed SSH authentication log lines go here.
    ]

    alerts = []

    for raw_log in raw_logs:
        event = parser.parse_line(raw_log)

        if event is not None:
            alerts.extend(engine.process_event(event))

    assert len(alerts) == 1
    assert alerts[0].rule_id == "RULE-101"
    assert alerts[0].source_ip == "185.220.101.42"
    assert len(alerts[0].events) == 5