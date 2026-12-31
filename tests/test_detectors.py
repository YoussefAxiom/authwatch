from __future__ import annotations

from datetime import datetime, timedelta

from authwatch.detectors import (
    brute_force,
    invalid_user_burst,
    run_all,
    success_after_failures,
    username_spray,
)
from authwatch.models import Event, EventKind, Severity

BASE = datetime(2026, 1, 5, 8, 0, 0)


def failure(seconds: int, ip: str = "203.0.113.5", user: str = "root", kind: str = EventKind.FAILED_PASSWORD) -> Event:
    return Event(timestamp=BASE + timedelta(seconds=seconds), kind=kind, user=user, ip=ip, raw=f"{kind} {user} {ip}")


def accepted(seconds: int, user: str = "root", ip: str = "203.0.113.5") -> Event:
    return Event(timestamp=BASE + timedelta(seconds=seconds), kind=EventKind.ACCEPTED, user=user, ip=ip, raw=f"accepted {user}")


def test_brute_force_fires_at_the_threshold():
    events = [failure(seconds) for seconds in (0, 20, 40, 60, 80)]

    findings = brute_force(events, threshold=5, window=timedelta(minutes=5))

    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].subject == "203.0.113.5"
    assert findings[0].count == 5


def test_brute_force_stays_quiet_below_the_threshold():
    events = [failure(seconds) for seconds in (0, 20, 40, 60)]

    assert brute_force(events, threshold=5, window=timedelta(minutes=5)) == []


def test_brute_force_ignores_failures_spread_wider_than_the_window():
    events = [failure(minutes * 600) for minutes in range(5)]  # one every 10 minutes

    assert brute_force(events, threshold=5, window=timedelta(minutes=5)) == []


def test_attempts_on_missing_accounts_do_not_count_as_brute_force():
    events = [failure(seconds, user=f"guest{seconds}", kind=EventKind.INVALID_USER) for seconds in range(0, 100, 10)]

    assert brute_force(events, threshold=3, window=timedelta(minutes=5)) == []


def test_username_spray_counts_distinct_names():
    events = [failure(seconds, user=f"user{seconds}") for seconds in (0, 30, 60, 90, 120)]

    findings = username_spray(events, threshold=5)

    assert len(findings) == 1
    assert findings[0].rule == "username_spray"
    assert findings[0].count == 5


def test_repeating_one_username_is_not_a_spray():
    events = [failure(seconds, user="root") for seconds in (0, 30, 60, 90, 120)]

    assert username_spray(events, threshold=5) == []


def test_success_after_failures_is_high_severity():
    events = [failure(0), failure(30), failure(60), accepted(90)]

    findings = success_after_failures(events, failures=3, window=timedelta(minutes=10))

    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].subject == "root"


def test_a_clean_login_is_not_a_finding():
    assert success_after_failures([accepted(0)], failures=3) == []


def test_failures_outside_the_window_do_not_count():
    events = [failure(0), failure(30), failure(60), accepted(60 * 60)]

    assert success_after_failures(events, failures=3, window=timedelta(minutes=10)) == []


def test_invalid_user_burst_is_low_severity():
    events = [failure(seconds, user=f"guest{seconds}", kind=EventKind.INVALID_USER) for seconds in range(0, 120, 10)]

    findings = invalid_user_burst(events, threshold=10)

    assert len(findings) == 1
    assert findings[0].severity is Severity.LOW


def test_run_all_orders_by_severity_then_count():
    events = [failure(0), failure(30), failure(60), accepted(90)]
    events += [failure(120 + seconds, ip="198.51.100.9", user=f"u{seconds}", kind=EventKind.INVALID_USER)
               for seconds in range(0, 120, 10)]

    findings = run_all(events, brute_threshold=3, spray_threshold=5, success_failures=3, invalid_threshold=10)

    severities = [finding.severity for finding in findings]
    assert severities == sorted(severities, reverse=True)
    assert findings[0].severity is Severity.HIGH
