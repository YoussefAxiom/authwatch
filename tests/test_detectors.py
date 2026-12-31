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


def test_brute_force_counts_only_failures_inside_one_window():
    # five failures spread over forty minutes: never five inside five minutes
    spread = [failure(minutes * 60) for minutes in (0, 10, 20, 30, 40)]
    assert brute_force(spread, threshold=5, window=timedelta(minutes=5)) == []

    # four failures inside the window plus a fifth just outside it: still not five
    edge = [failure(seconds) for seconds in (0, 60, 120, 180, 301)]
    assert brute_force(edge, threshold=5, window=timedelta(minutes=5)) == []


def test_username_spray_picks_the_window_with_the_most_usernames():
    # one username retried fifty times is a brute force, not a spray
    same_user = [failure(seconds, user="root") for seconds in range(0, 500, 10)]
    assert username_spray(same_user, threshold=5, window=timedelta(minutes=10)) == []

    spray = [failure(seconds, user=f"user{index}") for index, seconds in enumerate((0, 60, 120, 180, 240))]
    findings = username_spray(spray, threshold=5, window=timedelta(minutes=10))

    assert len(findings) == 1
    assert findings[0].count == 5
    assert findings[0].title.startswith("5 different usernames")


def test_sudo_failures_do_not_count_towards_success_after_failures():
    events = [
        failure(0, kind=EventKind.SUDO_FAILURE),
        failure(30, kind=EventKind.SUDO_FAILURE),
        failure(60, kind=EventKind.SUDO_FAILURE),
        accepted(90),
    ]

    assert success_after_failures(events, failures=3, window=timedelta(minutes=10)) == []


def test_a_large_log_is_analysed_in_linear_time():
    import time

    # 30k failures from 300 addresses: the old nested scan was quadratic in the
    # per-address list and took minutes on a log this size.
    # 300 bursts of 100 failures each: 30k events, and every burst is a real finding
    events = [failure(seconds=(index // 100) * 3600 + index % 100,
                      ip=f"198.51.100.{index // 100 % 300}",
                      user=f"user{index % 40}")
              for index in range(30000)]
    started = time.perf_counter()
    findings = run_all(events)
    elapsed = time.perf_counter() - started

    assert findings
    assert elapsed < 5.0, f"took {elapsed:.1f}s on 30k events"
