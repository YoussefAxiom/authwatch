"""The rules. Each one is a pure function over events, so each one is testable alone."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import timedelta

from .models import Event, EventKind, Finding, Severity


def _windows(events: list[Event], window: timedelta):
    """Yield (start, end) index pairs for every event, two pointers, linear in len(events).

    ``events[start:end]`` is exactly the set of events no later than ``window`` after
    ``events[start]``. Indices are yielded rather than slices so the scan costs the same
    on a 100-line sample log and on a 100 MB one; callers slice only what they report.
    """
    total = len(events)
    end = 0
    for start in range(total):
        if end < start:
            end = start
        limit = events[start].timestamp + window
        while end < total and events[end].timestamp <= limit:
            end += 1
        yield start, end


def brute_force(events: list[Event], *, threshold: int = 5, window: timedelta = timedelta(minutes=5)) -> list[Finding]:
    """One address failing over and over inside a short window."""
    # Only real password attempts count here. Attempts against usernames that do not
    # exist are reconnaissance, not a credential attack, and are reported separately -
    # counting them here would raise the same address twice for one behaviour.
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind == EventKind.FAILED_PASSWORD and event.ip:
            by_ip[event.ip].append(event)

    findings: list[Finding] = []
    for ip, failures in by_ip.items():
        failures.sort(key=lambda event: event.timestamp)
        best_start = best_end = 0
        for start, end in _windows(failures, window):
            if end - start >= threshold and end - start > best_end - best_start:
                best_start, best_end = start, end

        if best_end > best_start:
            best = failures[best_start:best_end]
            findings.append(Finding(
                rule="brute_force",
                severity=Severity.HIGH,
                title=f"{len(best)} failed logins from one address inside {int(window.total_seconds() // 60)} minutes",
                subject=ip,
                count=len(best),
                first_seen=best[0].timestamp,
                last_seen=best[-1].timestamp,
                evidence=[event.raw for event in best[:3]],
                advice="Block the address, and disable password authentication for internet-facing SSH.",
            ))

    return findings


def username_spray(events: list[Event], *, threshold: int = 5, window: timedelta = timedelta(minutes=10)) -> list[Finding]:
    """One address trying many different usernames - the pattern that beats a lockout policy."""
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.is_failure and event.ip:
            by_ip[event.ip].append(event)

    findings: list[Finding] = []
    for ip, failures in by_ip.items():
        failures.sort(key=lambda event: event.timestamp)

        # The window that matters is the one with the most distinct usernames, not the
        # one with the most lines: 200 retries of one username is a brute force, 6
        # different usernames is a spray.
        counts: Counter[str] = Counter()
        distinct: set[str] = set()
        best_users, best_start, best_end = 0, 0, 0
        end = 0
        for start, event in enumerate(failures):
            if end < start:
                end = start
            limit = event.timestamp + window
            while end < len(failures) and failures[end].timestamp <= limit:
                user = failures[end].user
                if user:
                    counts[user] += 1
                    distinct.add(user)
                end += 1

            if len(distinct) >= threshold and len(distinct) > best_users:
                best_users, best_start, best_end = len(distinct), start, end

            user = event.user
            if user:
                counts[user] -= 1
                if counts[user] <= 0:
                    del counts[user]
                    distinct.discard(user)

        if best_users:
            best = failures[best_start:best_end]
            users = sorted({event.user for event in best if event.user})
            findings.append(Finding(
                rule="username_spray",
                severity=Severity.MEDIUM,
                title=f"{len(users)} different usernames tried from one address",
                subject=ip,
                count=len(users),
                first_seen=best[0].timestamp,
                last_seen=best[-1].timestamp,
                evidence=[event.raw for event in best[:3]],
                advice="Rate-limit SSH and use fail2ban-style blocking; a per-user lockout will not stop this.",
            ))

    return findings


def success_after_failures(events: list[Event], *, failures: int = 3, window: timedelta = timedelta(minutes=10)) -> list[Finding]:
    """A login that worked after repeated failures - the one that matters most.

    Counts failures for the same user, from any address, before the accepted
    login inside the window: an attacker who finally guessed the password, or a
    legitimate user who eventually remembered it.
    """
    findings: list[Finding] = []
    ordered = sorted(events, key=lambda event: event.timestamp)

    for index, event in enumerate(ordered):
        if event.kind != EventKind.ACCEPTED or not event.user:
            continue

        window_start = event.timestamp - window
        # Only password failures on the login path count. A sudo failure is a different
        # question (privilege escalation after login) and must not inflate this one.
        prior = [other for other in ordered[:index]
                 if other.kind == EventKind.FAILED_PASSWORD and other.user == event.user
                 and other.timestamp >= window_start]

        if len(prior) >= failures:
            findings.append(Finding(
                rule="success_after_failures",
                severity=Severity.HIGH,
                title=f"successful login for {event.user} after {len(prior)} failures",
                subject=event.user,
                count=len(prior),
                first_seen=prior[0].timestamp,
                last_seen=event.timestamp,
                evidence=[prior[0].raw, prior[-1].raw, event.raw],
                advice="Treat the session as compromised until proven otherwise: rotate credentials and check what the account did next.",
            ))

    return findings


def invalid_user_burst(events: list[Event], *, threshold: int = 10, window: timedelta = timedelta(minutes=30)) -> list[Finding]:
    """Usernames that do not exist being tried over and over: usually automated reconnaissance."""
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.kind == EventKind.INVALID_USER and event.ip:
            by_ip[event.ip].append(event)

    findings: list[Finding] = []
    for ip, attempts in by_ip.items():
        attempts.sort(key=lambda event: event.timestamp)
        if len(attempts) >= threshold:
            findings.append(Finding(
                rule="invalid_user_burst",
                severity=Severity.LOW,
                title=f"{len(attempts)} attempts with usernames that do not exist",
                subject=ip,
                count=len(attempts),
                first_seen=attempts[0].timestamp,
                last_seen=attempts[-1].timestamp,
                evidence=[event.raw for event in attempts[:3]],
                advice="Low priority on its own; it confirms the host is being scanned.",
            ))

    return findings


def run_all(events: list[Event], *, brute_threshold: int = 5, brute_window_minutes: int = 5,
            spray_threshold: int = 5, success_failures: int = 3,
            invalid_threshold: int = 10) -> list[Finding]:
    findings: list[Finding] = []
    findings += brute_force(events, threshold=brute_threshold, window=timedelta(minutes=brute_window_minutes))
    findings += username_spray(events, threshold=spray_threshold)
    findings += success_after_failures(events, failures=success_failures)
    findings += invalid_user_burst(events, threshold=invalid_threshold)

    order = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}
    return sorted(findings, key=lambda finding: (order[finding.severity], -finding.count))
