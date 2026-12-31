"""Parsing syslog-style sshd lines (and sudo failures) into events.

Only what the detectors need is extracted. Anything unrecognised is counted as
"skipped" rather than guessed at - a security tool that invents events is worse
than one that reports what it could not read.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from .models import Event, EventKind

SYSLOG_PREFIX = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<program>[\w\-./]+)(?:\[\d+\])?:\s*(?P<message>.*)$")
ISO_PREFIX = re.compile(r"^(?P<stamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<program>[\w\-./]+)(?:\[\d+\])?:\s*(?P<message>.*)$")

FAILED_PASSWORD = re.compile(r"^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
INVALID_USER = re.compile(r"^Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"^Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+")
SUDO_FAILURE = re.compile(r"authentication failure;.*?\buser=(?P<user>\S+)", re.IGNORECASE)


class ParseResult:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self.skipped: int = 0
        self.skipped_samples: list[str] = []


def _parse_stamp(stamp: str, reference_year: int, previous: datetime | None) -> datetime | None:
    """Syslog has no year. Use the reference year, and roll over when the month jumps back."""
    for fmt in ("%b %d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            parsed = datetime.strptime(stamp, fmt)
        except ValueError:
            continue

        if fmt == "%b %d %H:%M:%S":
            parsed = parsed.replace(year=reference_year)
            if previous is not None and parsed < previous - timedelta(days=180):
                parsed = parsed.replace(year=reference_year + 1)
        return parsed

    return None


def parse_line(line: str, reference_year: int, previous: datetime | None = None) -> Event | None:
    text = line.rstrip("\n")
    if not text.strip():
        return None

    match = ISO_PREFIX.match(text) or SYSLOG_PREFIX.match(text)
    if not match:
        return None

    timestamp = _parse_stamp(match.group("stamp"), reference_year, previous)
    if timestamp is None:
        return None

    host = match.group("host")
    message = match.group("message")
    program = match.group("program")

    if program.startswith("sshd"):
        for pattern, kind in (
            (FAILED_PASSWORD, EventKind.FAILED_PASSWORD),
            (INVALID_USER, EventKind.INVALID_USER),
            (ACCEPTED, EventKind.ACCEPTED),
        ):
            found = pattern.match(message)
            if found:
                # "Failed password for invalid user X" is a guess at an account that does
                # not exist: reconnaissance, not a credential attack on a real account.
                resolved = kind
                if kind == EventKind.FAILED_PASSWORD and found.groupdict().get("invalid"):
                    resolved = EventKind.INVALID_USER

                return Event(timestamp=timestamp, kind=resolved, user=found.group("user"),
                             ip=found.group("ip"), raw=text, host=host)
        return None

    if program.startswith("sudo"):
        found = SUDO_FAILURE.search(message)
        if found:
            return Event(timestamp=timestamp, kind=EventKind.SUDO_FAILURE, user=found.group("user"),
                         ip=None, raw=text, host=host)

    return None


def parse_lines(lines: list[str], reference_year: int | None = None) -> ParseResult:
    result = ParseResult()
    previous: datetime | None = None

    if reference_year is None:
        reference_year = datetime.now(timezone.utc).year

    for line in lines:
        event = parse_line(line, reference_year, previous)
        if event is None:
            if line.strip():
                result.skipped += 1
                if len(result.skipped_samples) < 5:
                    result.skipped_samples.append(line.strip()[:160])
            continue

        previous = event.timestamp
        result.events.append(event)

    return result


def parse_file(path, reference_year: int | None = None) -> ParseResult:
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle.readlines(), reference_year)
