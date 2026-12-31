"""The two shapes everything else speaks: an event and a finding."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> "Severity":
        try:
            return cls[value.strip().upper()]
        except KeyError as error:
            raise ValueError(f"unknown severity {value!r}; use low, medium or high") from error


class EventKind:
    FAILED_PASSWORD = "failed_password"
    INVALID_USER = "invalid_user"
    ACCEPTED = "accepted"
    SUDO_FAILURE = "sudo_failure"


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    kind: str
    user: str | None
    ip: str | None
    raw: str
    host: str | None = None

    @property
    def is_failure(self) -> bool:
        return self.kind in {EventKind.FAILED_PASSWORD, EventKind.INVALID_USER, EventKind.SUDO_FAILURE}


@dataclass
class Finding:
    rule: str
    severity: Severity
    title: str
    subject: str
    count: int
    first_seen: datetime
    last_seen: datetime
    evidence: list[str] = field(default_factory=list)
    advice: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity.label,
            "title": self.title,
            "subject": self.subject,
            "count": self.count,
            "first_seen": self.first_seen.isoformat(sep=" "),
            "last_seen": self.last_seen.isoformat(sep=" "),
            "evidence": self.evidence,
            "advice": self.advice,
        }
