from __future__ import annotations

from datetime import datetime

from authwatch.models import EventKind
from authwatch.parser import parse_lines


def parse(*lines: str, year: int = 2026):
    return parse_lines(list(lines), reference_year=year)


def test_failed_password_is_parsed_with_user_and_address():
    result = parse("Jan  5 08:12:28 web01 sshd[2210]: Failed password for root from 203.0.113.5 port 40000 ssh2")

    event = result.events[0]
    assert event.kind == EventKind.FAILED_PASSWORD
    assert event.user == "root"
    assert event.ip == "203.0.113.5"
    assert event.timestamp == datetime(2026, 1, 5, 8, 12, 28)


def test_attempt_on_a_missing_account_is_invalid_user_not_a_password_failure():
    result = parse("Jan  5 10:03:49 db01 sshd[3301]: Failed password for invalid user admin from 198.51.100.77 port 50406 ssh2")

    assert result.events[0].kind == EventKind.INVALID_USER
    assert result.events[0].user == "admin"


def test_accepted_publickey_is_parsed():
    result = parse("Jan  5 06:18:00 web01 sshd[2101]: Accepted publickey for youssef from 192.0.2.37 port 51673 ssh2")

    assert result.events[0].kind == EventKind.ACCEPTED
    assert result.events[0].user == "youssef"


def test_ipv6_addresses_are_kept_whole():
    result = parse("Jan  5 08:00:00 web01 sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2")

    assert result.events[0].ip == "2001:db8::1"


def test_sudo_authentication_failure_is_parsed():
    result = parse("Jan  5 15:02:00 web01 sudo: pam_unix(sudo:auth): authentication failure; logname=youssef uid=1000 euid=0 tty=/dev/pts/1 ruser=youssef rhost=  user=youssef")

    assert result.events[0].kind == EventKind.SUDO_FAILURE
    assert result.events[0].user == "youssef"


def test_unknown_lines_are_counted_not_invented():
    result = parse(
        "Jan  5 15:40:00 web01 sshd[5200]: Connection closed by authenticating user mona 192.0.2.15 port 51234 [preauth]",
        "not a log line at all",
    )

    assert result.events == []
    assert result.skipped == 2
    assert len(result.skipped_samples) == 2


def test_month_rollover_moves_to_the_next_year():
    result = parse(
        "Dec 31 23:59:00 web01 sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2",
        "Jan  1 00:01:00 web01 sshd[1]: Failed password for root from 203.0.113.5 port 2 ssh2",
        year=2026,
    )

    assert result.events[0].timestamp.year == 2026
    assert result.events[1].timestamp.year == 2027
