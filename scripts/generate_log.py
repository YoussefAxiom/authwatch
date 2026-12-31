"""Generate a synthetic auth log with known attack patterns.

The output is invented on purpose: real auth logs contain real usernames and real
addresses, and this repository should not carry either. Every scenario here has a
matching test, so the numbers in the README are checkable.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "data" / "sample" / "auth.log"
START = datetime(2026, 1, 5, 6, 0, 0)


def line(moment: datetime, host: str, program: str, message: str) -> str:
    return f"{moment.strftime('%b %e %H:%M:%S')} {host} {program}: {message}"


def build() -> list[str]:
    random.seed(11)
    lines: list[str] = []
    moment = START

    # Normal morning: a few successful logins from the office network.
    for user in ("youssef", "mona", "ahmed"):
        moment += timedelta(minutes=random.randint(4, 25))
        lines.append(line(moment, "web01", "sshd[2101]",
                          f"Accepted publickey for {user} from 192.0.2.{random.randint(10, 40)} port 51{random.randint(100, 999)} ssh2"))

    # 08:12 - brute force: 9 failures from one address in 4 minutes, then success.
    attacker = "203.0.113.5"
    moment = datetime(2026, 1, 5, 8, 12, 0)
    for attempt in range(9):
        moment += timedelta(seconds=random.randint(12, 28))
        lines.append(line(moment, "web01", "sshd[2210]",
                          f"Failed password for root from {attacker} port {40000 + attempt} ssh2"))
    moment += timedelta(seconds=20)
    lines.append(line(moment, "web01", "sshd[2210]",
                      f"Accepted password for root from {attacker} port 40200 ssh2"))

    # 10:03 - username spray: one address, 7 different names, 6 minutes.
    sprayer = "198.51.100.77"
    moment = datetime(2026, 1, 5, 10, 3, 0)
    for name in ("admin", "test", "oracle", "postgres", "ubuntu", "pi", "git"):
        moment += timedelta(seconds=random.randint(30, 60))
        lines.append(line(moment, "db01", "sshd[3301]",
                          f"Failed password for invalid user {name} from {sprayer} port {50000 + random.randint(1, 900)} ssh2"))

    # 11:30 - scanning with usernames that do not exist (12 attempts).
    scanner = "192.0.2.200"
    moment = datetime(2026, 1, 5, 11, 30, 0)
    for attempt in range(12):
        moment += timedelta(seconds=random.randint(20, 40))
        lines.append(line(moment, "web01", "sshd[4410]", f"Invalid user guest{attempt} from {scanner} port 5500{attempt}"))

    # Afternoon: ordinary failures below every threshold, and a sudo typo.
    moment = datetime(2026, 1, 5, 14, 10, 0)
    for _ in range(2):
        moment += timedelta(minutes=12)
        lines.append(line(moment, "web01", "sshd[5100]",
                          f"Failed password for mona from 192.0.2.15 port 51{random.randint(100, 999)} ssh2"))
    lines.append(line(datetime(2026, 1, 5, 15, 2, 0), "web01", "sudo",
                      "pam_unix(sudo:auth): authentication failure; logname=youssef uid=1000 euid=0 tty=/dev/pts/1 ruser=youssef rhost=  user=youssef"))
    lines.append(line(datetime(2026, 1, 5, 15, 40, 0), "web01", "sshd[5200]",
                      "Connection closed by authenticating user mona 192.0.2.15 port 51234 [preauth]"))

    return lines


def main() -> None:
    lines = build()
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} lines to {OUTPUT}")


if __name__ == "__main__":
    main()
