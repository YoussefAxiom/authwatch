from __future__ import annotations

import json
from pathlib import Path

from authwatch.cli import main

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "data" / "sample" / "auth.log"


def test_sample_log_produces_the_expected_findings(tmp_path):
    output = tmp_path / "findings.json"

    code = main(["analyze", str(SAMPLE), "--year", "2026", "--json", str(output)])

    assert code == 1
    payload = json.loads(output.read_text(encoding="utf-8"))
    pairs = {(finding["rule"], finding["subject"]) for finding in payload["findings"]}
    assert pairs == {
        ("brute_force", "203.0.113.5"),
        ("success_after_failures", "root"),
        ("username_spray", "192.0.2.200"),
        ("username_spray", "198.51.100.77"),
        ("invalid_user_burst", "192.0.2.200"),
    }
    assert payload["summary"]["high"] == 2


def test_a_quiet_log_exits_zero(tmp_path):
    quiet = tmp_path / "quiet.log"
    quiet.write_text(
        "Jan  5 06:18:00 web01 sshd[2101]: Accepted publickey for youssef from 192.0.2.37 port 51673 ssh2\n"
        "Jan  5 06:40:00 web01 sshd[2102]: Failed password for mona from 192.0.2.15 port 51234 ssh2\n",
        encoding="utf-8")

    assert main(["analyze", str(quiet), "--year", "2026"]) == 0


def test_fail_on_medium_ignores_a_low_finding(tmp_path):
    log = tmp_path / "scan.log"
    lines = [f"Jan  5 11:{minute:02d}:00 web01 sshd[4410]: Invalid user guest{minute} from 192.0.2.200 port 5500{minute}"
             for minute in range(0, 12)]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")

    assert main(["analyze", str(log), "--year", "2026", "--fail-on", "high"]) == 0
    assert main(["analyze", str(log), "--year", "2026", "--fail-on", "low"]) == 1
