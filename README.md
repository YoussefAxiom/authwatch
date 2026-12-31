# authwatch

Reads an auth log the way an attacker would and says what happened: who hammered a login, who sprayed
usernames, and - the one that matters - who got in anyway after failing.

Zero dependencies (Python standard library), 21 tests, and a JSON report you can gate CI on.

```
$ authwatch analyze data/sample/auth.log --year 2026

authwatch - data/sample/auth.log
events parsed: 35   lines skipped: 1
window: 2026-01-05 06:18:00 -> 2026-01-05 15:02:00

5 finding(s): 2 high, 2 medium, 1 low

[HIGH] brute_force - 203.0.113.5
  9 failed logins from one address inside 5 minutes
  2026-01-05 08:12:28 -> 2026-01-05 08:14:57  (count 9)
    | Jan  5 08:12:28 web01 sshd[2210]: Failed password for root from 203.0.113.5 port 40000 ssh2
    | Jan  5 08:12:55 web01 sshd[2210]: Failed password for root from 203.0.113.5 port 40001 ssh2
  advice: Block the address, and disable password authentication for internet-facing SSH.

[HIGH] success_after_failures - root
  successful login for root after 9 failures
  2026-01-05 08:12:28 -> 2026-01-05 08:15:17  (count 9)
  advice: Treat the session as compromised until proven otherwise: rotate credentials and check what the account did next.

[MEDIUM] username_spray - 192.0.2.200
  12 different usernames tried from one address
  ...
```

## The four rules

| rule | what it means | severity | why it is separate |
| --- | --- | --- | --- |
| `brute_force` | one address, N real password failures inside a window | high | the classic credential attack |
| `username_spray` | one address trying many different usernames | medium | beats a per-user lockout, so it needs its own signal |
| `success_after_failures` | an accepted login after repeated failures for that account | **high** | the only rule that says "someone probably got in" |
| `invalid_user_burst` | many attempts against accounts that do not exist | low | reconnaissance; on its own it proves scanning, not entry |

A deliberate design decision: **"Failed password for invalid user X" is not counted as a brute-force
attempt.** The account does not exist, so no password could have been guessed; counting it would flag
one scanner three times for one behaviour. It feeds the spray and burst rules instead.

## Use it in CI or cron

```bash
authwatch analyze /var/log/auth.log --json reports/findings.json --fail-on high
echo $?   # 1 when a high finding exists, 0 otherwise
```

- `--fail-on low|medium|high` decides the exit code; the JSON is written either way.
- `--year` sets the year for syslog lines (they carry no year); a December-to-January jump rolls over.
- Thresholds are flags: `--brute-threshold`, `--brute-window`, `--spray-threshold`,
  `--success-failures`, `--invalid-threshold`.
- `--show-skipped` prints the lines it could not understand instead of silently dropping them.

## Install and test

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest                    # 21 tests
authwatch analyze data/sample/auth.log --year 2026
```

## What the sample log is

`data/sample/auth.log` is **generated**, not captured: real auth logs carry real usernames and real
addresses, and this repository should not contain either. `scripts/generate_log.py` writes a day of
traffic with four planted scenarios - a 9-attempt brute force that succeeds, a 7-name spray, a
12-name scan, and ordinary logins and typos - and `tests/test_cli.py` asserts the exact findings set,
so the README output above is reproducible rather than decorative.

## Layout

```
src/authwatch/
├── parser.py      syslog + ISO timestamps, sshd and sudo lines, year rollover
├── models.py      Event, Finding, Severity
├── detectors.py   the four rules, each a pure function over events
├── report.py      text and JSON output
└── cli.py         analyze, thresholds, exit codes
tests/             21 tests: parsing edge cases, each rule alone, end-to-end on the sample
```

## Limits worth stating

- Handles sshd and sudo syslog formats. No journald JSON, no cloud audit logs, no Windows events.
- Batch analysis of a file. There is no streaming tail, no daemon, and no automatic blocking; it tells
  you what happened, it does not stop it.
- Thresholds are static. A real deployment would baseline per host and per hour instead of using one
  number everywhere.
- It reads the log; it does not verify that the log is complete or unmodified. A host that was
  compromised can lie to you.

## Related

Built while working through the IBM Cybersecurity pathway. No certificate is claimed here; the tests
and the sample output are the evidence.
