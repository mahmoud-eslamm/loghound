#!/usr/bin/env python3
"""LogHound - find brute-force attempts and suspicious logins in SSH auth logs.

One file, standard library only, no install step:

    python3 loghound.py report sample_auth.log
    python3 loghound.py report /var/log/auth.log --json
    python3 loghound.py report auth.log --threshold 8 --window 15

Exit codes: 0 = nothing found, 1 = findings, 2 = bad input.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

__version__ = "1.0.0"

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
)
ISO_TS = re.compile(r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})")

FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[0-9a-fA-F.:]+)")
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)

FAILED_KINDS = ("failed", "invalid")


@dataclass(frozen=True)
class Event:
    """One auth-log line that we understood."""

    timestamp: datetime
    kind: str  # "failed", "invalid" or "accepted"
    user: str
    ip: str
    line_number: int


@dataclass
class Finding:
    """One rule that fired."""

    rule: str
    severity: str  # "high" or "medium"
    ip: str
    count: int
    users: List[str]
    first_seen: datetime
    last_seen: datetime
    detail: str

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "ip": self.ip,
            "count": self.count,
            "users": self.users,
            "first_seen": self.first_seen.isoformat(sep=" "),
            "last_seen": self.last_seen.isoformat(sep=" "),
            "detail": self.detail,
        }


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

def parse_timestamp(line: str, year: int) -> Optional[datetime]:
    """Return the timestamp at the start of a log line, or None.

    Syslog style ("Dec  3 14:02:11") carries no year, so `year` fills it in.
    ISO style ("2026-12-03T14:02:11") is used as written.
    """
    iso = ISO_TS.match(line)
    if iso:
        raw = iso.group("iso").replace(" ", "T")
        try:
            return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
        except ValueError:
            return None

    syslog = SYSLOG_TS.match(line)
    if not syslog:
        return None
    month = MONTHS.get(syslog.group("mon"))
    if month is None:
        return None
    try:
        return datetime(
            year,
            month,
            int(syslog.group("day")),
            int(syslog.group("hour")),
            int(syslog.group("minute")),
            int(syslog.group("second")),
        )
    except ValueError:
        return None


def classify(line: str) -> Optional[Tuple[str, str, str]]:
    """Return (kind, user, ip) for a line we understand, else None."""
    match = ACCEPTED.search(line)
    if match:
        return "accepted", match.group("user"), match.group("ip")

    match = FAILED.search(line)
    if match:
        return "failed", match.group("user"), match.group("ip")

    match = INVALID.search(line)
    if match:
        return "invalid", match.group("user"), match.group("ip")

    return None


def parse_lines(lines: Iterable[str], year: int) -> Tuple[List[Event], int]:
    """Parse lines into events. Returns (events, ignored_line_count)."""
    events: List[Event] = []
    ignored = 0
    for number, line in enumerate(lines, start=1):
        found = classify(line)
        timestamp = parse_timestamp(line, year)
        if found is None or timestamp is None:
            ignored += 1
            continue
        kind, user, ip = found
        events.append(Event(timestamp, kind, user, ip, number))
    events.sort(key=lambda event: (event.timestamp, event.line_number))
    return events, ignored


def read_log(path: str, year: int) -> Tuple[List[Event], int]:
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle, year)


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------

def _failures_by_ip(events: Sequence[Event]) -> Dict[str, List[Event]]:
    grouped: Dict[str, List[Event]] = {}
    for event in events:
        if event.kind in FAILED_KINDS:
            grouped.setdefault(event.ip, []).append(event)
    return grouped


def _busiest_window(events: Sequence[Event], window: timedelta) -> Tuple[int, Event, Event]:
    """Largest number of events that fit in one window, plus that window's ends."""
    best = 0
    best_span = (events[0], events[0])
    start = 0
    for end in range(len(events)):
        while events[end].timestamp - events[start].timestamp > window:
            start += 1
        count = end - start + 1
        if count > best:
            best = count
            best_span = (events[start], events[end])
    return best, best_span[0], best_span[1]


def find_brute_force(
    events: Sequence[Event], threshold: int, window: timedelta
) -> List[Finding]:
    """One IP failing `threshold` times inside `window` looks like a brute force."""
    findings: List[Finding] = []
    for ip, failures in _failures_by_ip(events).items():
        count, first, last = _busiest_window(failures, window)
        if count < threshold:
            continue
        users = sorted({event.user for event in failures if first.timestamp <= event.timestamp <= last.timestamp})
        findings.append(
            Finding(
                rule="brute-force",
                severity="medium",
                ip=ip,
                count=count,
                users=users,
                first_seen=first.timestamp,
                last_seen=last.timestamp,
                detail=f"{count} failed logins in {int(window.total_seconds() // 60)} min",
            )
        )
    return findings


def find_password_spray(
    events: Sequence[Event], min_users: int, window: timedelta
) -> List[Finding]:
    """One IP trying many different usernames is spraying, not guessing one account."""
    findings: List[Finding] = []
    for ip, failures in _failures_by_ip(events).items():
        start = 0
        for end in range(len(failures)):
            while failures[end].timestamp - failures[start].timestamp > window:
                start += 1
            window_events = failures[start : end + 1]
            users = {event.user for event in window_events}
            if len(users) >= min_users:
                findings.append(
                    Finding(
                        rule="password-spray",
                        severity="medium",
                        ip=ip,
                        count=len(window_events),
                        users=sorted(users),
                        first_seen=window_events[0].timestamp,
                        last_seen=window_events[-1].timestamp,
                        detail=f"{len(users)} different usernames tried in "
                        f"{int(window.total_seconds() // 60)} min",
                    )
                )
                break
    return findings


def find_success_after_failure(
    events: Sequence[Event], window: timedelta
) -> List[Finding]:
    """A login that succeeds right after failures from the same IP deserves a look."""
    findings: List[Finding] = []
    failures = _failures_by_ip(events)
    for event in events:
        if event.kind != "accepted":
            continue
        recent = [
            failure
            for failure in failures.get(event.ip, [])
            if event.timestamp - window <= failure.timestamp <= event.timestamp
        ]
        if not recent:
            continue
        findings.append(
            Finding(
                rule="success-after-failure",
                severity="high",
                ip=event.ip,
                count=len(recent),
                users=[event.user],
                first_seen=recent[0].timestamp,
                last_seen=event.timestamp,
                detail=f"user '{event.user}' logged in after {len(recent)} failed attempts",
            )
        )
    return findings


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


def analyse(
    events: Sequence[Event],
    threshold: int = 5,
    window_minutes: int = 10,
    min_users: int = 5,
) -> List[Finding]:
    """Run every rule and return the findings, worst first."""
    window = timedelta(minutes=window_minutes)
    findings = (
        find_success_after_failure(events, window)
        + find_brute_force(events, threshold, window)
        + find_password_spray(events, min_users, window)
    )
    findings.sort(key=lambda finding: (SEVERITY_ORDER[finding.severity], -finding.count, finding.ip))
    return findings


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

COLORS = {"high": "\033[91m", "medium": "\033[93m", "reset": "\033[0m", "dim": "\033[2m"}


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{COLORS[color]}{text}{COLORS['reset']}" if enabled else text


def build_summary(events: Sequence[Event], ignored: int) -> dict:
    kinds = {"failed": 0, "invalid": 0, "accepted": 0}
    for event in events:
        kinds[event.kind] = kinds.get(event.kind, 0) + 1
    ips = {event.ip for event in events if event.kind in FAILED_KINDS}
    return {
        "events": len(events),
        "failed": kinds["failed"],
        "invalid_user": kinds["invalid"],
        "accepted": kinds["accepted"],
        "attacking_ips": len(ips),
        "lines_ignored": ignored,
    }


def print_report(
    path: str,
    events: Sequence[Event],
    ignored: int,
    findings: Sequence[Finding],
    threshold: int,
    window_minutes: int,
    min_users: int,
    color: bool,
) -> None:
    summary = build_summary(events, ignored)
    print(f"LogHound report - {path}")
    print(
        f"  {summary['events']} events parsed: {summary['failed']} failed, "
        f"{summary['invalid_user']} invalid-user, {summary['accepted']} accepted"
    )
    print(
        f"  {summary['attacking_ips']} distinct IPs failed at least once, "
        f"{summary['lines_ignored']} lines ignored"
    )
    print(f"  rules: brute force >= {threshold} failures, spray >= {min_users} usernames, "
          f"window {window_minutes} min")
    print()

    if not findings:
        print("No findings. Nothing looked like an attack in this log.")
        return

    for finding in findings:
        label = _paint(f"[{finding.severity.upper()}]", finding.severity, color)
        print(f"{label} {finding.rule}  ip={finding.ip}")
        print(f"  {finding.detail}")
        print(f"  window: {finding.first_seen:%Y-%m-%d %H:%M:%S} -> {finding.last_seen:%Y-%m-%d %H:%M:%S}")
        users = ", ".join(finding.users[:8]) + (" ..." if len(finding.users) > 8 else "")
        print(f"  users: {users}")
        print()

    high = sum(1 for finding in findings if finding.severity == "high")
    print(f"{len(findings)} finding(s): {high} high, {len(findings) - high} medium")


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loghound",
        description="Find brute-force attempts and suspicious logins in SSH auth logs.",
    )
    parser.add_argument("--version", action="version", version=f"loghound {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    report = subparsers.add_parser("report", help="analyse one auth log")
    report.add_argument("logfile", help="path to auth.log / secure / journalctl export")
    report.add_argument("--json", action="store_true", help="machine-readable output")
    report.add_argument("--threshold", type=int, default=5,
                        help="failed logins from one IP that count as brute force (default 5)")
    report.add_argument("--window", type=int, default=10,
                        help="minutes to look back when grouping attempts (default 10)")
    report.add_argument("--min-users", type=int, default=5,
                        help="usernames from one IP that count as spraying (default 5)")
    report.add_argument("--year", type=int, default=datetime.now().year,
                        help="year for syslog lines, which do not carry one (default: this year)")
    report.add_argument("--no-color", action="store_true", help="plain text output")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        events, ignored = read_log(args.logfile, args.year)
    except OSError as error:
        print(f"loghound: cannot read {args.logfile}: {error}", file=sys.stderr)
        return 2

    if not events:
        print(f"loghound: no SSH auth lines found in {args.logfile}", file=sys.stderr)
        return 2

    findings = analyse(events, args.threshold, args.window, args.min_users)

    if args.json:
        payload = {
            "file": args.logfile,
            "summary": build_summary(events, ignored),
            "settings": {
                "threshold": args.threshold,
                "window_minutes": args.window,
                "min_users": args.min_users,
            },
            "findings": [finding.as_dict() for finding in findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color
        print_report(
            args.logfile, events, ignored, findings,
            args.threshold, args.window, args.min_users, color,
        )

    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
