# LogHound

Reads an SSH authentication log and tells you who was trying to break in, in plain
English. One Python file, no dependencies, no install step.

I built it because `auth.log` is noisy: a few thousand failed logins a day look
identical whether a bot is guessing `root` or someone is actually getting in.
LogHound groups the noise by IP and reports the three things that matter.

## What it finds

| Rule | Severity | Fires when |
| --- | --- | --- |
| `success-after-failure` | high | A login **succeeds** from an IP that failed shortly before. This is the one that means "check this now". |
| `brute-force` | medium | One IP fails at least `--threshold` times (default 5) inside `--window` minutes (default 10). |
| `password-spray` | medium | One IP tries at least `--min-users` different usernames (default 5) in the window. |

## Quick start

Needs Python 3.8 or newer. Nothing to install.

```bash
python3 loghound.py report sample_auth.log
```

Real output for the included `sample_auth.log`:

```
LogHound report - sample_auth.log
  21 events parsed: 15 failed, 1 invalid-user, 5 accepted
  3 distinct IPs failed at least once, 3 lines ignored
  rules: brute force >= 5 failures, spray >= 5 usernames, window 10 min

[HIGH] success-after-failure  ip=203.0.113.45
  user 'mahmoud' logged in after 9 failed attempts
  window: 2026-12-03 10:02:55 -> 2026-12-03 10:03:19
  users: mahmoud

[MEDIUM] brute-force  ip=203.0.113.45
  9 failed logins in 10 min
  window: 2026-12-03 10:02:55 -> 2026-12-03 10:03:16
  users: admin, mahmoud, oracle, root, test

[MEDIUM] password-spray  ip=203.0.113.45
  5 different usernames tried in 10 min
  window: 2026-12-03 10:02:55 -> 2026-12-03 10:03:16
  users: admin, mahmoud, oracle, root, test

[MEDIUM] brute-force  ip=198.51.100.7
  6 failed logins in 10 min
  window: 2026-12-03 11:15:02 -> 2026-12-03 11:15:17
  users: ftp, git, pi, postgres, ubuntu, vps

[MEDIUM] password-spray  ip=198.51.100.7
  5 different usernames tried in 10 min
  window: 2026-12-03 11:15:02 -> 2026-12-03 11:15:14
  users: git, pi, postgres, ubuntu, vps

5 finding(s): 1 high, 4 medium
```

Point it at your own machine:

```bash
# Debian / Ubuntu
python3 loghound.py report /var/log/auth.log

# anything with journald
journalctl -u ssh --since "24 hours ago" --no-pager > ssh.log
python3 loghound.py report ssh.log
```

## Options

```
python3 loghound.py report <logfile> [--json] [--threshold N] [--window MIN]
                                    [--min-users N] [--year YYYY] [--no-color]
```

- `--json` prints the whole report as JSON, for cron jobs, scripts or a dashboard.
- `--threshold`, `--window`, `--min-users` tune the rules to your traffic.
- `--year` fills in the year, because syslog timestamps do not carry one.
- `--no-color` forces plain text.

Exit codes: `0` nothing found, `1` findings (so a cron job can alert), `2` unreadable
file or no SSH lines in it.

## How it works

1. **Parse.** Each line is matched against the three sshd messages worth keeping:
   `Failed password`, `Invalid user` and `Accepted <method>`. Everything else
   (`pam_unix` session lines, disconnects) is counted as ignored, not an error.
   Both syslog timestamps (`Dec  3 10:02:55`) and ISO ones (`2026-12-03T10:02:55`) work.
2. **Detect.** Failed events are grouped per IP. A sliding window over the sorted
   timestamps gives the busiest `N` minutes for that IP, which is what the three
   rules look at. A successful login is checked against the failures from the same
   IP in the minutes before it.
3. **Report.** Findings are sorted worst first and printed as text or JSON.

The whole tool is `loghound.py`, one file, split into parsing, detection and
output sections so you can read it top to bottom.

## Tests

```bash
python3 -m unittest -v test_loghound.py
```

16 tests covering timestamp parsing, the parser, every rule, the window boundary
and the command line (JSON shape, exit codes, missing file).

## Limits

- Only sshd-style logs. A custom `LogFormat` or a different daemon will not parse.
- A missing year means lines around New Year can be ordered wrongly. Pass `--year`.
- It reads a file, it does not watch one. Use cron or systemd timers for that.
- Logs are evidence, not proof. A `success-after-failure` finding means "look at
  this IP and this account", not "you were breached".

## License

MIT.
