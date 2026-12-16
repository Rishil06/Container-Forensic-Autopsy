# Testing findings: bugs found and fixed

| # | Problem found | How it showed up | Fix | Proof |
|---|---|---|---|---|
| 1 | Falco timestamps 1h45m off | Falco events earlier than Docker events | Host RTC was stale; enabled NTP (`timedatectl set-ntp true`), recreated Falco | `date -u` vs Falco event time agree |
| 2 | Manifest race (concurrent ingests) | Verify FAIL, 2 TAMPERED (case 0309A75A); S3 silently overwrote a manifest entry | Shared per-case lock, thread-safe manager singleton, manifest written after the DB insert | `test_concurrency.py` fails on old code (UNIQUE error), passes on patched code; 4 clean demo runs |
| 3 | False registry claim in report | Image digest shown as if registry-confirmed | Label as "local content digest; no registry confirmed" | PDF text |
| 4 | Missing container die/stop event | Lifecycle gap, Stopped field "-" | Fill `stopped_at` from die/stop event | Report shows stop time and exit code 137 |
| 5 | Report limitations text overstated immutability | Reviewed against S3 tests | Reworded: needs storage-level controls; UTC and clock caveat | PDF text |
| 6 | Tests polluted the real S3 bucket | `pytest` created synthetic cases in the bucket | `conftest.py` forces local storage | 20 tests pass, bucket unchanged |
| 7 | Missing manifest entry reported as 63 TAMPERED | Admin deleted one entry; verify condemned everything | Detect the gap: MISSING for that record, others judged on their own hash | `test_integrity_missing.py` (8 tests); real case now 62 VERIFIED + 1 MISSING |

Final state: 20 automated tests pass; a fresh S3-mode capture verifies 63/63 (PASS).
