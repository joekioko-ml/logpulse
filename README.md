# LogPulse

LogPulse is a C11 command-line log analyzer, live brute-force watchdog, and Base-R reporting pipeline for Linux, macOS, and Windows.

It parses records in this whitespace-delimited format:

```text
YYYY-MM-DDTHH:MM:SS <IP> <INFO|WARN|ERROR|CRITICAL> <HTTP_STATUS> <METHOD> <PATH>
```

Malformed records are skipped with their source line number reported to `stderr`. Both LF and CRLF input is accepted.

## Build and run

Build with a C11-capable GCC:

```sh
make clean && make
./logpulse -f samples/access.log
```

The normal run prints event totals, severity and HTTP-status distributions, unique IPs, an error rate, and any brute-force suspects. A `401` or `403` is a failed authentication; five failures from one IP is the default suspect threshold.

## CLI

```text
./logpulse -f <path> [--level <LEVEL>] [--ip <IP>] [--threshold <int>] [--report] [--watch]
```

- `-f`, `--file`: required input log.
- `--level INFO|WARN|ERROR|CRITICAL`: restricts the terminal summary and `events.csv` to that level.
- `--ip <address>`: restricts the terminal summary and `events.csv` to that source address.
- `--threshold <int>`: failed-authentication count that creates a `BRUTE_FORCE_SUSPECT`; defaults to `5`.
- `--report`: writes CSV telemetry and, when `Rscript` is installed, runs the Base-R chart pipeline.
- `--watch`: starts at the current end of the log and polls every two seconds for appended, complete lines. Press Ctrl+C for a clean shutdown and final summary.
- `-h`, `--help`: displays usage.

Security detection always considers the complete input stream, even when a display/export filter is active. This avoids hiding a brute-force burst behind a convenience filter.

## Reports

`--report` creates:

- `reports/events.csv` — normalized, optionally filtered event records.
- `reports/alerts.csv` — all IPs that meet the threshold, with critical severity.
- `reports/status_distribution.png` — HTTP status distribution.
- `reports/ip_activity.png` — top source IPs, with flagged suspects in red.

The R script uses Base R only. If `Rscript` is unavailable, LogPulse retains the CSV files and clearly reports that PNG generation was skipped.

## Platform behavior

During `--watch`, an IP crossing the threshold raises an alert. Linux launches `notify-send` without a shell; macOS uses `osascript`; Windows and other environments use an audible console alert and critical banner. Alert IP input is limited to IPv4/IPv6-safe characters before it is sent to an OS notifier.

## Validation

```sh
make valgrind
./logpulse -f samples/access.log --level ERROR
./logpulse -f samples/access.log --ip 185.220.101.4
./logpulse -f samples/access.log --report
```

The bundled sample has more than 50 valid events, two malformed lines, normal traffic, client and server errors, and seven failed authentication attempts from `185.220.101.4`.
