# Log Triage

Build an incident timeline from local log files, tag the relevant events, and export a dossier with the original records.

## Quick start

```sh
go build -o logtriage ./cmd/logtriage

cat > demo.jsonl <<'LOGS'
{"timestamp":"2026-12-11T11:00:00Z","host":"server01","kind":"login.failed","ip":"192.0.2.19","message":"Failed sign-in for demo"}
{"timestamp":"2026-12-11T11:01:00Z","host":"server01","kind":"login.accepted","ip":"192.0.2.19","message":"Successful sign-in for demo"}
LOGS

./logtriage init --case demo.db
./logtriage import --case demo.db demo.jsonl
./logtriage sources --case demo.db
./logtriage timeline --case demo.db --ip 192.0.2.19
./logtriage show --case demo.db 2
./logtriage annotate --case demo.db --select --tag auth --tag investigate --review uncertain 2
./logtriage export --case demo.db --context 2m incident.zip
```

Pass `--case path/to/case.db` after any command to work on a different case. Put flags before positional arguments. Use `logtriage COMMAND --help` for the available filters and options.

On Windows, build with `go build -o logtriage.exe ./cmd/logtriage` and run `.\logtriage.exe`.

## Log sources

For a rotated SSH log with yearless timestamps, use `logtriage import --host web01 --year 2026 --tz Europe/Amsterdam auth.log.gz`.

| Input | Parsed information |
|---|---|
| JSON Lines | RFC3339 timestamps and common host, IP, account and path fields. Journald exports also support microsecond timestamps. Windows events exported as JSON Lines can use fields such as `TimeCreated`, `MachineName` and `Id`. |
| Syslog and SSH | Legacy syslog using the supplied year and IANA timezone, or text records with a leading RFC3339 timestamp. Recognizes failed and accepted OpenSSH logins. |
| Apache-style access logs | Timestamp, client IP, account and request path. |
| Other line-based logs | Original text, source and line number. Lines without a usable timestamp remain searchable and appear after timed events. |

Imports read a single local file at a time and support plain text and gzip. Use `--label` to distinguish sources with the same filename. Import rotated legacy syslog files from different years separately. Ambiguous local times remain untimed. The limit is 512 MiB of decoded data per file and approximately 1 MiB per line.

## Evidence and export

- The SQLite case stores the original line payload and the SHA-256 of each input file. Reimporting the same file with the same options leaves existing IDs and annotations in place.
- An export contains `timeline.html`, `events.jsonl` and `sources.json`. By default it includes only selected events. Optional context adds nearby records from the same host, labels them separately and leaves the selection intact.
- The reported source times are the first and last timed records observed. Inspect original logs for gaps within that range. Exports contain original log text and notes, which can include sensitive information.
- This version runs offline. It supports manual imports, CLI review and export. The TUI, native EVTX parsing, live collection and Sigma/YARA matching are future integrations.

## Development

Requires Go 1.25 or newer.

```sh
go test ./...
go vet ./...
```
