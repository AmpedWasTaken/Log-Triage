package triage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type CollectOptions struct {
	Since    time.Duration
	Timezone string
	Year     int
}

type CollectedSource struct {
	LocalSource
	SourceID int64 `json:"source_id,omitempty"`
	Records  int   `json:"records"`
	Untimed  int   `json:"untimed"`
}

func (c *Case) Collect(ctx context.Context, sources []LocalSource, options CollectOptions) ([]CollectedSource, error) {
	if options.Since <= 0 {
		return nil, errors.New("since must be a positive duration")
	}
	if (options.Year == 0) != (options.Timezone == "") {
		return nil, errors.New("provide both --year and --tz for yearless file logs")
	}
	fileOptions := ImportOptions{Format: "auto", Timezone: options.Timezone, Year: options.Year}
	if err := fileOptions.validate(); err != nil {
		return nil, err
	}
	if options.Timezone != "" {
		if _, err := time.LoadLocation(options.Timezone); err != nil {
			return nil, err
		}
	}
	until := time.Now().UTC().Truncate(time.Second)
	from := until.Add(-options.Since)
	results := make([]CollectedSource, 0, len(sources))
	for _, source := range sources {
		collected := CollectedSource{LocalSource: source}
		if source.Status == "ready" {
			collected = c.collectSource(ctx, source, fileOptions, from, until)
		}
		results = append(results, collected)
	}
	return results, nil
}

func (c *Case) collectSource(ctx context.Context, source LocalSource, options ImportOptions, from, until time.Time) CollectedSource {
	result := CollectedSource{LocalSource: source}
	var imported ImportResult
	var err error
	switch source.Kind {
	case "file":
		options.Label, options.Format = source.Name, source.Format
		imported, err = c.Import(source.Name, options)
	case "journal", "windows-event":
		imported, result.Detail, err = c.collectLive(ctx, source, from, until)
	default:
		err = fmt.Errorf("unknown source type %q", source.Kind)
	}
	switch {
	case err != nil:
		result.Status = "failed"
		result.Detail = err.Error()
	case imported.Duplicate:
		result.Status = "already imported"
	case imported.Source.Records == 0:
		result.Status = "empty"
	default:
		result.Status = "imported"
	}
	result.SourceID, result.Records, result.Untimed = imported.Source.ID, imported.Source.Records, imported.Source.Untimed
	return result
}

func (c *Case) collectLive(ctx context.Context, source LocalSource, from, until time.Time) (ImportResult, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := liveCommand(ctx, source, from, until)
	tmp, err := os.CreateTemp("", "logtriage-*.jsonl")
	if err != nil {
		return ImportResult{}, "", err
	}
	defer os.Remove(tmp.Name())
	output := &boundedOutput{out: tmp, remaining: maxSourceBytes}
	var diagnostic bytes.Buffer
	cmd.Stdout = output
	cmd.Stderr = &diagnosticOutput{out: &diagnostic, remaining: 4096}
	cmd.WaitDelay = 2 * time.Second

	runErr := cmd.Run()
	closeErr := tmp.Close()
	message := strings.TrimSpace(diagnostic.String())
	switch {
	case ctx.Err() != nil:
		return ImportResult{}, "", fmt.Errorf("read %s: %w", source.Name, ctx.Err())
	case output.exceeded:
		return ImportResult{}, "", errors.New("event output exceeds 512 MiB; use a shorter --since window")
	case runErr != nil && message != "":
		return ImportResult{}, "", fmt.Errorf("%w: %s", runErr, message)
	case runErr != nil:
		return ImportResult{}, "", runErr
	case closeErr != nil:
		return ImportResult{}, "", closeErr
	case output.remaining == maxSourceBytes:
		return ImportResult{}, message, nil
	}
	imported, err := c.Import(tmp.Name(), ImportOptions{Label: source.Name, Format: "jsonl"})
	return imported, message, err
}

func liveCommand(ctx context.Context, source LocalSource, from, until time.Time) *exec.Cmd {
	if source.Kind == "journal" {
		return exec.CommandContext(ctx, journalctl(), "--system", "--no-pager", "--output=json",
			"--since=@"+fmt.Sprint(from.Unix()), "--until=@"+fmt.Sprint(until.Unix()))
	}
	shell := windowsTool(filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe"))
	cmd := exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", eventScript)
	cmd.Env = append(os.Environ(),
		"LOGTRIAGE_EVENT_CHANNEL="+source.Name,
		"LOGTRIAGE_EVENT_START="+from.Format(time.RFC3339),
		"LOGTRIAGE_EVENT_END="+until.Format(time.RFC3339))
	return cmd
}

const eventScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$start = [DateTimeOffset]::Parse($env:LOGTRIAGE_EVENT_START, [CultureInfo]::InvariantCulture).LocalDateTime
$end = [DateTimeOffset]::Parse($env:LOGTRIAGE_EVENT_END, [CultureInfo]::InvariantCulture).LocalDateTime
try {
    Get-WinEvent -FilterHashtable @{LogName = $env:LOGTRIAGE_EVENT_CHANNEL; StartTime = $start; EndTime = $end} |
        ForEach-Object {
            $raw = $_.ToXml()
            $record = [ordered]@{
                TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o', [CultureInfo]::InvariantCulture)
                MachineName = $_.MachineName
                Id = $_.Id
                Channel = $_.LogName
                Provider = $_.ProviderName
                RecordId = $_.RecordId
                Xml = $raw
            }
            $data = ([xml]$raw).Event.EventData
            foreach ($value in $data.Data) {
                if ($value -is [System.Xml.XmlElement]) {
                    $field = $value.GetAttribute('Name')
                    if ($field -in @('TargetUserName', 'IpAddress', 'TargetFilename')) {
                        $record[$field] = $value.InnerText
                    }
                }
            }
            try { $record['Message'] = $_.Message } catch { }
            [Console]::WriteLine((ConvertTo-Json -InputObject $record -Compress -Depth 4))
        }
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
}
`

type boundedOutput struct {
	out       io.Writer
	remaining int
	exceeded  bool
}

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > w.remaining {
		w.exceeded = true
		return 0, errors.New("event output limit exceeded")
	}
	n, err := w.out.Write(p)
	w.remaining -= n
	return n, err
}

type diagnosticOutput struct {
	out       io.Writer
	remaining int
}

func (w *diagnosticOutput) Write(p []byte) (int, error) {
	n, err := w.out.Write(p[:min(len(p), w.remaining)])
	w.remaining -= n
	if err != nil {
		return n, err
	}
	return len(p), nil
}
