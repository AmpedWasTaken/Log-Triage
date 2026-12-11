package triage

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"os"
	"time"
)

type ExportOptions struct {
	All     bool
	Context time.Duration
}

type ExportResult struct {
	Events  int
	Context int
}

func (c *Case) Export(path string, options ExportOptions) (ExportResult, error) {
	if options.Context < 0 || options.Context > 24*time.Hour || (options.All && options.Context > 0) {
		return ExportResult{}, errors.New("context must be between zero and 24 hours and applies only to exports of selected events")
	}

	tx, err := c.db.Begin()
	if err != nil {
		return ExportResult{}, err
	}
	defer tx.Rollback()
	var exists bool
	check := "SELECT EXISTS(SELECT 1 FROM events WHERE selected=1)"
	if options.All {
		check = "SELECT EXISTS(SELECT 1 FROM events)"
	}
	if err := tx.QueryRow(check).Scan(&exists); err != nil {
		return ExportResult{}, err
	}
	if !exists {
		return ExportResult{}, errors.New("there are no events to export in this selection")
	}
	sources, err := readSources(tx)
	if err != nil {
		return ExportResult{}, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ExportResult{}, err
	}
	keep := false
	defer func() {
		_ = file.Close()
		if !keep {
			_ = os.Remove(path)
		}
	}()

	bundle := zip.NewWriter(file)
	exportedAt := time.Now().UTC()
	create := func(name string) (io.Writer, error) {
		return bundle.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: exportedAt})
	}
	events, err := create("events.jsonl")
	if err != nil {
		return ExportResult{}, err
	}
	encoder := json.NewEncoder(events)
	filter := Filter{Selected: !options.All}
	var result ExportResult
	if err := eachEvent(tx, filter, options.Context, func(event Event) error {
		if event.Context {
			result.Context++
		} else {
			result.Events++
		}
		return encoder.Encode(event)
	}); err != nil {
		return ExportResult{}, err
	}
	manifest, err := create("sources.json")
	if err != nil {
		return ExportResult{}, err
	}
	if err := json.NewEncoder(manifest).Encode(sources); err != nil {
		return ExportResult{}, err
	}
	report, err := create("timeline.html")
	if err != nil {
		return ExportResult{}, err
	}
	if err := writeReport(report, tx, filter, options.Context, result); err != nil {
		return ExportResult{}, err
	}
	if err := bundle.Close(); err != nil {
		return ExportResult{}, err
	}
	if err := file.Close(); err != nil {
		return ExportResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ExportResult{}, err
	}
	keep = true
	return result, nil
}

func writeReport(out io.Writer, db querier, filter Filter, context time.Duration, result ExportResult) error {
	if err := reportTemplate.ExecuteTemplate(out, "header", result); err != nil {
		return err
	}
	if err := eachEvent(db, filter, context, func(event Event) error {
		return reportTemplate.ExecuteTemplate(out, "row", event)
	}); err != nil {
		return err
	}
	return reportTemplate.ExecuteTemplate(out, "footer", nil)
}

var reportTemplate = template.Must(template.New("timeline").Parse(`
{{define "header"}}<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Log Triage timeline</title>
<style>
body{font:1rem system-ui,sans-serif;margin:2rem;color:#172033}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;vertical-align:top;padding:.65rem;border-bottom:1px solid #d5dbe5}
th{background:#edf1f7}
pre{white-space:pre-wrap;overflow-wrap:anywhere}
.context{color:#485467;background:#f8fafc}
</style>
<h1>Log Triage timeline</h1>
<p>{{.Events}} included events and {{.Context}} context events. Timestamps are UTC. Source coverage is in sources.json.</p>
<table><thead><tr><th>Time</th><th>Host and source</th><th>Event</th><th>Review</th></tr></thead><tbody>
{{end}}
{{define "row"}}<tr {{if .Context}}class="context"{{end}}>
<td>{{if .Timestamp}}{{.Timestamp}}{{else}}Unknown{{end}}</td>
<td>{{.Host}}<br>{{.Source}} · source {{.SourceID}} · line {{.Line}}</td>
<td>#{{.ID}} {{.Kind}}{{if .Context}} · Context{{end}}<br>{{.Message}}
<details><summary>Original log line</summary><pre>{{.Raw}}</pre></details></td>
<td>{{.Review}}{{range .Tags}}<br>{{.}}{{end}}{{if .Note}}<br>{{.Note}}{{end}}</td>
</tr>
{{end}}
{{define "footer"}}</tbody></table></html>{{end}}
`))
