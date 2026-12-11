package triage

import (
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCaseImportSelectionAndExport(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.db")
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	project, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer project.Close()

	auth := filepath.Join(dir, "auth.log.gz")
	writeGzip(t, auth, "Dec 11 11:58:00 web sshd[42]: Failed password for invalid user demo from 192.0.2.19 port 53120 ssh2\n"+
		"Dec 11 12:00:00 web sshd[43]: Accepted publickey for demo from 192.0.2.19 port 53120 ssh2\n"+
		"raw log without timestamp\n")
	options := ImportOptions{Timezone: "Europe/Amsterdam", Year: 2026}
	result, err := project.Import(auth, options)
	if err != nil || result.Source.Records != 3 || result.Source.Untimed != 1 || result.Duplicate {
		t.Fatalf("first import: %+v, %v", result, err)
	}
	contents, err := os.ReadFile(auth)
	if err != nil {
		t.Fatal(err)
	}
	if result.Source.SHA256 != fmt.Sprintf("%x", sha256.Sum256(contents)) {
		t.Fatal("source digest differs from the original gzip bytes")
	}
	if dup, err := project.Import(auth, options); err != nil || !dup.Duplicate || dup.Source.ID != result.Source.ID {
		t.Fatalf("reimport: %+v, %v", dup, err)
	}

	logJSON := filepath.Join(dir, "events.jsonl")
	writeFile(t, logJSON, "\n"+strings.Join([]string{
		`{"timestamp":"2026-12-11T11:00:00.500Z","host":"web","kind":"file.write","path":"/tmp/demo","message":"<script>alert(1)</script>"}`,
		`{"TimeCreated":"2026-12-11T11:00:00.200Z","MachineName":"workstation","Id":4624,"IpAddress":"::ffff:192.0.2.19"}`,
	}, "\n"))
	if _, err := project.Import(logJSON, ImportOptions{}); err != nil {
		t.Fatal(err)
	}
	events := queryEvents(t, project, Filter{})
	if len(events) != 5 || events[4].Timestamp != nil {
		t.Fatalf("expected five events, with the untimed record last: %+v", events)
	}
	if events[0].Kind != "ssh.login.failed" || events[1].Kind != "ssh.login.accepted" || *events[1].Timestamp != "2026-12-11T11:00:00.000000000Z" {
		t.Fatalf("unexpected SSH classification or local-time conversion: %+v", events[:2])
	}
	if events[2].Kind != "windows.event.4624" || events[2].Line != 3 {
		t.Fatalf("unexpected event classification or source line number: %+v", events[2])
	}
	window := Filter{
		IP: "::ffff:192.0.2.19", From: time.Date(2026, 12, 11, 11, 0, 0, 0, time.UTC),
		Until: time.Date(2026, 12, 11, 11, 0, 0, 200_000_000, time.UTC),
	}
	if len(queryEvents(t, project, window)) != 2 {
		t.Fatal("time window or exact normalized IP filter failed")
	}

	selected := true
	note := "Review the original record"
	changes := Annotation{AddTags: []string{" Follow Up ", "auth"}, Selected: &selected, Review: "uncertain", Note: &note}
	if err := project.Annotate([]int64{events[1].ID, 99}, changes); err == nil {
		t.Fatal("annotation with an unknown ID succeeded")
	}
	if len(queryEvents(t, project, Filter{Selected: true})) != 0 {
		t.Fatal("annotation partially committed")
	}
	if err := project.Annotate([]int64{events[1].ID}, changes); err != nil {
		t.Fatal(err)
	}
	tagged := queryEvents(t, project, Filter{Tag: "FOLLOW UP", Review: "uncertain"})
	if len(tagged) != 1 || tagged[0].Note != note || len(tagged[0].Tags) != 2 {
		t.Fatalf("annotation or filter failed: %+v", tagged)
	}

	bundle := filepath.Join(dir, "selection.zip")
	exported, err := project.Export(bundle, ExportOptions{Context: time.Second})
	if err != nil || exported.Events != 1 || exported.Context != 1 {
		t.Fatalf("export: %+v, %v", exported, err)
	}
	files := readZip(t, bundle)
	if len(files) != 3 || !strings.Contains(files["timeline.html"], "&lt;script&gt;") || strings.Contains(files["timeline.html"], "<script>") {
		t.Fatalf("unexpected or unsafe report: %v", files)
	}
	decoder := json.NewDecoder(strings.NewReader(files["events.jsonl"]))
	for index, wantContext := range []bool{false, true} {
		var event Event
		if err := decoder.Decode(&event); err != nil || event.Context != wantContext || event.Host != "web" || event.Raw == "" {
			t.Fatalf("export event %d: %+v, %v", index, event, err)
		}
	}
	if err := decoder.Decode(new(Event)); err != io.EOF {
		t.Fatalf("expected exactly two exported events: %v", err)
	}
	if _, err := project.Export(bundle, ExportOptions{All: true}); err == nil {
		t.Fatal("overwriting an existing export succeeded")
	}
}

func TestCorruptGzipLeavesNoEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "case.db")
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	project, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer project.Close()
	gzipPath := filepath.Join(dir, "bad.gz")
	writeGzip(t, gzipPath, "2026-12-11T11:00:19Z message\n")
	info, err := os.Stat(gzipPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(gzipPath, info.Size()-3); err != nil {
		t.Fatal(err)
	}
	if _, err := project.Import(gzipPath, ImportOptions{}); err == nil {
		t.Fatal("truncated gzip imported successfully")
	}
	if sources, err := project.Sources(); err != nil || len(sources) != 0 {
		t.Fatalf("failed source left state behind: %+v, %v", sources, err)
	}
	if len(queryEvents(t, project, Filter{})) != 0 {
		t.Fatal("event inserted by failed import")
	}
}

func TestParseTimestampsAndApache(t *testing.T) {
	location, err := time.LoadLocation("Europe/Amsterdam")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"Mar 29 02:10:00 host app: local time skipped after clock change",
		"Oct 25 02:10:00 host app: ambiguous local time",
	} {
		if event := parseRecord(line, "syslog", 2026, location); event.Timestamp != nil {
			t.Fatalf("clock-change timestamp should remain unknown: %+v", event)
		}
	}
	apache := parseRecord("192.0.2.10 - - [11/Dec/2026:12:34:56 +0100] \"GET /index.php?k=v HTTP/1.1\" 200 12", "auto", 0, nil)
	if apache.Kind != "http.request" || apache.Path != "/index.php" || apache.IP != "192.0.2.10" ||
		apache.Timestamp == nil || *apache.Timestamp != "2026-12-11T11:34:56.000000000Z" {
		t.Fatalf("unexpected Apache event: %+v", apache)
	}
}

func queryEvents(t *testing.T, project *Case, filter Filter) []Event {
	t.Helper()
	var events []Event
	if err := project.Events(filter, func(event Event) error {
		events = append(events, event)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return events
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func writeGzip(t *testing.T, path, body string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	writer := gzip.NewWriter(file)
	if _, err := io.WriteString(writer, body); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
}

func readZip(t *testing.T, path string) map[string]string {
	t.Helper()
	reader, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	files := make(map[string]string)
	for _, entry := range reader.File {
		r, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name] = string(raw)
	}
	return files
}
