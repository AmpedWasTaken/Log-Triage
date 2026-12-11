package triage

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDiscoverAndCollectLocalFiles(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logRoot := filepath.Join(dir, "logs")
	domains := filepath.Join(logRoot, "apache2", "domains")
	unrelated := filepath.Join(logRoot, "other")
	for _, path := range []string{domains, unrelated} {
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	auth := filepath.Join(logRoot, "auth.log")
	writeFile(t, auth, "Dec 11 12:00:00 web sshd[43]: Accepted publickey for demo from 192.0.2.19 port 53120 ssh2\n")
	rotated := filepath.Join(domains, "site.access.log.1.gz")
	writeGzip(t, rotated, "192.0.2.19 - - [11/Dec/2026:12:34:56 +0100] \"GET /index.php HTTP/1.1\" 200 12\n")
	corrupt := filepath.Join(logRoot, "syslog.2.gz")
	writeFile(t, corrupt, "this gzip source is damaged")
	custom := filepath.Join(unrelated, "export.jsonl")
	writeFile(t, custom, "{\"timestamp\":\"2026-12-11T12:01:00Z\",\"message\":\"private application event\"}\n")
	if err := os.Symlink(auth, filepath.Join(logRoot, "linked.log")); err != nil && runtime.GOOS != "windows" {
		t.Fatal(err)
	}

	defaults := discoverFiles(logRoot, false)
	if len(defaults) != 3 {
		t.Fatalf("expected known logs including rotation, excluding symlinks and unrelated subtrees: %+v", defaults)
	}
	ctx := context.Background()
	sources := Discover(ctx, logRoot)
	if len(sources) != 4 {
		t.Fatalf("explicit directory should include application logs under custom subdirectories: %+v", sources)
	}

	path := filepath.Join(dir, "case.db")
	if err := Init(path); err != nil {
		t.Fatal(err)
	}
	project, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer project.Close()
	options := CollectOptions{Since: time.Hour, Timezone: "Europe/Amsterdam", Year: 2026}
	results, err := project.Collect(ctx, sources, options)
	if err != nil || len(results) != 4 {
		t.Fatalf("collection returned %+v, %v", results, err)
	}
	status := make(map[string]string)
	for _, result := range results {
		status[result.Name] = result.Status
	}
	if status[auth] != "imported" || status[rotated] != "imported" || status[custom] != "imported" || status[corrupt] != "failed" {
		t.Fatalf("unexpected collection results: %+v", results)
	}
	events := queryEvents(t, project, Filter{})
	if len(events) != 3 || events[0].Kind != "ssh.login.accepted" || events[1].Kind != "http.request" {
		t.Fatalf("collection did not make discovered sources available in the timeline: %+v", events)
	}
	results, err = project.Collect(ctx, sources, options)
	if err != nil {
		t.Fatal(err)
	}
	for _, result := range results {
		if result.Status != "already imported" && result.Name != corrupt {
			t.Fatalf("rerun imported an identical source again: %+v", result)
		}
	}
	if got := len(queryEvents(t, project, Filter{})); got != 3 {
		t.Fatalf("rerun changed event count to %d", got)
	}
}
