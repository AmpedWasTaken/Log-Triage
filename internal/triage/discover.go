package triage

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

type LocalSource struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Format string `json:"format,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

var (
	systemLogName   = regexp.MustCompile("^((auth|syslog|messages|secure|kern|daemon|user|debug|cron|audit|dpkg|yum|dnf|ufw|firewalld)(\\.log)?)([-.][0-9][0-9.-]*)?(\\.gz)?$")
	serviceLogName  = regexp.MustCompile("^.+(\\.log|_log|\\.jsonl|\\.ndjson)([-.][0-9][0-9.-]*)?(\\.gz)?$")
	logDirectories  = []string{"apache2", "httpd", "nginx", "audit", "apt", "journal", "cups", "samba", "postgresql", "mysql", "mariadb"}
	windowsChannels = []string{
		"Application", "System", "Security", "Windows PowerShell",
		"Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Sysmon/Operational",
		"Microsoft-Windows-Windows Defender/Operational",
		"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
		"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
		"OpenSSH/Operational",
	}
)

// Discover lists supported local log sources. An explicit log directory limits
// discovery to files under that directory, for example a copied /var/log tree.
func Discover(ctx context.Context, logDir string) []LocalSource {
	if logDir != "" {
		return discoverFiles(logDir, true)
	}
	switch runtime.GOOS {
	case "linux":
		return append(discoverFiles("/var/log", false), discoverJournal(ctx))
	case "windows":
		return discoverWindows(ctx)
	default:
		return []LocalSource{{Name: runtime.GOOS, Kind: "platform", Status: "unavailable", Detail: "use --log-dir to scan a directory"}}
	}
}

func discoverFiles(root string, custom bool) []LocalSource {
	sources := []LocalSource{}
	abs, err := filepath.Abs(root)
	if err != nil {
		return []LocalSource{{Name: root, Kind: "directory", Status: "unavailable", Detail: err.Error()}}
	}
	root, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return []LocalSource{{Name: abs, Kind: "directory", Status: "unavailable", Detail: err.Error()}}
	}
	info, err := os.Stat(root)
	if err != nil {
		return []LocalSource{{Name: root, Kind: "directory", Status: "unavailable", Detail: err.Error()}}
	}
	if !info.IsDir() {
		return []LocalSource{{Name: root, Kind: "directory", Status: "unavailable", Detail: "log root is not a directory"}}
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			sources = append(sources, LocalSource{Name: path, Kind: "path", Status: "unavailable", Detail: err.Error()})
			return nil
		}
		if path == root || entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		parts := strings.Split(filepath.ToSlash(relative), "/")
		family := strings.ToLower(parts[0])
		switch {
		case entry.IsDir():
			if len(parts) >= 3 || (!custom && (!slices.Contains(logDirectories, family) || family == "journal")) {
				return filepath.SkipDir
			}
			return nil
		case !entry.Type().IsRegular():
			return nil
		case !systemLogName.MatchString(strings.ToLower(entry.Name())) && !serviceLogName.MatchString(strings.ToLower(entry.Name())):
			return nil
		}

		source := LocalSource{Name: path, Kind: "file", Format: "auto", Status: "ready"}
		if file, err := os.Open(path); err != nil {
			source.Status, source.Detail = "unreadable", err.Error()
		} else {
			_ = file.Close()
		}
		sources = append(sources, source)
		return nil
	})
	if err != nil {
		sources = append(sources, LocalSource{Name: root, Kind: "directory", Status: "unavailable", Detail: err.Error()})
	}
	return sources
}

func discoverJournal(ctx context.Context) LocalSource {
	source := LocalSource{Name: "systemd journal", Kind: "journal", Format: "jsonl", Status: "ready"}
	utility := journalctl()
	if utility == "" {
		source.Status, source.Detail = "unavailable", "journalctl was not found"
		return source
	}
	timeout, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	boots, err := exec.CommandContext(timeout, utility, "--system", "--no-pager", "--list-boots", "--no-legend").Output()
	switch {
	case err != nil:
		message := err.Error()
		if failure, ok := err.(*exec.ExitError); ok && len(failure.Stderr) > 0 {
			message = strings.TrimSpace(string(failure.Stderr))
		}
		source.Status, source.Detail = "unavailable", message
	case strings.TrimSpace(string(boots)) == "":
		source.Status, source.Detail = "unavailable", "no system journal entries are accessible"
	}
	return source
}

func journalctl() string {
	for _, path := range []string{"/usr/bin/journalctl", "/bin/journalctl"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			return path
		}
	}
	return ""
}

func windowsTool(name string) string {
	systemRoot := os.Getenv("SystemRoot")
	if !filepath.IsAbs(systemRoot) {
		return ""
	}
	return filepath.Join(systemRoot, "System32", name)
}

func discoverWindows(ctx context.Context) []LocalSource {
	source := LocalSource{Name: "Windows Event Log", Kind: "windows-event", Status: "unavailable"}
	utility := windowsTool("wevtutil.exe")
	powershell := windowsTool(filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe"))
	if utility == "" || powershell == "" {
		source.Detail = "Windows system tools could not be located"
		return []LocalSource{source}
	}
	if _, err := os.Stat(powershell); err != nil {
		source.Detail = fmt.Sprintf("Windows PowerShell: %v", err)
		return []LocalSource{source}
	}
	timeout, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	names, err := exec.CommandContext(timeout, utility, "el").Output()
	if err != nil {
		source.Detail = fmt.Sprintf("could not enumerate channels: %v", err)
		return []LocalSource{source}
	}

	channels := make(map[string]bool)
	for _, name := range strings.Split(string(names), "\n") {
		channels[strings.ToLower(strings.TrimSpace(name))] = true
	}
	sources := []LocalSource{}
	for _, channel := range windowsChannels {
		if channels[strings.ToLower(channel)] {
			sources = append(sources, LocalSource{Name: channel, Kind: "windows-event", Format: "jsonl", Status: "ready"})
		}
	}
	if len(sources) == 0 {
		source.Detail = "no supported event channels were found"
		sources = append(sources, source)
	}
	return sources
}
