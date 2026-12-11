package triage

import (
	"encoding/json"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	apacheLine      = regexp.MustCompile("^([^ ]+) +[^ ]+ +([^ ]+) +\\[([^]]+)\\] +\"([^\" ]+) +([^\" ]+) +[^\" ]+\" +[0-9]{3}( |$)")
	syslogLine      = regexp.MustCompile("^([A-Z][a-z]{2} +[0-9]{1,2} +[0-9]{2}:[0-9]{2}:[0-9]{2}) +([^ ]+) +(.*)$")
	applicationLine = regexp.MustCompile("^([[:alnum:]_./-]+)(?:\\[[0-9]+\\])?: +(.*)$")
	sshLogin        = regexp.MustCompile("^(Accepted|Failed) [^ ]+ for (?:invalid user )?([^ ]+) from ([^ ]+) port ([0-9]+)( |$)")
)

func parseRecord(raw, format string, year int, location *time.Location) Event {
	line := strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if format == "jsonl" || (format == "auto" && strings.HasPrefix(line, "{")) {
		return parseJSON(line)
	}
	if format == "auto" || format == "apache" {
		if m := apacheLine.FindStringSubmatch(line); m != nil {
			event := Event{Kind: "http.request", Message: line, IP: normalizedIP(m[1])}
			if m[2] != "-" {
				event.Account = m[2]
			}
			event.Path, _, _ = strings.Cut(m[5], "?")
			if t, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[3]); err == nil {
				setTime(&event, t)
			}
			return event
		}
		if format == "apache" {
			return Event{Kind: "unknown", Message: line}
		}
	}
	if format == "auto" || format == "syslog" {
		if m := syslogLine.FindStringSubmatch(line); m != nil {
			event := syslogEvent(m[2], m[3])
			if year != 0 && location != nil {
				wall := strings.Join(strings.Fields(m[1]), " ") + " " + strconv.Itoa(year)
				const layout = "Jan 2 15:04:05 2006"
				if t, err := time.ParseInLocation(layout, wall, location); err == nil {
					_, offset := t.Zone()
					_, before := t.Add(-24 * time.Hour).Zone()
					_, after := t.Add(24 * time.Hour).Zone()
					valid := t.Format(layout) == wall
					for _, other := range []int{before, after} {
						if other != offset && t.Add(time.Duration(offset-other)*time.Second).Format(layout) == wall {
							valid = false
						}
					}
					if valid {
						setTime(&event, t)
					}
				}
			}
			return event
		}
	}
	first, rest, _ := strings.Cut(line, " ")
	if t, err := time.Parse(time.RFC3339Nano, first); err == nil {
		event := Event{Kind: "text", Message: strings.TrimSpace(rest)}
		if format != "text" {
			host, payload, _ := strings.Cut(strings.TrimSpace(rest), " ")
			if applicationLine.MatchString(payload) {
				event = syslogEvent(host, payload)
			}
		}
		setTime(&event, t)
		return event
	}
	return Event{Kind: "unknown", Message: line}
}

func syslogEvent(host, payload string) Event {
	event := Event{Kind: "syslog", Host: host, Message: payload}
	if m := applicationLine.FindStringSubmatch(payload); m != nil {
		event.Message = m[2]
		if m[1] == "sshd" || m[1] == "sshd-session" {
			classifySSH(&event)
		}
	}
	return event
}

func parseJSON(line string) Event {
	var object map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &object); err != nil || object == nil {
		return Event{Kind: "unknown", Message: line}
	}
	event := Event{
		Kind:    field(object, "kind", "type"),
		Message: field(object, "message", "MESSAGE", "Message"),
		Host:    field(object, "host", "hostname", "_HOSTNAME", "MachineName", "Computer", "ComputerName"),
		Account: field(object, "account", "user", "username", "TargetUserName"),
		Path:    field(object, "path", "file_path", "TargetFilename"),
		IP:      normalizedIP(field(object, "ip", "source_ip", "client_ip", "IpAddress")),
	}
	if event.Kind == "" {
		event.Kind = "json"
		if id, err := strconv.ParseUint(field(object, "EventID", "EventId", "Id"), 10, 32); err == nil {
			event.Kind = "windows.event." + strconv.FormatUint(id, 10)
		}
	}
	if event.Message == "" {
		event.Message = line
	}
	if t, err := time.Parse(time.RFC3339Nano, field(object, "timestamp", "@timestamp", "time", "TimeCreated")); err == nil {
		setTime(&event, t)
	} else if value, err := strconv.ParseInt(field(object, "__REALTIME_TIMESTAMP"), 10, 64); err == nil {
		setTime(&event, time.UnixMicro(value))
	}
	if app := field(object, "SYSLOG_IDENTIFIER", "_COMM"); app == "sshd" || app == "sshd-session" {
		classifySSH(&event)
	}
	return event
}

func field(object map[string]json.RawMessage, keys ...string) string {
	for _, key := range keys {
		value := object[key]
		var str string
		if len(value) == 0 || string(value) == "null" {
			continue
		}
		if value[0] == '"' && json.Unmarshal(value, &str) == nil {
			if str != "" {
				return str
			}
		} else if value[0] == '-' || unicode.IsDigit(rune(value[0])) {
			return string(value)
		}
	}
	return ""
}

func classifySSH(event *Event) {
	m := sshLogin.FindStringSubmatch(event.Message)
	if m == nil {
		return
	}
	event.Kind = "ssh.login.failed"
	if m[1] == "Accepted" {
		event.Kind = "ssh.login.accepted"
	}
	event.Account = m[2]
	event.IP = normalizedIP(m[3])
}

func normalizedIP(value string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(value)); err == nil {
		return addr.WithZone("").Unmap().String()
	}
	return ""
}

func setTime(event *Event, t time.Time) {
	if year := t.UTC().Year(); year >= 1 && year <= 9999 {
		key := timestampKey(t)
		event.Timestamp = &key
		ms := t.UnixMilli()
		event.epochMillis = &ms
	}
}
