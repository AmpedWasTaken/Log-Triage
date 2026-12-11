package triage

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"
)

const maxSourceBytes = 512 << 20
const maxLineBytes = 1 << 20

type ImportOptions struct {
	Label    string
	Host     string
	Format   string
	Timezone string
	Year     int
}

type ImportResult struct {
	Source    Source
	Duplicate bool
}

func (c *Case) Import(path string, options ImportOptions) (ImportResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ImportResult{}, err
	}
	if !info.Mode().IsRegular() {
		return ImportResult{}, errors.New("input must be a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return ImportResult{}, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return ImportResult{}, err
	}
	if !info.Mode().IsRegular() {
		return ImportResult{}, errors.New("input must be a regular file")
	}
	caseInfo, err := os.Stat(c.path)
	if err != nil {
		return ImportResult{}, err
	}
	if os.SameFile(info, caseInfo) {
		return ImportResult{}, errors.New("the open case cannot be imported as a log source")
	}

	if options.Label == "" {
		options.Label = filepath.Base(path)
	}
	if options.Format == "" {
		options.Format = "auto"
	}
	if err := options.validate(); err != nil {
		return ImportResult{}, err
	}
	var location *time.Location
	if options.Timezone != "" {
		location, err = time.LoadLocation(options.Timezone)
		if err != nil {
			return ImportResult{}, err
		}
	}

	digest := sha256.New()
	buffer := bufio.NewReader(io.TeeReader(file, digest))
	magic, err := buffer.Peek(16)
	if err != nil && err != io.EOF {
		return ImportResult{}, err
	}
	switch {
	case bytes.HasPrefix(magic, []byte("ElfFile\x00")):
		return ImportResult{}, errors.New("native EVTX is unsupported; export the events as JSON Lines first")
	case bytes.HasPrefix(magic, []byte("SQLite format 3\x00")):
		return ImportResult{}, errors.New("a SQLite database cannot be imported as a log source")
	case bytes.HasPrefix(magic, []byte("PK\x03\x04")), bytes.HasPrefix(magic, []byte("PK\x05\x06")):
		return ImportResult{}, errors.New("extract the log files from the ZIP before importing them")
	}
	var input io.Reader = buffer
	encoding := "plain"
	if bytes.HasPrefix(magic, []byte{0x1f, 0x8b}) || strings.EqualFold(filepath.Ext(path), ".gz") {
		compressed, err := gzip.NewReader(buffer)
		if err != nil {
			return ImportResult{}, fmt.Errorf("open gzip source: %w", err)
		}
		defer compressed.Close()
		input = compressed
		encoding = "gzip"
	} else if info.Size() > maxSourceBytes {
		return ImportResult{}, errors.New("source exceeds 512 MiB")
	}

	tx, err := c.db.Begin()
	if err != nil {
		return ImportResult{}, err
	}
	defer tx.Rollback()

	source := Source{
		Label: options.Label, Host: options.Host, Format: options.Format,
		Encoding: encoding, Timezone: options.Timezone, Year: options.Year,
	}
	insert, err := tx.Exec("INSERT INTO sources(label, host, format, encoding, timezone, log_year, sha256) VALUES (?, ?, ?, ?, ?, ?, '')",
		source.Label, source.Host, source.Format, source.Encoding, source.Timezone, source.Year)
	if err != nil {
		return ImportResult{}, err
	}
	source.ID, err = insert.LastInsertId()
	if err != nil {
		return ImportResult{}, err
	}
	if err := readRecords(tx, input, &source, location); err != nil {
		return ImportResult{}, err
	}
	source.SHA256 = hex.EncodeToString(digest.Sum(nil))

	var existing Source
	err = tx.QueryRow("SELECT "+sourceColumns+" FROM sources WHERE label=? AND host=? AND format=? AND encoding=? AND timezone=? AND log_year=? AND sha256=?",
		source.Label, source.Host, source.Format, source.Encoding, source.Timezone, source.Year, source.SHA256).
		Scan(&existing.ID, &existing.Label, &existing.Host, &existing.Format, &existing.Encoding, &existing.Timezone, &existing.Year,
			&existing.SHA256, &existing.Records, &existing.Untimed, &existing.First, &existing.Last)
	if err == nil {
		return ImportResult{Source: existing, Duplicate: true}, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return ImportResult{}, err
	}

	_, err = tx.Exec("UPDATE sources SET sha256=?, records=?, untimed=?, first=?, last=? WHERE id=?",
		source.SHA256, source.Records, source.Untimed, source.First, source.Last, source.ID)
	if err != nil {
		return ImportResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return ImportResult{}, err
	}
	return ImportResult{Source: source}, nil
}

func readRecords(tx *sql.Tx, input io.Reader, source *Source, location *time.Location) error {
	insert, err := tx.Prepare("INSERT INTO events(source_id, line, timestamp, epoch_ms, host, kind, message, raw, ip, account, path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
	if err != nil {
		return err
	}
	defer insert.Close()

	limited := &io.LimitedReader{R: input, N: maxSourceBytes + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 64<<10), maxLineBytes)
	line := 0
	for scanner.Scan() {
		line++
		raw := scanner.Bytes()
		if len(raw) == 0 {
			continue
		}
		event := parseRecord(string(raw), source.Format, source.Year, location)
		if source.Host != "" {
			event.Host = source.Host
		}
		if _, err := insert.Exec(source.ID, line, event.Timestamp, event.epochMillis, event.Host, event.Kind, event.Message, raw,
			event.IP, event.Account, event.Path); err != nil {
			return fmt.Errorf("store line %d: %w", line, err)
		}
		source.Records++
		switch {
		case event.Timestamp == nil:
			source.Untimed++
		default:
			if source.First == nil || *event.Timestamp < *source.First {
				source.First = event.Timestamp
			}
			if source.Last == nil || *event.Timestamp > *source.Last {
				source.Last = event.Timestamp
			}
		}
	}
	if limited.N == 0 {
		return errors.New("decoded source exceeds 512 MiB")
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read line %d: %w", line+1, err)
	}
	return nil
}

func (options ImportOptions) validate() error {
	switch options.Format {
	case "auto", "jsonl", "syslog", "apache", "text":
	default:
		return fmt.Errorf("unknown import format %q", options.Format)
	}
	if options.Year != 0 && (options.Year < 1 || options.Year > 9998) {
		return errors.New("year must be between 1 and 9998")
	}
	if !utf8.ValidString(options.Label) || !utf8.ValidString(options.Host) {
		return errors.New("source label and host must be valid UTF-8")
	}
	return nil
}
