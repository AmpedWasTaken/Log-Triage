package triage

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE sources (
	id INTEGER PRIMARY KEY,
	label TEXT NOT NULL,
	host TEXT NOT NULL,
	format TEXT NOT NULL,
	encoding TEXT NOT NULL,
	timezone TEXT NOT NULL,
	log_year INTEGER NOT NULL,
	sha256 TEXT NOT NULL,
	records INTEGER NOT NULL DEFAULT 0,
	untimed INTEGER NOT NULL DEFAULT 0,
	first TEXT,
	last TEXT,
	UNIQUE(label, host, format, encoding, timezone, log_year, sha256)
);
CREATE TABLE events (
	id INTEGER PRIMARY KEY,
	source_id INTEGER NOT NULL REFERENCES sources(id),
	line INTEGER NOT NULL,
	timestamp TEXT,
	epoch_ms INTEGER,
	host TEXT NOT NULL,
	kind TEXT NOT NULL,
	message TEXT NOT NULL,
	raw BLOB NOT NULL,
	ip TEXT NOT NULL,
	account TEXT NOT NULL,
	path TEXT NOT NULL,
	selected INTEGER NOT NULL DEFAULT 0 CHECK(selected IN (0, 1)),
	review TEXT NOT NULL DEFAULT 'unreviewed'
		CHECK(review IN ('unreviewed', 'confirmed', 'uncertain', 'excluded')),
	note TEXT NOT NULL DEFAULT '',
	UNIQUE(source_id, line)
);
CREATE INDEX events_time ON events((timestamp IS NULL), timestamp, id);
CREATE INDEX events_host_time ON events(host, timestamp);
CREATE INDEX events_ip ON events(ip);
CREATE INDEX events_account ON events(account);
CREATE INDEX events_path ON events(path);
CREATE INDEX events_selected_time ON events(host, epoch_ms) WHERE selected = 1;
CREATE TABLE tags (
	event_id INTEGER NOT NULL REFERENCES events(id),
	name TEXT NOT NULL,
	PRIMARY KEY (event_id, name)
);
CREATE INDEX tags_name ON tags(name);
PRAGMA user_version = 1;
`

const timestampLayout = "2006-01-02T15:04:05.000000000Z"

type Case struct {
	db   *sql.DB
	path string
}

type Source struct {
	ID       int64   `json:"id"`
	Label    string  `json:"label"`
	Host     string  `json:"host,omitempty"`
	Format   string  `json:"format"`
	Encoding string  `json:"encoding"`
	Timezone string  `json:"timezone,omitempty"`
	Year     int     `json:"year,omitempty"`
	SHA256   string  `json:"sha256"`
	Records  int     `json:"records"`
	Untimed  int     `json:"untimed"`
	First    *string `json:"first"`
	Last     *string `json:"last"`
}

type Event struct {
	ID          int64    `json:"id"`
	SourceID    int64    `json:"source_id"`
	Source      string   `json:"source"`
	Line        int      `json:"line"`
	Timestamp   *string  `json:"timestamp"`
	Host        string   `json:"host,omitempty"`
	Kind        string   `json:"kind"`
	Message     string   `json:"message"`
	Raw         string   `json:"raw"`
	RawBase64   string   `json:"raw_base64,omitempty"`
	IP          string   `json:"ip,omitempty"`
	Account     string   `json:"account,omitempty"`
	Path        string   `json:"path,omitempty"`
	Selected    bool     `json:"selected"`
	Context     bool     `json:"context,omitempty"`
	Review      string   `json:"review"`
	Note        string   `json:"note,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	epochMillis *int64
}

func Init(path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	db, err := connect(path)
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	tx, err := db.Begin()
	if err == nil {
		_, err = tx.Exec(schema)
		if err == nil {
			err = tx.Commit()
		} else {
			_ = tx.Rollback()
		}
	}
	closeErr := db.Close()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return closeErr
}

func Open(path string) (*Case, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("case must be a regular file")
	}
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		_ = db.Close()
		return nil, err
	}
	if version != 1 {
		_ = db.Close()
		return nil, fmt.Errorf("unsupported case schema version %d", version)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Case{db: db, path: absolute}, nil
}

func connect(path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", absolute)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON"); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

func (c *Case) Close() error {
	return c.db.Close()
}

type querier interface {
	Query(string, ...any) (*sql.Rows, error)
}

const sourceColumns = "id, label, host, format, encoding, timezone, log_year, sha256, records, untimed, first, last"

func (c *Case) Sources() ([]Source, error) {
	return readSources(c.db)
}

func readSources(db querier) ([]Source, error) {
	rows, err := db.Query("SELECT " + sourceColumns + " FROM sources ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sources := []Source{}
	for rows.Next() {
		var source Source
		if err := rows.Scan(&source.ID, &source.Label, &source.Host, &source.Format, &source.Encoding, &source.Timezone, &source.Year,
			&source.SHA256, &source.Records, &source.Untimed, &source.First, &source.Last); err != nil {
			return nil, err
		}
		sources = append(sources, source)
	}
	return sources, rows.Err()
}

func timestampKey(t time.Time) string {
	return t.UTC().Format(timestampLayout)
}
