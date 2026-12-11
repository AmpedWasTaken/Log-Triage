package triage

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type Filter struct {
	ID       int64
	SourceID int64
	Text     string
	Host     string
	IP       string
	Account  string
	Path     string
	Kind     string
	Tag      string
	Review   string
	From     time.Time
	Until    time.Time
	Selected bool
	Limit    int
}

func (c *Case) Events(filter Filter, emit func(Event) error) error {
	return eachEvent(c.db, filter, 0, emit)
}

func eachEvent(db querier, filter Filter, context time.Duration, emit func(Event) error) error {
	query := "SELECT e.id, e.source_id, s.label, e.line, e.timestamp, e.host, e.kind, e.message, e.raw, e.ip, e.account, e.path, " +
		"e.selected, e.review, e.note, (SELECT json_group_array(name) FROM (SELECT name FROM tags WHERE event_id=e.id ORDER BY name)) " +
		"FROM events e JOIN sources s ON s.id=e.source_id"
	var conditions []string
	var args []any
	add := func(condition string, values ...any) {
		conditions = append(conditions, condition)
		args = append(args, values...)
	}
	if filter.ID < 0 || filter.SourceID < 0 || filter.Limit < 0 {
		return errors.New("ID, source ID and limit cannot be negative")
	}
	if !filter.From.IsZero() && !filter.Until.IsZero() && filter.From.After(filter.Until) {
		return errors.New("from must be at or before until")
	}
	if filter.ID > 0 {
		add("e.id=?", filter.ID)
	}
	if filter.SourceID > 0 {
		add("e.source_id=?", filter.SourceID)
	}
	if filter.Text != "" {
		add("instr(lower(CAST(e.raw AS TEXT)), lower(?)) > 0 OR instr(lower(e.message), lower(?)) > 0 OR instr(lower(e.note), lower(?)) > 0",
			filter.Text, filter.Text, filter.Text)
	}
	if filter.IP != "" {
		ip := normalizedIP(filter.IP)
		if ip == "" {
			return errors.New("invalid IP filter")
		}
		add("e.ip=?", ip)
	}
	for _, field := range []struct{ column, value string }{
		{"e.host", filter.Host}, {"e.account", filter.Account}, {"e.path", filter.Path}, {"e.kind", filter.Kind},
	} {
		if field.value != "" {
			add(field.column+"=?", field.value)
		}
	}
	if filter.Tag != "" {
		add("EXISTS (SELECT 1 FROM tags WHERE event_id=e.id AND name=?)", strings.ToLower(strings.TrimSpace(filter.Tag)))
	}
	if filter.Review != "" {
		if !validReview(filter.Review) {
			return errors.New("invalid review filter")
		}
		add("e.review=?", filter.Review)
	}
	if !filter.From.IsZero() {
		add("e.timestamp>=?", timestampKey(filter.From))
	}
	if !filter.Until.IsZero() {
		add("e.timestamp<=?", timestampKey(filter.Until))
	}
	if context > 0 {
		add("e.selected=1 OR EXISTS (SELECT 1 FROM events picked WHERE picked.selected=1 AND picked.host=e.host "+
			"AND (e.host<>'' OR picked.source_id=e.source_id) AND picked.epoch_ms BETWEEN e.epoch_ms-? AND e.epoch_ms+?)",
			context.Milliseconds(), context.Milliseconds())
	} else if filter.Selected {
		add("e.selected=1")
	}
	if len(conditions) != 0 {
		query += " WHERE (" + strings.Join(conditions, ") AND (") + ")"
	}
	query += " ORDER BY e.timestamp IS NULL, e.timestamp, e.id"
	if filter.Limit > 0 {
		query += " LIMIT ?"
		args = append(args, filter.Limit)
	}

	rows, err := db.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var event Event
		var raw []byte
		var tags string
		if err := rows.Scan(&event.ID, &event.SourceID, &event.Source, &event.Line, &event.Timestamp, &event.Host, &event.Kind,
			&event.Message, &raw, &event.IP, &event.Account, &event.Path, &event.Selected, &event.Review, &event.Note, &tags); err != nil {
			return err
		}
		event.Raw = string(raw)
		if !utf8.Valid(raw) {
			event.RawBase64 = base64.StdEncoding.EncodeToString(raw)
		}
		event.Context = context > 0 && !event.Selected
		if err := json.Unmarshal([]byte(tags), &event.Tags); err != nil {
			return err
		}
		if err := emit(event); err != nil {
			return err
		}
	}
	return rows.Err()
}

type Annotation struct {
	AddTags    []string
	RemoveTags []string
	Review     string
	Note       *string
	Selected   *bool
}

func (c *Case) Annotate(ids []int64, update Annotation) error {
	if len(ids) == 0 {
		return errors.New("provide at least one event ID")
	}
	if len(update.AddTags) == 0 && len(update.RemoveTags) == 0 && update.Review == "" && update.Note == nil && update.Selected == nil {
		return errors.New("provide at least one annotation change")
	}
	if update.Review != "" && !validReview(update.Review) {
		return errors.New("review must be unreviewed, confirmed, uncertain or excluded")
	}
	add, err := normalizeTags(update.AddTags)
	if err != nil {
		return err
	}
	remove, err := normalizeTags(update.RemoveTags)
	if err != nil {
		return err
	}
	tx, err := c.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range ids {
		var review *string
		if update.Review != "" {
			review = &update.Review
		}
		result, err := tx.Exec("UPDATE events SET review=COALESCE(?, review), note=COALESCE(?, note), selected=COALESCE(?, selected) WHERE id=?",
			review, update.Note, update.Selected, id)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if count == 0 {
			return fmt.Errorf("unknown event ID %d", id)
		}
		for _, tag := range remove {
			if _, err := tx.Exec("DELETE FROM tags WHERE event_id=? AND name=?", id, tag); err != nil {
				return err
			}
		}
		for _, tag := range add {
			if _, err := tx.Exec("INSERT INTO tags(event_id, name) VALUES (?, ?) ON CONFLICT(event_id, name) DO NOTHING", id, tag); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func validReview(review string) bool {
	switch review {
	case "unreviewed", "confirmed", "uncertain", "excluded":
		return true
	default:
		return false
	}
}

func normalizeTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" || len(tag) > 80 || !utf8.ValidString(tag) || strings.ContainsFunc(tag, unicode.IsControl) {
			return nil, errors.New("tags must contain 1–80 UTF-8 bytes and no control characters")
		}
		out = append(out, tag)
	}
	return out, nil
}
