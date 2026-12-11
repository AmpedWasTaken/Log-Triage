package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/AmpedWasTaken/Log-Triage/internal/triage"
)

const usage = `Log Triage — local incident timelines

Usage:
  logtriage init [--case case.db]
  logtriage discover [--log-dir DIR]
  logtriage collect [--case case.db] [--since 48h] [--log-dir DIR]
  logtriage import [--case case.db] [--format auto|jsonl|syslog|apache|text] FILE
  logtriage sources [--case case.db]
  logtriage timeline [--case case.db] [--host HOST] [--ip IP] [--tag TAG]
  logtriage show [--case case.db] ID
  logtriage annotate [--case case.db] [--tag TAG] [--select] ID...
  logtriage export [--case case.db] [--context 2m] OUTPUT.zip

Run logtriage COMMAND --help for all flags.
`

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "logtriage:", terminal(err.Error()))
		os.Exit(1)
	}
}

type command func(*flag.FlagSet, *string, []string, io.Writer) error

func run(args []string, out, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, usage)
		return err
	}
	commands := map[string]command{
		"init": initialize, "import": importLogs, "sources": sources, "timeline": timeline,
		"discover": discover, "collect": collect,
		"show": showEvent, "annotate": annotate, "export": exportBundle,
	}
	execute, found := commands[args[0]]
	if !found {
		return fmt.Errorf("unknown command %q (see logtriage --help)", args[0])
	}
	flags := flag.NewFlagSet("logtriage "+args[0], flag.ContinueOnError)
	flags.SetOutput(stderr)
	path := flags.String("case", "case.db", "local case database")
	if err := execute(flags, path, args[1:], out); !errors.Is(err, flag.ErrHelp) {
		return err
	}
	return nil
}

func initialize(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	if err := parseArgs(flags, args, 0, "init accepts no positional arguments"); err != nil {
		return err
	}
	if err := triage.Init(*path); err != nil {
		return err
	}
	_, err := fmt.Fprintf(out, "Created %s\n", terminal(*path))
	return err
}

func importLogs(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	options := triage.ImportOptions{}
	flags.StringVar(&options.Format, "format", "auto", "auto, jsonl, syslog, apache or text")
	flags.StringVar(&options.Host, "host", "", "override the host on every imported event")
	flags.StringVar(&options.Label, "label", "", "source label (defaults to the filename)")
	flags.StringVar(&options.Timezone, "tz", "", "IANA timezone for yearless syslog, such as Europe/Amsterdam")
	flags.IntVar(&options.Year, "year", 0, "year to assume for yearless syslog")
	if err := parseArgs(flags, args, 1, "import requires one log file"); err != nil {
		return err
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	result, err := project.Import(flags.Arg(0), options)
	if err != nil {
		return err
	}
	action := "Imported"
	if result.Duplicate {
		action = "Already imported"
	}
	_, err = fmt.Fprintf(out, "%s source %d · %s · %d records · %d without a usable timestamp\n",
		action, result.Source.ID, terminal(result.Source.Label), result.Source.Records, result.Source.Untimed)
	return err
}

func sources(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	asJSON := flags.Bool("json", false, "show complete source metadata as JSON")
	if err := parseArgs(flags, args, 0, "sources accepts no positional arguments"); err != nil {
		return err
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	all, err := project.Sources()
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(out).Encode(all)
	}
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "ID\tSOURCE\tHOST\tRECORDS\tUNTIMED\tFIRST (UTC)\tLAST (UTC)")
	for _, source := range all {
		fmt.Fprintf(table, "%d\t%s\t%s\t%d\t%d\t%s\t%s\n", source.ID, terminal(source.Label), terminal(source.Host),
			source.Records, source.Untimed, timestamp(source.First), timestamp(source.Last))
	}
	return table.Flush()
}

func timeline(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	var filter triage.Filter
	flags.Int64Var(&filter.SourceID, "source", 0, "exact source ID")
	flags.StringVar(&filter.Text, "text", "", "search the raw log, message and notes")
	flags.StringVar(&filter.Host, "host", "", "exact host")
	flags.StringVar(&filter.IP, "ip", "", "exact normalized IP address")
	flags.StringVar(&filter.Account, "account", "", "exact account")
	flags.StringVar(&filter.Path, "path", "", "exact normalized path")
	flags.StringVar(&filter.Kind, "kind", "", "exact event kind")
	flags.StringVar(&filter.Tag, "tag", "", "exact tag")
	flags.StringVar(&filter.Review, "review", "", "unreviewed, confirmed, uncertain or excluded")
	flags.BoolVar(&filter.Selected, "selected", false, "only show events selected for the dossier")
	flags.IntVar(&filter.Limit, "limit", 100, "maximum events (0 for all)")
	from := flags.String("from", "", "inclusive start in RFC3339 with timezone")
	until := flags.String("until", "", "inclusive end in RFC3339 with timezone")
	jsonl := flags.Bool("jsonl", false, "emit one JSON event per line")
	if err := parseArgs(flags, args, 0, "timeline accepts no positional arguments"); err != nil {
		return err
	}
	var err error
	filter.From, err = parseTime(*from)
	if err != nil {
		return fmt.Errorf("invalid --from: %w", err)
	}
	filter.Until, err = parseTime(*until)
	if err != nil {
		return fmt.Errorf("invalid --until: %w", err)
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	if *jsonl {
		encoder := json.NewEncoder(out)
		return project.Events(filter, func(event triage.Event) error {
			return encoder.Encode(event)
		})
	}
	return printTimeline(project, filter, out)
}

func printTimeline(project *triage.Case, filter triage.Filter, out io.Writer) error {
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	defer table.Flush()
	fmt.Fprintln(table, "ID\tTIME (UTC)\tHOST\tKIND\tTAGS\tEVENT")
	count := 0
	if err := project.Events(filter, func(event triage.Event) error {
		count++
		_, err := fmt.Fprintf(table, "%d\t%s\t%s\t%s\t%s\t%s\n", event.ID, timestamp(event.Timestamp),
			preview(event.Host, 24), preview(event.Kind, 24), preview(strings.Join(event.Tags, ", "), 32), preview(event.Message, 100))
		if err == nil && count%100 == 0 {
			err = table.Flush()
		}
		return err
	}); err != nil {
		return err
	}
	return table.Flush()
}

func showEvent(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	if err := parseArgs(flags, args, 1, "show requires one event ID"); err != nil {
		return err
	}
	id, err := parseID(flags.Arg(0))
	if err != nil {
		return err
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	found := false
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := project.Events(triage.Filter{ID: id}, func(event triage.Event) error {
		found = true
		return encoder.Encode(event)
	}); err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("unknown event ID %d", id)
	}
	return nil
}

func annotate(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	var changes triage.Annotation
	flags.Func("tag", "add a tag (repeatable)", func(value string) error {
		changes.AddTags = append(changes.AddTags, value)
		return nil
	})
	flags.Func("untag", "remove a tag (repeatable)", func(value string) error {
		changes.RemoveTags = append(changes.RemoveTags, value)
		return nil
	})
	flags.StringVar(&changes.Review, "review", "", "unreviewed, confirmed, uncertain or excluded")
	note := flags.String("note", "", "replace the note, including an empty note")
	selectEvents := flags.Bool("select", false, "add events to the dossier")
	deselect := flags.Bool("deselect", false, "remove events from the dossier")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *selectEvents && *deselect {
		return errors.New("choose either --select or --deselect")
	}
	if *selectEvents || *deselect {
		changes.Selected = selectEvents
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "note" {
			changes.Note = note
		}
	})
	var ids []int64
	for _, value := range flags.Args() {
		id, err := parseID(value)
		if err != nil {
			return err
		}
		ids = append(ids, id)
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	if err := project.Annotate(ids, changes); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Updated %d event IDs\n", len(ids))
	return err
}

func exportBundle(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	all := flags.Bool("all", false, "include all events, regardless of dossier selection")
	context := flags.Duration("context", 0, "include same-host events within this duration of selected events")
	if err := parseArgs(flags, args, 1, "export requires one output ZIP path"); err != nil {
		return err
	}
	project, err := triage.Open(*path)
	if err != nil {
		return err
	}
	defer project.Close()
	result, err := project.Export(flags.Arg(0), triage.ExportOptions{All: *all, Context: *context})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Exported %d events and %d context events to %s\n", result.Events, result.Context, terminal(flags.Arg(0)))
	return err
}

func parseArgs(flags *flag.FlagSet, args []string, count int, message string) error {
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != count {
		return errors.New(message)
	}
	return nil
}

func parseID(value string) (int64, error) {
	id, err := strconv.ParseInt(value, 10, 64)
	if err != nil || id < 1 {
		return 0, fmt.Errorf("invalid event ID %q", value)
	}
	return id, nil
}

func parseTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, value)
}

func timestamp(value *string) string {
	if value == nil {
		return "unknown"
	}
	return *value
}

func terminal(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, value)
}

func preview(value string, length int) string {
	for offset := range value {
		if length == 0 {
			return terminal(value[:offset]) + "…"
		}
		length--
	}
	return terminal(value)
}
