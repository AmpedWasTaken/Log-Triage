package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"
	"time"

	"github.com/AmpedWasTaken/Log-Triage/internal/triage"
)

func discover(flags *flag.FlagSet, _ *string, args []string, out io.Writer) error {
	dir := flags.String("log-dir", "", "look for log files in this directory instead of discovering live sources")
	asJSON := flags.Bool("json", false, "show discovered sources as JSON")
	if err := parseArgs(flags, args, 0, "discover accepts no positional arguments"); err != nil {
		return err
	}
	sources := triage.Discover(context.Background(), *dir)
	if *asJSON {
		return json.NewEncoder(out).Encode(sources)
	}
	if len(sources) == 0 {
		_, err := fmt.Fprintln(out, "No supported local log sources found.")
		return err
	}
	table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "TYPE\tSTATUS\tSOURCE\tDETAIL")
	for _, source := range sources {
		fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", source.Kind, source.Status, terminal(source.Name), terminal(source.Detail))
	}
	return table.Flush()
}

func collect(flags *flag.FlagSet, path *string, args []string, out io.Writer) error {
	dir := flags.String("log-dir", "", "collect only log files found under this directory")
	asJSON := flags.Bool("json", false, "show collection results as JSON")
	options := triage.CollectOptions{}
	flags.DurationVar(&options.Since, "since", 48*time.Hour, "lookback for the systemd journal and Windows Event Log (files are read in full)")
	flags.IntVar(&options.Year, "year", 0, "year for legacy syslog records, used with --tz")
	flags.StringVar(&options.Timezone, "tz", "", "IANA timezone for legacy syslog records, used with --year")
	if err := parseArgs(flags, args, 0, "collect accepts no positional arguments"); err != nil {
		return err
	}

	ctx := context.Background()
	project, err := triage.Open(*path)
	if errors.Is(err, os.ErrNotExist) {
		if initErr := triage.Init(*path); initErr != nil && !errors.Is(initErr, os.ErrExist) {
			return initErr
		}
		project, err = triage.Open(*path)
	}
	if err != nil {
		return err
	}
	defer project.Close()
	results, err := project.Collect(ctx, triage.Discover(ctx, *dir), options)
	if err != nil {
		return err
	}
	var succeeded bool
	for _, result := range results {
		switch result.Status {
		case "imported", "already imported", "empty":
			succeeded = true
		}
	}
	if *asJSON {
		err = json.NewEncoder(out).Encode(results)
	} else {
		table := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(table, "STATUS\tCASE SOURCE\tRECORDS\tUNTIMED\tSOURCE\tDETAIL")
		for _, result := range results {
			id := "-"
			if result.SourceID > 0 {
				id = fmt.Sprint(result.SourceID)
			}
			fmt.Fprintf(table, "%s\t%s\t%d\t%d\t%s\t%s\n", result.Status, id, result.Records, result.Untimed,
				terminal(result.Name), terminal(result.Detail))
		}
		err = table.Flush()
	}
	if err != nil {
		return err
	}
	if !succeeded {
		return errors.New("no local log source could be collected")
	}
	return nil
}
