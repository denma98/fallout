// Command fallout finds which workflow runs executed a compromised GitHub
// Action and what has to be rotated. It only reads from GitHub.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"time"

	"github.com/denma98/fallout/internal/gh"
	"github.com/denma98/fallout/internal/report"
	"github.com/denma98/fallout/internal/scan"
	"github.com/denma98/fallout/internal/store"
)

const usage = `fallout: which workflow runs executed a compromised GitHub Action, and what to rotate.

  fallout scan --org ORG --action OWNER/REPO --bad-sha SHA... --since TIME [--until TIME]
               [--repo OWNER/NAME]... [--db fallout.db] [--json] [-o FILE]
               [--rerun-lookback 720h] [--workers 8] [--api URL]

TIME is RFC 3339 or YYYY-MM-DD (UTC; --until includes the whole day). The token
is read from GITHUB_TOKEN or GH_TOKEN and needs read access to Actions,
contents and metadata.

Exit codes: 0 not exposed, 1 exposed or suspected, 2 error, 3 inconclusive.
`

type multi []string

func (m *multi) String() string { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	if len(os.Args) < 2 || os.Args[1] != "scan" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	code, err := run(os.Args[2:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		code = 2
	}
	os.Exit(code)
}

func parseTime(s string, end bool) (time.Time, error) {
	if t, err := time.Parse("2006-01-02", s); err == nil {
		if end {
			t = t.Add(24*time.Hour - time.Second)
		}
		return t, nil
	}
	return time.Parse(time.RFC3339, s)
}

func run(args []string) (int, error) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	var shas, repos multi
	org := fs.String("org", "", "")
	action := fs.String("action", "", "")
	fs.Var(&shas, "bad-sha", "")
	fs.Var(&repos, "repo", "")
	since := fs.String("since", "", "")
	until := fs.String("until", "", "")
	dbPath := fs.String("db", "fallout.db", "")
	asJSON := fs.Bool("json", false, "")
	out := fs.String("o", "", "")
	lookback := fs.Duration("rerun-lookback", 30*24*time.Hour, "")
	workers := fs.Int("workers", 8, "")
	api := fs.String("api", "https://api.github.com", "")
	fs.Parse(args)

	if *org == "" || *since == "" || !regexp.MustCompile(`^[^/@\s]+/[^/@\s]+$`).MatchString(*action) {
		return 2, fmt.Errorf("--org, --action OWNER/REPO and --since are required")
	}
	for _, s := range shas {
		if !regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`).MatchString(s) {
			return 2, fmt.Errorf("--bad-sha %q is not a commit SHA (at least 7 hex digits)", s)
		}
	}
	in := scan.Incident{Action: *action, SHAs: shas, Until: time.Now()}
	var err error
	if in.Since, err = parseTime(*since, false); err != nil {
		return 2, err
	}
	if *until != "" {
		if in.Until, err = parseTime(*until, true); err != nil {
			return 2, err
		}
	}
	if !in.Since.Before(in.Until) {
		return 2, fmt.Errorf("--since must be before --until")
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	if token == "" {
		return 2, fmt.Errorf("set GITHUB_TOKEN or GH_TOKEN")
	}
	db, err := store.Open(*dbPath)
	if err != nil {
		return 2, err
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	res, err := scan.Run(ctx, gh.New(*api, token), db, in, scan.Options{Owner: *org, Repos: repos, Workers: *workers, RerunLookback: *lookback,
		Log: func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }})
	if err != nil {
		return 2, err
	}
	var w io.Writer = os.Stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return 2, err
		}
		defer f.Close()
		w = f
	}
	if *asJSON {
		if err := report.JSON(w, res); err != nil {
			return 2, err
		}
	} else {
		report.Markdown(w, res)
	}
	return report.ExitCode(res), nil
}
