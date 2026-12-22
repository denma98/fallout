package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// The scenario: tag v45 of tj-actions/changed-files points to a malicious
// commit from 14 to 15 March, and is then restored. Every workflow says
// "@v45" throughout, so only job logs tell the runs apart.
const (
	badSHA  = "0e58ed8671d6b60d0890c21b07f8835ace038e67"
	goodSHA = "4edd678ac3f81e2dc578756871e4d00c19191daf"
	other   = "11bd71901bbe5b1630ceea73d27597364c9af683"
	token   = "ghs_test_token"
)

// Real runner logs list the token's permissions but never id-token, which only
// the workflow file shows (seen in the lab, December 2026).
func jobLog(perms, secrets string, downloads ...string) string {
	s := "##[group]GITHUB_TOKEN Permissions\n" + perms + "\n##[endgroup]\nSecret source: " + secrets + "\nPrepare all required actions\n"
	for _, d := range downloads {
		s += d + "\n"
	}
	s += "Complete job name: x\nhello"
	return "2025-03-14T18:00:00.0000000Z " + strings.ReplaceAll(s, "\n", "\n2025-03-14T18:00:00.0000000Z ")
}

func dl(uses, sha string) string {
	return fmt.Sprintf("Download action repository '%s' (SHA:%s)", uses, sha)
}

type fakeRun struct {
	id                             int
	created, updated, event, path  string
	job, started, status, conclude string
	log                            string // "" = expired
}

type fake struct {
	t         *testing.T
	mu        sync.Mutex
	logReads  int
	limited   bool
	forbidden bool
	runs      map[string][]fakeRun
	files     map[string]string
	storage   string
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+token {
		f.t.Errorf("no token on %s", r.URL)
	}
	if r.Method != "GET" && r.URL.Path != "/graphql" {
		f.t.Errorf("fallout must only read: %s %s", r.Method, r.URL)
	}
	out := func(v any) { json.NewEncoder(w).Encode(v) }
	if r.URL.Path == "/graphql" {
		var nodes []any
		for n := range f.runs {
			vis := "PRIVATE"
			if n == "org/public" {
				vis = "PUBLIC"
			}
			nodes = append(nodes, map[string]any{"nameWithOwner": n, "visibility": vis})
		}
		out(map[string]any{"data": map[string]any{"repositoryOwner": map[string]any{"repositories": map[string]any{"pageInfo": map[string]any{"hasNextPage": false}, "nodes": nodes}}}})
		return
	}
	m := regexp.MustCompile(`^/repos/([^/]+/[^/]+)/(actions/runs|actions/runs/(\d+)/jobs|actions/jobs/(\d+)/logs|contents/(.+))$`).FindStringSubmatch(r.URL.Path)
	if m == nil {
		f.t.Errorf("unexpected request %s", r.URL)
		w.WriteHeader(404)
		return
	}
	repo := m[1]
	if repo == "org/locked" && f.forbidden {
		w.WriteHeader(403)
		out(map[string]any{"message": "Resource not accessible"})
		return
	}
	switch {
	case m[2] == "actions/runs":
		if !f.limited { // first answer is a rate limit
			f.limited = true
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(429)
			return
		}
		lo, hi, _ := strings.Cut(r.URL.Query().Get("created"), "..")
		rs := []any{}
		for _, x := range f.runs[repo] {
			if x.created >= lo && x.created <= hi {
				rs = append(rs, map[string]any{"id": x.id, "path": x.path, "event": x.event, "head_sha": "abc", "head_branch": "main", "created_at": x.created, "updated_at": x.updated})
			}
		}
		out(map[string]any{"total_count": len(rs), "workflow_runs": rs})
	case m[3] != "":
		js := []any{}
		for _, x := range f.runs[repo] {
			if fmt.Sprint(x.id) == m[3] {
				if r.URL.Query().Get("filter") != "all" {
					f.t.Error("jobs of earlier attempts must be listed too")
				}
				js = append(js, map[string]any{"id": x.id * 10, "run_id": x.id, "run_attempt": 1, "name": x.job, "status": x.status, "conclusion": x.conclude,
					"started_at": x.started, "completed_at": x.updated, "html_url": fmt.Sprintf("https://gh/%s/job/%d", repo, x.id*10)})
			}
		}
		out(map[string]any{"jobs": js})
	case m[4] != "":
		f.logReads++
		for _, x := range f.runs[repo] {
			if fmt.Sprint(x.id*10) == m[4] && x.log != "" {
				http.Redirect(w, r, f.storage+"/"+m[4], 302)
				return
			}
		}
		w.WriteHeader(410)
	default:
		if c, ok := f.files[repo+"/"+m[5]]; ok {
			w.Write([]byte(c))
			return
		}
		w.WriteHeader(404)
	}
}

func newFake(t *testing.T) (*fake, string) {
	const in, inEnd = "2025-03-14T18:00:00Z", "2025-03-14T18:05:00Z"
	direct := dl("tj-actions/changed-files@v45", badSHA)
	ok := func(id int, path, job, log string) fakeRun {
		return fakeRun{id: id, created: in, updated: inEnd, event: "push", path: path, job: job, started: in, status: "completed", conclude: "success", log: log}
	}
	rerun := ok(4, ".github/workflows/ci.yml", "build", jobLog("Contents: read", "Actions", direct))
	rerun.created = "2025-03-01T00:00:00Z"
	after := ok(5, ".github/workflows/ci.yml", "build", jobLog("Contents: read", "Actions", dl("tj-actions/changed-files@v45", goodSHA)))
	before := ok(6, ".github/workflows/ci.yml", "build", jobLog("Contents: read", "Actions", direct))
	before.created, before.started, before.updated = "2025-03-10T00:00:00Z", "2025-03-10T00:00:00Z", "2025-03-10T00:05:00Z"
	fork := ok(7, ".github/workflows/ci.yml", "build", jobLog("Contents: read", "None", direct))
	fork.event = "pull_request"
	skipped := ok(8, ".github/workflows/ci.yml", "build", "")
	skipped.conclude = "skipped"
	f := &fake{t: t, runs: map[string][]fakeRun{
		"org/public": {
			ok(1, ".github/workflows/ci.yml", "build", jobLog("Contents: read", "Actions", dl("actions/checkout@v4", other), direct)),
			after, before, skipped,
		},
		"org/deploy": {
			// Nested: the workflow only names org/shared-action.
			ok(2, ".github/workflows/deploy.yml", "ship", jobLog("Contents: write\nMetadata: read", "Actions", dl("org/shared-action@v1", other), direct)),
			rerun,
		},
		"org/forks":  {fork},
		"org/old":    {ok(3, ".github/workflows/ci.yml", "build", "")},
		"org/quiet":  {ok(9, ".github/workflows/ci.yml", "lint", jobLog("Contents: read", "Actions", dl("actions/checkout@v4", other)))},
		"org/locked": {},
	}}
	const ci = "jobs:\n  build:\n    steps:\n      - uses: tj-actions/changed-files@v45\n      - run: x\n        env: {A: '${{ secrets.CODECOV }}'}\n  lint: {steps: [{run: x}]}\n"
	f.files = map[string]string{
		"org/public/.github/workflows/ci.yml": ci, "org/forks/.github/workflows/ci.yml": ci, "org/old/.github/workflows/ci.yml": ci, "org/deploy/.github/workflows/ci.yml": ci,
		"org/deploy/.github/workflows/deploy.yml": "jobs:\n  ship:\n    environment: prod\n    permissions: {contents: write, id-token: write}\n    steps:\n      - uses: org/shared-action@v1\n      - uses: aws-actions/configure-aws-credentials@v4\n        with: {role-to-assume: 'arn:aws:iam::111122223333:role/ship'}\n      - run: x\n        env: {N: '${{ secrets.NPM_TOKEN }}'}\n",
	}
	// Logs live on another host, which must never see the token.
	st := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("GitHub token sent to the log storage host")
		}
		for _, rs := range f.runs {
			for _, x := range rs {
				if r.URL.Path == fmt.Sprintf("/%d", x.id*10) {
					w.Write([]byte(x.log))
				}
			}
		}
	}))
	t.Cleanup(st.Close)
	f.storage = strings.Replace(st.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv.URL
}

type output struct {
	Headline   string
	Incomplete bool
	Counts     map[string]int
	Gaps       []string
	Checklist  []struct {
		Priority         int
		Kind, Repo, Name string
		Why, Jobs        []string
	}
}

func scanJSON(t *testing.T, api, db string, extra ...string) (output, int) {
	t.Helper()
	t.Setenv("GITHUB_TOKEN", token)
	p := filepath.Join(t.TempDir(), "out.json")
	args := append([]string{"--org", "org", "--action", "TJ-Actions/changed-files", "--since", "2025-03-14", "--until", "2025-03-15", "--api", api, "--db", db, "--json", "-o", p}, extra...)
	code, err := run(args)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), token) {
		t.Error("token in report")
	}
	var o output
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o, code
}

func TestTagHijack(t *testing.T) {
	f, api := newFake(t)
	db := filepath.Join(t.TempDir(), "f.db")
	o, code := scanJSON(t, api, db, "--bad-sha", strings.ToUpper(badSHA[:12]))
	if code != 1 || !strings.HasPrefix(o.Headline, "EXPOSED: 4 jobs") {
		t.Errorf("exit %d, %q", code, o.Headline)
	}
	// Executed: direct (1), nested (2), re-run of an old run (4), fork (7).
	want := map[string]int{"executed": 4, "unknown": 1, "other-sha": 1, "clean": 1}
	if fmt.Sprint(o.Counts) != fmt.Sprint(want) {
		t.Errorf("counts %v, want %v", o.Counts, want)
	}
	got := map[string]int{}
	for _, it := range o.Checklist {
		got[it.Repo+" "+it.Kind+" "+it.Name] = it.Priority
	}
	for k, p := range map[string]int{
		"org/public secret CODECOV":                                     1, // public logs
		"org/deploy secret NPM_TOKEN (environment prod or wider)":       1,
		"org/deploy cloud-role aws arn:aws:iam::111122223333:role/ship": 1,
		"org/deploy token GITHUB_TOKEN (contents: write)":               2,
		"org/deploy secret CODECOV":                                     2,
		"org/old secret CODECOV":                                        3, // log expired, workflow uses it
	} {
		if got[k] != p {
			t.Errorf("%s: priority %d, want %d", k, got[k], p)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "org/forks secret") || strings.HasPrefix(k, "org/quiet") {
			t.Errorf("must not be listed: %s", k)
		}
	}
	// A second scan answers from the store; only the expired log is retried.
	f.logReads = 0
	again, _ := scanJSON(t, api, db, "--bad-sha", badSHA)
	if f.logReads != 1 || fmt.Sprint(again.Checklist) != fmt.Sprint(o.Checklist) {
		t.Errorf("resume read %d logs, or changed the result", f.logReads)
	}
	// Without known commits every use is suspected.
	o, code = scanJSON(t, api, db)
	if code != 1 || o.Counts["suspected"] != 5 || o.Counts["executed"] != 0 {
		t.Errorf("no SHAs: exit %d, %v", code, o.Counts)
	}
}

// Anything that could not be examined must prevent a clean verdict.
func TestInconclusive(t *testing.T) {
	f, api := newFake(t)
	bad := []string{"--bad-sha", strings.Repeat("f", 40)}
	for _, tc := range []struct {
		name, repo string
		code       int
		headline   string
	}{
		{"all logs read", "org/quiet", 0, "NOT EXPOSED"},
		{"expired log", "org/old", 3, "INCONCLUSIVE"},
		{"no jobs", "org/locked", 3, "INCONCLUSIVE: no jobs"},
		{"unknown repo", "org/nope", 3, "INCONCLUSIVE"},
	} {
		o, code := scanJSON(t, api, filepath.Join(t.TempDir(), "x.db"), append(bad, "--repo", tc.repo)...)
		if code != tc.code || !strings.HasPrefix(o.Headline, tc.headline) {
			t.Errorf("%s: exit %d %q", tc.name, code, o.Headline)
		}
	}
	f.forbidden = true
	o, code := scanJSON(t, api, filepath.Join(t.TempDir(), "y.db"), append(bad, "--repo", "org/quiet", "--repo", "org/locked")...)
	if code != 3 || len(o.Gaps) != 1 || !strings.Contains(o.Gaps[0], "org/locked") {
		t.Errorf("forbidden repo: exit %d, gaps %v", code, o.Gaps)
	}
}

func TestBadArguments(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	ok := []string{"--org", "o", "--action", "a/b", "--since", "2025-03-14", "--db", filepath.Join(t.TempDir(), "z.db")}
	for want, args := range map[string][]string{
		"required":       {"--org", "o"},
		"not a commit":   append(ok, "--bad-sha", "v45"),
		"before --until": append(ok, "--until", "2025-03-01"),
		"GITHUB_TOKEN":   ok,
	} {
		if code, err := run(args); err == nil || code != 2 || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %d %v", args, code, err)
		}
	}
}
