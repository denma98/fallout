// Command lab reproduces a tag hijack, harmlessly, in a GitHub organisation
// you own, and checks that fallout finds exactly the affected runs.
//
//	go run ./lab -org ORG setup|run|verify
package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/denma98/fallout/internal/gh"
)

//go:embed all:files
var files embed.FS

const (
	action  = "fallout-lab-action"
	wrapper = "fallout-lab-wrapper"
	app     = "fallout-lab-app"
)

// Whether each workflow runs the action through its movable tag.
var workflows = map[string]bool{"direct": true, "nested": true, "local": true, "pinned": false, "unrelated": false}

type state struct {
	Org     string
	GoodSHA string
	BadSHA  string
	Start   time.Time
	End     time.Time
	// Phases: before, hijacked, restored → workflow → run ID.
	Phases map[string]map[string]int64
}

type lab struct {
	org   string
	dir   string // where state is kept
	gh    func(args ...string) (string, error)
	sleep func(time.Duration)
	st    state
}

func ghCLI(args ...string) (string, error) {
	cmd := exec.Command("gh", args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("gh %s: %v: %s", strings.Join(args[:min(len(args), 4)], " "), err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func main() {
	org := flag.String("org", "", "a GitHub organisation you own and use only for testing")
	flag.Parse()
	l := &lab{org: *org, dir: "lab/out", gh: ghCLI, sleep: time.Sleep}
	if !regexp.MustCompile(`^[A-Za-z0-9-]+$`).MatchString(*org) || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: go run ./lab -org ORG setup|run|verify")
		os.Exit(2)
	}
	var err error
	switch flag.Arg(0) {
	case "setup":
		err = l.setup()
	case "run":
		err = l.run()
	case "verify":
		err = l.verify()
	default:
		err = fmt.Errorf("unknown command %q", flag.Arg(0))
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func (l *lab) path() string { return filepath.Join(l.dir, "state-"+l.org+".json") }

func (l *lab) save() error {
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(l.st, "", "  ")
	return os.WriteFile(l.path(), b, 0o644)
}

func (l *lab) load() error {
	b, err := os.ReadFile(l.path())
	if err != nil {
		return fmt.Errorf("run setup first: %w", err)
	}
	return json.Unmarshal(b, &l.st)
}

// retry covers the moments after creation when GitHub is still catching up.
func (l *lab) retry(args ...string) (string, error) {
	for try := 0; ; try++ {
		out, err := l.gh(args...)
		if err == nil || try == 7 {
			return out, err
		}
		l.sleep(5 * time.Second)
	}
}

// put commits one embedded file and returns the commit SHA.
func (l *lab) put(repo, src, dst, branch, replaces string) (string, error) {
	b, err := files.ReadFile("files/" + src)
	if err != nil {
		return "", err
	}
	text := strings.NewReplacer("__ORG__", l.org, "__GOOD_SHA__", l.st.GoodSHA).Replace(string(b))
	args := []string{"api", "-X", "PUT", fmt.Sprintf("repos/%s/%s/contents/%s", l.org, repo, dst), "-f", "message=fallout lab: " + dst,
		"-f", "content=" + base64.StdEncoding.EncodeToString([]byte(text)), "--jq", ".commit.sha"}
	if branch != "" {
		args = append(args, "-f", "branch="+branch, "-f", "sha="+replaces)
	}
	return l.retry(args...)
}

func (l *lab) ref(repo, ref, sha string) error {
	_, err := l.retry("api", "-X", "POST", fmt.Sprintf("repos/%s/%s/git/refs", l.org, repo), "-f", "ref="+ref, "-f", "sha="+sha)
	return err
}

func (l *lab) moveTag(sha string) error {
	_, err := l.retry("api", "-X", "PATCH", fmt.Sprintf("repos/%s/%s/git/refs/tags/v1", l.org, action), "-f", "sha="+sha, "-F", "force=true")
	return err
}

func (l *lab) setup() error {
	// Never touch a repository this program did not create.
	for _, r := range []string{action, wrapper, app} {
		_, err := l.gh("repo", "view", l.org+"/"+r, "--json", "name")
		if err == nil {
			return fmt.Errorf("%s/%s already exists; delete it first or use another organisation", l.org, r)
		}
		if !strings.Contains(err.Error(), "Could not resolve") {
			return err
		}
	}
	l.st = state{Org: l.org}
	for _, r := range []string{action, wrapper, app} {
		fmt.Printf("creating %s/%s (public)\n", l.org, r)
		if _, err := l.gh("repo", "create", l.org+"/"+r, "--public", "--add-readme", "--description", "Harmless test repository for the fallout lab"); err != nil {
			return err
		}
	}
	var err error
	if l.st.GoodSHA, err = l.put(action, "action/good.yml", "action.yml", "", ""); err != nil {
		return err
	}
	if err = l.ref(action, "refs/tags/v1", l.st.GoodSHA); err != nil {
		return err
	}
	// The stand-in for the malicious commit lives on its own branch.
	if err = l.ref(action, "refs/heads/hijacked", l.st.GoodSHA); err != nil {
		return err
	}
	blob, err := l.retry("api", fmt.Sprintf("repos/%s/%s/contents/action.yml?ref=hijacked", l.org, action), "--jq", ".sha")
	if err != nil {
		return err
	}
	if l.st.BadSHA, err = l.put(action, "action/hijacked.yml", "action.yml", "hijacked", blob); err != nil {
		return err
	}
	sha, err := l.put(wrapper, "wrapper/action.yml", "action.yml", "", "")
	if err != nil {
		return err
	}
	if err = l.ref(wrapper, "refs/tags/v1", sha); err != nil {
		return err
	}
	if _, err = l.gh("secret", "set", "LAB_FAKE_TOKEN", "--repo", l.org+"/"+app, "--body", "not-a-real-secret"); err != nil {
		return err
	}
	if _, err = l.put(app, "app/.github/actions/local/action.yml", ".github/actions/local/action.yml", "", ""); err != nil {
		return err
	}
	for _, w := range names() {
		p := ".github/workflows/" + w + ".yml"
		if _, err = l.put(app, "app/"+p, p, "", ""); err != nil {
			return err
		}
	}
	fmt.Printf("original commit  %s\nhijacked commit  %s\nready: go run ./lab -org %s run\n", l.st.GoodSHA, l.st.BadSHA, l.org)
	return l.save()
}

func names() []string {
	var out []string
	for w := range workflows {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

type ghRun struct {
	ID         int64  `json:"databaseId"`
	Workflow   string `json:"workflowName"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

func (l *lab) runs() ([]ghRun, error) {
	out, err := l.retry("run", "list", "--repo", l.org+"/"+app, "--limit", "200", "--json", "databaseId,workflowName,status,conclusion")
	if err != nil {
		return nil, err
	}
	var rs []ghRun
	return rs, json.Unmarshal([]byte(out), &rs)
}

// phase starts every workflow once and waits for all of them, so the tag
// never moves while a run is resolving it.
func (l *lab) phase(name string) error {
	fmt.Printf("phase %q: running %d workflows\n", name, len(workflows))
	old := map[int64]bool{}
	rs, err := l.runs()
	if err != nil {
		return err
	}
	for _, r := range rs {
		old[r.ID] = true
	}
	for _, w := range names() {
		if _, err := l.retry("workflow", "run", w+".yml", "--repo", l.org+"/"+app); err != nil {
			return err
		}
	}
	for i := 0; i < 90; i++ {
		l.sleep(10 * time.Second)
		if rs, err = l.runs(); err != nil {
			return err
		}
		done := map[string]int64{}
		for _, r := range rs {
			if old[r.ID] || r.Status != "completed" {
				continue
			}
			if r.Conclusion != "success" {
				return fmt.Errorf("workflow %s ended with %q (run %d)", r.Workflow, r.Conclusion, r.ID)
			}
			done[r.Workflow] = r.ID
		}
		if len(done) == len(workflows) {
			l.st.Phases[name] = done
			return l.save()
		}
	}
	return fmt.Errorf("phase %q did not finish in 15 minutes", name)
}

func (l *lab) run() (err error) {
	if err := l.load(); err != nil {
		return err
	}
	l.st.Phases, l.st.Start = map[string]map[string]int64{}, time.Now().UTC()
	if err := l.phase("before"); err != nil {
		return err
	}
	fmt.Println("moving tag v1 to the hijacked commit")
	err = l.moveTag(l.st.BadSHA)
	if err == nil {
		err = l.phase("hijacked")
	}
	fmt.Println("restoring tag v1")
	if rerr := l.moveTag(l.st.GoodSHA); rerr != nil {
		return fmt.Errorf("tag v1 still points to the harmless hijacked commit: %w", rerr)
	}
	if err != nil {
		return err
	}
	if err := l.phase("restored"); err != nil {
		return err
	}
	l.st.End = time.Now().UTC()
	fmt.Printf("done: go run ./lab -org %s verify\n", l.org)
	return l.save()
}

type report struct {
	Headline string
	Counts   map[string]int
	// Checklist must contain the OIDC warning for the direct workflow.
	Checklist []struct{ Kind string }
	Jobs      []struct {
		Verdict string
		Job     struct {
			RunID        int64
			Permissions  map[string]string
			SecretSource string
			Reach        *struct{ Secrets []string }
		}
	}
}

// check compares fallout's report with what the lab knows happened.
func (l *lab) check(r report) []string {
	var bad []string
	want := map[int64]string{}
	for w, hit := range workflows {
		id := l.st.Phases["hijacked"][w]
		if id == 0 {
			return []string{"the lab has no completed hijacked phase; run it first"}
		}
		if hit {
			want[id] = w
		}
	}
	for _, j := range r.Jobs {
		w, ok := want[j.Job.RunID]
		if j.Verdict != "executed" {
			bad = append(bad, fmt.Sprintf("run %d judged %s", j.Job.RunID, j.Verdict))
			continue
		}
		if !ok {
			bad = append(bad, fmt.Sprintf("run %d reported, but it never ran the hijacked commit", j.Job.RunID))
			continue
		}
		delete(want, j.Job.RunID)
		if w == "direct" {
			if j.Job.Permissions["contents"] != "read" {
				bad = append(bad, fmt.Sprintf("token permissions not read from the log: %v", j.Job.Permissions))
			}
			if j.Job.SecretSource != "Actions" {
				bad = append(bad, fmt.Sprintf("secret source not read from the log: %q", j.Job.SecretSource))
			}
			if j.Job.Reach == nil || strings.Join(j.Job.Reach.Secrets, ",") != "LAB_FAKE_TOKEN" {
				bad = append(bad, "LAB_FAKE_TOKEN not listed as reachable")
			}
		}
	}
	for id, w := range want {
		bad = append(bad, fmt.Sprintf("MISSED run %d (%s)", id, w))
	}
	oidc := false
	for _, it := range r.Checklist {
		oidc = oidc || it.Kind == "oidc"
	}
	if !oidc {
		bad = append(bad, "the job's access to OIDC tokens is not on the checklist")
	}
	// Three phases of five workflows: 3 hijacked; the pinned workflow
	// always, and the other three outside the hijack, use the original.
	for v, n := range map[string]int{"executed": 3, "other-sha": 9, "clean": 3} {
		if r.Counts[v] != n {
			bad = append(bad, fmt.Sprintf("%d jobs %s, expected %d", r.Counts[v], v, n))
		}
	}
	sort.Strings(bad)
	return bad
}

func (l *lab) verify() error {
	if err := l.load(); err != nil {
		return err
	}
	if l.st.End.IsZero() {
		return fmt.Errorf("the lab run has not finished")
	}
	// Keep a real log: it shows whether the format fallout expects is right.
	id, err := l.gh("api", fmt.Sprintf("repos/%s/%s/actions/runs/%d/jobs", l.org, app, l.st.Phases["hijacked"]["direct"]), "--jq", ".jobs[0].id")
	if err != nil {
		return err
	}
	jobID, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	token, err := l.gh("auth", "token")
	if err != nil {
		return err
	}
	// Not through gh: it refuses to print logs with colour codes.
	body, err := gh.New("https://api.github.com", token).JobLog(context.Background(), l.org+"/"+app, jobID)
	if err != nil {
		return err
	}
	log, err := io.ReadAll(body)
	body.Close()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(l.dir, "sample-job.log"), log, 0o644); err != nil {
		return err
	}
	// A fresh database, so nothing is answered from an earlier scan.
	db, js := filepath.Join(l.dir, "lab.db"), filepath.Join(l.dir, "report.json")
	for _, p := range []string{db, js} {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	cmd := exec.Command("go", "run", "./cmd/fallout", "scan", "--org", l.org, "--repo", l.org+"/"+app, "--action", l.org+"/"+action, "--bad-sha", l.st.BadSHA,
		"--since", l.st.Start.Add(-time.Minute).Format(time.RFC3339), "--until", l.st.End.Add(time.Minute).Format(time.RFC3339), "--rerun-lookback", "0", "--db", db, "--json", "-o", js)
	cmd.Env = append(os.Environ(), "GITHUB_TOKEN="+token)
	cmd.Stderr = os.Stderr
	cmd.Run() // exits 1 when exposed, which is what the lab expects
	b, err := os.ReadFile(js)
	if err != nil {
		return fmt.Errorf("fallout wrote no report: %w", err)
	}
	var r report
	if err := json.Unmarshal(b, &r); err != nil {
		return err
	}
	fmt.Println(r.Headline)
	if bad := l.check(r); len(bad) > 0 {
		return fmt.Errorf("fallout got the lab wrong:\n  - %s\nsee %s and sample-job.log next to it", strings.Join(bad, "\n  - "), js)
	}
	fmt.Println("PASS: fallout found exactly the 3 affected runs out of 15 (direct, nested, local)")
	return nil
}
