package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/denma98/fallout/internal/workflow"
)

// fakeGH simulates the gh commands the lab uses.
type fakeGH struct {
	t       *testing.T
	exists  bool
	commits int
	tag     string // commit of fallout-lab-action@v1
	files   map[string]string
	runs    []ghRun
	ranBad  map[int64]bool
	bad     string
	fail    string // workflow that fails while hijacked
}

func field(args []string, k string) string {
	for _, a := range args {
		if strings.HasPrefix(a, k+"=") {
			return strings.TrimPrefix(a, k+"=")
		}
	}
	return ""
}

func (f *fakeGH) call(args ...string) (string, error) {
	line := strings.Join(args, " ")
	if !strings.Contains(line, "org/fallout-lab-") {
		f.t.Errorf("touches something outside the lab: %s", line)
	}
	switch {
	case strings.HasPrefix(line, "repo view"):
		if f.exists {
			return "{}", nil
		}
		return "", fmt.Errorf("GraphQL: Could not resolve to a Repository")
	case strings.HasPrefix(line, "repo create"), strings.HasPrefix(line, "secret set"):
		if f.exists {
			f.t.Errorf("changed an existing repository: %s", line)
		}
		return "", nil
	case strings.Contains(line, "-X PUT"):
		f.commits++
		b, _ := base64.StdEncoding.DecodeString(field(args, "content"))
		f.files[args[3]+"@"+field(args, "branch")] = string(b)
		sha := fmt.Sprintf("%040d", f.commits)
		if field(args, "branch") == "hijacked" {
			f.bad = sha
		}
		return sha, nil
	case strings.Contains(line, "-X POST"):
		if strings.Contains(line, action) && field(args, "ref") == "refs/tags/v1" {
			f.tag = field(args, "sha")
		}
		return "", nil
	case strings.Contains(line, "-X PATCH"):
		f.tag = field(args, "sha")
		return "", nil
	case strings.Contains(line, "?ref=hijacked"):
		return "blob", nil
	case strings.HasPrefix(line, "workflow run"):
		w := strings.TrimSuffix(args[2], ".yml")
		r := ghRun{ID: int64(len(f.runs) + 1), Workflow: w, Status: "in_progress"}
		f.ranBad[r.ID] = workflows[w] && f.tag == f.bad
		if w == f.fail && f.tag == f.bad {
			r.Conclusion = "failure"
		}
		f.runs = append(f.runs, r)
		return "", nil
	case strings.HasPrefix(line, "run list"):
		b, _ := json.Marshal(f.runs)
		for i := range f.runs { // finished by the next poll
			f.runs[i].Status = "completed"
			if f.runs[i].Conclusion == "" {
				f.runs[i].Conclusion = "success"
			}
		}
		return string(b), nil
	}
	f.t.Errorf("unexpected gh %s", line)
	return "", fmt.Errorf("unexpected")
}

func newLab(t *testing.T) (*lab, *fakeGH) {
	f := &fakeGH{t: t, files: map[string]string{}, ranBad: map[int64]bool{}}
	return &lab{org: "org", dir: t.TempDir(), gh: f.call, sleep: func(time.Duration) {}}, f
}

func TestLab(t *testing.T) {
	l, f := newLab(t)
	if err := l.setup(); err != nil {
		t.Fatal(err)
	}
	for p, c := range f.files {
		if strings.Contains(c, "__") {
			t.Errorf("%s has an unfilled placeholder:\n%s", p, c)
		}
		if strings.Contains(p, "/workflows/") {
			w, err := workflow.Parse([]byte(c))
			if err != nil {
				t.Errorf("%s: %v", p, err)
			} else if strings.Contains(p, "pinned") && !strings.Contains(c, "@"+l.st.GoodSHA) {
				t.Errorf("pinned workflow does not use the original commit:\n%s", c)
			} else if strings.Contains(p, "direct") && !w.Uses("org/fallout-lab-action") {
				t.Errorf("direct workflow does not use the action")
			}
		}
	}
	if l.st.BadSHA == "" || l.st.BadSHA == l.st.GoodSHA || f.tag != l.st.GoodSHA {
		t.Fatalf("after setup: %+v, tag %s", l.st, f.tag)
	}
	if err := l.run(); err != nil {
		t.Fatal(err)
	}
	if f.tag != l.st.GoodSHA || len(f.runs) != 15 {
		t.Errorf("tag %s, %d runs", f.tag, len(f.runs))
	}

	// A correct report passes; a miss and a false alarm are both caught.
	var ids []int64
	for id, bad := range f.ranBad {
		if bad {
			ids = append(ids, id)
		}
	}
	mk := func(ids ...int64) (r report) {
		var js []string
		for _, id := range ids {
			js = append(js, fmt.Sprintf(`{"Verdict":"executed","Job":{"RunID":%d,"Permissions":{"contents":"read"},"SecretSource":"Actions","Reach":{"secrets":["LAB_FAKE_TOKEN"]}}}`, id))
		}
		if err := json.Unmarshal([]byte(`{"counts":{"executed":3,"other-sha":9,"clean":3},"checklist":[{"kind":"oidc"}],"jobs":[`+strings.Join(js, ",")+`]}`), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if len(ids) != 3 {
		t.Fatalf("hijacked runs: %v", ids)
	}
	if bad := l.check(mk(ids...)); len(bad) != 0 {
		t.Errorf("correct report rejected: %v", bad)
	}
	if bad := l.check(mk(ids[:2]...)); len(bad) != 1 || !strings.Contains(bad[0], "MISSED") {
		t.Errorf("missed run: %v", bad)
	}
	if bad := l.check(mk(append(ids, 1)...)); len(bad) != 1 || !strings.Contains(bad[0], "never ran") {
		t.Errorf("false alarm: %v", bad)
	}
}

func TestLabSafety(t *testing.T) {
	l, f := newLab(t)
	f.exists = true
	if err := l.setup(); err == nil || f.commits != 0 {
		t.Errorf("setup must refuse existing repositories: %v, %d commits", err, f.commits)
	}
	l, f = newLab(t)
	if err := l.setup(); err != nil {
		t.Fatal(err)
	}
	f.fail = "nested"
	if err := l.run(); err == nil || f.tag != l.st.GoodSHA {
		t.Errorf("after a failure the tag must be restored: %v, tag %s", err, f.tag)
	}
}
