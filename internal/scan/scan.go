// Package scan finds the jobs across an organisation that executed a
// compromised action.
package scan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/denma98/fallout/internal/gh"
	"github.com/denma98/fallout/internal/joblog"
	"github.com/denma98/fallout/internal/store"
	"github.com/denma98/fallout/internal/workflow"
)

// Incident describes the compromise.
type Incident struct {
	Action string    `json:"action"` // owner/repo
	SHAs   []string  `json:"badSHAs"`
	Since  time.Time `json:"since"`
	Until  time.Time `json:"until"`
}

// Verdict is what the evidence says about a job.
type Verdict string

const (
	// Executed: the log shows a malicious commit was downloaded.
	Executed Verdict = "executed"
	// Suspected: the action ran, but its commit is unknown or no malicious
	// commits were given.
	Suspected Verdict = "suspected"
	// Unknown: no usable log. Never the same as clean.
	Unknown Verdict = "unknown"
	// OtherSHA: the action ran at a commit not known to be malicious.
	OtherSHA Verdict = "other-sha"
	// Clean: the log is complete and the action is not in it.
	Clean Verdict = "clean"
)

// Judge decides a job's verdict and returns the download behind it.
func Judge(j *store.Job, in Incident) (Verdict, *joblog.Download) {
	v := Clean
	if j.LogError != "" {
		v = Unknown
	}
	var ev *joblog.Download
	for i := range j.Downloads {
		d := &j.Downloads[i]
		if d.Action != in.Action {
			continue
		}
		bad := false
		for _, s := range in.SHAs {
			// Short SHAs are accepted, hence the prefix match.
			bad = bad || (d.SHA != "" && strings.HasPrefix(d.SHA, s))
		}
		switch {
		case bad:
			return Executed, d
		case d.SHA == "" || len(in.SHAs) == 0:
			v, ev = Suspected, d
		case v == Clean:
			v, ev = OtherSHA, d
		}
	}
	return v, ev
}

// Hit is a job that needs attention.
type Hit struct {
	Verdict  Verdict
	Job      *store.Job
	Evidence *joblog.Download
	// References: for Unknown jobs, the workflow file names the action.
	References bool
}

// Result is the outcome of a scan.
type Result struct {
	Incident Incident
	Repos    int
	Runs     int
	Counts   map[Verdict]int
	Hits     []Hit
	// Gaps are parts of the organisation that could not be examined.
	Gaps []string
}

// Jobs is how many jobs were judged.
func (r *Result) Jobs() int {
	n := 0
	for _, c := range r.Counts {
		n += c
	}
	return n
}

// Incomplete reports whether an absence of hits proves nothing.
func (r *Result) Incomplete() bool {
	return len(r.Gaps) > 0 || r.Counts[Unknown] > 0 || r.Jobs() == 0
}

// Options controls a scan.
type Options struct {
	Owner   string
	Repos   []string // limit to these owner/name repositories
	Workers int
	// RerunLookback: a run created before the window can be re-run inside
	// it, for up to 30 days.
	RerunLookback time.Duration
	Log           func(format string, a ...any)
}

type wfKey struct{ repo, path, sha string }

type scanner struct {
	c   *gh.Client
	db  *store.DB
	in  Incident
	mu  sync.Mutex
	res *Result
	wf  map[wfKey]*workflow.File
	err map[wfKey]string
}

// Run scans and returns the result.
func Run(ctx context.Context, c *gh.Client, db *store.DB, in Incident, o Options) (*Result, error) {
	in.Action = joblog.Repo(in.Action)
	for i := range in.SHAs {
		in.SHAs[i] = strings.ToLower(in.SHAs[i])
	}
	if o.Workers <= 0 {
		o.Workers = 8
	}
	if o.Log == nil {
		o.Log = func(string, ...any) {}
	}
	s := &scanner{c: c, db: db, in: in, res: &Result{Incident: in, Counts: map[Verdict]int{}}, wf: map[wfKey]*workflow.File{}, err: map[wfKey]string{}}
	repos, err := c.Repos(ctx, o.Owner)
	if err != nil {
		return nil, err
	}
	if len(o.Repos) > 0 {
		byName := map[string]gh.Repo{}
		for _, r := range repos {
			byName[strings.ToLower(r.Name)] = r
		}
		repos = nil
		for _, n := range o.Repos {
			r, ok := byName[strings.ToLower(n)]
			if !ok {
				s.gap("%s: not visible to this token", n)
				continue
			}
			repos = append(repos, r)
		}
	}
	s.res.Repos = len(repos)
	type task struct {
		repo gh.Repo
		run  gh.Run
	}
	var tasks []task
	var mu sync.Mutex
	each(o.Workers, repos, func(r gh.Repo) {
		runs, err := c.Runs(ctx, r.Name, in.Since.Add(-o.RerunLookback), in.Until)
		if err != nil {
			s.gap("%s: workflow runs could not be listed: %v", r.Name, err)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		for _, x := range runs {
			if !x.UpdatedAt.Before(in.Since) {
				tasks = append(tasks, task{r, x})
			}
		}
	})
	s.res.Runs = len(tasks)
	o.Log("%d repositories, %d workflow runs to examine", len(repos), len(tasks))
	each(o.Workers, tasks, func(t task) {
		if ctx.Err() == nil {
			s.run(ctx, t.repo, t.run)
		}
	})
	if err := ctx.Err(); err != nil {
		s.gap("the scan was interrupted (%v); run it again with the same --db to resume", err)
	}
	sort.Slice(s.res.Hits, func(i, j int) bool {
		a, b := s.res.Hits[i], s.res.Hits[j]
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict // executed, suspected, unknown
		}
		if a.Job.Repo != b.Job.Repo {
			return a.Job.Repo < b.Job.Repo
		}
		return a.Job.ID < b.Job.ID
	})
	sort.Strings(s.res.Gaps)
	return s.res, nil
}

func each[T any](workers int, items []T, fn func(T)) {
	ch := make(chan T)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for x := range ch {
				fn(x)
			}
		}()
	}
	for _, x := range items {
		ch <- x
	}
	close(ch)
	wg.Wait()
}

func (s *scanner) gap(f string, a ...any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.res.Gaps = append(s.res.Gaps, fmt.Sprintf(f, a...))
}

func (s *scanner) run(ctx context.Context, repo gh.Repo, run gh.Run) {
	jobs, err := s.c.Jobs(ctx, repo.Name, run.ID)
	if err != nil {
		s.gap("%s: jobs of run %d could not be listed: %v", repo.Name, run.ID, err)
		return
	}
	for _, gj := range jobs {
		// Skipped jobs never reached a runner.
		if gj.Conclusion == "skipped" || gj.StartedAt == nil || gj.StartedAt.After(s.in.Until) ||
			(gj.CompletedAt != nil && gj.CompletedAt.Before(s.in.Since)) {
			continue
		}
		j, err := s.job(ctx, repo, run, gj)
		if err != nil {
			s.gap("%s: job %d: %v", repo.Name, gj.ID, err)
			continue
		}
		v, ev := Judge(j, s.in)
		h := Hit{Verdict: v, Job: j, Evidence: ev}
		if v == Executed || v == Suspected || v == Unknown {
			f, werr := s.workflow(ctx, repo.Name, run)
			j.Reach, j.ReachError = nil, werr
			if f != nil {
				r := f.Reach(j.Name)
				j.Reach = &r
				h.References = f.Uses(s.in.Action)
			}
			if err := s.db.Put(j); err != nil {
				s.gap("%s: job %d: %v", repo.Name, gj.ID, err)
			}
		}
		s.mu.Lock()
		s.res.Counts[v]++
		if v == Executed || v == Suspected || v == Unknown {
			s.res.Hits = append(s.res.Hits, h)
		}
		s.mu.Unlock()
	}
}

// job returns a job's evidence, from the store when its log was read before.
func (s *scanner) job(ctx context.Context, repo gh.Repo, run gh.Run, g gh.Job) (*store.Job, error) {
	old, err := s.db.Get(repo.Name, g.ID)
	if err != nil {
		return nil, err
	}
	if old != nil && old.LogError == "" {
		return old, nil
	}
	path, _, _ := strings.Cut(run.Path, "@")
	j := &store.Job{Repo: repo.Name, Visibility: repo.Visibility, Workflow: path, Event: run.Event, Branch: run.HeadBranch, HeadSHA: run.HeadSHA,
		ID: g.ID, RunID: run.ID, Attempt: g.Attempt, Name: g.Name, Conclusion: g.Conclusion, URL: g.HTMLURL, Started: *g.StartedAt}
	if g.CompletedAt != nil {
		j.Completed = *g.CompletedAt
	}
	if g.Status != "completed" {
		j.LogError = "job has not finished"
		return j, s.db.Put(j)
	}
	body, err := s.c.JobLog(ctx, repo.Name, g.ID)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		j.LogError = err.Error()
		var ge *gh.Error
		if errors.As(err, &ge) && (ge.Status == 404 || ge.Status == 410) {
			j.LogError = "log expired or deleted"
		}
		return j, s.db.Put(j)
	}
	defer body.Close()
	l, err := joblog.Parse(body)
	if err != nil {
		j.LogError = "log could not be read: " + err.Error()
		return j, s.db.Put(j)
	}
	j.Downloads, j.Permissions, j.SecretSource = l.Downloads, l.Permissions, l.SecretSource
	if !l.SetupComplete {
		j.LogError = "log is incomplete"
	}
	return j, s.db.Put(j)
}

func (s *scanner) workflow(ctx context.Context, repo string, run gh.Run) (*workflow.File, string) {
	path, _, _ := strings.Cut(run.Path, "@")
	k := wfKey{repo, path, run.HeadSHA}
	s.mu.Lock()
	f, msg := s.wf[k], s.err[k]
	s.mu.Unlock()
	if f != nil || msg != "" {
		return f, msg
	}
	b, err := s.c.File(ctx, repo, path, run.HeadSHA)
	if err == nil {
		f, err = workflow.Parse(b)
	}
	if err != nil {
		msg = err.Error()
	}
	s.mu.Lock()
	s.wf[k], s.err[k] = f, msg
	s.mu.Unlock()
	return f, msg
}
