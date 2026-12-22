// Package report turns scan results into a prioritised rotation checklist.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/denma98/fallout/internal/scan"
	"github.com/denma98/fallout/internal/store"
)

// Item is one thing to do.
type Item struct {
	Priority int      `json:"priority"` // 1 is most urgent
	Kind     string   `json:"kind"`     // secret, all-secrets, cloud-role, oidc, token, investigate
	Repo     string   `json:"repo"`
	Name     string   `json:"name"`
	Action   string   `json:"action"`
	Why      []string `json:"why"`
	Jobs     []string `json:"jobs"`
}

var powerful = regexp.MustCompile(`(?i)(aws|gcp|google|azure|cloud|deploy|prod|npm|pypi|docker|registry|publish|sign|pat$|gh_|github|ssh|admin|root|kube|terraform|vault)`)

// Checklist derives what to rotate and review, most urgent first.
func Checklist(r *scan.Result) []Item {
	items := map[string]*Item{}
	add := func(p int, kind, repo, name, action, why, url string) {
		k := kind + "|" + repo + "|" + name
		it := items[k]
		if it == nil {
			it = &Item{Priority: p, Kind: kind, Repo: repo, Name: name, Action: action}
			items[k] = it
		}
		it.Priority = min(it.Priority, p)
		it.Why, it.Jobs = uniq(it.Why, why), uniq(it.Jobs, url)
	}
	for _, h := range r.Hits {
		j := h.Job
		base, why := 2, "a malicious commit ran in a job that uses it"
		switch h.Verdict {
		case scan.Suspected:
			base, why = 3, "the action ran, but its commit could not be tied to the compromise"
		case scan.Unknown:
			base, why = 4, "no usable log ("+j.LogError+")"
			if h.References {
				base, why = 3, why+", and the workflow uses the action"
			}
		}
		// Public logs are the case to fear: malware that prints secrets
		// has published them.
		public := j.Visibility == "public" && h.Verdict != scan.Unknown
		if public {
			why += "; the repository is public, so its logs are too"
		}
		up := func(b bool) int {
			if b {
				return base - 1
			}
			return base
		}
		noSecrets := j.SecretSource == "None"
		if j.Reach == nil {
			add(up(public), "investigate", j.Repo, j.Workflow, "Work out by hand which secrets and cloud roles this workflow uses", why+"; workflow file unavailable: "+j.ReachError, j.URL)
		} else {
			if !noSecrets {
				for _, s := range j.Reach.Secrets {
					n := s
					if j.Reach.Environment != "" {
						n += " (environment " + j.Reach.Environment + " or wider)"
					}
					add(up(public || powerful.MatchString(s)), "secret", j.Repo, n, "Revoke and reissue", why, j.URL)
				}
				if j.Reach.AllSecrets {
					add(up(true), "all-secrets", j.Repo, "every secret this repository can read", "Revoke and reissue all repository, organisation and environment secrets available to it", why+"; the job receives all secrets", j.URL)
				}
			}
			if perm(j, "id-token") == "write" {
				for _, x := range j.Reach.Roles {
					add(up(true), "cloud-role", j.Repo, x.Cloud+" "+x.ID, "Revoke active sessions, then review cloud audit logs from the job's start onwards", why+"; the job could request OIDC tokens", j.URL)
				}
				if len(j.Reach.Roles) == 0 {
					add(base, "oidc", j.Repo, "any cloud role that trusts this repository", "Find roles whose trust policy accepts this repository and review their sessions", why+"; the job could request OIDC tokens", j.URL)
				}
			}
		}
		var writes []string
		for k := range permissions(j) {
			if k != "id-token" && perm(j, k) == "write" {
				writes = append(writes, k)
			}
		}
		sort.Strings(writes)
		if len(writes) > 0 {
			add(base, "token", j.Repo, "GITHUB_TOKEN ("+strings.Join(writes, ", ")+": write)", "It expired with the job: review pushes, tags, releases and packages made while the job ran", why, j.URL)
		}
	}
	out := make([]Item, 0, len(items))
	for _, it := range items {
		out = append(out, *it)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Priority != b.Priority {
			return a.Priority < b.Priority
		}
		return a.Repo+a.Kind+a.Name < b.Repo+b.Kind+b.Name
	})
	return out
}

// permissions prefers what the runner logged over the workflow file. The log
// never mentions id-token, so use perm for that.
func permissions(j *store.Job) map[string]string {
	if len(j.Permissions) > 0 {
		return j.Permissions
	}
	if j.Reach != nil {
		return j.Reach.Permissions
	}
	return nil
}

func perm(j *store.Job, k string) string {
	p := permissions(j)
	if k == "id-token" && p[k] == "" && j.Reach != nil {
		p = j.Reach.Permissions
	}
	if p[k] == "" {
		return p["all"]
	}
	return p[k]
}

func uniq(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func headline(r *scan.Result) string {
	hit := r.Counts[scan.Executed] + r.Counts[scan.Suspected]
	switch {
	case r.Counts[scan.Executed] > 0:
		return fmt.Sprintf("EXPOSED: %d jobs executed a malicious commit", r.Counts[scan.Executed])
	case hit > 0:
		return fmt.Sprintf("SUSPECTED: %d jobs ran the action, commit unconfirmed", hit)
	case r.Jobs() == 0:
		return "INCONCLUSIVE: no jobs were examined"
	case r.Incomplete():
		return "INCONCLUSIVE: nothing found, but some evidence could not be examined"
	}
	return "NOT EXPOSED: every job log in the window was read and none ran a malicious commit"
}

// Markdown writes the report.
func Markdown(w io.Writer, r *scan.Result) {
	in := r.Incident
	fmt.Fprintf(w, "# fallout: %s\n\n**%s**\n\n", in.Action, headline(r))
	fmt.Fprintf(w, "Window: %s to %s. ", in.Since.UTC().Format("2006-01-02 15:04 MST"), in.Until.UTC().Format("2006-01-02 15:04 MST"))
	if len(in.SHAs) > 0 {
		fmt.Fprintf(w, "Malicious commits: `%s`.\n\n", strings.Join(in.SHAs, "`, `"))
	} else {
		fmt.Fprint(w, "No malicious commits were given, so every use counts as suspected.\n\n")
	}
	fmt.Fprintf(w, "%d repositories, %d runs, %d jobs: %d executed, %d suspected, %d unknown (no usable log), %d ran another commit of the action, %d clean.\n",
		r.Repos, r.Runs, r.Jobs(), r.Counts[scan.Executed], r.Counts[scan.Suspected], r.Counts[scan.Unknown], r.Counts[scan.OtherSHA], r.Counts[scan.Clean])
	if len(r.Gaps) > 0 {
		fmt.Fprintf(w, "\n## Not examined\n\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(w, "- %s\n", g)
		}
	}
	if len(r.Hits) == 0 {
		return
	}
	fmt.Fprintf(w, "\n## Rotation checklist\n")
	last := 0
	for _, it := range Checklist(r) {
		if it.Priority != last {
			last = it.Priority
			fmt.Fprintf(w, "\n### P%d\n\n", last)
		}
		fmt.Fprintf(w, "- [ ] **%s**: %s. %s.\n  - %s\n", it.Repo, it.Name, it.Action, strings.Join(it.Why, "\n  - "))
		for i, u := range it.Jobs {
			if i == 5 {
				fmt.Fprintf(w, "  - and %d more jobs\n", len(it.Jobs)-5)
				break
			}
			fmt.Fprintf(w, "  - %s\n", u)
		}
	}
	fmt.Fprintf(w, "\n## Affected jobs\n\n| Verdict | Repository | Workflow / job | Event | Started | Evidence |\n|---|---|---|---|---|---|\n")
	for _, h := range r.Hits {
		ev := h.Job.LogError
		if h.Evidence != nil {
			ev = "`" + h.Evidence.Uses + "`"
			if h.Evidence.SHA != "" {
				ev += " = `" + h.Evidence.SHA + "`"
			}
			if !h.Evidence.InSetup {
				ev += " (logged during a step, check by hand)"
			}
		}
		fmt.Fprintf(w, "| %s | %s | %s / [%s](%s) | %s | %s | %s |\n", h.Verdict, h.Job.Repo, h.Job.Workflow, strings.ReplaceAll(h.Job.Name, "|", "\\|"), h.Job.URL, h.Job.Event, h.Job.Started.UTC().Format("2006-01-02 15:04"), strings.ReplaceAll(ev, "|", "\\|"))
	}
}

// JSON writes the machine-readable report.
func JSON(w io.Writer, r *scan.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	gaps, hits := r.Gaps, r.Hits
	if gaps == nil {
		gaps = []string{}
	}
	if hits == nil {
		hits = []scan.Hit{}
	}
	return enc.Encode(map[string]any{"headline": headline(r), "incident": r.Incident, "incomplete": r.Incomplete(), "repos": r.Repos, "runs": r.Runs,
		"counts": r.Counts, "gaps": gaps, "checklist": Checklist(r), "jobs": hits})
}

// ExitCode is 1 when exposed or suspected, 3 when inconclusive, else 0.
func ExitCode(r *scan.Result) int {
	switch {
	case r.Counts[scan.Executed]+r.Counts[scan.Suspected] > 0:
		return 1
	case r.Incomplete():
		return 3
	}
	return 0
}
