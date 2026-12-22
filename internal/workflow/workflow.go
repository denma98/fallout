// Package workflow works out what a job in a workflow file could reach:
// secrets, cloud roles and token permissions.
package workflow

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Role is a cloud identity a job signs in to.
type Role struct {
	Cloud string `json:"cloud"`
	ID    string `json:"id"` // may be an expression such as ${{ vars.ROLE }}
}

// Reach is what code running in a job could get at.
type Reach struct {
	JobID   string   `json:"jobID,omitempty"`
	Secrets []string `json:"secrets,omitempty"`
	// AllSecrets: the job receives every secret (inherit, toJSON(secrets),
	// or a computed name).
	AllSecrets  bool              `json:"allSecrets,omitempty"`
	Roles       []Role            `json:"roles,omitempty"`
	Permissions map[string]string `json:"permissions,omitempty"`
	Environment string            `json:"environment,omitempty"`
	Reusable    string            `json:"reusable,omitempty"`
	// Unmatched: the job was not identified in the file, so this is the
	// union over all of its jobs.
	Unmatched bool `json:"unmatched,omitempty"`
}

var (
	reExpr    = regexp.MustCompile(`(?s)\$\{\{(.*?)\}\}`)
	reSecret  = regexp.MustCompile(`(?i)\bsecrets\s*(?:\.\s*([a-z_][a-z0-9_-]*)|\[\s*'([^']+)'\s*\])`)
	reSecrets = regexp.MustCompile(`(?i)(?:^|[^.\w'-])secrets\b`)
)

// File is a parsed workflow.
type File struct {
	root map[string]any
	jobs map[string]map[string]any
}

// Parse reads a workflow file.
func Parse(b []byte) (*File, error) {
	f := &File{jobs: map[string]map[string]any{}}
	if err := yaml.Unmarshal(b, &f.root); err != nil {
		return nil, err
	}
	jobs, _ := f.root["jobs"].(map[string]any)
	for id, j := range jobs {
		if m, ok := j.(map[string]any); ok {
			f.jobs[id] = m
		}
	}
	if len(f.jobs) == 0 {
		return nil, fmt.Errorf("no jobs in workflow")
	}
	return f, nil
}

// Uses reports whether the file references an action (owner/repo) directly.
func (f *File) Uses(action string) bool {
	found := false
	walk(f.root["jobs"], func(key, s string) {
		u, _, _ := strings.Cut(strings.ToLower(s), "@")
		if key == "uses" && (u == action || strings.HasPrefix(u, action+"/")) {
			found = true
		}
	})
	return found
}

func walk(v any, fn func(key, s string)) { walkKey("", v, fn) }

func walkKey(key string, v any, fn func(key, s string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, c := range t {
			walkKey(k, c, fn)
		}
	case []any:
		for _, c := range t {
			walkKey(key, c, fn)
		}
	case string:
		fn(key, t)
	}
}

// matches reports whether a job's display name belongs to a job definition.
func matches(id string, job map[string]any, display string) bool {
	// "caller / callee" for reusable workflows: the caller is ours.
	if job["uses"] != nil {
		display, _, _ = strings.Cut(display, " / ")
	}
	name, _ := job["name"].(string)
	if name == "" {
		name = id
	}
	var sb strings.Builder
	last := 0
	for _, m := range reExpr.FindAllStringIndex(name, -1) {
		sb.WriteString(regexp.QuoteMeta(name[last:m[0]]) + ".*")
		last = m[1]
	}
	sb.WriteString(regexp.QuoteMeta(name[last:]))
	return regexp.MustCompile(`(?s)^` + sb.String() + `( \(.*\))?$`).MatchString(display)
}

// Reach returns what the job with this display name could reach.
func (f *File) Reach(display string) Reach {
	var ids []string
	for id, j := range f.jobs {
		if matches(id, j, display) {
			ids = append(ids, id)
		}
	}
	r := Reach{}
	if len(ids) == 1 {
		r.JobID = ids[0]
	} else {
		// Ambiguous or unknown: over-report rather than miss a secret.
		r.Unmatched = true
		if len(ids) == 0 {
			for id := range f.jobs {
				ids = append(ids, id)
			}
		}
	}
	sort.Strings(ids)
	secrets, roles := map[string]bool{}, map[Role]bool{}
	scan := func(_, s string) {
		for _, m := range reExpr.FindAllStringSubmatch(s, -1) {
			for _, n := range reSecret.FindAllStringSubmatch(m[1], -1) {
				if name := strings.ToUpper(n[1] + n[2]); name != "GITHUB_TOKEN" {
					secrets[name] = true
				}
			}
			if reSecrets.MatchString(reSecret.ReplaceAllString(m[1], "")) {
				r.AllSecrets = true
			}
		}
	}
	walk(f.root["env"], scan)
	for _, id := range ids {
		job := f.jobs[id]
		walk(job, scan)
		if s, _ := job["secrets"].(string); s == "inherit" {
			r.AllSecrets = true
		}
		if u, _ := job["uses"].(string); u != "" {
			r.Reusable = u
		}
		switch e := job["environment"].(type) {
		case string:
			r.Environment = e
		case map[string]any:
			r.Environment, _ = e["name"].(string)
		}
		perms := job["permissions"]
		if perms == nil {
			perms = f.root["permissions"]
		}
		r.Permissions = mergePerms(r.Permissions, perms)
		steps, _ := job["steps"].([]any)
		for _, s := range steps {
			step, _ := s.(map[string]any)
			uses, _ := step["uses"].(string)
			with, _ := step["with"].(map[string]any)
			arg := func(k string) string {
				if with[k] == nil {
					return ""
				}
				return fmt.Sprint(with[k])
			}
			u, _, _ := strings.Cut(strings.ToLower(uses), "@")
			var role Role
			switch u {
			case "aws-actions/configure-aws-credentials":
				role = Role{"aws", arg("role-to-assume")}
			case "google-github-actions/auth":
				role = Role{"gcp", arg("service_account")}
				if role.ID == "" {
					role.ID = arg("workload_identity_provider")
				}
			case "azure/login":
				role = Role{"azure", arg("client-id")}
			}
			if role.ID != "" {
				roles[role] = true
			}
		}
	}
	for s := range secrets {
		r.Secrets = append(r.Secrets, s)
	}
	sort.Strings(r.Secrets)
	for x := range roles {
		r.Roles = append(r.Roles, x)
	}
	sort.Slice(r.Roles, func(i, j int) bool { return r.Roles[i].Cloud+r.Roles[i].ID < r.Roles[j].Cloud+r.Roles[j].ID })
	return r
}

func mergePerms(dst map[string]string, v any) map[string]string {
	set := func(k, val string) {
		if dst == nil {
			dst = map[string]string{}
		}
		if dst[k] != "write" {
			dst[k] = val
		}
	}
	switch t := v.(type) {
	case string:
		set("all", strings.TrimSuffix(t, "-all"))
	case map[string]any:
		for k, p := range t {
			set(k, fmt.Sprint(p))
		}
	}
	return dst
}
