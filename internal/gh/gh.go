// Package gh is a small read-only GitHub client.
package gh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Error is a non-2xx answer.
type Error struct {
	Status  int
	Message string
	Path    string
}

func (e *Error) Error() string {
	return fmt.Sprintf("GitHub answered %d for %s: %s", e.Status, e.Path, e.Message)
}

// Client talks to one GitHub API.
type Client struct {
	API   string // https://api.github.com, or https://HOST/api/v3
	Token string
	HTTP  *http.Client
	// Sleep waits out rate limits (replaceable in tests).
	Sleep func(context.Context, time.Duration) error
}

// New returns a client.
func New(api, token string) *Client {
	return &Client{API: strings.TrimSuffix(api, "/"), Token: token, HTTP: &http.Client{Timeout: 5 * time.Minute}, Sleep: sleep}
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// do sends a request, waiting out rate limits and retrying server errors.
func (c *Client) do(ctx context.Context, method, u string, body []byte, accept string) (io.ReadCloser, error) {
	for try := 0; ; try++ {
		req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "fallout")
		// net/http drops this header when a redirect leaves the host, so
		// the token never reaches the log storage service.
		req.Header.Set("Authorization", "Bearer "+c.Token)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if try < 3 && ctx.Err() == nil {
				if err := c.Sleep(ctx, time.Second<<try); err != nil {
					return nil, err
				}
				continue
			}
			return nil, err
		}
		if resp.StatusCode < 300 {
			return resp.Body, nil
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		var m struct{ Message string }
		json.Unmarshal(b, &m)
		wait := time.Duration(-1)
		if resp.StatusCode == 403 || resp.StatusCode == 429 {
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
				wait = time.Duration(s) * time.Second
			} else if s, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && resp.Header.Get("X-RateLimit-Remaining") == "0" {
				wait = max(time.Until(time.Unix(s, 0)), 0) + time.Second
			} else if resp.StatusCode == 429 || strings.Contains(strings.ToLower(m.Message), "rate limit") {
				wait = time.Minute
			}
		} else if resp.StatusCode >= 500 {
			wait = time.Second << try
		}
		if wait < 0 || try >= 5 {
			p, _ := url.Parse(u)
			return nil, &Error{resp.StatusCode, m.Message, p.Path}
		}
		if err := c.Sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func (c *Client) get(ctx context.Context, path string, into any) error {
	r, err := c.do(ctx, "GET", c.API+path, nil, "application/vnd.github+json")
	if err != nil {
		return err
	}
	defer r.Close()
	return json.NewDecoder(r).Decode(into)
}

// Repo is a repository.
type Repo struct {
	Name       string // owner/name
	Visibility string // public, private, internal
}

// Repos lists an owner's repositories with GraphQL.
func (c *Client) Repos(ctx context.Context, owner string) ([]Repo, error) {
	const q = `query($o:String!,$a:String){repositoryOwner(login:$o){repositories(first:100,after:$a,ownerAffiliations:OWNER){pageInfo{hasNextPage endCursor} nodes{nameWithOwner visibility}}}}`
	ep := c.API + "/graphql"
	if strings.HasSuffix(c.API, "/api/v3") {
		ep = strings.TrimSuffix(c.API, "/v3") + "/graphql"
	}
	var out []Repo
	var after *string
	for {
		body, _ := json.Marshal(map[string]any{"query": q, "variables": map[string]any{"o": owner, "a": after}})
		r, err := c.do(ctx, "POST", ep, body, "application/json")
		if err != nil {
			return nil, err
		}
		var res struct {
			Data struct {
				RepositoryOwner *struct {
					Repositories struct {
						PageInfo struct {
							HasNextPage bool
							EndCursor   string
						}
						Nodes []struct{ NameWithOwner, Visibility string }
					}
				}
			}
			Errors []struct{ Message string }
		}
		err = json.NewDecoder(r).Decode(&res)
		r.Close()
		if err != nil {
			return nil, err
		}
		if len(res.Errors) > 0 {
			return nil, fmt.Errorf("GraphQL: %s", res.Errors[0].Message)
		}
		if res.Data.RepositoryOwner == nil {
			return nil, fmt.Errorf("no such organisation or user: %s", owner)
		}
		rs := res.Data.RepositoryOwner.Repositories
		for _, n := range rs.Nodes {
			out = append(out, Repo{n.NameWithOwner, strings.ToLower(n.Visibility)})
		}
		if !rs.PageInfo.HasNextPage {
			return out, nil
		}
		cur := rs.PageInfo.EndCursor
		after = &cur
	}
}

// Run is a workflow run.
type Run struct {
	ID         int64     `json:"id"`
	Path       string    `json:"path"`
	Event      string    `json:"event"`
	HeadSHA    string    `json:"head_sha"`
	HeadBranch string    `json:"head_branch"`
	HTMLURL    string    `json:"html_url"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Runs lists the runs created in [from, to]. The API returns at most 1000
// results per query, so busy windows are split.
func (c *Client) Runs(ctx context.Context, repo string, from, to time.Time) ([]Run, error) {
	var out []Run
	const f = "2006-01-02T15:04:05Z"
	for page := 1; ; page++ {
		var res struct {
			Total int   `json:"total_count"`
			Runs  []Run `json:"workflow_runs"`
		}
		q := url.Values{"created": {from.UTC().Format(f) + ".." + to.UTC().Format(f)}, "per_page": {"100"}, "page": {strconv.Itoa(page)}}
		if err := c.get(ctx, "/repos/"+repo+"/actions/runs?"+q.Encode(), &res); err != nil {
			return nil, err
		}
		if page == 1 && res.Total > 1000 {
			mid := from.Add(to.Sub(from) / 2).Truncate(time.Second)
			if !mid.Before(to.Truncate(time.Second)) || mid.Before(from) {
				return nil, fmt.Errorf("more than 1000 runs within a second")
			}
			a, err := c.Runs(ctx, repo, from, mid)
			if err != nil {
				return nil, err
			}
			b, err := c.Runs(ctx, repo, mid.Add(time.Second), to)
			return append(a, b...), err
		}
		out = append(out, res.Runs...)
		if len(res.Runs) < 100 {
			if len(out) < res.Total {
				return nil, fmt.Errorf("GitHub listed %d of %d runs", len(out), res.Total)
			}
			return out, nil
		}
	}
}

// Job is one job of one run attempt.
type Job struct {
	ID          int64      `json:"id"`
	RunID       int64      `json:"run_id"`
	Attempt     int        `json:"run_attempt"`
	Name        string     `json:"name"`
	Status      string     `json:"status"`
	Conclusion  string     `json:"conclusion"`
	HTMLURL     string     `json:"html_url"`
	StartedAt   *time.Time `json:"started_at"`
	CompletedAt *time.Time `json:"completed_at"`
}

// Jobs lists the jobs of every attempt of a run.
func (c *Client) Jobs(ctx context.Context, repo string, run int64) ([]Job, error) {
	var out []Job
	for page := 1; ; page++ {
		var res struct{ Jobs []Job }
		if err := c.get(ctx, fmt.Sprintf("/repos/%s/actions/runs/%d/jobs?filter=all&per_page=100&page=%d", repo, run, page), &res); err != nil {
			return nil, err
		}
		out = append(out, res.Jobs...)
		if len(res.Jobs) < 100 {
			return out, nil
		}
	}
}

// JobLog opens a job's log.
func (c *Client) JobLog(ctx context.Context, repo string, job int64) (io.ReadCloser, error) {
	return c.do(ctx, "GET", fmt.Sprintf("%s/repos/%s/actions/jobs/%d/logs", c.API, repo, job), nil, "application/vnd.github+json")
}

// File reads a file at a commit.
func (c *Client) File(ctx context.Context, repo, path, sha string) ([]byte, error) {
	u := (&url.URL{Path: "/repos/" + repo + "/contents/" + path}).EscapedPath()
	r, err := c.do(ctx, "GET", c.API+u+"?ref="+url.QueryEscape(sha), nil, "application/vnd.github.raw+json")
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(io.LimitReader(r, 4<<20))
}
