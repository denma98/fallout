// Package joblog extracts what a GitHub Actions job really executed from its
// log: the runner prints the commit SHA every action reference resolved to,
// which stays true after a tag is moved.
package joblog

import (
	"bufio"
	"errors"
	"io"
	"regexp"
	"strings"
)

// Download is one action the runner fetched.
type Download struct {
	Action string // owner/repo, lower case
	Uses   string // as written, e.g. owner/repo/path@v1
	Ref    string
	SHA    string // empty when the log does not state it
	// InSetup is true for lines printed by the runner before any step ran.
	// Later lines are legitimate for actions nested in local composite
	// actions, but a step could also have printed them itself.
	InSetup bool
}

// Log is the evidence in one job log.
type Log struct {
	Downloads []Download
	// Permissions are the GITHUB_TOKEN permissions the job was given,
	// keyed like workflow syntax ("pull-requests": "write"). The runner
	// does not log id-token.
	Permissions map[string]string
	// SecretSource is "Actions", "Dependabot", "None", …
	SecretSource string
	// SetupComplete is false for a truncated log, which proves nothing
	// about actions it does not list.
	SetupComplete bool
}

var (
	reStamp     = regexp.MustCompile(`^\x{feff}?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z ?`)
	reDownload  = regexp.MustCompile(`^Download action repository '([^'@]+)@([^']+)'(?: \(SHA:([0-9a-fA-F]{40,64})\))?`)
	reImmutable = regexp.MustCompile(`^Download immutable action package '([^'@]+)@([^']+)'`)
	reSource    = regexp.MustCompile(`^Source commit SHA: ([0-9a-fA-F]{40,64})`)
	rePerm      = regexp.MustCompile(`^([A-Za-z]+): (read|write|none)$`)
	reCamel     = regexp.MustCompile(`([a-z])([A-Z])`)
)

// Repo reduces owner/repo/path to owner/repo, lower case.
func Repo(uses string) string {
	p := strings.SplitN(uses, "/", 3)
	if len(p) < 2 {
		return strings.ToLower(uses)
	}
	return strings.ToLower(p[0] + "/" + p[1])
}

// Parse reads a job log.
func Parse(r io.Reader) (*Log, error) {
	l := &Log{Permissions: map[string]string{}}
	br := bufio.NewReaderSize(r, 64<<10)
	inPerms, pending := false, -1
	for {
		line, err := br.ReadString('\n')
		if line != "" {
			line = strings.TrimRight(reStamp.ReplaceAllString(line, ""), "\r\n")
			switch {
			case strings.HasPrefix(line, "Complete job name:"):
				l.SetupComplete = true
				inPerms = false
			case !l.SetupComplete && strings.HasPrefix(line, "Secret source: "):
				l.SecretSource = strings.TrimPrefix(line, "Secret source: ")
			case !l.SetupComplete && strings.HasSuffix(line, "GITHUB_TOKEN Permissions"):
				inPerms = true
			case strings.HasPrefix(line, "##[endgroup]"):
				inPerms = false
			}
			if inPerms {
				if m := rePerm.FindStringSubmatch(line); m != nil {
					l.Permissions[strings.ToLower(reCamel.ReplaceAllString(m[1], "$1-$2"))] = m[2]
				}
			}
			add := func(uses, ref, sha string) {
				l.Downloads = append(l.Downloads, Download{Action: Repo(uses), Uses: uses + "@" + ref, Ref: ref, SHA: strings.ToLower(sha), InSetup: !l.SetupComplete})
			}
			if m := reDownload.FindStringSubmatch(line); m != nil {
				add(m[1], m[2], m[3])
				pending = -1
			} else if m := reImmutable.FindStringSubmatch(line); m != nil {
				add(m[1], m[2], "")
				pending = len(l.Downloads) - 1
			} else if m := reSource.FindStringSubmatch(line); m != nil && pending >= 0 {
				l.Downloads[pending].SHA = strings.ToLower(m[1])
				pending = -1
			}
		}
		if errors.Is(err, io.EOF) {
			return l, nil
		}
		if err != nil {
			return nil, err
		}
	}
}
